package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/hmesync"
	"icloud-api/internal/netproxy"
	"icloud-api/internal/store"
)

// Optional for embedders; the production HME service already implements this.
type manualAliasCreator interface {
	ProbeAliasWithChannel(context.Context, int64, string) (domain.Alias, error)
}

func (s *Server) adminAPICreateAppleAlias(c *gin.Context) {
	accountID, ok := adminAPIParseID(c)
	if !ok {
		return
	}
	var input struct {
		Channel string                `json:"channel"`
		Label   string                `json:"label"`
		Note    string                `json:"note"`
		GroupID adminAPIOptionalInt64 `json:"group_id"`
	}
	if !decodeAdminAPIJSON(c, &input) {
		return
	}
	label := strings.TrimSpace(input.Label)
	if label == "" {
		label = strings.TrimSpace(input.Note)
	}
	if !adminAPIValidateAliasNotes(c, &label, nil) {
		return
	}
	groupID, validGroup := parseAdminAPIMailGroupID(input.GroupID)
	if input.GroupID.Present && !validGroup {
		writeAdminAPIError(c, http.StatusBadRequest, "VALIDATION_FAILED", "group_id 必须是正整数或 null")
		return
	}
	if groupID != nil {
		if _, err := s.store.GetMailGroup(c.Request.Context(), *groupID); err != nil {
			s.writeAdminAPIStoreReadError(c, err)
			return
		}
	}
	if input.Channel == "" {
		input.Channel = "auto"
	}
	if !validAliasCreationChannel(input.Channel) {
		writeAdminAPIError(c, http.StatusBadRequest, "VALIDATION_FAILED", "请选择有效的创建通道")
		return
	}
	account, err := s.store.GetAccount(c.Request.Context(), accountID)
	if err != nil {
		s.writeAdminAPIStoreReadError(c, err)
		return
	}
	if domain.NormalizeMailboxType(account.MailboxType) != domain.MailboxTypeICloud {
		writeAdminAPIError(c, http.StatusConflict, "CUSTOM_MAILBOX_NO_APPLE", "请选择 iCloud 主号创建隐藏邮箱")
		return
	}
	if !account.Enabled {
		writeAdminAPIError(c, http.StatusConflict, "ACCOUNT_DISABLED", "请先启用主号")
		return
	}
	hme := s.hmeSyncSnapshot()
	creator, ok := hme.(manualAliasCreator)
	if !ok {
		s.adminAPIFinishAppleFailure(c, mustSession(c), accountID, "alias_create_manual", adminAPIAppleServiceUnavailable())
		return
	}
	// Reject concurrent manual clicks instead of queuing another remote reserve.
	s.manualAliasMu.Lock()
	if s.manualProbesRunning[accountID] {
		s.manualAliasMu.Unlock()
		writeAdminAPIError(c, http.StatusConflict, "ALIAS_CREATION_BUSY", "这个主号正在手动创建，请等待当前操作完成")
		return
	}
	if s.manualProbesRunning == nil {
		s.manualProbesRunning = make(map[int64]bool)
	}
	s.manualProbesRunning[accountID] = true
	s.manualAliasMu.Unlock()
	defer func() {
		s.manualAliasMu.Lock()
		delete(s.manualProbesRunning, accountID)
		s.manualAliasMu.Unlock()
	}()

	// The HME service coordinates with automatic creation using the same account
	// locks and persists uncertain reserve results for later confirmation.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 150*time.Second)
	defer cancel()
	alias, err := s.probeAliasWithSessionRecovery(netproxy.WithManualEgress(ctx), creator, accountID, input.Channel)
	if err != nil {
		apiErr := classifyManualAliasError(err)
		if delay := apple.RetryDelay(err); delay > 0 {
			c.Header("Retry-After", strconv.FormatInt(int64((delay+time.Second-1)/time.Second), 10))
		}
		s.adminAPIFinishAppleFailure(c, mustSession(c), accountID, "alias_create_manual", apiErr)
		return
	}
	if alias.ID < 1 || alias.AccountID != accountID || !alias.Enabled || adminAPIAliasConfirmationPending(alias) {
		s.adminAPIFinishAppleFailure(c, mustSession(c), accountID, "alias_create_manual", adminAPIAppleError{
			Status: http.StatusConflict, Code: hmesync.CodeAliasConfirmationPending,
			Message: "创建结果待确认，请先刷新邮箱列表查看结果",
		})
		return
	}
	if label != "" || input.GroupID.Present {
		update := store.AliasAdminStateUpdate{GroupID: groupID, GroupIDPresent: input.GroupID.Present}
		if label != "" {
			update.Label = &label
		}
		alias, err = s.store.UpdateAliasAdminState(ctx, alias.ID, update)
		if err != nil {
			s.adminAPIFinishAppleFailure(c, mustSession(c), accountID, "alias_create_manual", adminAPIAppleError{
				Status: http.StatusInternalServerError, Code: "ALIAS_CREATED_DETAILS_PENDING",
				Message: "邮箱已创建，备注或分组保存失败，请刷新邮箱列表后补充",
			})
			return
		}
		if manager, ok := hme.(aliasMetadataPatcher); ok && label != "" {
			// Local metadata is committed before the optional remote operation.
			_ = manager.PatchAliasMetadata(ctx, alias.ID, &label, nil)
		}
		alias, err = s.store.GetAlias(c.Request.Context(), alias.ID)
		if err != nil {
			s.writeAdminAPIStoreReadError(c, err)
			return
		}
	}
	dto, err := s.adminAPIAliasFromDomain(alias, c)
	if err != nil {
		// A created mailbox remains available in the list even if serializing its
		// credentials fails. Do not encourage repeating this side effect.
		s.adminAPIFinishAppleFailure(c, mustSession(c), accountID, "alias_create_manual", adminAPIAppleError{
			Status: http.StatusInternalServerError, Code: "ALIAS_CREATED_DETAILS_PENDING",
			Message: "邮箱已创建，请刷新邮箱列表获取凭据",
		})
		return
	}
	session := mustSession(c)
	s.audit(c, &session.AdminID, session.Username, "alias_create_manual", "alias", strconv.FormatInt(alias.ID, 10), "success", "")
	c.Header("Cache-Control", "no-store")
	c.Header("Location", fmt.Sprintf("%s/aliases/%d", s.cfg.AdminPath+"/api/v1", alias.ID))
	writeAdminAPIData(c, http.StatusCreated, gin.H{"alias": dto})
}

func isGenericAccountCreation412(err error) bool {
	if !errors.Is(err, hmesync.ErrCreationNotAllowed) && !errors.Is(err, apple.ErrCreationNotAllowed) {
		return false
	}
	var upstream *apple.Error
	if !errors.As(err, &upstream) || upstream == nil || upstream.StatusCode != http.StatusPreconditionFailed {
		return false
	}
	return upstream.AccountFailure == nil || upstream.AccountFailure.Evidence == "account_creation_rejected"
}

func aliasReservationUncertain(err error) bool {
	var pending interface{ PendingConfirmation() bool }
	var uncertain interface{ RemoteSideEffectPossible() bool }
	return errors.Is(err, hmesync.ErrAliasConfirmationPending) ||
		(errors.As(err, &pending) && pending.PendingConfirmation()) ||
		(errors.As(err, &uncertain) && uncertain.RemoteSideEffectPossible())
}

func recoverAliasChannel(ctx context.Context, svc hmeConnectionService, id int64, channel string) error {
	if targeted, ok := svc.(interface {
		RecoverAliasCreationChannel(context.Context, int64, string) error
	}); ok {
		return targeted.RecoverAliasCreationChannel(ctx, id, channel)
	}
	// Older adapters can return "connecting" without an error. Never retry
	// based on the aggregate native/creation readiness of another channel.
	info, err := svc.RequestHMEConnection(ctx, 0, id, domain.HMEIntentConnect)
	if err != nil {
		return err
	}
	status := info.Channels.ICloudWeb.Status
	if channel == domain.AutoLoginChannelAppleAccount {
		status = info.Channels.AppleAccount.Status
	}
	if status != hmesync.StatusAuthenticated {
		return hmesync.ErrHMEConnectionRetryWait
	}
	return nil
}

// Retry only a definite rejection, on the channel whose login was confirmed.
func (s *Server) probeAliasWithSessionRecovery(ctx context.Context, creator manualChannelAliasCreator, accountID int64, channel string) (domain.Alias, error) {
	alias, err := creator.ProbeAliasWithChannel(ctx, accountID, channel)
	if err == nil || aliasReservationUncertain(err) || ctx.Err() != nil {
		return alias, err
	}
	auto := channel == "" || channel == "auto" || channel == domain.ReceiveModeNative
	fallback412 := auto && isGenericAccountCreation412(err)
	if !fallback412 && !errors.Is(err, hmesync.ErrSessionExpired) && !errors.Is(err, hmesync.ErrLoginRequired) {
		return alias, err
	}
	connSvc, ok := s.hmeSyncSnapshot().(hmeConnectionService)
	if !ok {
		return alias, err
	}
	info, infoErr := connSvc.GetHMEConnection(ctx, accountID)
	if infoErr != nil || info.State == "locked" {
		return alias, err
	}
	canRecover := info.AutoConnectCapable || info.LocalDeviceReady
	code := hmesync.Code(err)
	accountError := code == hmesync.CodeAccountSessionExpired || code == hmesync.CodeAccountLoginRequired ||
		(code == "" && info.Channels.AppleAccount.Status != hmesync.StatusAuthenticated)
	target := channel
	if auto {
		target = domain.AutoLoginChannelICloudWeb
		if accountError && !fallback412 {
			target = domain.AutoLoginChannelAppleAccount
		}
		if (fallback412 || accountError) && info.Channels.ICloudWeb.Status == hmesync.StatusAuthenticated {
			webAlias, webErr := creator.ProbeAliasWithChannel(ctx, accountID, domain.AutoLoginChannelICloudWeb)
			if webErr == nil && !fallback412 && canRecover {
				go func() {
					bgCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
					defer cancel()
					_ = recoverAliasChannel(bgCtx, connSvc, accountID, domain.AutoLoginChannelAppleAccount)
				}()
			}
			if fallback412 || webErr == nil || aliasReservationUncertain(webErr) ||
				(!errors.Is(webErr, hmesync.ErrSessionExpired) && !errors.Is(webErr, hmesync.ErrLoginRequired)) {
				return webAlias, webErr
			}
		}
	}
	if !canRecover || ctx.Err() != nil {
		return alias, err
	}
	if err := recoverAliasChannel(ctx, connSvc, accountID, target); err != nil {
		return domain.Alias{}, err
	}
	return creator.ProbeAliasWithChannel(ctx, accountID, target)
}

func classifyManualAliasError(err error) adminAPIAppleError {
	if rule, target, ok := matchAppleSentinelRule(err, manualAliasSentinelRules); ok {
		code := rule.code
		if code == "" && target != nil {
			code = target.Error()
		}
		return adminAPIAppleError{Status: rule.status, Code: code, Message: rule.message}
	}
	return classifyAccountAuthError(err)
}
