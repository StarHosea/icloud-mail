package httpserver

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"icloud-api/internal/domain"
	"icloud-api/internal/mail"
)

func (s *Server) livePreview(alias domain.Alias, m domain.LiveMessage, remote, admin bool) inboxMessageDTO {
	dto := s.previewFromLegacyLatestMessage(alias.Address, m.LatestMessage, remote)
	dto.ContentBytes = m.Size
	if m.Oversized {
		dto.ContentState = domain.ArchiveContentOversized
	}
	if admin {
		dto.UIDValidity = m.UIDValidity
		dto.TrashToken = m.Token
	}
	return dto
}
func (s *Server) livePreviews(ctx context.Context, alias domain.Alias, limit int, tag string, remote, force, admin bool, f adminInboxFilter) ([]inboxMessageDTO, int, error) {
	scan := limit
	if tag != "" || f.active() || f.sort != "" && f.sort != "received_at" || f.order == "asc" {
		scan = 100
	}
	box, err := s.store.Live.Read(ctx, alias.ID, scan, force)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]inboxMessageDTO, 0, min(scan, len(box.Messages)))
	for _, m := range box.Messages[:min(scan, len(box.Messages))] {
		dto := s.livePreview(alias, m, remote, admin)
		if tag != "" && !sliceContainsFold(dto.PlusTags, tag) || f.active() && !f.matches(dto) {
			continue
		}
		rows = append(rows, dto)
	}
	if f.sort != "" {
		sort.SliceStable(rows, func(i, j int) bool {
			cmp := compareAdminInboxMessages(rows[i], rows[j], f.sort)
			if f.order == "asc" {
				return cmp < 0
			}
			return cmp > 0
		})
	}
	return rows[:min(limit, len(rows))], len(box.Messages), nil
}
func (s *Server) adminTrashMessage(c *gin.Context) {
	id, ok := adminAPIParseID(c)
	if !ok {
		return
	}
	if s.store.Live == nil {
		writeAdminAPIError(c, 409, "DIRECT_MAIL_REQUIRED", "仅直连模式支持移动到 iCloud 废纸篓")
		return
	}
	var in struct {
		Validity uint32 `json:"uid_validity"`
		UID      uint32 `json:"mailbox_uid"`
		Token    string `json:"trash_token"`
	}
	if !decodeAdminAPIJSON(c, &in) {
		return
	}
	if in.Validity == 0 || in.UID == 0 || len(in.Token) != 64 {
		writeAdminAPIError(c, 400, "VALIDATION_FAILED", "请刷新后重新选择邮件")
		return
	}
	ctx := c.Request.Context()
	alias, err := s.store.GetAlias(ctx, id)
	if err != nil {
		s.writeAdminAPIStoreReadError(c, err)
		return
	}
	if !s.adminAPIRequireAccountPermission(c, alias.AccountID, adminPermissionManageAccount) {
		return
	}
	if !alias.Enabled || alias.AccountDisabled || adminAPIAliasConfirmationPending(alias) {
		writeAdminAPIError(c, 409, "MAILBOX_DISABLED", "邮箱不可用")
		return
	}
	err = s.store.Live.Trash(ctx, id, in.Validity, in.UID, in.Token)
	session := mustSession(c)
	result := "success"
	if err != nil {
		result = "failed"
	}
	s.audit(c, &session.AdminID, session.Username, "icloud_trash", "alias", strconv.FormatInt(id, 10), result, "")
	writeTrashResult(c, err)
}

func writeTrashResult(c *gin.Context, err error) {
	switch {
	case err == nil:
		writeAdminAPIData(c, http.StatusOK, gin.H{"moved": true})
	case errors.Is(err, mail.ErrLiveChanged):
		writeAdminAPIError(c, http.StatusConflict, "MESSAGE_CHANGED", "邮件或邮箱已变更，请刷新列表")
	case errors.Is(err, mail.ErrTrashUnconfirmed):
		writeAdminAPIError(c, http.StatusConflict, "TRASH_UNCONFIRMED", "移动结果未确认，请先核对 iCloud 收件箱和废纸篓，避免重复操作")
	case errors.Is(err, mail.ErrTrashUnsupported):
		writeAdminAPIError(c, http.StatusConflict, "TRASH_UNSUPPORTED", "当前邮箱只读或不支持安全移动，请在 iCloud 中操作")
	case errors.Is(err, mail.ErrTrashFolder):
		writeAdminAPIError(c, http.StatusConflict, "TRASH_FOLDER_UNKNOWN", "无法确定唯一的 iCloud 废纸篓，未移动邮件")
	case errors.Is(err, context.DeadlineExceeded):
		writeAdminAPIError(c, http.StatusServiceUnavailable, "TRASH_TIMEOUT", "等待 iCloud 邮箱响应超时，未发送移动指令，请稍后重试")
	default:
		writeAdminAPIError(c, http.StatusServiceUnavailable, "TRASH_UNAVAILABLE", "暂时无法访问 iCloud 邮箱，未发送移动指令，请稍后重试")
	}
}
func (s *Server) liveSearch(c *gin.Context, ids []int64, aliasID int64, f adminInboxFilter, limit, offset int) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 55*time.Second)
	defer cancel()
	accounts, err := s.store.ListEnabledAccounts(ctx)
	if err != nil {
		s.writeAdminAPIStoreReadError(c, err)
		return
	}
	items := make([]adminInboxSearchItem, 0)
	warning := ""
	capped := false
	for _, a := range accounts {
		if ctx.Err() != nil {
			warning = "部分 iCloud 邮箱查询超时"
			capped = true
			break
		}
		if ids != nil && !slices.Contains(ids, a.ID) {
			continue
		}
		aliases, err := s.store.ListEnabledAliasesByAccount(ctx, a.ID)
		if err != nil {
			s.writeAdminAPIStoreReadError(c, err)
			return
		}
		byID := map[int64]domain.Alias{}
		for _, b := range aliases {
			if (aliasID == 0 || b.ID == aliasID) && !adminAPIAliasConfirmationPending(b) {
				byID[b.ID] = b
			}
		}
		if len(byID) == 0 {
			continue
		}
		var box domain.LiveMailbox
		if aliasID != 0 {
			box, err = s.store.Live.Read(ctx, aliasID, 100, false)
		} else {
			box, err = s.store.Live.Recent(ctx, a.ID)
		}
		if err != nil {
			warning = "部分 iCloud 邮箱暂时无法读取"
			continue
		}
		capped = capped || box.Capped
		for _, m := range box.Messages {
			b, ok := byID[m.AliasID]
			if !ok {
				continue
			}
			dto := s.livePreview(b, m, false, false)
			if f.hasAttachment != nil && *f.hasAttachment != (len(dto.Attachments) > 0) {
				continue
			}
			match := true
			for _, t := range f.tokens {
				if !strings.Contains(strings.ToLower(b.Label+" "+b.Address), t) && !webmailMessageMatchesKeywords(dto, []string{t}) {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			items = append(items, adminInboxSearchItem{inboxMessageDTO: dto, MessageID: dto.ID, RFCMessageID: dto.MessageID, UID: dto.MailboxUID, ExtractedCode: dto.OTP, HTMLBody: dto.SafeHTML, HasAttachments: len(dto.Attachments) > 0, SizeBytes: dto.ContentBytes, AliasID: b.ID, AliasAddress: b.Address, AliasLabel: b.Label, AccountID: a.ID, AccountEmail: a.Email})
			if len(items) >= adminInboxMaxScan {
				capped = true
				break
			}
		}
		if len(items) >= adminInboxMaxScan {
			break
		}
	}
	sortAdminInboxSearchItems(items, f)
	start := min(offset, len(items))
	writeAdminAPIData(c, 200, gin.H{"items": items[start : start+min(limit, len(items)-start)], "total": len(items), "limit": limit, "offset": offset, "scanned_capped": capped, "sync_warning": warning, "data_as_of": s.now().UTC()})
}

func (s *Server) adminAttachment(c *gin.Context) {
	id, ok := adminAPIParseID(c)
	if !ok {
		return
	}
	uid, e1 := strconv.ParseUint(c.Query("uid"), 10, 32)
	validity, e2 := strconv.ParseUint(c.Query("validity"), 10, 32)
	index, e3 := strconv.ParseUint(c.Query("index"), 10, 16)
	revision := c.Query("revision")
	if s.store.Live == nil || e1 != nil || e2 != nil || e3 != nil || uid == 0 || validity == 0 || len(revision) != 64 {
		writeAdminAPIError(c, 400, "INVALID_ATTACHMENT", "无效附件")
		return
	}
	ctx := c.Request.Context()
	alias, err := s.store.GetAlias(ctx, id)
	if err != nil {
		s.writeAdminAPIStoreReadError(c, err)
		return
	}
	if !s.adminAPIRequireAccountPermission(c, alias.AccountID, adminPermissionView) {
		return
	}
	raw, err := s.store.Live.Raw(ctx, id, uint32(validity), uint32(uid), revision)
	if err != nil {
		writeAdminAPIError(c, 409, "MESSAGE_CHANGED", "无法读取原邮件，请刷新重试")
		return
	}
	name, data, err := mail.LiveAttachment(raw, int(index))
	if err != nil {
		writeAdminAPIError(c, 404, "ATTACHMENT_UNAVAILABLE", "附件不可用")
		return
	}
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || name == "." || name == ".." || name == "/" {
		name = "attachment"
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Accel-Buffering", "no")
	c.Header("Content-Security-Policy", "sandbox")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	c.Data(200, "application/octet-stream", data)
}
