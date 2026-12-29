package hmesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/store"
)

// Session consumers must not use rejected material. Status readers can
// still distinguish a rejected login from an account that never signed in.
var errRejectedAccountSession = fmt.Errorf("rejected Apple Account session: %w", store.ErrNotFound)

type accountSessionRepository interface {
	GetAppleAccountSession(context.Context, int64) (domain.AppleWebSession, error)
	UpsertAppleAccountSession(context.Context, domain.AppleWebSession) (domain.AppleWebSession, error)
	DeleteAppleAccountSession(context.Context, int64) error
}

// A Web challenge can predate a successful ACC re-login. Do not publish the
// management cookies captured by that older challenge over the newer login.
func (s *Service) attachManagementForWebLogin(ctx context.Context, id int64, web *apple.Session) error {
	if _, ok := s.repo.(accountSessionRepository); !ok {
		return nil
	}
	managed, err := s.readAccountManagementSession(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) && Code(err) != CodeAccountSessionExpired {
		return err
	}
	web.Account = nil
	if err == nil && sameEmail(web.AppleID, managed.AppleID) {
		web.Account = managed
	}
	return nil
}

// Older installations kept management cookies inside the Web envelope.
// Prefer the newest matching checkpoint without requiring a working Web login.
func (s *Service) readAccountManagementSession(ctx context.Context, id int64) (*apple.AccountSession, error) {
	if s.isAccountPermanentlyLocked(ctx, id) {
		return nil, store.ErrNotFound
	}
	var managed *apple.AccountSession
	var current domain.AppleWebSession
	if repo, ok := s.repo.(accountSessionRepository); ok {
		record, err := repo.GetAppleAccountSession(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err == nil {
			if SessionRejected(record.RefreshState) {
				return nil, errRejectedAccountSession
			}
			if !record.Authenticated {
				if record.LastValidatedAt != nil {
					return nil, errRejectedAccountSession
				}
				return nil, store.ErrNotFound
			}
			envelope, err := s.decryptSessionForChannel(ctx, record, LocalCodePurposeAccountWeb)
			if err != nil {
				var contentErr *sessionContentError
				if !errors.As(err, &contentErr) {
					return nil, err
				}
				return nil, wrapError(CodeAccountSessionExpired, ErrSessionExpired, err)
			}
			managed, current = envelope.Account, record
		}
	}
	record, err := s.repo.GetAppleWebSession(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err == nil && record.Authenticated && record.RefreshState != "revoked" {
		web, decodeErr := s.decryptSessionForChannel(ctx, record, LocalCodePurposeICloudWeb)
		if decodeErr == nil && preferEmbeddedAccount(web, record, managed, current) {
			managed = web.Account
		}
	}
	if managed == nil {
		return nil, store.ErrNotFound
	}
	return managed, nil
}

func preferEmbeddedAccount(web apple.Session, record domain.AppleWebSession, managed *apple.AccountSession, current domain.AppleWebSession) bool {
	if web.Account == nil || !sameEmail(web.AppleID, web.Account.AppleID) {
		return false
	}
	if managed == nil {
		return true
	}
	if !sameEmail(managed.AppleID, web.Account.AppleID) {
		return false
	}
	// Webmail writes can carry older management cookies. Compare the inner
	// checkpoint unless both envelopes predate that field.
	if !managed.UpdatedAt.IsZero() || !web.Account.UpdatedAt.IsZero() {
		return web.Account.UpdatedAt.After(managed.UpdatedAt)
	}
	return record.UpdatedAt.After(current.UpdatedAt)
}

// readAccountManagementSessionForSignIn preserves any persisted TrustToken from
// expired/unauthenticated apple_account or apple_web records so re-login can
// skip 2FA instead of discarding trust on store.ErrNotFound.
func (s *Service) readAccountManagementSessionForSignIn(ctx context.Context, id int64, appleID string) (*apple.AccountSession, error) {
	if s.isAccountPermanentlyLocked(ctx, id) {
		return nil, store.ErrNotFound
	}
	managed, err := s.readAccountManagementSession(ctx, id)
	if err == nil && managed != nil {
		if strings.TrimSpace(managed.TrustToken) == "" {
			if trust, country, region := s.fallbackSignInTrustToken(ctx, id, managed.AppleID); trust != "" {
				cloned := *managed
				cloned.TrustToken = trust
				if cloned.CountryCode == "" {
					cloned.CountryCode = country
				}
				if cloned.Region == "" {
					cloned.Region = region
				}
				return &cloned, nil
			}
		}
		return managed, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) && Code(err) != CodeAccountSessionExpired {
		return nil, err
	}
	if repo, ok := s.repo.(accountSessionRepository); ok {
		record, recErr := repo.GetAppleAccountSession(ctx, id)
		if recErr == nil && record.RefreshState != "revoked" && strings.TrimSpace(record.Ciphertext) != "" {
			if envelope, decErr := s.decryptSessionForChannel(ctx, record, LocalCodePurposeAccountWeb); decErr == nil && envelope.Account != nil {
				acc := envelope.Account
				if (appleID == "" || sameEmail(acc.AppleID, appleID)) && strings.TrimSpace(acc.TrustToken) != "" {
					return &apple.AccountSession{
						AppleID:     acc.AppleID,
						Region:      acc.Region,
						CountryCode: acc.CountryCode,
						TrustToken:  acc.TrustToken,
					}, nil
				}
			}
		}
	}
	if trust, country, region := s.fallbackSignInTrustToken(ctx, id, appleID); trust != "" {
		return &apple.AccountSession{
			AppleID:     appleID,
			Region:      region,
			CountryCode: country,
			TrustToken:  trust,
		}, nil
	}
	return nil, store.ErrNotFound
}

func (s *Service) fallbackSignInTrustToken(ctx context.Context, id int64, appleID string) (trustToken, countryCode string, region apple.Region) {
	if s.isAccountPermanentlyLocked(ctx, id) {
		return "", "", ""
	}
	if record, err := s.repo.GetAppleWebSession(ctx, id); err == nil && record.RefreshState != "revoked" && strings.TrimSpace(record.Ciphertext) != "" {
		if web, decErr := s.decryptSessionForChannel(ctx, record, LocalCodePurposeICloudWeb); decErr == nil {
			if appleID == "" || sameEmail(web.AppleID, appleID) {
				if web.Account != nil && strings.TrimSpace(web.Account.TrustToken) != "" {
					return web.Account.TrustToken, web.Account.CountryCode, web.Account.Region
				}
				if strings.TrimSpace(web.TrustToken) != "" {
					return web.TrustToken, web.CountryCode, web.Region
				}
			}
		}
	}
	if repo, ok := s.repo.(accountSessionRepository); ok {
		if record, err := repo.GetAppleAccountSession(ctx, id); err == nil && record.RefreshState != "revoked" && strings.TrimSpace(record.Ciphertext) != "" {
			if envelope, decErr := s.decryptSessionForChannel(ctx, record, LocalCodePurposeAccountWeb); decErr == nil && envelope.Account != nil {
				if (appleID == "" || sameEmail(envelope.Account.AppleID, appleID)) && strings.TrimSpace(envelope.Account.TrustToken) != "" {
					return envelope.Account.TrustToken, envelope.Account.CountryCode, envelope.Account.Region
				}
			}
		}
	}
	return "", "", ""
}

func (s *Service) saveAccountManagementSession(ctx context.Context, id int64, managed apple.AccountSession) error {
	return s.saveAccountManagementSessionAt(ctx, id, managed, s.now().UTC())
}

func (s *Service) saveAccountManagementSessionAt(ctx context.Context, id int64, managed apple.AccountSession, confirmedAt time.Time) error {
	repo, ok := s.repo.(accountSessionRepository)
	if !ok {
		// Compatibility for adapters implementing only the original repository.
		_, web, err := s.loadSession(ctx, id)
		if err != nil {
			return err
		}
		web.Account = &managed
		_, err = s.saveSession(ctx, id, web)
		return err
	}
	region, err := normalizeRegion(managed.Region)
	if err != nil {
		return err
	}
	managed.Region = region
	payload, err := json.Marshal(apple.Session{AppleID: managed.AppleID, Region: region, Account: &managed})
	if err != nil {
		return err
	}
	ciphertext, err := s.encryptAppleSessionPayload(ctx, id, LocalCodePurposeAccountWeb, string(payload))
	if err != nil {
		return fmt.Errorf("encrypt Apple Account session: %w", err)
	}
	authenticated := !managed.RefreshRejected && strings.TrimSpace(managed.APIKey) != "" && !managed.AuthenticatedAt.IsZero()
	validatedAt := &confirmedAt
	if !authenticated || managed.RefreshFailures > 0 {
		// 失败/拒绝检查点不伪造最新验证时间，保留既有 LastValidatedAt（或回退到历史刷新/登录时间）。
		validatedAt = nil
		if existing, getErr := repo.GetAppleAccountSession(ctx, id); getErr == nil && existing.LastValidatedAt != nil && !existing.LastValidatedAt.IsZero() {
			ts := existing.LastValidatedAt.UTC()
			validatedAt = &ts
		} else if !managed.RefreshedAt.IsZero() {
			ts := managed.RefreshedAt.UTC()
			validatedAt = &ts
		} else if !managed.AuthenticatedAt.IsZero() {
			ts := managed.AuthenticatedAt.UTC()
			validatedAt = &ts
		}
	}
	_, err = repo.UpsertAppleAccountSession(ctx, withSessionRefreshProjection(domain.AppleWebSession{
		AccountID: id, Ciphertext: ciphertext, AppleID: managed.AppleID,
		Region: publicRegion(string(region)), Authenticated: authenticated, LastValidatedAt: validatedAt,
	}, apple.Session{Account: &managed}))
	if err == nil {
		if authenticated && managed.RefreshFailures == 0 && len(managed.Cookies) > 0 {
			s.markWebCapabilityReady(ctx, id, LocalCodePurposeAccountWeb, confirmedAt)
		}
		s.syncAuthoritativeAutoLoginRegion(ctx, id, publicRegion(string(region)))
		s.NotifyAutomaticLogin(id)
	}
	return err
}

type capabilitySessionRepository interface {
	GetCapabilitySession(context.Context, int64, string) (store.CapabilitySession, error)
	SaveCapabilitySession(context.Context, store.CapabilitySession) error
}

func (s *Service) markWebCapabilityReady(ctx context.Context, accountID int64, capability string, successAt time.Time) {
	if accountID < 1 || (capability != LocalCodePurposeAccountWeb && capability != LocalCodePurposeICloudWeb) {
		return
	}
	repo, ok := s.repo.(capabilitySessionRepository)
	if !ok {
		return
	}
	if successAt.IsZero() {
		successAt = s.now().UTC()
	} else {
		successAt = successAt.UTC()
	}
	var generation int
	if genRepo, ok := s.repo.(interface {
		GetActiveDeviceGeneration(context.Context, int64) (store.DeviceGeneration, error)
	}); ok {
		if gen, err := genRepo.GetActiveDeviceGeneration(ctx, accountID); err == nil && gen.Status == "active" {
			generation = gen.GenerationNo
		}
	}
	previous, err := repo.GetCapabilitySession(ctx, accountID, capability)
	var prevRev int64
	if err == nil {
		prevRev = previous.SessionRevision
		if previous.DeviceGeneration > generation {
			generation = previous.DeviceGeneration
		}
	}
	row := store.CapabilitySession{
		AccountID:        accountID,
		Capability:       capability,
		Status:           "ready",
		SessionRevision:  max(prevRev+1, s.now().UnixNano()),
		DeviceGeneration: generation,
		LastSuccessAt:    successAt,
		LastErrorCode:    "",
		LastErrorMessage: "",
	}
	_ = repo.SaveCapabilitySession(ctx, row)
}

func (s *Service) persistAccountManagementSession(ctx context.Context, id int64, expected accountIdentity, managed apple.AccountSession) error {
	return s.locker.WithAccountLock(ctx, id, func() error {
		account, err := s.repo.GetAccount(ctx, id)
		if err != nil {
			return err
		}
		if !sameIdentity(identityOf(account), expected) {
			return wrapError(CodeAccountChanged, ErrAccountChanged, nil)
		}
		return s.saveAccountManagementSession(ctx, id, managed)
	})
}

// Call under the account lock. Expiring Web cookies must not log out ACC.
func (s *Service) deleteWebSessionPreservingAccount(ctx context.Context, id int64) error {
	if _, ok := s.repo.(accountSessionRepository); ok {
		managed, err := s.readAccountManagementSession(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) && Code(err) != CodeAccountSessionExpired {
			return err
		}
		if err == nil {
			if err := s.saveAccountManagementSession(ctx, id, *managed); err != nil {
				return err
			}
		}
	}
	err := s.repo.DeleteAppleWebSession(ctx, id)
	if err == nil || errors.Is(err, store.ErrNotFound) {
		s.NotifyAutomaticLogin(id)
	}
	return err
}
