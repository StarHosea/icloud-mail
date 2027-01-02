package hmesync

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
)

type deletionFallbackRepo struct{ *w1eNativeDeleteRepo }

func (r *deletionFallbackRepo) UpsertAppleWebSession(_ context.Context, row domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.webSession = row
	return row, nil
}

type deletionNativeClient struct {
	*w1eNativeDeleteBackend
	listErr error
	reads   int
}

func (b *deletionNativeClient) NativeHMEDirectReady(context.Context, int64) (bool, error) {
	return false, nil
}

func (b *deletionNativeClient) NativeHMEAvailable(context.Context, int64) (bool, error) {
	// Discovery persists the missing endpoint before returning the first error.
	return b.reads == 0 || b.listErr != apple.ErrHMEUnavailable, nil
}

func (b *deletionNativeClient) NativeHMEList(ctx context.Context, id int64) (apple.ListResult, error) {
	b.reads++
	if b.listErr != nil {
		return apple.ListResult{}, b.listErr
	}
	if b.reads > 1 {
		return apple.ListResult{}, apple.ErrHMEUnavailable
	}
	return b.w1eNativeDeleteBackend.NativeHMEList(ctx, id)
}

type deletionWebClient struct {
	stubAppleClient
	aliases []apple.Alias
	calls   []string
	listErr error
}

func (c *deletionWebClient) Validate(_ context.Context, s apple.Session) (apple.Session, error) {
	c.calls = append(c.calls, "validate")
	return s, nil
}

func (c *deletionWebClient) ListAliases(_ context.Context, s apple.Session) (apple.ListResult, apple.Session, error) {
	c.calls = append(c.calls, "list")
	if c.listErr != nil {
		return apple.ListResult{}, s, c.listErr
	}
	return apple.ListResult{SelectedForwardTo: s.AppleID, ForwardToEmails: []string{s.AppleID}, Aliases: c.aliases}, s, nil
}

func (c *deletionWebClient) DeactivateAlias(_ context.Context, s apple.Session, id string) (apple.Session, error) {
	c.calls = append(c.calls, "deactivate "+id)
	return s, nil
}

func (c *deletionWebClient) DeleteAlias(_ context.Context, s apple.Session, id string) (apple.Session, error) {
	c.calls = append(c.calls, "delete "+id)
	return s, nil
}

func newDeletionFallbackService(t *testing.T) (*Service, *deletionFallbackRepo, *deletionNativeClient, *deletionWebClient) {
	t.Helper()
	a := domain.Account{ID: 6, Email: "ndel@icloud.com", Enabled: true, MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNative}
	payload, err := json.Marshal(apple.Session{AppleID: a.Email, Region: apple.RegionChina, DSID: "6"})
	if err != nil {
		t.Fatal(err)
	}
	repo := &deletionFallbackRepo{&w1eNativeDeleteRepo{
		nativeFirstRenewalRepo: &nativeFirstRenewalRepo{
			account: a, hasNative: true, hasWebSess: true,
			nativeSession: domain.NativeSession{AccountID: a.ID, Status: "authenticated", HasMMEToken: true},
			webSession: domain.AppleWebSession{
				AccountID: a.ID, AppleID: a.Email, Region: string(apple.RegionChina),
				Authenticated: true, Ciphertext: string(payload),
			},
		},
		aliases: map[int64]domain.Alias{
			1: {ID: 1, AccountID: a.ID, Enabled: true, Address: "first@icloud.com"},
			2: {ID: 2, AccountID: a.ID, Enabled: true, Address: "second@icloud.com"},
		},
	}}
	web := &deletionWebClient{aliases: []apple.Alias{
		{HME: repo.aliases[1].Address, AnonymousID: "first", ForwardToEmail: a.Email, IsActive: true},
		{HME: repo.aliases[2].Address, AnonymousID: "second", ForwardToEmail: a.Email, IsActive: true},
	}}
	native := &deletionNativeClient{w1eNativeDeleteBackend: &w1eNativeDeleteBackend{aliases: slices.Clone(web.aliases)}, listErr: apple.ErrHMEUnavailable}
	s, err := New(repo, plainSessionCipher{}, web, stubLocker{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.SetNativeHMEBackend(native)
	return s, repo, native, web
}

func TestAliasDeletionNativeMissingEndpointIncludesFirstItem(t *testing.T) {
	s, repo, native, web := newDeletionFallbackService(t)
	ctx := WithAliasDeletionRecovery(context.Background(), func(AliasDeletionWait) {})
	var reports []int64
	ctx = WithAliasDeletionProgress(ctx, func(out AliasDeletionOutcome) { reports = append(reports, out.AliasID) })
	ids := []int64{1, 2}
	out, err := s.DeleteAliases(ctx, ids)
	if err != nil || len(out) != 2 || out[0].Err != nil || out[1].Err != nil {
		t.Fatalf("batch=%v outcomes=%+v", err, out)
	}
	want := []string{
		"validate", "list", "deactivate first", "delete first",
		"validate", "list", "deactivate second", "delete second",
	}
	if native.reads != 1 || native.deleteCalls != 0 || !slices.Equal(web.calls, want) || !slices.Equal(repo.deleted, ids) || !slices.Equal(reports, ids) {
		t.Fatalf("native reads/writes=%d/%d web=%v local=%v reports=%v", native.reads, native.deleteCalls, web.calls, repo.deleted, reports)
	}
}

func TestAliasDeletionNativeFallbackRequiresWebDirectory(t *testing.T) {
	s, repo, native, web := newDeletionFallbackService(t)
	web.listErr = apple.ErrHMEAuthentication
	err := s.DeleteAlias(context.Background(), 1)
	if Code(err) != CodeHMEAuthentication || !slices.Equal(web.calls, []string{"validate", "list"}) ||
		native.deleteCalls != 0 || len(repo.deleted) != 0 {
		t.Fatalf("err=%v web=%v native deletes=%d local=%v", err, web.calls, native.deleteCalls, repo.deleted)
	}
}

func TestAliasDeletionNativeRejectsUnsafeFallback(t *testing.T) {
	for _, tc := range []struct {
		name            string
		listErr         error
		noWeb, inactive bool
	}{
		{name: "no web session", listErr: apple.ErrHMEUnavailable, noWeb: true},
		{name: "authentication", listErr: apple.ErrHMEAuthentication},
		{name: "rate limit", listErr: &apple.Error{Kind: apple.ErrHMEUnavailable, StatusCode: http.StatusTooManyRequests}},
		{name: "ambiguous discovery", listErr: errors.Join(apple.ErrHMEUnavailable, errors.New("transport error"))},
		{name: "readback after deactivate"},
		{name: "readback after delete", inactive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, repo, native, web := newDeletionFallbackService(t)
			repo.hasWebSess = !tc.noWeb
			native.listErr = tc.listErr
			native.aliases[0].IsActive = !tc.inactive
			err := s.DeleteAlias(context.Background(), 1)
			if err == nil || len(web.calls) != 0 || len(repo.deleted) != 0 {
				t.Fatalf("err=%v web=%v local=%v", err, web.calls, repo.deleted)
			}
			if tc.noWeb && Code(err) != CodeHMEUnavailable {
				t.Fatalf("lost original error: %v", err)
			}
			if tc.listErr == nil {
				if native.reads != 2 || (native.deleteCalls == 1) != tc.inactive {
					t.Fatalf("unexpected native readback: reads=%d deletes=%d", native.reads, native.deleteCalls)
				}
				if !tc.inactive && native.aliases[0].IsActive {
					t.Fatal("expected native deactivation before readback")
				}
			}
		})
	}
}
