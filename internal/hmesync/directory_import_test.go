package hmesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
	"icloud-api/internal/store"
)

type syncImportRepo struct {
	*fakeForwardingRepo
	imported []domain.AliasImportCandidate
}

func (r *syncImportRepo) ImportAliases(_ context.Context, _ int64, candidates []domain.AliasImportCandidate) (domain.AliasImportResult, error) {
	r.imported = candidates
	return domain.AliasImportResult{}, nil
}

func TestSyncImportsExistingWebDirectory(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprintf("native=%t", native), func(t *testing.T) {
			const target = "verified@example.com"
			directory := apple.ListResult{SelectedForwardTo: target, ForwardToEmails: []string{"user@icloud.com", target}}
			for i := range 120 {
				directory.Aliases = append(directory.Aliases, apple.Alias{
					HME: fmt.Sprintf("existing%d@icloud.com", i), ForwardToEmail: target, IsActive: i != 0,
				})
			}
			client := &fakeForwardingWebClient{listFn: func(ctx context.Context, web apple.Session) (apple.ListResult, apple.Session, error) {
				return directory, web, nil
			}}
			svc, base := newTestForwardingWebService(t, time.Now, client)
			defer svc.Close()
			repo := &syncImportRepo{fakeForwardingRepo: base}
			svc.repo = repo
			if native {
				svc.SetNativeHMEBackend(&fakeNativeForwardingBackend{listFn: func(context.Context, int64) (apple.ListResult, error) {
					return apple.ListResult{SelectedForwardTo: base.account.Email}, nil
				}})
			}
			result, err := svc.SyncAliases(context.Background(), base.account.ID)
			if err != nil || result.DirectorySource != "icloud_web" || len(repo.imported) != 120 || result.Summary.Total != 120 ||
				result.Summary.InactiveCount != 1 || result.Summary.FilteredOutCount != 0 || repo.imported[0].Active || !repo.imported[119].Active {
				t.Fatalf("sync err=%v imported=%d summary=%+v", err, len(repo.imported), result.Summary)
			}
		})
	}
}

func TestSyncRejectsChangedWebDirectoryIdentity(t *testing.T) {
	for _, stage := range []string{"validate", "list"} {
		t.Run(stage, func(t *testing.T) {
			client := &fakeForwardingWebClient{
				validateFn: func(_ context.Context, web apple.Session) (apple.Session, error) {
					if stage == "validate" {
						web.DSID = "999"
					}
					return web, nil
				},
				listFn: func(_ context.Context, web apple.Session) (apple.ListResult, apple.Session, error) {
					if stage == "validate" {
						t.Fatal("queried a different account")
					}
					web.DSID = "999"
					return apple.ListResult{SelectedForwardTo: web.AppleID}, web, nil
				},
			}
			svc, base := newTestForwardingWebService(t, time.Now, client)
			defer svc.Close()
			repo := &syncImportRepo{fakeForwardingRepo: base}
			svc.repo = repo
			_, err := svc.SyncAliases(context.Background(), base.account.ID)
			if !errors.Is(err, ErrAccountMismatch) || repo.imported != nil || repo.saves != 0 {
				t.Fatalf("expected identity mismatch before publication, got %v", err)
			}
		})
	}
}

type directoryTransport func(*http.Request) (*http.Response, error)

func (f directoryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSyncCNWebServiceDiscovery(t *testing.T) {
	for _, scenario := range []string{"cached", "missing-endpoint", "rejected-cookie", "body-auth-error", "rate-limit", "wrong-account"} {
		t.Run(scenario, func(t *testing.T) {
			const service = "https://p42-maildomainws.icloud.com.cn"
			web := apple.Session{AppleID: "owner@example.com", DSID: "100001", ClientID: "device-id", Region: apple.RegionChina,
				SessionToken: "session-token", TrustToken: "test-trust", CountryCode: "CHN",
				Cookies: []apple.PersistentCookie{{Name: "X-APPLE-WEBAUTH-TOKEN", Domain: "icloud.com.cn", Path: "/", Value: "cached", Secure: true}},
			}
			if scenario != "missing-endpoint" && scenario != "wrong-account" {
				web.PremiumMailSettingsURL = service
			}
			raw, err := json.Marshal(web)
			if err != nil {
				t.Fatal(err)
			}
			repo := &syncImportRepo{fakeForwardingRepo: &fakeForwardingRepo{
				account: domain.Account{ID: 6, Email: web.AppleID, MailboxType: domain.MailboxTypeICloud, Enabled: true},
				session: domain.AppleWebSession{AccountID: 6, Authenticated: true, AppleID: web.AppleID, Region: string(web.Region), Ciphertext: string(raw)},
			}}
			var calls []string
			client, err := apple.NewClient(apple.Config{Transport: directoryTransport(func(r *http.Request) (*http.Response, error) {
				calls = append(calls, r.URL.Path)
				header := make(http.Header)
				status, body := 200, ""
				switch r.URL.Path {
				case "/setup/ws/1/accountLogin":
					var payload map[string]any
					if r.URL.Host != "setup.icloud.com.cn" || r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" ||
						json.NewDecoder(r.Body).Decode(&payload) != nil ||
						payload["extended_login"] != true || payload["dsWebAuthToken"] != web.SessionToken || payload["trustToken"] != web.TrustToken {
						t.Fatal("unexpected accountLogin request")
					}
					header.Add("Set-Cookie", "X-APPLE-WEBAUTH-TOKEN=renewed; Domain=icloud.com.cn; Path=/; Secure")
					dsid := web.DSID
					if scenario == "wrong-account" {
						dsid = "999999"
					}
					body = fmt.Sprintf(`{"dsInfo":{"dsid":"%s"},"webservices":{"premiummailsettings":{"url":"%s"}}}`, dsid, service)
				case "/v2/hme/list":
					cookie, cookieErr := r.Cookie("X-APPLE-WEBAUTH-TOKEN")
					if cookieErr != nil || r.Method != "GET" || "https://"+r.URL.Host != service ||
						r.URL.Query().Get("dsid") != web.DSID || r.URL.Query().Get("clientId") != web.ClientID ||
						r.Header.Get("Origin") != "https://www.icloud.com.cn" || r.Header.Get("X-Apple-I-Locale") != "" {
						t.Fatal("wrong Web directory request")
					}
					if scenario == "rate-limit" {
						status = 429
						body = "{}"
						break
					}
					if scenario == "body-auth-error" && cookie.Value == "cached" {
						body = `{"success":false,"error":{"errorCode":421}}`
						break
					}
					if scenario == "rejected-cookie" && cookie.Value == "cached" {
						status = 421
						body = "{}"
						break
					}
					if scenario != "cached" && cookie.Value != "renewed" {
						t.Fatal("fresh credentials missing")
					}
					body = `{"success":true,"result":{"selectedForwardTo":"owner@icloud.com","forwardToEmails":["owner@icloud.com"],"hmeEmails":[{"hme":"old@icloud.com","isActive":true,"forwardToEmail":"owner@icloud.com"}]}}`
				default:
					t.Fatalf("unexpected request %s", r.URL.Path)
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			svc, err := New(repo, plainSessionCipher{}, client, stubLocker{})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			result, err := svc.SyncAliases(context.Background(), 6)
			if scenario == "rate-limit" || scenario == "wrong-account" {
				if err == nil || len(calls) != 1 || repo.imported != nil || repo.session.Ciphertext != string(raw) {
					t.Fatalf("untrusted response published or retried: %v %v", calls, err)
				}
				return
			}
			wantCalls := map[string]int{"cached": 1, "missing-endpoint": 2, "rejected-cookie": 3, "body-auth-error": 3}[scenario]
			if err != nil || len(calls) != wantCalls || len(repo.imported) != 1 || repo.imported[0].Address != "old@icloud.com" || result.DirectorySource != "icloud_web" {
				t.Fatalf("calls=%v count=%d source=%s err=%v", calls, len(repo.imported), result.DirectorySource, err)
			}
		})
	}
}

type syncDemandRepo struct {
	*recordingDemandRepo
	imported []domain.AliasImportCandidate
}

func (r *syncDemandRepo) UpsertAppleWebSession(_ context.Context, row domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.webSession, r.hasWebSess = row, true
	return row, nil
}

func (r *syncDemandRepo) DeleteAppleWebSession(context.Context, int64) error {
	r.hasWebSess = false
	r.webSession = domain.AppleWebSession{}
	return nil
}

func (r *syncDemandRepo) RequestAccountAutoLoginDemand(ctx context.Context, id, rev int64, reqs []store.AccountAutoLoginDemand, now time.Time) error {
	if err := r.recordingDemandRepo.RequestAccountAutoLoginDemand(ctx, id, rev, reqs, now); err != nil {
		return err
	}
	if len(reqs) == 1 && reqs[0].Expected.Channel == domain.AutoLoginChannelICloudWeb {
		web := apple.Session{AppleID: r.account.Email, DSID: "100001", Region: apple.RegionChina, PremiumMailSettingsURL: "https://p42-maildomainws.icloud.com.cn"}
		raw, err := json.Marshal(web)
		if err != nil {
			return err
		}
		_, err = r.UpsertAppleWebSession(ctx, domain.AppleWebSession{AccountID: id, AppleID: web.AppleID, Region: string(web.Region), Authenticated: true, LastValidatedAt: &now, Ciphertext: string(raw)})
		return err
	}
	if len(reqs) != 1 || reqs[0].Expected.Channel != domain.AutoLoginChannelAppleAccount {
		return errors.New("wrong login channel")
	}
	// Simulate the login worker publishing the requested Account checkpoint.
	managed := apple.AccountSession{AppleID: r.account.Email, Region: apple.RegionChina, APIKey: "account-key", SCNT: "test-scnt",
		AuthenticatedAt: now, RefreshedAt: now, ExpiresAt: now.Add(time.Hour)}
	raw, err := json.Marshal(apple.Session{AppleID: managed.AppleID, Region: managed.Region, Account: &managed})
	if err != nil {
		return err
	}
	_, err = r.UpsertAppleAccountSession(ctx, domain.AppleWebSession{AccountID: id, AppleID: managed.AppleID, Region: string(managed.Region), Authenticated: true, LastValidatedAt: &now, Ciphertext: string(raw)})
	return err
}

func (r *syncDemandRepo) ImportAliases(_ context.Context, _ int64, candidates []domain.AliasImportCandidate) (domain.AliasImportResult, error) {
	r.imported = candidates
	return domain.AliasImportResult{}, nil
}

type syncAccountClient struct{ *fakeForwardingWebClient }

func (c syncAccountClient) ListAccountAliases(_ context.Context, session apple.AccountSession) (apple.ListResult, apple.AccountSession, error) {
	return apple.ListResult{SelectedForwardTo: "verified@icloud.com", ForwardToEmails: []string{"verified@icloud.com"}, Aliases: []apple.Alias{
		{HME: "from-account@icloud.com", ForwardToEmail: "verified@icloud.com", IsActive: true},
	}}, session, nil
}

type syncNativeWithoutEndpoint struct{ *fakeNativeForwardingBackend }

func (syncNativeWithoutEndpoint) NativeHMEDirectReady(context.Context, int64) (bool, error) {
	return false, nil
}

type syncLoginClient struct {
	syncAccountClient
	accountClient
	signIn func(string) (apple.AccountSession, bool, error)
}

func (c syncLoginClient) SignInAccount(_ context.Context, id, _ string, _ apple.Region, _ *apple.AccountSession) (apple.AccountSession, bool, error) {
	return c.signIn(id)
}

func TestSyncRequestsIndependentAccountDirectory(t *testing.T) {
	for _, failure := range []string{"missing-service", "exchange-421", "terms", "throttled", "login-blocked", "manual", "manual-rejected", "manual-cooldown"} {
		t.Run(failure, func(t *testing.T) {
			now := time.Now()
			svc, base := newTestDemandService(t, now, domain.AccountAutoLoginState{AccountID: 401, Channel: domain.AutoLoginChannelAppleAccount, ConfigRevision: 1, Status: "idle"})
			defer svc.Close()
			repo := &syncDemandRepo{recordingDemandRepo: base}
			repo.account.Email = "owner@example.com"
			repo.account.ReceiveMode = domain.ReceiveModeNative
			repo.hasNative, repo.hasWebSess = true, true
			repo.nativeSession = domain.NativeSession{AccountID: 401, Status: "authenticated", AppleID: repo.account.Email}
			web := apple.Session{AppleID: repo.account.Email, DSID: "100001", Region: apple.RegionChina}
			raw, err := json.Marshal(web)
			if err != nil {
				t.Fatal(err)
			}
			repo.webSession = domain.AppleWebSession{AccountID: 401, AppleID: web.AppleID, Region: string(web.Region), Authenticated: true, LastValidatedAt: &now, Ciphertext: string(raw)}
			svc.repo = repo
			blocked := errors.New("login policy blocked")
			if failure == "login-blocked" {
				svc.SetAntiBanGuard(&stubAntiBanGuard{checkErr: blocked})
			}
			svc.SetNativeHMEBackend(syncNativeWithoutEndpoint{&fakeNativeForwardingBackend{
				listFn: func(context.Context, int64) (apple.ListResult, error) {
					if failure == "terms" || failure == "throttled" {
						t.Fatal("unexpected native directory request")
					}
					return apple.ListResult{}, apple.ErrHMEUnavailable
				},
			}})
			svc.client = syncAccountClient{&fakeForwardingWebClient{
				validateFn: func(_ context.Context, web apple.Session) (apple.Session, error) {
					switch failure {
					case "exchange-421":
						return web, &apple.Error{Op: "exchange Apple session token", StatusCode: 421, Kind: apple.ErrService}
					case "terms":
						return web, apple.ErrTermsRequired
					case "throttled":
						return web, apple.ErrRateLimited
					}
					return web, nil
				},
				listFn: func(_ context.Context, web apple.Session) (apple.ListResult, apple.Session, error) {
					return apple.ListResult{}, web, &apple.Error{Op: "discover Hide My Email service", Kind: apple.ErrHMEUnavailable}
				},
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			signIns := 0
			if strings.HasPrefix(failure, "manual") {
				ctx = netproxy.WithManualEgress(ctx)
				WithTrustedDeviceCodeContext(apple.WithTrustedDeviceVerification)(svc)
				if failure == "manual-cooldown" {
					next := now.Add(time.Minute)
					state := repo.autoStates[domain.AutoLoginChannelAppleAccount]
					state.NextAttemptAt, state.Status = &next, "retry_wait"
					repo.autoStates[state.Channel] = state
				}
				svc.client = syncLoginClient{syncAccountClient: svc.client.(syncAccountClient), signIn: func(id string) (apple.AccountSession, bool, error) {
					signIns++
					if failure == "manual-rejected" {
						return apple.AccountSession{}, false, &apple.Error{StatusCode: http.StatusTooManyRequests, Kind: apple.ErrRateLimited}
					}
					return apple.AccountSession{AppleID: id, Region: apple.RegionChina, APIKey: "key", SCNT: "scnt",
						AuthenticatedAt: now, RefreshedAt: now, ExpiresAt: now.Add(time.Hour)}, false, nil
				}}
			}
			result, err := svc.SyncAliases(ctx, 401)
			if strings.HasPrefix(failure, "manual") {
				if len(repo.demands) != 0 || !repo.webSession.Authenticated {
					t.Fatal("manual fallback must not queue another login or clear Web")
				}
				switch failure {
				case "manual-rejected":
					if signIns != 1 || !errors.Is(err, ErrRateLimited) || repo.imported != nil {
						t.Fatalf("unexpected rejection: %d calls, %v", signIns, err)
					}
				case "manual-cooldown":
					if signIns != 0 || !errors.Is(err, ErrHMEConnectionRetryWait) || repo.imported != nil {
						t.Fatalf("unexpected retry: %d calls, %v", signIns, err)
					}
				default:
					if err != nil || signIns != 1 || result.DirectorySource != "apple_account" || len(repo.imported) != 1 {
						t.Fatalf("unexpected manual sync: %d calls, %v", signIns, err)
					}
				}
				return
			}
			if failure == "login-blocked" {
				if !errors.Is(err, blocked) || len(repo.demands) != 0 || repo.imported != nil {
					t.Fatalf("blocked login queued or error lost: %v", err)
				}
				return
			}
			if failure == "terms" || failure == "throttled" {
				if err == nil || len(repo.demands) > 0 || repo.imported != nil {
					t.Fatal("should stop on terms or throttling")
				}
				return
			}
			if err != nil || result.DirectorySource != "apple_account" || len(repo.imported) != 1 || len(repo.demands) != 1 || !repo.webSession.Authenticated {
				t.Fatalf("source=%q imported=%d demands=%d err=%v", result.DirectorySource, len(repo.imported), len(repo.demands), err)
			}
		})
	}
}

func TestSyncReconnectsRejectedWebSessionOnce(t *testing.T) {
	now := time.Now()
	svc, base := newTestDemandService(t, now, domain.AccountAutoLoginState{AccountID: 401, Channel: domain.AutoLoginChannelICloudWeb, ConfigRevision: 1, Status: "idle"})
	defer svc.Close()
	repo := &syncDemandRepo{recordingDemandRepo: base}
	web := apple.Session{AppleID: repo.account.Email, DSID: "100001", Region: apple.RegionChina}
	raw, err := json.Marshal(web)
	if err != nil {
		t.Fatal(err)
	}
	repo.hasWebSess = true
	repo.webSession = domain.AppleWebSession{AccountID: 401, AppleID: web.AppleID, Region: string(web.Region), Authenticated: true, LastValidatedAt: &now, Ciphertext: string(raw)}
	svc.repo = repo
	svc.client = &fakeForwardingWebClient{
		validateFn: func(_ context.Context, web apple.Session) (apple.Session, error) {
			return web, &apple.Error{Op: "validate Apple session", StatusCode: 401, Kind: apple.ErrInvalidSession}
		},
		listFn: func(_ context.Context, web apple.Session) (apple.ListResult, apple.Session, error) {
			return apple.ListResult{Aliases: []apple.Alias{{HME: "existing@icloud.com", ForwardToEmail: web.AppleID, IsActive: true}}}, web, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := svc.SyncAliases(ctx, 401)
	if err != nil || result.DirectorySource != "icloud_web" || len(repo.imported) != 1 || len(repo.demands) != 1 || !repo.webSession.Authenticated {
		t.Fatalf("source=%q imported=%d demands=%d err=%v", result.DirectorySource, len(repo.imported), len(repo.demands), err)
	}
}
