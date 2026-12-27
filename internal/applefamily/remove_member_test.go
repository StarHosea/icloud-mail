package applefamily

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"howett.net/plist"

	"icloud-api/internal/applenative"
	"icloud-api/internal/domain"
)

func TestRemoveExternalMemberByKey(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		name := "confirmed"
		if rejected {
			name = "rejected"
		}
		t.Run(name, func(t *testing.T) {
			var writes atomic.Int32
			const external = "external@example.com"
			svc, conn, repo := newAutoJoinTestFixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/configurations/init":
					http.SetCookie(w, &http.Cookie{Name: "setup-route", Value: "test", Path: "/", Secure: true})
					bag := testFamilyBag()
					bag["urls"].(map[string]any)["removeFromFamily"] = "https://setup.icloud.com/setup/family/region/removeFromFamily"
					writeTestJSON(t, w, 200, bag)
				case "/setup/family/getFamilyDetails":
					if cookie, err := r.Cookie("setup-route"); err != nil || cookie.Value != "test" {
						t.Error("missing setup route cookie")
					}
					http.SetCookie(w, &http.Cookie{Name: "family-session", Value: "test", Path: "/setup/family", Secure: true})
					members := []any{map[string]any{"member-apple-id": "member@example.com", "member-dsid": "200002", "member-is-organizer": true, "is-me": true}}
					if writes.Load() == 0 || rejected {
						members = append(members, map[string]any{"member-apple-id": external, "member-dsid": int64(123456789012), "member-is-child-account": false})
					}
					writeTestJSON(t, w, 200, map[string]any{"family-id": "family-77", "is-member-of-family": true, "family-members": members})
				case "/setup/family/region/removeFromFamily":
					writes.Add(1)
					var body map[string]any
					data, _ := io.ReadAll(r.Body)
					if _, err := plist.Unmarshal(data, &body); err != nil || body["member-dsid"] != "123456789012" || len(body) != 1 || r.Method != "POST" {
						t.Errorf("unexpected removal %v, %v", body, err)
					}
					cookie, cookieErr := r.Cookie("family-session")
					authenticated := cookieErr == nil && cookie.Value == "test" &&
						r.Header.Get("X-Apple-GS-Token") == base64.StdEncoding.EncodeToString([]byte("200002:icloud-token")) &&
						r.Header.Get("X-Apple-Family-GS-Token") == base64.StdEncoding.EncodeToString([]byte("200002:family-token")) &&
						r.Header.Get("X-Apple-ADSID") == "001122-02-test-adsid"
					if rejected || !authenticated {
						writeTestJSON(t, w, 200, map[string]any{"status": 1, "status-message": "You do not have the proper privileges to perform this action."})
						return
					}
					writeTestJSON(t, w, 200, map[string]any{"status": 0})
				case "/setup/family/v2/macos/storage", "/setup/family/getFamilySubscriptions":
					writeTestJSON(t, w, 200, map[string]any{"status": 0})
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(400)
				}
			})
			repo.snapshot = domain.FamilySnapshot{AccountID: 77, Member: true, Organizer: true, Members: []domain.FamilyMember{{AppleID: conn.account.Email, Organizer: true, Self: true}, {AppleID: external}}}
			ctx := context.Background()
			email, err := svc.familyMemberIdentityForKey(ctx, 77, familyMemberKey(77, external))
			if err != nil || email != external {
				t.Fatalf("resolve external member: %v", err)
			}
			status, err := svc.runFamilyChangeTracked(ctx, conn, nil, "remove_member", false, func(client *applenative.FamilyClient, ctx context.Context, creds applenative.FamilyCredentials) (domain.FamilySnapshot, error) {
				return client.RemoveFamilyMemberWithIdentity(ctx, creds, "", email)
			})
			if writes.Load() != 1 {
				t.Fatalf("writes = %d", writes.Load())
			}
			if rejected {
				var up *applenative.FamilyUpstreamError
				if !errors.As(err, &up) || up.HTTPStatus != 200 || up.StatusCode != 1 || up.ReasonClass != "insufficient_privileges" || len(repo.snapshot.Members) != 2 {
					t.Fatalf("rejection lost or snapshot changed: %v", err)
				}
				return
			}
			if err != nil || status.AccountID != 77 || status.Snapshot == nil || !status.Snapshot.Organizer || len(repo.snapshot.Members) != 1 || !repo.snapshot.Members[0].Self {
				t.Fatalf("organizer snapshot not confirmed: %v", err)
			}
		})
	}
}
