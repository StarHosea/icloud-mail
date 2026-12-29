package apple

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestICloudTermsReadRetriesWithinOriginalBudget(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		timeout   bool
		always    bool
		retry     bool
		wantCalls int
		wantErr   bool
	}{
		{name: "read_timeout", timeout: true, wantCalls: 2},
		{name: "bad_gateway", status: 502, wantCalls: 2},
		{name: "unavailable", status: 503, wantCalls: 2},
		{name: "gateway_timeout", status: 504, wantCalls: 2},
		{name: "bounded_failure", timeout: true, always: true, wantCalls: 2, wantErr: true},
		{name: "invalid_session", status: 401, wantCalls: 1, wantErr: true},
		{name: "rate_limited", status: 429, wantCalls: 1, wantErr: true},
		{name: "retry_after", status: 503, retry: true, wantCalls: 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, err := NewClient(Config{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if !strings.HasSuffix(r.URL.Path, "/getTerms") || r.Method != http.MethodPost {
					t.Fatal("only getTerms reads may be retried")
				}
				status, body := 200, `{"iCloudTerms":{"version":1},"country":"US"}`
				headers := http.Header{}
				if calls == 1 || tc.always {
					if tc.timeout {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					status = tc.status
					if tc.retry {
						headers.Set("Retry-After", "60")
					}
				}
				return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			client.timeout = 100 * time.Millisecond
			_, terms, err := client.GetICloudTerms(t.Context(), Session{AppleID: "user@example.com", Region: RegionGlobal, DSID: "42"}, "en-us")
			if calls != tc.wantCalls || (err != nil) != tc.wantErr || err == nil && terms.TermsVersion != 1 {
				t.Fatalf("calls=%d terms=%+v err=%v", calls, terms, err)
			}
			if tc.always && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected bounded timeout, got %v", err)
			}
		})
	}
}
