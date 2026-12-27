package httpserver

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"icloud-api/internal/store"
)

func TestManualPoolCheckCoalescesAndReports(t *testing.T) {
	var q proxyPoolChecks
	var started atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if state, ok := q.request(); ok {
				started.Add(1)
			} else if !state.Running {
				t.Error("lost active run")
			}
		})
	}
	wg.Wait()
	if started.Load() != 1 || len(q.trigger()) != 1 || !q.snapshot().Queued {
		t.Fatal("expected one queued check")
	}
	<-q.trigger()
	q.begin(50)
	for i := range 50 {
		wg.Go(func() { q.record([]int{0, 0, 1, 2, -1}[i%5], i%5 == 0, i%5 == 0) })
	}
	wg.Wait()
	q.finish(false)
	s := q.snapshot()
	if s.Total != 50 || s.Running || s.FinishedAt == nil || s.Online != 20 || s.Failed != 20 || s.Skipped != 10 || s.NoIP != 10 {
		t.Fatalf("incorrect stats: %+v", s)
	}
	if state, ok := q.request(); !ok || state.Online != 0 || !state.Queued {
		t.Fatal("cannot restart")
	}
}

func TestManualPoolCheckHonorsProtection(t *testing.T) {
	s := &Server{}
	s.checkProxyPool(context.Background(), []store.ProxyPoolItem{{Enabled: false}, {Enabled: true, Risk: "risk_cascade"}, {Enabled: true, Risk: "shared_rate_limit"}})
	if s.proxyPoolChecks.snapshot().Skipped != 3 {
		t.Fatal("protected slots should be skipped")
	}
	policy := adminResourceRoutePolicy(http.MethodPost, "/admin/api/v1/system/proxy-pool/check")
	if !policy.global || len(policy.permissions) != 1 || policy.permissions[0] != adminPermissionManageAccount {
		t.Fatal("manual check needs global proxy management")
	}
}

func TestImportDuringPoolCheckRunsAfterwards(t *testing.T) {
	var q proxyPoolChecks
	q.request()
	<-q.trigger()
	q.begin(1)
	for range 3 {
		if state, started := q.enqueue(true); started || state.ImportOnly {
			t.Fatal("import replaced the running check")
		}
	}
	q.finish(false)
	if state := q.snapshot(); !state.ImportOnly || !state.Queued || len(q.trigger()) != 1 {
		t.Fatalf("missing follow-up check: %+v", state)
	}
	<-q.trigger()
	q.begin(3)
	q.record(0, true, true)
	q.record(0, true, false)
	q.record(1, false, false)
	q.finish(false)
	if state := q.snapshot(); state.Running || state.NoCountry != 1 || state.NoIP != 0 || state.Online != 2 || state.Failed != 1 || len(q.trigger()) != 0 {
		t.Fatalf("incorrect import summary: %+v", state)
	}
}
