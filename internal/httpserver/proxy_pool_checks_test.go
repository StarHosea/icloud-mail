package httpserver

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
		wg.Go(func() { q.record([]int{0, 0, 1, 2, -1}[i%5], i%5 == 0) })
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

func TestManualPoolCheckIgnoresFreshnessButHonorsProtection(t *testing.T) {
	now := time.Now()
	p := store.ProxyPoolItem{Enabled: true, CheckedAt: &now}
	if shouldProbePoolItem(p, false) || !shouldProbePoolItem(p, true) {
		t.Fatal("manual checks must recheck idle slots")
	}
	s := &Server{}
	s.checkProxyPool(context.Background(), []store.ProxyPoolItem{{Enabled: false}, {Enabled: true, Risk: "risk_cascade"}, {Enabled: true, Risk: "shared_rate_limit"}}, true)
	if s.proxyPoolChecks.snapshot().Skipped != 3 {
		t.Fatal("protected slots should be skipped")
	}
	policy := adminResourceRoutePolicy(http.MethodPost, "/admin/api/v1/system/proxy-pool/check")
	if !policy.global || len(policy.permissions) != 1 || policy.permissions[0] != adminPermissionManageAccount {
		t.Fatal("manual check needs global proxy management")
	}
}
