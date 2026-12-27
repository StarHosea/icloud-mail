package httpserver

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// A single worker consumes both the timer and the manual trigger. Keep one
// outstanding request even if multiple administrators press Check together.
type proxyPoolChecks struct {
	mu                   sync.Mutex
	wake                 chan struct{}
	state                poolCheckStatus
	importsQueued        bool
	countryRetriesQueued bool
}

type poolCheckStatus struct {
	ImportOnly   bool       `json:"import_only"`
	CountryRetry bool       `json:"country_retry"`
	Running      bool       `json:"running"`
	Queued       bool       `json:"queued"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	Total        int        `json:"total"`
	Online       int        `json:"online"`
	Failed       int        `json:"failed"`
	Skipped      int        `json:"skipped"`
	NoCountry    int        `json:"no_country"`
	NoIP         int        `json:"no_ip"`
	Interrupted  bool       `json:"interrupted"`
}

func (q *proxyPoolChecks) trigger() chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.wake == nil {
		q.wake = make(chan struct{}, 1)
	}
	return q.wake
}

func (q *proxyPoolChecks) request() (poolCheckStatus, bool) {
	return q.enqueue(false)
}

func (q *proxyPoolChecks) enqueue(importOnly bool) (poolCheckStatus, bool) {
	return q.enqueueMode(importOnly, false)
}

func (q *proxyPoolChecks) enqueueCountryRetry() (poolCheckStatus, bool) {
	return q.enqueueMode(false, true)
}

func (q *proxyPoolChecks) enqueueMode(importOnly, countryRetry bool) (poolCheckStatus, bool) {
	wake := q.trigger()
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.state.Running {
		if importOnly {
			q.importsQueued = true
		}
		if countryRetry {
			q.countryRetriesQueued = true
		}
		return q.state, false
	}
	now := time.Now()
	q.state = poolCheckStatus{ImportOnly: importOnly, CountryRetry: countryRetry, Running: true, Queued: true, StartedAt: &now}
	wake <- struct{}{}
	return q.state, true
}

func (q *proxyPoolChecks) snapshot() poolCheckStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.state
}

func (q *proxyPoolChecks) begin(total int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.state.Queued = false
	q.state.Total = total
}

func (q *proxyPoolChecks) record(failures int, hasIP, countryKnown bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case failures < 0:
		q.state.Skipped++
	case failures > 0:
		q.state.Failed++
	default:
		q.state.Online++
		if !countryKnown {
			q.state.NoCountry++
		}
		if !hasIP {
			q.state.NoIP++
		}
	}
}

func (q *proxyPoolChecks) finish(interrupted bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	q.state.Running = false
	q.state.Queued = false
	q.state.FinishedAt = &now
	q.state.Interrupted = interrupted
	if q.importsQueued {
		q.importsQueued = false
		q.state = poolCheckStatus{ImportOnly: true, Running: true, Queued: true, StartedAt: &now}
		q.wake <- struct{}{}
	} else if q.countryRetriesQueued {
		q.countryRetriesQueued = false
		q.state = poolCheckStatus{CountryRetry: true, Running: true, Queued: true, StartedAt: &now}
		q.wake <- struct{}{}
	}
}

func (s *Server) adminCheckProxyPool(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !s.adminAPIRequireAccountPermission(c, 0, adminPermissionManageAccount) {
		return
	}
	if s.familyService == nil || s.familyService.IsPanicStopActive(c.Request.Context()) {
		writeAdminAPIError(c, http.StatusConflict, "PROXY_CHECK_PAUSED", "系统已暂停外部请求，暂时无法检测代理。")
		return
	}
	state, started := s.proxyPoolChecks.request()
	if started {
		session := mustSession(c)
		s.audit(c, &session.AdminID, session.Username, "proxy_pool_check", "system", "proxy_pool", "success", "queued")
	}
	writeAdminAPIData(c, http.StatusAccepted, gin.H{"check": state})
}
