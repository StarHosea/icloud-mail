package mail

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"icloud-api/internal/domain"
)

// liveTiming belongs to one synchronous Live.run. Only fixed stage names and
// error categories are logged, never mailbox data or upstream error text.
type liveTiming struct {
	start, since time.Time
	stage        string
	region       string
	dials        int
	ms           map[string]int64
	reused       bool
}

func (t *liveTiming) enter(stage string) {
	if t == nil {
		return
	}
	now := time.Now()
	if t.stage != "" {
		t.ms[t.stage] += now.Sub(t.since).Milliseconds()
	}
	t.stage, t.since = stage, now
}

func isLiveTimeout(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout()
}

func liveErrorKind(err error) string {
	var n net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case isLiveTimeout(err):
		return "timeout"
	case errors.Is(err, domain.ErrNativeAuthRequired):
		return "native_session_required"
	case errors.Is(err, domain.ErrNativeMailUnavailable):
		return "native_mail_unavailable"
	case errors.Is(err, ErrNativeIMAPAccountChanged), errors.Is(err, ErrLiveChanged):
		return "changed"
	case errors.Is(err, ErrTrashUnsupported):
		return "trash_unsupported"
	case errors.Is(err, ErrTrashFolder):
		return "trash_folder"
	case errors.Is(err, ErrTrashUnconfirmed):
		return "trash_unconfirmed"
	case errors.Is(err, ErrLiveUnavailable):
		return "unavailable"
	case errors.As(err, &n):
		return "network"
	default:
		return "other"
	}
}

func (t *liveTiming) finish(accountID, aliasID int64, err error) {
	if err == nil && time.Since(t.start) < 2*time.Second {
		return
	}
	last := t.stage
	t.enter("")
	slog.Warn("实时收件阶段耗时", "account_id", accountID, "alias_id", aliasID,
		"duration_ms", time.Since(t.start).Milliseconds(), "last_stage", last,
		"region", t.region, "dials", t.dials, "stage_ms", t.ms, "reused", t.reused, "result", liveErrorKind(err))
}
