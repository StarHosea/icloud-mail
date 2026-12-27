package mail

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestLiveTiming(t *testing.T) {
	var disabled *liveTiming
	disabled.enter("connect")
	trace := &liveTiming{ms: make(map[string]int64)}
	for range 2 {
		trace.enter("connect")
		trace.since = trace.since.Add(-time.Second)
		trace.enter("tls")
	}
	if trace.ms["connect"] < 2000 || trace.stage != "tls" {
		t.Fatalf("retry timing lost: %v", trace.ms)
	}
	for err, want := range map[error]string{
		nil: "ok",
		fmt.Errorf("private details: %w", context.DeadlineExceeded): "timeout",
		errors.New("private details"):                               "other",
		context.Canceled:                                            "canceled",
		ErrLiveChanged:                                              "changed",
	} {
		if got := liveErrorKind(err); got != want {
			t.Errorf("error category = %q, want %q", got, want)
		}
	}
}
