package applefamily

import (
	"context"
	"strconv"
	"testing"
	"time"

	"icloud-api/internal/domain"
)

type replyOnlyRepo struct{ Repository }

func (replyOnlyRepo) GetFamilySnapshot(context.Context, int64) (domain.FamilySnapshot, error) {
	return domain.FamilySnapshot{Member: true, StorageParticipating: true}, nil
}
func TestReplyOnlyHMECache(t *testing.T) {
	now := time.Now()
	s := &Service{repo: replyOnlyRepo{}, now: func() time.Time { return now }}
	ctx := context.Background()
	scope, err := s.nativeHMECapabilityScope(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	urls := map[string]string{"nativeHMEUnavailable": "1", "nativeHMEUnavailableScope": scope, "nativeHMEUnavailableAt": strconv.FormatInt(now.Add(-15*time.Minute).Unix(), 10)}
	check := func(want bool) {
		t.Helper()
		got, err := s.nativeHMEUnavailableStillValid(ctx, 1, urls)
		if err != nil || got != want {
			t.Fatalf("unavailable=%t want=%t err=%v", got, want, err)
		}
	}
	check(true)
	urls["nativeHMEReplyOnly"] = "1"
	check(true)
	urls["nativeHMEUnavailableScope"] = "new"
	check(false)
	urls["nativeHMEUnavailableScope"] = scope
	now = now.Add(time.Hour)
	check(false)
	delete(urls, "nativeHMEReplyOnly")
	check(true)
	now = now.Add(5 * time.Hour)
	check(false)
}
