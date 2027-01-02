package hmesync

import (
	"context"
	"errors"
	"testing"
	"time"

	"icloud-api/internal/domain"
	"icloud-api/internal/store"
)

type leasedDeletionRepo struct {
	Repository
	checks int
}

func (r *leasedDeletionRepo) GetAlias(context.Context, int64) (domain.Alias, error) {
	return domain.Alias{ID: 1, AccountID: 2, Enabled: true}, nil
}

func (*leasedDeletionRepo) DeleteAlias(context.Context, int64) error {
	panic("deleted protected alias")
}

func (r *leasedDeletionRepo) GuardAliasDeletion(context.Context, int64, time.Time) (func(), error) {
	r.checks++
	return nil, store.ErrPoolAliasLeased
}

func TestLeasedAliasBlockedBeforeAppleDeletion(t *testing.T) {
	repo := &leasedDeletionRepo{}
	s := &Service{repo: repo}
	ctx := context.Background()
	if err := s.DeleteAlias(ctx, 1); !errors.Is(err, store.ErrPoolAliasLeased) {
		t.Fatal(err)
	}
	b := aliasDeletionBatch{s: s, repo: repo, accountID: 2}
	if err := b.deleteGuarded(ctx, 1); !errors.Is(err, store.ErrPoolAliasLeased) {
		t.Fatal(err)
	}
	retirement := WithAliasDeletionFinalizer(ctx, func(context.Context, int64) error { return nil })
	release, err := guardAliasDeletion(retirement, repo, 1)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if repo.checks != 2 {
		t.Fatalf("guard checks=%d", repo.checks)
	}
}
