package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"
)

func TestPoolAliasDeletionProtection(t *testing.T) {
	dsn := os.Getenv("ICLOUD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set ICLOUD_TEST_POSTGRES_DSN to run PostgreSQL deletion checks")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	now := time.Now()
	s := &Store{db: db, now: func() time.Time { return now }}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, statement := range []string{
		"CREATE TEMP TABLE accounts (id BIGINT, updated_at BIGINT)",
		"CREATE TEMP TABLE aliases (id BIGINT, account_id BIGINT, enabled BOOL, last_sync_error TEXT)",
		"INSERT INTO accounts VALUES (10, 1)",
		"INSERT INTO aliases SELECT id,10,TRUE,'' FROM generate_series(1,3) AS id",
		"CREATE TEMP TABLE pool_leases (alias_id BIGINT, state TEXT, expires_at BIGINT)",
		"CREATE TEMP TABLE credential_publish_drains (scope TEXT, expires_at BIGINT)",
		"CREATE TEMP TABLE credential_publish_leases (scope TEXT, token TEXT, expires_at BIGINT)",
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO pool_leases VALUES
		(1,'leased',$1),(2,'used',0),(3,'retiring',0),(4,'leased',$2),
		(5,'released',$1),(6,'expired',$1),(7,'retired',0)`, now.Add(time.Hour).UnixNano(), now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	until := now.Add(time.Minute)
	for _, id := range []int64{1, 2, 3} {
		if err := s.DeleteAlias(ctx, id); !errors.Is(err, ErrPoolAliasLeased) {
			t.Fatalf("local delete %d: %v", id, err)
		}
		if err := s.CheckBatchAliasDeletion(ctx, 5, id); !errors.Is(err, ErrPoolAliasLeased) {
			t.Fatalf("batch including %d: %v", id, err)
		}
		if _, err := s.GuardAliasDeletion(ctx, id, until); !errors.Is(err, ErrPoolAliasLeased) {
			t.Fatalf("delete %d: %v", id, err)
		}
	}
	if err := s.CheckBatchAliasDeletion(ctx, 4, 5, 6, 7, 8); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		var total int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM credential_publish_leases").Scan(&total); err != nil || total != want {
			t.Fatalf("reservation count=%d want=%d err=%v", total, want, err)
		}
	}
	count(0)
	request, stop := context.WithCancel(ctx)
	defer stop()
	release, err := s.GuardAliasDeletion(request, 8, until)
	if err != nil {
		t.Fatal(err)
	}
	count(1)
	var scope string
	if err := db.QueryRowContext(ctx, "SELECT scope FROM credential_publish_leases").Scan(&scope); err != nil || scope != "alias:8" {
		t.Fatalf("scope=%q err=%v", scope, err)
	}
	stop()
	release()
	count(0)
}
