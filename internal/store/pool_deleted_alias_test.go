package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"icloud-api/internal/domain"
	"icloud-api/internal/secure"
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
	occupied, err := s.OccupiedAliasIDs(ctx, []int64{1, 2, 3, 4, 5, 6, 7, 8})
	slices.Sort(occupied)
	if err != nil || !slices.Equal(occupied, []int64{1, 2, 3}) {
		t.Fatalf("occupied=%v err=%v", occupied, err)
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

// Run against the isolated database created by TestPostgresFreshSchemaMigrations.
func exercisePoolUsedRelease(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	cipher, err := secure.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigureRowCipher(cipher)
	s.ConfigureAliasCredentialFactory(func(aliasID, version int64) (domain.AliasCredentialMaterial, error) {
		_, material, err := secure.NewAliasCredentialMaterial(cipher, aliasID, version)
		return material, err
	})
	account, err := s.CreateAccount(ctx, domain.Account{
		Name: "release", Email: "release@example.com", Enabled: true, MailboxType: domain.MailboxTypeICloud,
		ReceiveMode: domain.ReceiveModeNone, Proxy: &domain.AccountProxyConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	alias, err := s.CreateAlias(ctx, domain.Alias{AccountID: account.ID, Address: "used@example.com", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ids := []int64{alias.ID}
	if err := s.EnrollPoolAliases(ctx, ids); err != nil {
		t.Fatal(err)
	}
	claim := func(project string) PoolLease {
		t.Helper()
		client, _, err := s.CreatePoolClient(ctx, project)
		if err != nil {
			t.Fatal(err)
		}
		leases, err := s.ClaimPool(ctx, client.ID, PoolClaim{RequestID: "request-" + project, Count: 1, AccountID: account.ID, TTLSeconds: 600})
		if err != nil || len(leases) != 1 || leases[0].AliasID != alias.ID {
			t.Fatalf("claim %s: count=%d err=%v", project, len(leases), err)
		}
		return leases[0]
	}
	lease := claim("first")
	if _, err := s.ActPoolLease(ctx, lease.ID, lease.ClientID, "commit", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE pool_leases SET expires_at=1 WHERE id=$1", lease.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActPoolLease(ctx, lease.ID, lease.ClientID, "release", 0); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("client released committed lease: %v", err)
	}
	if _, err := s.ActPoolLease(ctx, lease.ID, lease.ClientID, "release_used", 0); !errors.Is(err, ErrPoolInput) {
		t.Fatalf("client could use admin action: %v", err)
	}
	statuses, err := s.LookupAliasPoolStatuses(ctx, ids)
	if err != nil || statuses[alias.ID].LeaseID != lease.ID || statuses[alias.ID].LeaseState != "used" {
		t.Fatalf("used status=%v err=%v", statuses, err)
	}
	before, err := s.GetAlias(ctx, alias.ID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		released, err := s.ActPoolLease(ctx, lease.ID, "", "release_used", 0)
		if err != nil || released.State != "released" {
			t.Fatalf("release state=%s err=%v", released.State, err)
		}
	}
	after, err := s.GetAlias(ctx, alias.ID)
	if err != nil || after.CredentialVersion != before.CredentialVersion+1 {
		t.Fatalf("credential version=%d before=%d err=%v", after.CredentialVersion, before.CredentialVersion, err)
	}
	if err := s.CheckBatchAliasDeletion(ctx, alias.ID); err != nil {
		t.Fatal(err)
	}
	statuses, err = s.LookupAliasPoolStatuses(ctx, ids)
	if err != nil || !statuses[alias.ID].Assignable || statuses[alias.ID].LeaseID != "" {
		t.Fatalf("released status=%v err=%v", statuses, err)
	}
	second := claim("second")
	if err := s.CheckBatchAliasDeletion(ctx, alias.ID); !errors.Is(err, ErrPoolAliasLeased) {
		t.Fatalf("new lease must block deletion: %v", err)
	}
	if _, err := s.ActPoolLease(ctx, second.ID, second.ClientID, "commit", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActPoolLease(ctx, second.ID, "", "release", 0); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("stale pending release must not undo commit: %v", err)
	}
	if _, added, err := s.LinkPoolProjectAccountAliases(ctx, lease.ClientID, account.ID); err != nil || added != 1 {
		t.Fatalf("link shared alias: added=%d err=%v", added, err)
	}
	if _, err := s.ActPoolLease(ctx, second.ID, "", "release_used", 0); err != nil {
		t.Fatal(err)
	}
	statuses, err = s.LookupAliasPoolStatuses(ctx, ids)
	if err != nil || statuses[alias.ID].State != "paused" || statuses[alias.ID].LeaseID != "" {
		t.Fatalf("shared status=%v err=%v", statuses, err)
	}
	if err := s.UnlinkPoolProjectAlias(ctx, lease.ClientID, alias.ID); err != nil {
		t.Fatal(err)
	}
	claim("third")
}
