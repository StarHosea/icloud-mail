package store

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// This integration test uses a disposable database, never the supplied database.
// The supplied PostgreSQL role must have CREATEDB privileges.
func TestPostgresFreshSchemaMigrations(t *testing.T) {
	dsn := os.Getenv("ICLOUD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set ICLOUD_TEST_POSTGRES_DSN to run PostgreSQL migration integration tests")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := "icloud_migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, `DROP DATABASE "`+name+`" WITH (FORCE)`); err != nil {
			t.Error(err)
		}
	}()
	u.Path = "/" + name
	for attempt := 0; attempt < 2; attempt++ {
		s, err := OpenContext(ctx, u.String())
		if err != nil {
			t.Fatalf("migration pass %d: %v", attempt+1, err)
		}
		var tableExists, indexExists bool
		err = s.db.QueryRowContext(ctx, `SELECT to_regclass('pool_webhook_deliveries') IS NOT NULL,
			to_regclass('pool_webhook_pending_client_idx') IS NOT NULL`).Scan(&tableExists, &indexExists)
		if err != nil || !tableExists || !indexExists {
			s.Close()
			t.Fatalf("webhook schema after pass %d: table=%t index=%t err=%v", attempt+1, tableExists, indexExists, err)
		}
		revisions, err := s.ListSchemaMigrationRevisions(ctx)
		if err != nil || len(revisions) != ExpectedUnifiedSchemaRevision() {
			s.Close()
			t.Fatalf("schema revisions after pass %d: count=%d err=%v", attempt+1, len(revisions), err)
		}
		if attempt == 1 {
			exerciseExclusiveAssignments(t, s)
			exerciseProxyRegions(t, s)
			exerciseProxyPool(t, s)
			exercisePoolUsedRelease(t, s)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
