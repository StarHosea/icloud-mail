package httpserver

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/hmesync"
	"icloud-api/internal/secure"
	"icloud-api/internal/store"
)

func TestProtectedAliasDeleteConflict(t *testing.T) {
	for _, classify := range []func(error) adminAPIAppleError{classifyAdminAPIAppleError, adminAPIBatchAliasDeleteError} {
		result := classify(errors.Join(store.ErrPoolAliasLeased, errors.New("internal")))
		if result.Status != 409 || result.Code != "POOL_ALIAS_LEASED" {
			t.Fatalf("unexpected conflict: %+v", result)
		}
	}
}

type fakeAliasDeletionJobStore struct {
	mu               sync.Mutex
	aliases          map[int64]domain.Alias
	sessions         map[string]domain.Session
	admins           map[int64]domain.Admin
	grants           map[int64][]store.AccountGrant
	grantsConfigured map[int64]bool
	jobs             map[string]domain.AliasDeletionJob
	audits           []domain.AuditLog
	deletedOnce      bool
	getAliasAfterDel int
}

func newFakeAliasDeletionJobStore() *fakeAliasDeletionJobStore {
	return &fakeAliasDeletionJobStore{
		aliases:          make(map[int64]domain.Alias),
		sessions:         make(map[string]domain.Session),
		admins:           make(map[int64]domain.Admin),
		grants:           make(map[int64][]store.AccountGrant),
		grantsConfigured: make(map[int64]bool),
		jobs:             make(map[string]domain.AliasDeletionJob),
	}
}

func (f *fakeAliasDeletionJobStore) removeAliasRow(aliasID int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.aliases, aliasID)
	f.deletedOnce = true
}

func (f *fakeAliasDeletionJobStore) ListAccountGrants(_ context.Context, adminID int64) ([]store.AccountGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.AccountGrant(nil), f.grants[adminID]...), nil
}

func (f *fakeAliasDeletionJobStore) AccountGrantsConfigured(_ context.Context, adminID int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.grantsConfigured[adminID], nil
}

func (f *fakeAliasDeletionJobStore) SetAccountGrant(_ context.Context, _ store.AccountGrant) error {
	return nil
}

func (f *fakeAliasDeletionJobStore) DeleteAccountGrant(_ context.Context, _ int64, _ int64) error {
	return nil
}

func (f *fakeAliasDeletionJobStore) InterruptAliasDeletionJobs(_ context.Context) error {
	return nil
}

func (f *fakeAliasDeletionJobStore) GetAliasDeletionJob(_ context.Context, id string, _ int64) (domain.AliasDeletionJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job, ok := f.jobs[id]
	if !ok {
		return domain.AliasDeletionJob{}, store.ErrNotFound
	}
	return job, nil
}

func (f *fakeAliasDeletionJobStore) GetActiveAliasDeletionJob(_ context.Context, _ int64) (domain.AliasDeletionJob, error) {
	return domain.AliasDeletionJob{}, store.ErrNotFound
}

func (f *fakeAliasDeletionJobStore) GetLatestAliasDeletionJob(_ context.Context, _ int64) (domain.AliasDeletionJob, error) {
	return domain.AliasDeletionJob{}, store.ErrNotFound
}

func (f *fakeAliasDeletionJobStore) CreateAliasDeletionJob(_ context.Context, job domain.AliasDeletionJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs[job.ID] = cloneAliasDeletionJob(job)
	return nil
}

func (f *fakeAliasDeletionJobStore) SaveAliasDeletionJob(_ context.Context, job domain.AliasDeletionJob, audit *domain.AuditLog) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs[job.ID] = cloneAliasDeletionJob(job)
	if audit != nil {
		f.audits = append(f.audits, *audit)
	}
	return nil
}

func (f *fakeAliasDeletionJobStore) GetAlias(_ context.Context, id int64) (domain.Alias, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deletedOnce {
		f.getAliasAfterDel++
	}
	alias, ok := f.aliases[id]
	if !ok {
		return domain.Alias{}, store.ErrNotFound
	}
	return alias, nil
}

func (f *fakeAliasDeletionJobStore) GetSessionByHash(_ context.Context, hash []byte) (domain.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess, ok := f.sessions[string(hash)]
	if !ok {
		return domain.Session{}, store.ErrNotFound
	}
	return sess, nil
}

func (f *fakeAliasDeletionJobStore) GetAdminByID(_ context.Context, id int64) (domain.Admin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	adm, ok := f.admins[id]
	if !ok {
		return domain.Admin{}, store.ErrNotFound
	}
	return adm, nil
}

func cloneAliasDeletionJob(job domain.AliasDeletionJob) domain.AliasDeletionJob {
	cp := job
	cp.Items = append([]domain.AliasDeletionJobItem(nil), job.Items...)
	return cp
}

type fakeSingleHMEService struct {
	deleteFn func(context.Context, int64) error
}

func (f *fakeSingleHMEService) StartAuth(context.Context, int64, int64, string, string, apple.Region) (hmesync.AuthResult, error) {
	return hmesync.AuthResult{}, nil
}
func (f *fakeSingleHMEService) VerifyAuth(context.Context, int64, int64, string, string) (hmesync.AuthResult, error) {
	return hmesync.AuthResult{}, nil
}
func (f *fakeSingleHMEService) GetSession(context.Context, int64) (hmesync.SessionInfo, error) {
	return hmesync.SessionInfo{}, nil
}
func (f *fakeSingleHMEService) ClearAuth(context.Context, int64) error { return nil }
func (f *fakeSingleHMEService) SyncAliases(context.Context, int64) (hmesync.SyncResult, error) {
	return hmesync.SyncResult{}, nil
}
func (f *fakeSingleHMEService) DeleteAlias(ctx context.Context, aliasID int64) error {
	return f.deleteFn(ctx, aliasID)
}

type fakeBatchHMEService struct {
	fakeSingleHMEService
	batchFn func(context.Context, []int64) ([]hmesync.AliasDeletionOutcome, error)
}

func (f *fakeBatchHMEService) DeleteAliases(ctx context.Context, ids []int64) ([]hmesync.AliasDeletionOutcome, error) {
	return f.batchFn(ctx, ids)
}

func newTestAliasDeletionServer(st *fakeAliasDeletionJobStore, hme HMESyncService) *Server {
	s := &Server{
		logger: slog.New(slog.DiscardHandler),
		now:    func() time.Time { return time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC) },
	}
	s.aliasDeletionJobs.store = st
	s.SetHMESyncService(hme)
	return s
}

func TestAliasDeletionJobCompletesWhenLocalAliasesPhysicallyDeleted(t *testing.T) {
	for _, tc := range []struct {
		name              string
		preloadAccountIDs bool
	}{
		{name: "with_recorded_account_ids", preloadAccountIDs: true},
		{name: "fallback_preload_before_delete", preloadAccountIDs: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newFakeAliasDeletionJobStore()
			rawSession := "session-token-ok"
			sessionHash := secure.HashToken(rawSession)
			adminSess := domain.Session{AdminID: 7, Username: "ops", PasswordVersion: 2, ExpiresAt: time.Now().Add(time.Hour)}
			st.sessions[string(sessionHash)] = adminSess
			st.admins[7] = domain.Admin{ID: 7, Username: "ops", Disabled: false}
			st.grantsConfigured[7] = true
			st.grants[7] = []store.AccountGrant{
				{AdminID: 7, AccountID: 0, PermissionsJSON: `["view","write_hme_family"]`},
			}
			st.aliases[101] = domain.Alias{ID: 101, AccountID: 10, Address: "a1@icloud.com"}
			st.aliases[102] = domain.Alias{ID: 102, AccountID: 10, Address: "a2@icloud.com"}
			st.aliases[103] = domain.Alias{ID: 103, AccountID: 20, Address: "a3@icloud.com"}

			var deletedOrder []int64
			hme := &fakeBatchHMEService{
				batchFn: func(ctx context.Context, ids []int64) ([]hmesync.AliasDeletionOutcome, error) {
					outcomes := make([]hmesync.AliasDeletionOutcome, 0, len(ids))
					for _, id := range ids {
						if err := ctx.Err(); err != nil {
							return outcomes, err
						}
						// Simulate physical local deletion BEFORE report callback fires.
						st.removeAliasRow(id)
						deletedOrder = append(deletedOrder, id)
						outcome := hmesync.AliasDeletionOutcome{AliasID: id}
						outcomes = append(outcomes, outcome)
						hmesync.ReportAliasDeletionProgress(ctx, outcome)
					}
					return outcomes, nil
				},
			}

			s := newTestAliasDeletionServer(st, hme)
			job := domain.AliasDeletionJob{
				ID:        "op-delete-batch-0001",
				AdminID:   7,
				RequestID: "req-1",
				Status:    domain.AliasDeletionJobQueued,
				Items: []domain.AliasDeletionJobItem{
					{ID: 101, Address: "a1@icloud.com"},
					{ID: 102, Address: "a2@icloud.com"},
					{ID: 103, Address: "a3@icloud.com"},
				},
			}
			if tc.preloadAccountIDs {
				for i, item := range job.Items {
					job.Items[i].AccountID = st.aliases[item.ID].AccountID
				}
			}

			s.runAliasDeletionJob(context.Background(), job, adminSess, sessionHash, "127.0.0.1")

			saved := st.jobs[job.ID]
			if saved.Status != domain.AliasDeletionJobCompleted {
				t.Fatalf("expected status=%s, got=%s items=%+v", domain.AliasDeletionJobCompleted, saved.Status, saved.Items)
			}
			if len(deletedOrder) != 3 {
				t.Fatalf("expected all 3 aliases deleted, got %v", deletedOrder)
			}
			if st.getAliasAfterDel != 0 {
				t.Fatalf("must never call GetAlias after deletion begins, got %d calls", st.getAliasAfterDel)
			}
			for _, item := range saved.Items {
				if item.AccountID != map[int64]int64{101: 10, 102: 10, 103: 20}[item.ID] {
					t.Fatalf("missing persisted owner for %+v", item)
				}
				if !item.Done || !item.Deleted {
					t.Fatalf("expected item %d done & deleted, got %+v", item.ID, item)
				}
			}
			if len(st.audits) != 3 {
				t.Fatalf("expected 3 audit logs, got %d", len(st.audits))
			}
			for _, a := range st.audits {
				if a.Result != "success" {
					t.Fatalf("expected success audit, got %+v", a)
				}
			}
		})
	}
}

func TestAliasDeletionJobRevocationPreservesCompletedProgressAndStopsRemaining(t *testing.T) {
	t.Run("batch_permission_revoked_after_first_delete", func(t *testing.T) {
		st := newFakeAliasDeletionJobStore()
		sessionHash := secure.HashToken("session-revoke-batch")
		adminSess := domain.Session{AdminID: 8, Username: "ops2", PasswordVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
		st.sessions[string(sessionHash)] = adminSess
		st.admins[8] = domain.Admin{ID: 8, Username: "ops2", Disabled: false}
		st.grantsConfigured[8] = true
		st.grants[8] = []store.AccountGrant{
			{AdminID: 8, AccountID: 10, PermissionsJSON: `["view","write_hme_family"]`},
			{AdminID: 8, AccountID: 20, PermissionsJSON: `["view","write_hme_family"]`},
		}
		st.aliases[201] = domain.Alias{ID: 201, AccountID: 10, Address: "b1@icloud.com"}
		st.aliases[202] = domain.Alias{ID: 202, AccountID: 20, Address: "b2@icloud.com"}
		st.aliases[203] = domain.Alias{ID: 203, AccountID: 20, Address: "b3@icloud.com"}

		var attempted []int64
		hme := &fakeBatchHMEService{
			batchFn: func(ctx context.Context, ids []int64) ([]hmesync.AliasDeletionOutcome, error) {
				var outcomes []hmesync.AliasDeletionOutcome
				for i, id := range ids {
					if err := ctx.Err(); err != nil {
						return outcomes, err
					}
					attempted = append(attempted, id)
					st.removeAliasRow(id)
					if i == 0 {
						// Revoke write_hme_family on account 20 right as item 1 finishes.
						st.mu.Lock()
						st.grants[8] = []store.AccountGrant{
							{AdminID: 8, AccountID: 10, PermissionsJSON: `["view","write_hme_family"]`},
							{AdminID: 8, AccountID: 20, PermissionsJSON: `["view"]`},
						}
						st.mu.Unlock()
					}
					outcome := hmesync.AliasDeletionOutcome{AliasID: id}
					outcomes = append(outcomes, outcome)
					hmesync.ReportAliasDeletionProgress(ctx, outcome)
				}
				return outcomes, nil
			},
		}

		s := newTestAliasDeletionServer(st, hme)
		job := domain.AliasDeletionJob{
			ID:        "op-delete-revoke-0001",
			AdminID:   8,
			RequestID: "req-revoke-1",
			Status:    domain.AliasDeletionJobQueued,
			Items: []domain.AliasDeletionJobItem{
				{ID: 201, AccountID: 10, Address: "b1@icloud.com"},
				{ID: 202, AccountID: 20, Address: "b2@icloud.com"},
				{ID: 203, AccountID: 20, Address: "b3@icloud.com"},
			},
		}
		s.runAliasDeletionJob(context.Background(), job, adminSess, sessionHash, "127.0.0.1")

		if len(attempted) != 1 || attempted[0] != 201 {
			t.Fatalf("expected only alias 201 deleted before cancel, got %v", attempted)
		}
		saved := st.jobs[job.ID]
		if saved.Status != domain.AliasDeletionJobInterrupted {
			t.Fatalf("expected interrupted status, got %s", saved.Status)
		}
		if !saved.Items[0].Done || !saved.Items[0].Deleted {
			t.Fatalf("first completed deletion must be preserved, got %+v", saved.Items[0])
		}
		if saved.Items[1].Done || saved.Items[2].Done {
			t.Fatalf("remaining items must not be marked done, got %+v", saved.Items)
		}
		if len(st.audits) != 1 || st.audits[0].ResourceID != "201" || st.audits[0].Result != "success" {
			t.Fatalf("expected 1 preserved success audit for 201, got %+v", st.audits)
		}
		if st.getAliasAfterDel != 0 {
			t.Fatalf("must not query GetAlias after deletion, got %d", st.getAliasAfterDel)
		}
	})

	t.Run("single_delete_fallback_session_revoked_after_first", func(t *testing.T) {
		st := newFakeAliasDeletionJobStore()
		sessionHash := secure.HashToken("session-revoke-single")
		adminSess := domain.Session{AdminID: 9, Username: "ops3", PasswordVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
		st.sessions[string(sessionHash)] = adminSess
		st.admins[9] = domain.Admin{ID: 9, Username: "ops3", Disabled: false}
		st.grantsConfigured[9] = true
		st.grants[9] = []store.AccountGrant{{AdminID: 9, AccountID: 0, PermissionsJSON: `["write_hme_family"]`}}
		st.aliases[301] = domain.Alias{ID: 301, AccountID: 10, Address: "c1@icloud.com"}
		st.aliases[302] = domain.Alias{ID: 302, AccountID: 10, Address: "c2@icloud.com"}

		var attempted []int64
		hme := &fakeSingleHMEService{
			deleteFn: func(_ context.Context, id int64) error {
				attempted = append(attempted, id)
				st.removeAliasRow(id)
				if id == 301 {
					// Invalidate session immediately after first deletion succeeds.
					st.mu.Lock()
					delete(st.sessions, string(sessionHash))
					st.mu.Unlock()
				}
				return nil
			},
		}

		s := newTestAliasDeletionServer(st, hme)
		job := domain.AliasDeletionJob{
			ID:        "op-delete-revoke-0002",
			AdminID:   9,
			RequestID: "req-revoke-2",
			Status:    domain.AliasDeletionJobQueued,
			Items: []domain.AliasDeletionJobItem{
				{ID: 301, AccountID: 10, Address: "c1@icloud.com"},
				{ID: 302, AccountID: 10, Address: "c2@icloud.com"},
			},
		}
		s.runAliasDeletionJob(context.Background(), job, adminSess, sessionHash, "127.0.0.1")

		if len(attempted) != 1 || attempted[0] != 301 {
			t.Fatalf("expected only 301 deleted before session revocation stop, got %v", attempted)
		}
		saved := st.jobs[job.ID]
		if saved.Status != domain.AliasDeletionJobInterrupted {
			t.Fatalf("expected interrupted status, got %s", saved.Status)
		}
		if !saved.Items[0].Done || !saved.Items[0].Deleted || saved.Items[1].Done {
			t.Fatalf("unexpected items state: %+v", saved.Items)
		}
		if len(st.audits) != 1 || st.audits[0].ResourceID != "301" || st.audits[0].Result != "success" {
			t.Fatalf("expected 1 preserved audit for 301, got %+v", st.audits)
		}
	})

	t.Run("revoked_before_start_performs_zero_deletions", func(t *testing.T) {
		st := newFakeAliasDeletionJobStore()
		sessionHash := secure.HashToken("session-expired")
		adminSess := domain.Session{AdminID: 10, Username: "ops4", PasswordVersion: 1}
		// Session intentionally missing from store.
		st.admins[10] = domain.Admin{ID: 10, Username: "ops4", Disabled: false}
		var called int
		hme := &fakeBatchHMEService{
			batchFn: func(context.Context, []int64) ([]hmesync.AliasDeletionOutcome, error) {
				called++
				return nil, errors.New("should not run")
			},
		}
		s := newTestAliasDeletionServer(st, hme)
		job := domain.AliasDeletionJob{
			ID:      "op-delete-revoke-0003",
			AdminID: 10,
			Status:  domain.AliasDeletionJobQueued,
			Items:   []domain.AliasDeletionJobItem{{ID: 401, AccountID: 10, Address: "d1@icloud.com"}},
		}
		s.runAliasDeletionJob(context.Background(), job, adminSess, sessionHash, "127.0.0.1")

		if called != 0 {
			t.Fatalf("expected zero deletion calls when auth invalid before start, got %d", called)
		}
		if saved := st.jobs[job.ID]; saved.Status != domain.AliasDeletionJobInterrupted {
			t.Fatalf("expected interrupted status, got %s", saved.Status)
		}
	})
}

func TestAliasDeletionJobAccountSnapshot(t *testing.T) {
	s := &Server{}
	job := domain.AliasDeletionJob{
		ID: "batch", AdminID: 1, Status: domain.AliasDeletionJobRunning,
		Items: []domain.AliasDeletionJobItem{
			{ID: 1, AccountID: 6, Done: true, Deleted: true},
			{ID: 2, AccountID: 7, Done: true, Code: "APPLE_BATCH_DEFERRED"},
			{ID: 3, AccountID: 6},
			{ID: 4, AccountID: 7},
			{ID: 5, Done: true, Deleted: true}, // legacy item
		},
	}
	key := aliasDeletionJobKey{adminID: job.AdminID, id: job.ID}
	s.aliasDeletionJobs.waits = map[aliasDeletionJobKey]map[int64]adminAPIAliasDeletionWaitDTO{
		key: {6: {AccountID: 6, AliasID: 3}},
	}

	primary, member, other := int64(6), int64(7), int64(8)
	main := s.adminAPIAliasDeletionJobSnapshot(job, &primary)
	if main.AccountID != 6 || main.Requested != 2 || main.Processed != 1 || main.Deleted != 1 ||
		main.Failed != 0 || main.Deferred != 0 || len(main.Results) != 1 || main.Results[0].ID != 1 ||
		len(main.Waits) != 1 || main.Waits[0].AccountID != 6 {
		t.Fatalf("unexpected primary progress: %+v", main)
	}
	sub := s.adminAPIAliasDeletionJobSnapshot(job, &member)
	if sub.AccountID != 7 || sub.Requested != 2 || sub.Processed != 1 || sub.Deleted != 0 ||
		sub.Failed != 1 || sub.Deferred != 1 || len(sub.Results) != 1 || sub.Results[0].ID != 2 || len(sub.Waits) != 0 {
		t.Fatalf("unexpected member progress: %+v", sub)
	}
	absent := s.adminAPIAliasDeletionJobSnapshot(job, &other)
	if absent.JobID != job.ID || absent.Status != job.Status || absent.AccountID != 0 ||
		absent.Requested != 0 || len(absent.Results) != 0 || len(absent.Waits) != 0 {
		t.Fatalf("unrelated account received progress: %+v", absent)
	}
	global := s.adminAPIAliasDeletionJobSnapshot(job, nil)
	if global.AccountID != 0 || global.Requested != 5 || global.Processed != 3 || len(global.Results) != 3 || len(global.Waits) != 1 {
		t.Fatalf("global progress changed: %+v", global)
	}

	job.Status = domain.AliasDeletionJobInterrupted
	sub = s.adminAPIAliasDeletionJobSnapshot(job, &member)
	if len(sub.Results) != 2 || sub.Results[1].ID != 4 || sub.Failed != 2 || sub.Processed != 1 || len(sub.Waits) != 0 {
		t.Fatalf("interruption leaked another account's results: %+v", sub)
	}
	job.Status = domain.AliasDeletionJobQueued
	job.Items = job.Items[2:3]
	queued := adminAPIAliasDeletionJobFromRecord(job, nil)
	if queued.AccountID != primary || queued.Requested != 1 || queued.Processed != 0 {
		t.Fatalf("missing owner before first result: %+v", queued)
	}
}
