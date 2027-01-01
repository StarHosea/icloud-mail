import test from "node:test";
import assert from "node:assert/strict";
import { ref } from "vue";
import { useAccountAliases } from "../composables/account-detail/useAccountAliases.js";
import { accountAliasDeletionState } from "./aliasDeletionJob.js";

const progress = {
  job_id: "primary-job", account_id: 6, status: "running",
  requested: 750, processed: 200, deleted: 200, failed: 0,
  results: [{ id: 123, address: "primary@example.com", deleted: true }],
  waits: [{
    account_id: 6, alias_id: 456, operation: "delete",
    retry_at: "2027-01-01T19:00:00Z", attempt: 3, max_attempts: 3,
  }],
};

test("switching accounts isolates progress, pending reads, selection and refreshes", async (t) => {
  let accountId = "6";
  const deletionState = ref({});
  const selectedAliasRecords = ref(new Map());
  const loadDetail = t.mock.fn();
  const domain = useAccountAliases({
    auth: { state: { username: "operator" } },
    detailRouteKey: () => accountId,
    isCurrentAccount: (id) => id === accountId,
    isViewActive: () => true,
    loading: ref(false), deletionState, selectedAliasRecords, loadDetail,
  });
  t.after(() => domain.disposeAliases());

  const requests = [];
  let finishPrimary;
  t.mock.method(globalThis, "fetch", async (url) => {
    requests.push(url);
    if (requests.length === 2) {
      return new Promise((resolve) => {
        finishPrimary = () => resolve(Response.json({ data: progress }));
      });
    }
    return Response.json({ data: accountId === "6" ? progress : {
      job_id: progress.job_id, status: "running",
      requested: 0, processed: 0, deleted: 0, failed: 0,
    } });
  });

  domain.initDeletionController();
  await domain.refreshDeletionJob();
  assert.match(requests[0], /jobs\/latest\?account_id=6$/);
  assert.equal(deletionState.value.job.waits[0].accountId, 6);
  assert.equal(deletionState.value.job.processed, 200);

  const pending = domain.refreshDeletionJob();
  await new Promise((resolve) => setImmediate(resolve));
  assert.match(requests[1], /jobs\/primary-job\?account_id=6$/);
  accountId = "7";
  domain.initDeletionController();
  assert.equal(deletionState.value.job, null);
  await domain.refreshDeletionJob();
  assert.match(requests[2], /\?account_id=7$/);
  selectedAliasRecords.value.set(99, { id: 99 });
  finishPrimary();
  await pending;
  await domain.refreshDeletionJob();
  assert.match(requests[3], /jobs\/primary-job\?account_id=7$/);
  assert.equal(deletionState.value.job, null);
  assert.equal(deletionState.value.batchDeleteBlocked, true);
  assert.equal(domain.aliasSelectionBusy.value, false);
  assert.equal(domain.isAliasActionBusy({ id: 99 }), false);
  assert.deepEqual(domain.selectedAliasIds.value, [99]);
  assert.equal(loadDetail.mock.callCount(), 0);

  accountId = "6";
  domain.initDeletionController();
  await domain.refreshDeletionJob();
  assert.equal(deletionState.value.job.results[0].address, "primary@example.com");
  assert.equal(domain.aliasSelectionBusy.value, true);
});

test("unknown or unrelated jobs never show results, including during recovery", () => {
  for (const accountId of [null, 6]) {
    const job = { accountId, requested: 1, status: "interrupted", results: progress.results };
    const state = accountAliasDeletionState({ job, blocked: false }, "7");
    assert.equal(state.job, null);
    assert.equal(state.blocked, false);
  }
  const pending = accountAliasDeletionState({ job: null, recovering: true, uncertain: true }, "7");
  assert.equal(pending.uncertain, false);
});

test("a finished account can resume other actions while a mixed job is still running", () => {
  const job = { accountId: 7, requested: 2, processed: 2, status: "running" };
  const state = accountAliasDeletionState({ job, blocked: true }, "7");
  assert.equal(state.job.status, "completed");
  assert.equal(state.batchDeleteBlocked, true);
  assert.equal(state.blocked, false);
  assert.equal(job.status, "running");
});
