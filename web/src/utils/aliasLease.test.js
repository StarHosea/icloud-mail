import test from "node:test";
import assert from "node:assert/strict";
import { ElMessage, ElMessageBox } from "element-plus";
import { ref } from "vue";
import { normalizeAlias } from "../api/admin/normalizers.js";
import { useAccountAliases } from "../composables/account-detail/useAccountAliases.js";
import { leaseReleaseAction, planAliasDeletion } from "./aliasLease.js";

test("only a used lease opts into undoing a commit", () => {
  const alias = normalizeAlias({ pool_lease_id: "lease-1", pool_lease_state: "used", address: "demo@example.com" });
  const release = leaseReleaseAction(alias.poolLeaseId, alias.poolLeaseState, alias.address);
  assert.equal(release.path, "/pool/leases/lease-1/release?release_used=1");
  assert.match(release.confirm.message, /demo@example.com/);
  assert.equal(leaseReleaseAction("lease-2", "leased", alias.address).path, "/pool/leases/lease-2/release");
  for (const state of ["retiring", "retired", "expired", "released"]) {
    assert.equal(leaseReleaseAction("lease-2", state, alias.address), null);
  }
  assert.equal(leaseReleaseAction("", "used", alias.address), null);
});

test("deletion preview preserves selection order and requires a valid response", () => {
  const ids = [5, 2, 4, 3];
  assert.deepEqual(planAliasDeletion(ids, []).targets, ids);
  assert.deepEqual(planAliasDeletion(ids, ["4", "2"]).targets, [5, 3]);
  assert.throws(() => planAliasDeletion(ids, undefined));
});

test("account deletion skips occupied IDs only after confirmation and never submits an empty batch", async (t) => {
  const selectedAliasRecords = ref(new Map([1, 2, 3].map((id) => [id, { id }])));
  const state = ref({});
  const domain = useAccountAliases({
    auth: { state: { username: "admin", csrfToken: "csrf" } },
    detailRouteKey: () => "7", detailRequestKey: () => "7",
    isCurrentAccount: () => true, isViewActive: () => true, isCustomMailbox: ref(false),
    loading: ref(false), deletionState: state, selectedAliasRecords, loadDetail: t.mock.fn(),
    getDetailMutationPending: () => false, beginDetailMutation: t.mock.fn(),
  });
  t.after(() => domain.disposeAliases());
  let occupied = [1, 2, 3];
  const submitted = [];
  const previews = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.includes("/jobs/latest")) return Response.json({ data: null });
    const body = JSON.parse(options.body);
    if (url.endsWith("/batch/preview")) {
      previews.push(body.alias_ids);
      return Response.json({ data: { occupied_ids: occupied } });
    }
    submitted.push(body.alias_ids);
    return Response.json({ data: {
      job_id: body.operation_id, account_id: 7, status: "queued",
      requested: 1, processed: 0, deleted: 0, failed: 0,
    } });
  });
  const warning = t.mock.method(ElMessage, "warning", () => {});
  let cancel = true;
  const confirm = t.mock.method(ElMessageBox, "confirm", async () => {
    if (cancel) throw "cancel";
  });
  domain.initDeletionController();
  await domain.refreshDeletionJob();
  await domain.deleteSelectedAliases();
  assert.equal(warning.mock.callCount(), 1);
  assert.equal(confirm.mock.callCount(), 0);
  occupied = [1, 3];
  await domain.deleteSelectedAliases();
  assert.equal(confirm.mock.callCount(), 1);
  assert.deepEqual(submitted, []);
  cancel = false;
  await domain.deleteSelectedAliases();
  assert.deepEqual(previews, [[1, 2, 3], [1, 2, 3], [1, 2, 3]]);
  assert.deepEqual(submitted, [[2]]);
});
