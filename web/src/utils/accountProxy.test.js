import test from "node:test";
import assert from "node:assert/strict";
import { accountProxyPayload } from "./accountProxy.js";
import { buildBatchCreatePayload } from "./accountBatchParser.js";
import { normalizeAccount } from "../api/admin/normalizers.js";
import { applyLoadedAccountToForm, createInitialAccountFormState } from "../composables/account-form/useAccountFormValidation.js";

test("new and pending accounts request a dedicated proxy, and edits retain the current route", () => {
  const form = createInitialAccountFormState();
  assert.deepEqual(accountProxyPayload(form), { pool_mode: "auto" });
  for (const [raw, payload] of [
    [{ enabled: false, pending: true }, { pool_mode: "auto" }],
    [{ enabled: false, pending: false }, { enabled: false }],
    [{ enabled: true, configured: true, pool_id: 3 }, { enabled: true }],
  ]) {
    const proxy = {};
    applyLoadedAccountToForm(normalizeAccount({ id: 1, proxy: raw }), form, proxy);
    assert.deepEqual(accountProxyPayload(form), payload);
    assert.equal(proxy.poolId, raw.pool_id ?? null);
  }
  form.proxyEndpoint = "http://proxy.example.com:8080";
  form.proxyMode = "auto";
  assert.deepEqual(accountProxyPayload(form), { pool_mode: "auto" });
  form.proxyMode = "direct";
  assert.deepEqual(accountProxyPayload(form), { enabled: false });
});

test("batch assignment respects individual proxies and an explicit opt-out", () => {
  const rows = [{ email: "a@example.com" }, { email: "b@example.com", proxyEndpoint: "http://proxy.example.com:8080" }];
  for (const proxyMode of ["auto", "direct"]) {
    const payload = buildBatchCreatePayload({ rows, defaults: { proxyMode } });
    assert.deepEqual(payload.defaults.proxy, proxyMode === "auto" ? { pool_mode: "auto" } : { enabled: false });
    assert.equal(payload.items[0].proxy, undefined);
    assert.deepEqual(payload.items[1].proxy, { enabled: true, endpoint: rows[1].proxyEndpoint });
  }
});
