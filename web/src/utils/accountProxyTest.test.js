import test from "node:test";
import assert from "node:assert/strict";
import { effectScope, reactive, ref } from "vue";
import { useAccountProxyTest } from "../composables/useAccountProxyTest.js";

function setup(t, { accountId, endpoint = "socks5://user:pass@proxy.example.com:1080" } = {}) {
  const scope = effectScope();
  const form = reactive({ proxyEnabled: true, proxyEndpoint: endpoint, proxyUpstream: "", clearProxyUpstream: false });
  const context = ref("credentials");
  const account = ref(accountId);
  const state = scope.run(() => useAccountProxyTest({
    form,
    getAccountId: () => account.value,
    getContextKey: () => context.value,
    getCsrfToken: () => "proxy-test-csrf",
  }));
  t.after(() => scope.stop());
  return { ...state, form, context, account, scope };
}

function response(data, status = 200) {
  return new Response(JSON.stringify(status === 200 ? { data } : { error: data }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

test("new account can test both proxy hops without creating an account or signing in", async (t) => {
  const state = setup(t);
  state.form.proxyUpstream = "https://upstream.example.com:8443";
  const fetch = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.match(url, /\/accounts\/proxy-test$/);
    assert.equal(options.method, "POST");
    assert.equal(options.headers.get("X-CSRF-Token"), "proxy-test-csrf");
    assert.deepEqual(JSON.parse(options.body), {
      proxy: { enabled: true, endpoint: state.form.proxyEndpoint, upstream: state.form.proxyUpstream },
    });
    return response({ duration_ms: 128, status_code: 200, egress_profile: { exit_ip: "203.0.113.8", country_code: "US", timezone: "America/New_York" } });
  });
  await state.testProxy();
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(state.proxyTesting.value, false);
  assert.equal(state.proxyTestResult.value.ok, true);
  assert.match(state.proxyTestResult.value.message, /128/);
  assert.equal(state.proxyTestResult.value.egressProfile.exitIp, "203.0.113.8");
  state.form.proxyUpstream = "";
  assert.equal(state.proxyTestResult.value, null);
});

test("editing an account tests saved proxy credentials and supports removing the saved upstream", async (t) => {
  const state = setup(t, { accountId: "42", endpoint: "" });
  state.form.clearProxyUpstream = true;
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    assert.deepEqual(JSON.parse(options.body), { account_id: 42, proxy: { enabled: true, clear_upstream: true } });
    return response({ duration_ms: 20, status_code: 200 });
  });
  await state.testProxy();
  assert.equal(state.proxyTestResult.value.ok, true);
  state.account.value = "43";
  assert.equal(state.proxyTestResult.value, null);
});

test("proxy failures are shown separately from account authentication", async (t) => {
  const state = setup(t);
  t.mock.method(globalThis, "fetch", async () => response({ code: "PROXY_CONNECT_FAILED", message: "Upstream proxy authentication failed" }, 502));
  await state.testProxy();
  assert.equal(state.proxyTestResult.value.ok, false);
  assert.match(state.proxyTestResult.value.message, /Upstream proxy authentication failed/);
  assert.equal(state.proxyTesting.value, false);
});

test("changed configuration cannot display an older test result or clear a newer test's loading state", async (t) => {
  const state = setup(t);
  const oldRequest = deferred();
  const newRequest = deferred();
  let calls = 0;
  t.mock.method(globalThis, "fetch", () => (++calls === 1 ? oldRequest.promise : newRequest.promise));
  const oldTest = state.testProxy();
  await state.testProxy();
  assert.equal(calls, 1);
  state.form.proxyEndpoint = "http://new-proxy.example.com:8080";
  assert.equal(state.proxyTesting.value, false);
  const newTest = state.testProxy();
  oldRequest.resolve(response({ duration_ms: 1, status_code: 200 }));
  await oldTest;
  assert.equal(state.proxyTestResult.value, null);
  assert.equal(state.proxyTesting.value, true);
  newRequest.resolve(response({ duration_ms: 2, status_code: 200 }));
  await newTest;
  assert.equal(state.proxyTestResult.value.ok, true);
  state.form.proxyEnabled = false;
  assert.equal(state.proxyTestResult.value, null);
  await state.testProxy();
  assert.equal(calls, 2);
});

test("leaving the form or completing onboarding ignores pending proxy results", async (t) => {
  for (const dispose of [false, true]) {
    const state = setup(t);
    const request = deferred();
    t.mock.method(globalThis, "fetch", () => request.promise);
    const pending = state.testProxy();
    if (dispose) state.scope.stop();
    else state.context.value = "verify";
    request.resolve(response({ duration_ms: 1, status_code: 200 }));
    await pending;
    assert.equal(state.proxyTestResult.value, null);
    assert.equal(state.proxyTesting.value, false);
  }
});
