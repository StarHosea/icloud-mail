import { onScopeDispose, ref, watch } from "vue";
import { normalizeProxyEgressProfile, testAccountProxy } from "../api/admin.js";
import { tt } from "../i18n/index.js";
import { createLatestRequestGate } from "../utils/asyncState.js";

export function useAccountProxyTest({
  form,
  getAccountId = () => undefined,
  getContextKey = () => "",
  getCsrfToken,
}) {
  const proxyTesting = ref(false);
  const proxyTestResult = ref(null);
  const gate = createLatestRequestGate();

  function resetProxyTest() {
    gate.invalidate();
    proxyTesting.value = false;
    proxyTestResult.value = null;
  }

  watch(
    () => [form.proxyEnabled, form.proxyEndpoint, form.proxyUpstream, form.clearProxyUpstream, getAccountId(), getContextKey()],
    resetProxyTest,
    { flush: "sync" },
  );

  function deactivateProxyTest() {
    gate.deactivate();
    proxyTesting.value = false;
    proxyTestResult.value = null;
  }
  onScopeDispose(deactivateProxyTest);

  async function testProxy() {
    if (proxyTesting.value) return;
    resetProxyTest();
    if (!form.proxyEnabled) return;

    const ticket = gate.begin(getContextKey());
    proxyTesting.value = true;
    const started = performance.now();
    try {
      const result = await testAccountProxy(getAccountId(), {
        enabled: form.proxyEnabled,
        endpoint: form.proxyEndpoint,
        upstream: form.proxyUpstream,
        clear_upstream: form.clearProxyUpstream,
      }, getCsrfToken());
      if (!gate.isCurrent(ticket, getContextKey())) return;
      const elapsed = Number(result?.duration_ms ?? result?.elapsed_ms);
      const duration = Number.isFinite(elapsed) ? elapsed : Math.round(performance.now() - started);
      const status = Number(result?.status_code);
      proxyTestResult.value = {
        ok: true,
        message: Number.isInteger(status)
          ? tt("代理连接成功，目标 HTTP {status}，耗时 {duration} ms", "Proxy connected (HTTP {status}) in {duration} ms", { status, duration })
          : tt("代理连接成功，耗时 {duration} ms", "Proxy connected in {duration} ms", { duration }),
        egressProfile: normalizeProxyEgressProfile(
          result?.egress_profile ?? result?.egressProfile ?? result?.data?.egress_profile ?? result?.data?.egressProfile,
        ),
      };
    } catch (error) {
      if (!gate.isCurrent(ticket, getContextKey())) return;
      proxyTestResult.value = {
        ok: false,
        message: tt("代理连接失败：{msg}", "Proxy connection failed: {msg}", {
          msg: error?.message || tt("请检查代理配置", "Check proxy settings"),
        }),
      };
    } finally {
      if (gate.isCurrent(ticket, getContextKey())) proxyTesting.value = false;
    }
  }

  return { proxyTesting, proxyTestResult, testProxy, resetProxyTest, deactivateProxyTest };
}
