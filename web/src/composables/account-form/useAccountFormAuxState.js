import { reactive, ref } from "vue";
import { getAccountAutoLogin } from "../../api/admin.js";
import { createLatestRequestGate } from "../../utils/asyncState.js";
import { useAccountProxyTest } from "../useAccountProxyTest.js";

export function useAccountFormAuxState({
  form,
  isEdit,
  isCustomMailbox,
  route,
  routeKey,
  getCsrfToken,
}) {
  const proxy = reactive({ configured: false, upstreamConfigured: false, endpointMasked: "", upstreamMasked: "" });
  const { proxyTesting, proxyTestResult, testProxy, resetProxyTest, deactivateProxyTest } = useAccountProxyTest({
    form,
    getAccountId: () => isEdit.value ? route.params.id : undefined,
    getContextKey: routeKey,
    getCsrfToken,
  });

  const autoLoginReady = ref(false);
  const autoLoginLoading = ref(false);
  const autoLoginLoadError = ref(false);
  const savedAutoLogin = reactive({
    passwordConfigured: false,
    codeURLConfigured: false,
    fallbackCodeURLConfigured: false,
    fallbackMethod: "auto",
    channels: [],
  });
  const autoLoginGate = createLatestRequestGate();

  async function loadAutoLogin() {
    if (!isEdit.value || isCustomMailbox.value) return;
    const accountId = String(route.params.id || "");
    const ticket = autoLoginGate.begin(routeKey());
    autoLoginReady.value = false;
    autoLoginLoading.value = true;
    autoLoginLoadError.value = false;
    try {
      const config = await getAccountAutoLogin(accountId);
      if (!autoLoginGate.isCurrent(ticket, routeKey())) return;
      Object.assign(savedAutoLogin, config);
      form.autoLoginEnabled = config.enabled;
      form.autoLoginRegion = config.region;
      form.autoLoginCodeSource = config.codeSource || "trusted_device_local";
      form.autoLoginFallbackMethod = config.fallbackMethod || "auto";
      form.autoLoginFallbackCodeURL = "";
      form.autoLoginClearFallbackCodeURL = false;
      autoLoginReady.value = true;
    } catch {
      if (!autoLoginGate.isCurrent(ticket, routeKey())) return;
      autoLoginLoadError.value = true;
    } finally {
      if (autoLoginGate.isCurrent(ticket, routeKey())) autoLoginLoading.value = false;
    }
  }

  function resetAuxState() {
    autoLoginGate.invalidate();
    resetProxyTest();
    autoLoginReady.value = !isEdit.value;
    autoLoginLoading.value = false;
    autoLoginLoadError.value = false;
    Object.assign(savedAutoLogin, {
      passwordConfigured: false,
      codeURLConfigured: false,
      fallbackCodeURLConfigured: false,
      fallbackMethod: "auto",
      channels: [],
    });
    Object.assign(proxy, {
      enabled: false, pending: false, poolId: null, exitIp: "", exitCountry: "", exitCheckedAt: null,
      configured: false, upstreamConfigured: false, endpointMasked: "", upstreamMasked: "",
    });
  }

  function deactivateAuxGates() {
    autoLoginGate.deactivate();
    deactivateProxyTest();
  }

  return {
    proxy,
    proxyTesting,
    proxyTestResult,
    autoLoginReady,
    autoLoginLoading,
    autoLoginLoadError,
    savedAutoLogin,
    testProxy,
    loadAutoLogin,
    resetAuxState,
    deactivateAuxGates,
  };
}
