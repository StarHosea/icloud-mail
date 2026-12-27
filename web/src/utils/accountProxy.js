// Only the explicit direct option may opt an account out of allocation.
export function accountProxyPayload(form) {
  if (form.proxyMode === "direct") return { enabled: false };
  if (form.proxyMode !== "manual") return { pool_mode: "auto" };
  const endpoint = form.proxyEndpoint.trim();
  const upstream = form.proxyUpstream.trim();
  return {
    enabled: true,
    ...(endpoint ? { endpoint } : {}),
    ...(upstream ? { upstream } : {}),
    ...(form.clearProxyUpstream ? { clear_upstream: true } : {}),
  };
}
