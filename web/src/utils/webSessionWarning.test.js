import test from "node:test";
import assert from "node:assert/strict";
import { normalizeWebKeepaliveMeta } from "../api/admin/deviceAndStoreNormalizers.js";
import { extractKeepaliveScheduleMeta, webConnectionPending, webSessionWarning } from "./keepaliveScheduleFormat.js";

test("account enabled and past success cannot mask a rejected Web session", () => {
  const webKeepalive = normalizeWebKeepaliveMeta({
    enabled: true,
    web_keepalive: {
      web_keepalive_enabled: false,
      web_keepalive_status: "degraded",
      expired_channels: ["icloud_web"],
      last_keepalive_at: "2026-12-28T00:00:00Z",
    },
  });
  assert.equal(webKeepalive.enabled, false);
  const account = { enabled: true, webKeepalive };
  assert.equal(extractKeepaliveScheduleMeta(account).isHealthyActive, false);
  const warning = webSessionWarning(account, { state: "ready" });
  assert.match(warning.label, /iCloud Web/);
  assert.equal(warning.focus, "icloud_web");
  assert.equal(webSessionWarning({ ...account, enabled: false }), null);
  assert.equal(webSessionWarning({ ...account, accountLocked: true }), null);
});

test("expired channels open the right sign-in controls and clear when recovered", () => {
  const expired = { status: "expired" };
  const ready = { status: "authenticated" };
  const account = { enabled: true };
  assert.equal(webSessionWarning(account, null, ready, expired).focus, "account_web");
  assert.equal(webSessionWarning(account, null, expired, expired).focus, "channels");
  assert.equal(webSessionWarning(account, { channels: { icloudWeb: expired } }).focus, "icloud_web");
  assert.equal(webSessionWarning(account, null, ready, ready), null);
  assert.equal(webSessionWarning(account, null, { status: "login_required" }, ready), null);
});

test("native ready does not override web repair or resurrect an old warning after login", () => {
  const account = { enabled: true, webKeepalive: { expiredChannels: ["icloud_web", "apple_account"] } };
  const expired = { status: "expired" };
  const ready = { status: "authenticated" };
  const connection = { state: "ready", channels: { appleNative: ready, appleAccount: expired, icloudWeb: expired } };
  assert.equal(webSessionWarning(account, connection).focus, "channels");
  connection.channels.appleAccount = ready;
  assert.equal(webSessionWarning(account, connection, expired, expired).focus, "icloud_web");
  connection.channels.icloudWeb = { status: "connecting" };
  assert.equal(webConnectionPending(connection), true);
  assert.equal(webSessionWarning(account, connection, expired, expired), null);
  connection.channels.icloudWeb = ready;
  assert.equal(webConnectionPending(connection), false);
  assert.equal(webSessionWarning(account, connection, expired, expired), null);
});
