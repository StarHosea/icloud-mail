import test from "node:test";
import assert from "node:assert/strict";
import { normalizeAccountDetail, appleSessionResult } from "../api/admin/shared.js";
import { manualLoginRegion } from "./autoLogin.js";

test("first Apple Account and iCloud Web sign-ins preserve the configured region", () => {
  const { account, appleSession } = normalizeAccountDetail({
    account: { id: 17, configured_login_region: "cn" },
    apple_session: { status: "expired", region: "global" },
  });
  const firstLogin = appleSessionResult({ apple_session: { status: "login_required", region: "" } });
  assert.equal(account.region, "");
  assert.equal(firstLogin.appleSession.region, "");
  assert.equal(manualLoginRegion(account, firstLogin.appleSession), "cn");
  assert.equal(manualLoginRegion(account, appleSession), "cn");
  assert.equal(manualLoginRegion(account, null), "cn");
});

test("verified regions take precedence and unconfigured accounts retain the existing fallback", () => {
  const saved = { configuredLoginRegion: "cn" };
  assert.equal(manualLoginRegion(saved, { status: "authenticated", region: "global" }), "global");
  assert.equal(manualLoginRegion({ ...saved, region: "global" }, { status: "expired", region: "cn" }), "global");
  assert.equal(manualLoginRegion({ configuredLoginRegion: "global" }, { status: "expired", region: "cn" }), "global");
  assert.equal(manualLoginRegion({}, { status: "expired", region: "cn" }), "cn");
  assert.equal(manualLoginRegion({}, null), "global");
});
