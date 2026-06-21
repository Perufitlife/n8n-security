// Minimal test: simulate an n8n instance via fetch monkeypatch and assert the
// auditor confirms the /rest/settings leak, a vulnerable version, open owner
// setup and no-auth API on an exposed host — and stays quiet on a locked one.
import { audit } from "../scripts/audit.js";
import assert from "node:assert";

function mockFetch({ settings = false, version = "1.100.0", showSetup = false, umEnabled = false, publicApi = false, cors = false } = {}) {
  return async (url, opts = {}) => {
    const u = String(url);
    const headers = new Map();
    const get = (k) => headers.get(k.toLowerCase()) ?? null;
    const wrap = (status, body) => ({ ok: status < 400, status, headers: { get }, text: async () => JSON.stringify(body), json: async () => body });

    if (u.includes("/rest/settings")) {
      if (!settings) return wrap(401, {});
      if (cors && opts.headers?.Origin) headers.set("access-control-allow-origin", opts.headers.Origin);
      return wrap(200, {
        data: {
          versionCli: version,
          userManagement: { showSetupOnFirstLoad: showSetup, enabled: umEnabled },
          endpointWebhook: "webhook",
          publicApi: { enabled: publicApi },
          telemetry: { enabled: false },
        },
      });
    }
    if (u.includes("/api/v1/workflows")) {
      return publicApi ? wrap(200, { data: [{ id: "1", name: "secret-flow" }] }) : wrap(401, {});
    }
    if (u.endsWith("/")) return wrap(200, "<title>n8n</title>");
    return wrap(404, {});
  };
}

let pass = 0;

// Exposed, vulnerable, unclaimed, no-auth, public API, CORS reflecting.
globalThis.fetch = mockFetch({ settings: true, version: "1.100.0", showSetup: true, umEnabled: false, publicApi: true, cors: true });
let r = await audit({ url: "https://exposed.test" });
assert.ok(r.findings.find((f) => f.check === "settings_leak"), "should flag settings leak");
assert.ok(r.findings.find((f) => f.check === "vulnerable_version"), "should flag vulnerable version");
assert.ok(r.findings.find((f) => f.check === "open_owner_setup"), "should flag open owner setup");
assert.ok(r.findings.find((f) => f.check === "no_auth_ui"), "should flag no-auth UI");
assert.ok(r.findings.find((f) => f.check === "public_rest_api"), "should flag public REST API");
assert.ok(r.findings.find((f) => f.check === "cors_reflection"), "should flag CORS reflection");
assert.strictEqual(r.detected_version, "1.100.0", "should detect version");
assert.ok(r.active_probe.confirmed >= 5, "should confirm >=5 issues");
assert.strictEqual(r.summary.critical >= 2, true, "vulnerable version + owner setup + no-auth = multiple criticals");
console.log("PASS: exposed instance fully flagged (leak + CVE + owner + no-auth + public API + CORS)"); pass++;

// Patched version (>= fixed) → no CVE finding even though settings leak.
globalThis.fetch = mockFetch({ settings: true, version: "1.124.0", showSetup: false, umEnabled: true, publicApi: false, cors: false });
r = await audit({ url: "https://patched.test" });
assert.ok(r.findings.find((f) => f.check === "settings_leak"), "still flags settings leak");
assert.ok(!r.findings.find((f) => f.check === "vulnerable_version"), "patched version should NOT be flagged as vulnerable");
assert.ok(!r.findings.find((f) => f.check === "open_owner_setup"), "claimed owner should NOT be flagged");
assert.ok(!r.findings.find((f) => f.check === "no_auth_ui"), "user-management-enabled should NOT be flagged no-auth");
console.log("PASS: patched + auth-enabled instance only reports the settings leak"); pass++;

// Fully locked: /rest/settings requires auth, no n8n markup served.
globalThis.fetch = async () => ({ ok: false, status: 401, headers: { get: () => null }, text: async () => "{}", json: async () => ({}) });
r = await audit({ url: "https://locked.test" });
assert.strictEqual(r.findings.length, 0, "locked instance should be clean");
console.log("PASS: locked instance is clean"); pass++;

console.log(`\n${pass}/3 tests passed`);
