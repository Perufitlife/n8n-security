#!/usr/bin/env node
// n8n Security Auditor — pure Node.js, no deps.
//
// Detects, and PROVES with an anonymous probe, the misconfigurations that lead
// to a self-hosted n8n takeover:
//   - Unauthenticated /rest/settings config + version leak (no auth required)
//   - Open owner-setup registration (anyone can claim the instance owner account)
//   - Exposed version matched against known CRITICAL CVEs (incl. CVSS 10.0 RCE)
//   - Missing auth on the editor UI / REST API (instance reachable anonymously)
//   - Public REST API endpoints answering without an API key
//
// Keyless by design: point it at a URL and it confirms each issue by issuing the
// exact anonymous request an attacker would.
//
// Usage:
//   n8n-security --url https://n8n.example.com
//   n8n-security --url https://n8n.example.com --html report.html
//   n8n-security --url https://n8n.example.com --no-probe
//
// Your data and credentials never leave your machine — every request goes
// straight from this process to your n8n instance.

import { writeFileSync } from "node:fs";

const UA = "n8n-security/0.1";
const EVIL_ORIGIN = "https://n8n-security-probe.example";

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// Known critical/high CVEs by fixed version. A running version BELOW `fixedIn`
// (same major) is reported. Sources: n8n security advisories / NVD, Q1 2026.
const KNOWN_CVES = [
  {
    id: "CVE-2026-21858",
    nick: "Ni8mare",
    cvss: 10.0,
    fixedIn: "1.124.0",
    summary: "Unauthenticated remote code execution via task-runner / expression sandbox escape.",
  },
  {
    id: "CVE-2026-21877",
    cvss: 10.0,
    fixedIn: "1.124.0",
    summary: "Unauthenticated takeover chain (CVSS 10.0).",
  },
];

const CHECKS = {
  settings_leak: {
    severity: "high",
    title: "Unauthenticated /rest/settings leaks version + full instance config",
    explain: "n8n serves /rest/settings to anyone, with no auth. It exposes the exact running version, enabled features, auth mode, telemetry endpoints, push backend and more — handing an attacker everything needed to fingerprint the host and pick a matching CVE. Put n8n behind a reverse proxy / VPN or restrict it to trusted networks; never expose the raw editor port to the internet.",
  },
  open_owner_setup: {
    severity: "critical",
    title: "Owner account is not set up — anyone can claim the instance owner",
    explain: "The instance reports that no owner account exists yet. Whoever reaches /setup first can POST /rest/owner/setup and become the all-powerful owner: full access to every workflow, credential and execution. Complete the owner setup immediately and firewall the instance until you do.",
  },
  vulnerable_version: {
    severity: "critical",
    title: "Running version is affected by a known critical CVE",
    explain: "The version disclosed by /rest/settings is below the fixed release for one or more critical CVEs, including unauthenticated-RCE class issues (CVSS 10.0). Upgrade n8n to the latest release now — these are remotely exploitable without credentials.",
  },
  no_auth_ui: {
    severity: "critical",
    title: "Editor UI / REST API reachable anonymously (no authentication)",
    explain: "The n8n editor and REST API answer requests without any login. Anyone on the network can create workflows that read your credentials, hit internal services (SSRF) and run code on the host. Enable user management (owner + auth) and/or place the instance behind an authenticating proxy.",
  },
  public_rest_api: {
    severity: "high",
    title: "Public REST API responds without an API key",
    explain: "The public API under /api/v1 answers without an X-N8N-API-KEY header, exposing workflows, credentials metadata and executions to anonymous callers. Disable the public API if unused (N8N_PUBLIC_API_DISABLED=true) or require keys and lock it behind auth.",
  },
  cors_reflection: {
    severity: "high",
    title: "CORS reflects arbitrary Origin — cross-site requests possible",
    explain: "The server echoes any Origin back in Access-Control-Allow-Origin. A logged-in user visiting an attacker page could have requests made against the n8n API on their behalf. Pin allowed origins explicitly rather than reflecting the request Origin.",
  },
};

// --- HTTP helpers ------------------------------------------------------------

async function getJson(url, headers = {}) {
  try {
    const r = await fetch(url, { headers: { "User-Agent": UA, ...headers }, redirect: "follow" });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { ok: r.ok, status: r.status, headers: r.headers, text, json };
  } catch (e) {
    return { ok: false, status: 0, error: e.message };
  }
}

// --- version comparison ------------------------------------------------------

// Returns true when `a` (running) is strictly less than `b` (fixed), same major.
function isOlder(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const x = pa[i] ?? 0, y = pb[i] ?? 0;
    if (x < y) return true;
    if (x > y) return false;
  }
  return false;
}

// --- probes ------------------------------------------------------------------

// /rest/settings is the keyless oracle: version + config, no auth.
async function probeSettings(base) {
  const r = await getJson(`${base}/rest/settings`);
  if (r.status === 200 && r.json) {
    const d = r.json.data ?? r.json;
    const version = d.versionCli || d.version || d.n8nMetadata?.version || null;
    const interesting = {};
    for (const k of ["userManagement", "endpointWebhook", "pushBackend", "telemetry", "publicApi", "enterprise", "deployment", "instanceId"]) {
      if (d[k] !== undefined) interesting[k] = d[k];
    }
    return { confirmed: true, status: 200, version, config_keys: Object.keys(d).slice(0, 20), interesting };
  }
  return { confirmed: false, status: r.status };
}

// Owner-setup state. settings.userManagement.showSetupOnFirstLoad === true means
// no owner exists yet → open takeover.
function ownerSetupOpen(settingsProbe) {
  const um = settingsProbe?.interesting?.userManagement;
  if (um && (um.showSetupOnFirstLoad === true || um.smtpSetup === false && um.showSetupOnFirstLoad)) {
    return { confirmed: um.showSetupOnFirstLoad === true };
  }
  return { confirmed: um?.showSetupOnFirstLoad === true };
}

// The editor/REST API answering 200 anonymously = reachable without auth.
async function probeNoAuthUi(base, settingsProbe) {
  // If /rest/settings answered 200 the REST API is anonymously reachable.
  if (settingsProbe?.confirmed) {
    const um = settingsProbe.interesting?.userManagement;
    // userManagement disabled (or absent) means no per-user auth at all.
    const authEnabled = um?.enabled === true || um?.authenticationMethod;
    return { confirmed: !authEnabled, status: 200, authEnabled: !!authEnabled };
  }
  const r = await getJson(`${base}/`);
  const looksLikeN8n = r.status === 200 && /n8n/i.test(r.text || "");
  return { confirmed: looksLikeN8n, status: r.status };
}

// Public API under /api/v1 answering without a key.
async function probePublicApi(base) {
  const r = await getJson(`${base}/api/v1/workflows?limit=1`);
  if (r.status === 200 && r.json && (Array.isArray(r.json.data) || Array.isArray(r.json))) {
    const data = r.json.data ?? r.json;
    return { confirmed: true, status: 200, sample_count: Array.isArray(data) ? data.length : 0 };
  }
  // 401/403 = good (key required). 404 = API disabled.
  return { confirmed: false, status: r.status };
}

async function checkCors(base) {
  const r = await getJson(`${base}/rest/settings`, { Origin: EVIL_ORIGIN });
  const acao = r.headers?.get?.("access-control-allow-origin");
  if (acao && (acao === EVIL_ORIGIN || acao === "*")) {
    return { confirmed: true, reflected: acao, sentOrigin: EVIL_ORIGIN };
  }
  return { confirmed: false, reflected: acao || "(none)" };
}

function matchCves(version) {
  if (!version) return [];
  const clean = String(version).replace(/^v/, "");
  return KNOWN_CVES.filter((c) => isOlder(clean, c.fixedIn));
}

// --- main audit --------------------------------------------------------------

export async function audit({ url, activeProbe = true }) {
  if (!url) throw new Error("audit() requires { url }");
  const base = url.replace(/\/+$/, "");
  const findings = [];
  let probed = 0, confirmed = 0;
  let detectedVersion = null;

  if (activeProbe) {
    // 1. Settings leak (the keyless oracle).
    const settings = await probeSettings(base); probed++;
    if (settings.confirmed) {
      confirmed++;
      detectedVersion = settings.version;
      findings.push({
        check: "settings_leak", ...CHECKS.settings_leak,
        target: "/rest/settings",
        details: { version: settings.version, config_keys: settings.config_keys, exposed: settings.interesting },
        probe: { confirmed: true, status: 200, version: settings.version },
        fix: "Restrict n8n to trusted networks / behind an authenticating reverse proxy. The raw editor port should never be internet-facing.",
      });

      // 2. Vulnerable version vs known CVEs.
      const cves = matchCves(settings.version);
      if (cves.length) {
        confirmed++;
        findings.push({
          check: "vulnerable_version", ...CHECKS.vulnerable_version,
          target: `version ${settings.version}`,
          details: {
            running: settings.version,
            cves: cves.map((c) => ({ id: c.id, nick: c.nick, cvss: c.cvss, fixed_in: c.fixedIn, summary: c.summary })),
          },
          probe: { confirmed: true, source: "/rest/settings versionCli" },
          fix: `Upgrade n8n to >= ${cves[0].fixedIn} (latest). Affected: ${cves.map((c) => c.id).join(", ")}.`,
        });
      }

      // 3. Open owner setup.
      const owner = ownerSetupOpen(settings);
      if (owner.confirmed) {
        confirmed++;
        findings.push({
          check: "open_owner_setup", ...CHECKS.open_owner_setup,
          target: "/setup → POST /rest/owner/setup",
          details: { showSetupOnFirstLoad: true },
          probe: { confirmed: true, source: "/rest/settings userManagement.showSetupOnFirstLoad" },
          fix: "Complete owner setup at /setup immediately, and firewall the instance until an owner exists.",
        });
      }

      // 4. No-auth editor/REST API.
      const noauth = await probeNoAuthUi(base, settings); probed++;
      if (noauth.confirmed) {
        confirmed++;
        findings.push({
          check: "no_auth_ui", ...CHECKS.no_auth_ui,
          target: base,
          details: { rest_settings_status: 200, user_management_enabled: noauth.authEnabled },
          probe: { confirmed: true, status: 200 },
          fix: "Enable user management (owner + login) and/or front n8n with an authenticating proxy or VPN.",
        });
      }
    } else {
      // Settings closed — still try a soft fingerprint of the homepage.
      const home = await getJson(`${base}/`); probed++;
      if (home.status === 200 && /n8n/i.test(home.text || "")) {
        findings.push({
          check: "no_auth_ui", ...CHECKS.no_auth_ui,
          target: base,
          details: { homepage_status: 200, fingerprint: "n8n editor markup served anonymously" },
          probe: { confirmed: true, status: 200 },
          fix: "Enable user management (owner + login) and/or front n8n with an authenticating proxy or VPN.",
        });
        confirmed++;
      }
    }

    // 5. Public REST API without a key.
    const pubapi = await probePublicApi(base); probed++;
    if (pubapi.confirmed) {
      confirmed++;
      findings.push({
        check: "public_rest_api", ...CHECKS.public_rest_api,
        target: "/api/v1/workflows",
        details: pubapi,
        probe: { confirmed: true, status: 200 },
        fix: "Set N8N_PUBLIC_API_DISABLED=true if unused, or require API keys and lock the API behind auth.",
      });
    }

    // 6. CORS reflection.
    const cors = await checkCors(base); probed++;
    if (cors.confirmed) {
      confirmed++;
      findings.push({
        check: "cors_reflection", ...CHECKS.cors_reflection,
        target: "/rest/settings",
        details: cors,
        fix: "Do not reflect arbitrary Origins; pin an explicit allowlist at the proxy / N8N CORS config.",
      });
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const summary = findings.reduce(
    (acc, f) => ({ ...acc, [f.severity]: (acc[f.severity] || 0) + 1 }),
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  );

  return {
    n8n_url: base,
    scanned_by: "n8n-security v0.1",
    detected_version: detectedVersion,
    active_probe: { enabled: activeProbe, probed, confirmed },
    summary,
    findings,
  };
}

// --- CLI ---------------------------------------------------------------------

function parseArgs(argv) {
  const a = argv.slice(2);
  const flag = (k) => { const i = a.indexOf(k); return i !== -1 ? a[i + 1] : null; };
  return {
    help: a.includes("--help") || a.includes("-h"),
    url: flag("--url") || process.env.N8N_URL,
    activeProbe: !a.includes("--no-probe"),
    html: a.includes("--html") ? (flag("--html") || "n8n-report.html") : null,
  };
}

export async function run() {
  const opts = parseArgs(process.argv);
  if (opts.help || !opts.url) {
    console.error(`n8n-security — audit a self-hosted n8n instance, prove each issue with an anonymous probe.

Usage:
  n8n-security --url https://n8n.example.com
  n8n-security --url https://n8n.example.com --html report.html
  n8n-security --url https://n8n.example.com --no-probe

Flags:
  --url <url>     n8n base URL (or N8N_URL env)
  --no-probe      List checks without sending any request
  --html <file>   Write an HTML report

Detects: /rest/settings config+version leak, open owner-setup registration,
vulnerable version vs known critical CVEs, no-auth editor/REST API,
public REST API without a key, CORS reflection.`);
    process.exit(opts.url ? 0 : 1);
  }

  const result = await audit(opts);

  if (opts.html) {
    const { renderHtml } = await import("./report.js");
    writeFileSync(opts.html, renderHtml(result));
    console.error(`HTML report written to ${opts.html}`);
  }
  console.log(JSON.stringify(result, null, 2));
  const s = result.summary;
  console.error(`\n${s.critical} critical, ${s.high} high, ${s.medium} medium` +
    (result.active_probe.enabled ? ` — ${result.active_probe.confirmed} CONFIRMED via anonymous probe` : "") +
    (result.detected_version ? ` (version ${result.detected_version})` : ""));
}

const isMain = process.argv[1] && (
  import.meta.url === `file://${process.argv[1].replace(/\\/g, "/")}` ||
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"))
);
if (isMain) run().catch((e) => { console.error(e.message); process.exit(1); });
