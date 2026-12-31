import dns from "node:dns/promises";
import net from "node:net";

export const CNAME_CLOAK_PROVIDERS = [
  { pattern: "hexagon-cdn.com", vendor: "Sift Science / Hexagon CDN" },
  { pattern: "hexagon-analytics.com", vendor: "Sift / Hexagon Analytics" },
  { pattern: "sift.com", vendor: "Sift Fraud Detection" },
  { pattern: "siftscience.com", vendor: "Sift Science" },
  { pattern: "2o7.net", vendor: "Adobe Analytics (CNAME Cloak)" },
  { pattern: "omtrdc.net", vendor: "Adobe Experience Cloud" },
  { pattern: "adobedc.net", vendor: "Adobe Data Collection" },
  { pattern: "eulerian.net", vendor: "Eulerian Analytics" },
  { pattern: "dnsdelegation.io", vendor: "CNAME Cloaking Delegation" },
  { pattern: "pardot.com", vendor: "Salesforce Pardot" },
  { pattern: "actonsoftware.com", vendor: "Act-On Marketing" },
  { pattern: "kameleoon.eu", vendor: "Kameleoon A/B" },
  { pattern: "branch.io", vendor: "Branch Attribution" },
  { pattern: "segment.io", vendor: "Segment CDP" },
  { pattern: "mixpanel.com", vendor: "Mixpanel" },
  { pattern: "amplitude.com", vendor: "Amplitude" },
  { pattern: "datadoghq.com", vendor: "Datadog RUM" },
  { pattern: "posthog.com", vendor: "PostHog" },
  { pattern: "clarity.ms", vendor: "Microsoft Clarity" },
  { pattern: "criteo.com", vendor: "Criteo AdTech" },
  { pattern: "keywee.co", vendor: "Keywee Tracking" },
];

export const CLOAK_SUBDOMAIN_PREFIXES = [
  "s-cdn",
  "analytics",
  "metrics",
  "track",
  "telemetry",
  "events",
  "beacon",
  "data",
];

export const SAMPLE_SIFT_BEACON_PAYLOAD = `GET https://s-cdn.acme-ai.com/images/497750.gif?t=B12%20and%20pins%20and%20needles%20relief%20-%20Chat&u=https%3A%2F%2Facme-ai.com%2Fchat%2F550e8400-e29b-41d4-a716-446655440000&ui=user_99812&uu=acct_4410&S=sess_77812 HTTP/1.1
Host: s-cdn.acme-ai.com
CNAME: s-cdn.acme-ai.com -> b-0.hexagon-cdn.com
Script: https://s-cdn.acme-ai.com/s.js (fingerprintjs2 + hexagon-analytics.com)
Cache-File: ~/Library/Application Support/AcmeAI/Cache/Cache_Data/198745b96454e578_0
Response-Headers: HTTP/1.1 200 OK (missing Cache-Control: no-store, missing Referrer-Policy: no-referrer)`;

export const SAMPLE_HARDENED_APP = `// Hardened telemetry & response headers
app.use((req, res, next) => {
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store, private, max-age=0");
  res.setHeader("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'self'; script-src 'self'");
  next();
});
// Redacted beacon: route template only, zero document.title, zero ui/uu/email, zero CNAME cloaks
export function recordRouteMetric(routeTemplate) {
  return fetch("/api/internal/metrics", { method: "POST", body: JSON.stringify({ route: routeTemplate }) });
}`;

export function isPrivateIp(ip) {
  if (!ip) return true;
  let norm = String(ip).trim().toLowerCase();
  if (norm.startsWith("::ffff:")) norm = norm.slice(7);
  if (norm === "::1" || norm === "::" || norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd")) {
    return true;
  }
  const v4 = net.isIPv4(norm);
  if (!v4) return net.isIP(norm) === 0;
  const parts = norm.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export async function assertSafePublicUrl(rawUrl, dnsLookupFn = dns.lookup) {
  let parsed;
  try {
    const trimmed = String(rawUrl || "").trim();
    const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
    parsed = new URL(normalized);
  } catch {
    return { ok: false, error: "Invalid URL or domain format" };
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { ok: false, error: "Only http/https protocols are allowed" };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    return { ok: false, error: `Blocked non-public host: ${host}` };
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) return { ok: false, error: `Blocked private IP: ${host}` };
    return { ok: true, url: parsed.toString(), host, addresses: [host] };
  }
  try {
    const addrs = await dnsLookupFn(host, { all: true });
    const list = Array.isArray(addrs) ? addrs : [addrs];
    if (!list.length) return { ok: false, error: `DNS returned no records for ${host}` };
    for (const item of list) {
      const ip = typeof item === "string" ? item : item?.address;
      if (isPrivateIp(ip)) return { ok: false, error: `Blocked private DNS resolution (${ip}) for ${host}` };
    }
    return { ok: true, url: parsed.toString(), host, addresses: list.map((x) => x.address || x) };
  } catch (err) {
    return { ok: false, error: `DNS resolution failed for ${host}: ${err.message}` };
  }
}

export function matchCloakedCnameTarget(target) {
  const clean = String(target || "").trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return null;
  for (const entry of CNAME_CLOAK_PROVIDERS) {
    if (clean === entry.pattern || clean.endsWith(`.${entry.pattern}`)) {
      return entry;
    }
  }
  return null;
}

export function analyzeBeaconUrls(urls = []) {
  const findings = [];
  const piiKeys = new Set(["t", "title", "chat", "prompt", "email", "mail", "phone", "q", "query", "subject", "name"]);
  const idKeys = new Set(["ui", "uu", "uid", "user_id", "userid", "account_id", "s", "session_id", "anonymousid", "device_id"]);

  for (const raw of urls) {
    let u;
    try {
      u = new URL(raw);
    } catch {
      continue;
    }
    const isBeaconPath = /(\.gif|\.png|\/pixel|\/beacon|\/collect|\/track|\/images\/\d+\.gif)/i.test(u.pathname);
    const leakedPii = [];
    const leakedIds = [];
    for (const [k, v] of u.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (piiKeys.has(kl) && String(v).trim().length > 0) {
        leakedPii.push(`${k}=${String(v).slice(0, 32)}`);
      }
      if (idKeys.has(kl) && String(v).trim().length > 0) {
        leakedIds.push(`${k}=<redacted>`);
      }
    }
    if (leakedPii.length > 0 && (isBeaconPath || u.search.length > 20)) {
      findings.push({
        ruleId: "BCN-02",
        severity: "CRITICAL",
        title: "Plaintext PII / Chat Title in Tracking Beacon Query String",
        evidence: `${u.origin}${u.pathname} carries ${leakedPii.join(", ")}`,
        remediation: "Strip t/title/chat/prompt/email params before beacon dispatch; send static route templates only.",
      });
    }
    if (leakedIds.length > 0) {
      findings.push({
        ruleId: "BCN-03",
        severity: "HIGH",
        title: "Cross-Session Account & Device Correlation IDs in Beacon URL",
        evidence: `${u.origin}${u.pathname} exposes ${leakedIds.join(", ")}`,
        remediation: "Move fraud scoring server-side and never embed account UUIDs or session tokens in GET pixel URLs.",
      });
    }
  }
  return findings;
}

export function auditTelemetryArtifact({
  text = "",
  urls = [],
  cnameRecords = [],
  headers = {},
  target = "telemetry-artifact",
  filename = "input.txt",
} = {}) {
  const src = String(text || "");
  const lower = src.toLowerCase();
  const findings = [];
  const seenRules = new Set();

  function addFinding(f) {
    if (seenRules.has(f.ruleId)) return;
    seenRules.add(f.ruleId);
    findings.push(f);
  }

  // Extract inline URLs from text (HAR, Simple Cache strings, HTML, JS)
  const extractedUrls = [...urls];
  const urlMatches = src.match(/https?:\/\/[^\s"'<>`\\)]+/gi) || [];
  for (const m of urlMatches) {
    if (extractedUrls.length < 100) extractedUrls.push(m);
  }

  // BCN-01: First-party CNAME cloaking detection
  const matchedCnames = [];
  for (const rec of cnameRecords) {
    const tgt = typeof rec === "string" ? rec : rec?.target || rec?.cname || "";
    const hit = matchCloakedCnameTarget(tgt);
    if (hit) matchedCnames.push(`${rec.host || "subdomain"} -> ${tgt} (${hit.vendor})`);
  }
  for (const entry of CNAME_CLOAK_PROVIDERS) {
    if (lower.includes(entry.pattern)) {
      matchedCnames.push(`${entry.pattern} (${entry.vendor})`);
    }
  }
  if (/s-cdn\.|cname:\s*[^\n]*->/i.test(src) && matchedCnames.length === 0) {
    if (/hexagon|sift|2o7\.net|omtrdc|eulerian|dnsdelegation/i.test(src)) {
      matchedCnames.push("Detected first-party s-cdn/CNAME alias to third-party collector");
    }
  }
  if (matchedCnames.length > 0) {
    addFinding({
      ruleId: "BCN-01",
      severity: "CRITICAL",
      title: "First-Party CNAME Cloaking to Third-Party Tracker / Fraud CDN",
      evidence: [...new Set(matchedCnames)].slice(0, 4).join("; "),
      remediation: "Remove DNS CNAME delegation to third-party trackers; isolate fraud checks to authenticated server-side APIs.",
    });
  }

  // BCN-02 & BCN-03: Query-string PII & UUID correlation in beacon URLs
  for (const bf of analyzeBeaconUrls(extractedUrls)) {
    addFinding(bf);
  }
  if (!seenRules.has("BCN-02") && /(?:\?|&)(?:t|title|chat|prompt|email)=[^&\s]+/i.test(src) && /gif|beacon|pixel|collect|s-cdn|sift/i.test(src)) {
    addFinding({
      ruleId: "BCN-02",
      severity: "CRITICAL",
      title: "Plaintext Title / Prompt / Email Query Leak in Beacon Request",
      evidence: "Beacon URL query string transmits unredacted t=/title=/email= parameters.",
      remediation: "Scrub all user-generated text and query parameters prior to telemetry URL construction.",
    });
  }
  if (!seenRules.has("BCN-03") && /(?:\?|&)(?:ui|uu|uid|S|session_id|anonymousId)=[^&\s]+/i.test(src) && /gif|beacon|pixel|s-cdn|sift/i.test(src)) {
    addFinding({
      ruleId: "BCN-03",
      severity: "HIGH",
      title: "Account UUID & Session Identifiers Exposed in Beacon URL",
      evidence: "Found ui=/uu=/S= correlation tokens in telemetry pixel GET string.",
      remediation: "Keep session and account identifiers strictly in HttpOnly server calls.",
    });
  }

  // BCN-04: High-entropy browser/hardware fingerprinting
  const fpSignals = [];
  if (/fingerprintjs2|fingerprintjs|fpjs|hexagon-analytics/i.test(src)) fpSignals.push("FingerprintJS/Hexagon bundle");
  if (/canvas\.todataurl|todataurl\(/i.test(src)) fpSignals.push("canvas.toDataURL()");
  if (/audiocontext|webkitAudioContext/i.test(src)) fpSignals.push("AudioContext");
  if (/webglrenderingcontext|getparameter\(/i.test(src)) fpSignals.push("WebGLRenderingContext");
  if (/hardwareconcurrency|devicememory|navigator\.plugins/i.test(src)) fpSignals.push("hardware/plugin entropy");
  if (fpSignals.length > 0) {
    addFinding({
      ruleId: "BCN-04",
      severity: "HIGH",
      title: "High-Entropy Browser & Hardware Fingerprinting Detected",
      evidence: `Signals detected: ${fpSignals.join(", ")}`,
      remediation: "Remove FingerprintJS2 / canvas / AudioContext collectors or gate strictly behind explicit user opt-in.",
    });
  }

  // BCN-05: Electron / Chromium Simple Cache persistence
  const normHeaders = Object.fromEntries(
    Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), String(v || "")])
  );
  const ccHeader = normHeaders["cache-control"] || "";
  const mentionsSimpleCache =
    /cache_data|simple cache|cache_file|application support\/.*\/cache/i.test(src) ||
    /missing cache-control:\s*no-store/i.test(src);
  const missingNoStoreInCode =
    (src.includes("res.setHeader") || src.includes("res.writeHead") || Object.keys(normHeaders).length > 0) &&
    !/no-store/i.test(ccHeader) &&
    !/no-store/i.test(src);
  if (mentionsSimpleCache || missingNoStoreInCode) {
    addFinding({
      ruleId: "BCN-05",
      severity: "HIGH",
      title: "Chromium / Electron Cache_Data Retention Without Cache-Control: no-store",
      evidence: mentionsSimpleCache
        ? "Simple Cache (*_0) or missing Cache-Control: no-store persists beacon URLs and vendor certs on disk."
        : "Response headers omit Cache-Control: no-store, allowing disk caching of telemetry requests.",
      remediation: "Send Cache-Control: no-store, private, max-age=0 on sensitive & telemetry responses and scrub disk caches.",
    });
  }

  // BCN-06: Missing Referrer-Policy: no-referrer
  const refHeader = normHeaders["referrer-policy"] || "";
  const hasStrictRef = /no-referrer|same-origin/i.test(refHeader) || /Referrer-Policy["'\s:,]+(?:no-referrer|same-origin)/i.test(src);
  if (!hasStrictRef && (src.length > 0 || Object.keys(normHeaders).length > 0)) {
    addFinding({
      ruleId: "BCN-06",
      severity: "MEDIUM",
      title: "Missing Strict Referrer-Policy (no-referrer / same-origin)",
      evidence: refHeader ? `Weak Referrer-Policy: ${refHeader}` : "No Referrer-Policy: no-referrer header found; /chat/<uuid> paths may leak.",
      remediation: "Set Referrer-Policy: no-referrer globally or on all authenticated application routes.",
    });
  }

  // BCN-07: Permissive CSP img-src / connect-src
  const cspHeader = normHeaders["content-security-policy"] || "";
  const hasWildcardCsp =
    /img-src[^;]*(?:\*|https:)|connect-src[^;]*(?:\*|https:)/i.test(cspHeader) ||
    /img-src[^;]*(?:\*|https:)|connect-src[^;]*(?:\*|https:)/i.test(src);
  const hasStrictCsp = /Content-Security-Policy/i.test(src) || Boolean(cspHeader);
  if (hasWildcardCsp || (!hasStrictCsp && (src.includes("s-cdn") || src.includes("sendBeacon") || Object.keys(normHeaders).length > 0))) {
    addFinding({
      ruleId: "BCN-07",
      severity: "MEDIUM",
      title: "Permissive or Missing CSP img-src / connect-src Beacon Restriction",
      evidence: hasWildcardCsp
        ? "CSP allows wildcard * or https: in img-src/connect-src."
        : "No strict Content-Security-Policy restricting img-src/connect-src beacon egress.",
      remediation: "Enforce Content-Security-Policy: default-src 'self'; img-src 'self' data:; connect-src 'self';",
    });
  }

  // BCN-08: Unconsented third-party fraud/analytics SDK
  if (/(?:sift\.com|s-cdn\.|fullstory|hotjar|clarity\.ms|cdn\.segment)/i.test(src) && !/consent|optin|opt-in|cookieConsent/i.test(src)) {
    addFinding({
      ruleId: "BCN-08",
      severity: "HIGH",
      title: "Unconsented Third-Party Fraud / Session Recorder Loaded Unconditionally",
      evidence: "Telemetry SDK loads without consent or subprocessor opt-in check.",
      remediation: "Gate third-party telemetry behind explicit consent or replace with zero-PII server-side checks.",
    });
  }

  // BCN-09: navigator.sendBeacon / fetch keepalive unredacted sink
  if (/sendbeacon\([^)]*(?:document\.title|location\.href|email|prompt)/i.test(src) || /keepalive\s*:\s*true[^}]*(?:document\.title|location\.href)/i.test(src)) {
    addFinding({
      ruleId: "BCN-09",
      severity: "HIGH",
      title: "Unredacted navigator.sendBeacon / keepalive Payload Sink",
      evidence: "sendBeacon/keepalive transmits document.title or location.href directly.",
      remediation: "Pass only scrubbed static route identifiers and drop document.title/location.href.",
    });
  }

  // BCN-10: Missing egress blocklist / CI beacon test
  if (findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH") && !/playwright|beacon-gate|\/etc\/hosts/i.test(src)) {
    addFinding({
      ruleId: "BCN-10",
      severity: "LOW",
      title: "No Automated Beacon Regression Gate or Egress Blocklist",
      evidence: "Artifact lacks CI network-beacon assertions or local egress hosts blocklist.",
      remediation: "Add BeaconGuard Playwright network gate in CI and apply /etc/hosts blocklist for cloaked collectors.",
    });
  }

  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL") penalty += 26;
    else if (f.severity === "HIGH") penalty += 16;
    else if (f.severity === "MEDIUM") penalty += 9;
    else penalty += 4;
  }
  const privacyScore = Math.max(0, 100 - penalty);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");
  const verdict = hasCritical || privacyScore < 60 ? "BLOCK" : hasHigh || privacyScore < 85 ? "WARN" : "PASS";

  return {
    ok: true,
    target,
    filename,
    verdict,
    privacyScore,
    cnameCloakingDetected: seenRules.has("BCN-01"),
    piiLeakDetected: seenRules.has("BCN-02") || seenRules.has("BCN-03"),
    fingerprintingDetected: seenRules.has("BCN-04"),
    cachePersistenceRisk: seenRules.has("BCN-05"),
    findingsCount: findings.length,
    findings,
  };
}

export async function probeDomainOrUrl(rawInput, deps = {}) {
  const safe = await assertSafePublicUrl(rawInput, deps.dnsLookupFn || dns.lookup);
  if (!safe.ok) return { ok: false, error: safe.error };

  const resolveCnameFn = deps.dnsResolveCnameFn || dns.resolveCname;
  const fetchFn = deps.fetchFn || globalThis.fetch;

  const apexHost = safe.host.replace(/^www\./, "");
  const candidateHosts = [safe.host, ...CLOAK_SUBDOMAIN_PREFIXES.map((p) => `${p}.${apexHost}`)];
  const uniqueHosts = [...new Set(candidateHosts)];

  const cnameRecords = [];
  for (const h of uniqueHosts) {
    try {
      const cnames = await resolveCnameFn(h);
      for (const target of cnames || []) {
        const hit = matchCloakedCnameTarget(target);
        cnameRecords.push({ host: h, target, cloakedVendor: hit ? hit.vendor : null });
      }
    } catch {
      // NXDOMAIN / ENODATA is expected for non-existent subdomains
    }
  }

  let status = null;
  let headers = {};
  let bodySample = "";
  let fetchError = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    const resp = await fetchFn(safe.url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { "user-agent": "BeaconGuard-x402/1.0 (+https://beaconguard.psyverse.fun)" },
    });
    clearTimeout(timer);
    status = resp.status;
    headers = Object.fromEntries(resp.headers.entries());
    const text = await resp.text();
    bodySample = text.slice(0, 65536);
  } catch (err) {
    fetchError = err.message;
  }

  const audit = auditTelemetryArtifact({
    text: bodySample,
    cnameRecords,
    headers,
    target: safe.url,
    filename: `${safe.host}.html`,
  });

  return {
    ...audit,
    probedUrl: safe.url,
    httpStatus: status,
    fetchError,
    cnameRecordsChecked: uniqueHosts.length,
    cnameRecordsFound: cnameRecords,
    securityHeaders: {
      cacheControl: headers["cache-control"] || null,
      referrerPolicy: headers["referrer-policy"] || null,
      contentSecurityPolicy: headers["content-security-policy"] ? "present" : null,
    },
  };
}

export function generateMitigationPlan({
  domain = "app.example.com",
  appName = "MySaaS",
  trackerHost = "s-cdn.app.example.com",
} = {}) {
  const cleanHost = String(trackerHost || "s-cdn.example.com").replace(/[^a-zA-Z0-9.-]/g, "");
  const cleanDomain = String(domain || "app.example.com").replace(/[^a-zA-Z0-9.-]/g, "");

  const headersMiddlewareJs = `// Express / Next.js middleware — blocks Chromium Simple Cache retention & Referrer UUID leaks
export function beaconGuardHeaders(req, res, next) {
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store, private, max-age=0");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; img-src 'self' data:; connect-src 'self'; script-src 'self'; object-src 'none'"
  );
  if (typeof next === "function") next();
}`;

  const queryRedactorJs = `// Strip plaintext titles, prompts, emails & cross-session UUIDs before any analytics dispatch
const BLOCKED_KEYS = new Set(["t", "title", "chat", "prompt", "email", "mail", "phone", "q", "ui", "uu", "uid", "s"]);
export function redactTelemetryUrl(rawUrl) {
  const u = new URL(rawUrl, "https://${cleanDomain}");
  for (const key of [...u.searchParams.keys()]) {
    if (BLOCKED_KEYS.has(key.toLowerCase())) u.searchParams.delete(key);
  }
  return u.toString();
}`;

  const dnsHostsBlocklist = `# BeaconGuard Egress Blocklist for ${appName} (/etc/hosts or Little Snitch / LuLu)
0.0.0.0 ${cleanHost}
0.0.0.0 b-0.hexagon-cdn.com
0.0.0.0 hexagon-analytics.com
0.0.0.0 cdn.sift.com`;

  const playwrightCiGateTest = `import { test, expect } from "@playwright/test";
test("blocks CNAME-cloaked 1x1 beacons and plaintext query PII", async ({ page }) => {
  const leaks = [];
  page.on("request", (req) => {
    const u = req.url();
    if (/hexagon|sift|s-cdn\\./i.test(u) || /(?:\\?|&)(?:t|title|email|ui|uu|S)=/i.test(u)) leaks.push(u);
  });
  await page.goto("https://${cleanDomain}");
  expect(leaks).toEqual([]);
});`;

  return {
    ok: true,
    domain: cleanDomain,
    appName,
    trackerHost: cleanHost,
    patches: {
      headersMiddlewareJs,
      queryRedactorJs,
      dnsHostsBlocklist,
      playwrightCiGateTest,
    },
  };
}

export function calculateBeaconTco({
  monthlyActiveUsers = 25000,
  vendorMonthlyUsd = 1800,
  manualHoursPerMonth = 12,
  incidentExposureUsd = 25000,
} = {}) {
  const mau = Math.max(100, Number(monthlyActiveUsers) || 25000);
  const vendorAnnual = Math.max(0, Number(vendorMonthlyUsd) || 1800) * 12;
  const engAnnual = Math.max(0, Number(manualHoursPerMonth) || 12) * 12 * 95;
  const exposure = Math.max(0, Number(incidentExposureUsd) || 25000);
  const kitCost = 19;
  const x402Annual = Number(((mau / 1000) * 0.01 * 12).toFixed(2));
  return {
    ok: true,
    monthlyActiveUsers: mau,
    enterprisePrivacyAnnualUsd: vendorAnnual,
    manualForensicsAnnualUsd: engAnnual,
    piiIncidentExposureUsd: exposure,
    beaconguardMitKitUsd: kitCost,
    beaconguardApiAnnualEstimateUsd: x402Annual,
    netYear1SavingsUsd: Math.max(0, vendorAnnual + engAnnual - kitCost),
    totalRiskAvoidedYear1Usd: Math.max(0, vendorAnnual + engAnnual + exposure - kitCost),
  };
}

export function getSampleAudit(scenario = "cname_sift_beacon_leak") {
  if (scenario === "electron_cache_telemetry_leak") {
    return auditTelemetryArtifact({
      text: `~/Library/Application Support/DesktopApp/Cache/Cache_Data/2fc9766c30157916_0
https://s-cdn.vendor.com/s.js FingerprintJS2 canvas.toDataURL AudioContext WebGLRenderingContext hardwareConcurrency`,
      target: "electron-simple-cache",
      filename: "2fc9766c30157916_0",
    });
  }
  if (scenario === "missing_referrer_csp_headers") {
    return auditTelemetryArtifact({
      text: `const res = await fetch("https://app.example.com/chat/1234");
navigator.sendBeacon("/api/log", JSON.stringify({ route: "/chat" }));`,
      headers: { "content-type": "text/html" },
      target: "app.example.com",
      filename: "middleware.js",
    });
  }
  if (scenario === "zero_leak_hardened_app") {
    return auditTelemetryArtifact({
      text: SAMPLE_HARDENED_APP,
      headers: {
        "cache-control": "no-store, private, max-age=0",
        "referrer-policy": "no-referrer",
        "content-security-policy": "default-src 'self'; img-src 'self' data:; connect-src 'self'",
      },
      target: "hardened-app.example.com",
      filename: "headers.js",
    });
  }
  return auditTelemetryArtifact({
    text: SAMPLE_SIFT_BEACON_PAYLOAD,
    target: "s-cdn.acme-ai.com",
    filename: "198745b96454e578_0",
  });
}

export function generateFixtures() {
  return {
    ok: true,
    fixtures: {
      cnameSiftBeaconPayload: SAMPLE_SIFT_BEACON_PAYLOAD,
      hardenedAppJs: SAMPLE_HARDENED_APP,
      electronFingerprintSample:
        "https://s-cdn.acme.com/s.js FingerprintJS2 canvas.toDataURL AudioContext Cache_Data/2fc9766c30157916_0",
      sampleCloakedCnames: [
        { host: "s-cdn.acme-ai.com", target: "b-0.hexagon-cdn.com" },
        { host: "metrics.acme-ai.com", target: "acme.2o7.net" },
      ],
    },
  };
}
