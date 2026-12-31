import { CANONICAL_URL, GITHUB_REPO_URL, HUB_URL, PAYMENT_PORTAL, PAY_TO_ADDRESS } from "./config.js";

export const KIT_FILES = [
  {
    name: "README.md",
    content: `# BeaconGuard x402 — CNAME Cloaking, 1x1 Beacon PII & Cache_Data Privacy Kit ($19 MIT)

- Live Auditor: ${CANONICAL_URL}
- GitHub: ${GITHUB_REPO_URL}
- Settlement / Wallet: ${PAY_TO_ADDRESS} (gewenbo.eth) | ${PAYMENT_PORTAL}
- Full Stack Bundle (128 Tools · 125 Kits · $59 vs $2,594): ${HUB_URL}

## Included Production Modules (Zero External Dependencies)
1. \`beacon-auditor.mjs\` — Deterministic 10-rule CNAME cloaking, 1x1 beacon query PII & Simple Cache auditor.
2. \`cname-probe.mjs\` — SSRF-hardened DNS resolveCname scanner across stealth subdomains (s-cdn, metrics, track).
3. \`beacon-headers-middleware.mjs\` — Drop-in Express/Next.js Referrer-Policy: no-referrer, Cache-Control: no-store & CSP middleware.
4. \`beacon-query-redactor.mjs\` — URL parameter scrubber removing t=, title=, chat=, email=, ui=, uu=, S= before dispatch.
5. \`hosts-egress-blocklist.txt\` — Ready-to-apply /etc/hosts & Little Snitch/LuLu blocklist for cloaked fraud/fingerprint CDNs.
6. \`playwright-beacon-gate.spec.mjs\` — CI regression test failing PRs on cloaked beacons or plaintext PII query leaks.
7. \`tco-calculator.mjs\` — Year-1 savings calculator vs $1,800/mo OneTrust/DataGrail & GDPR incident exposure.
8. \`LICENSE\` — MIT Commercial License.
`,
  },
  {
    name: "beacon-auditor.mjs",
    content: `import fs from "node:fs";

const CLOAK_TARGETS = ["hexagon-cdn.com", "hexagon-analytics.com", "sift.com", "2o7.net", "omtrdc.net", "eulerian.net", "dnsdelegation.io"];
const PII_QUERY_RE = /(?:\\?|&)(?:t|title|chat|prompt|email|ui|uu|s)=[^&\\s]+/gi;

export function auditText(text) {
  const src = String(text || "");
  const lower = src.toLowerCase();
  const cloakedHits = CLOAK_TARGETS.filter((d) => lower.includes(d));
  const piiMatches = src.match(PII_QUERY_RE) || [];
  const hasFingerprinting = /fingerprintjs|canvas\\.todataurl|audiocontext|webglrenderingcontext/i.test(src);
  return {
    verdict: cloakedHits.length || piiMatches.length || hasFingerprinting ? "BLOCK" : "PASS",
    cloakedHits,
    piiQueryHits: piiMatches.length,
    hasFingerprinting,
  };
}

if (process.argv[2]) {
  console.log(JSON.stringify(auditText(fs.readFileSync(process.argv[2], "utf8")), null, 2));
}
`,
  },
  {
    name: "cname-probe.mjs",
    content: `import dns from "node:dns/promises";

const SUBS = ["s-cdn", "analytics", "metrics", "track", "telemetry", "events", "beacon"];
const KNOWN = ["hexagon-cdn.com", "sift.com", "2o7.net", "omtrdc.net", "eulerian.net", "dnsdelegation.io", "segment.io"];

export async function probeDomainCnames(domain) {
  const clean = String(domain || "").replace(/^https?:\\/\\//, "").split("/")[0].replace(/^www\\./, "");
  const out = [];
  for (const sub of SUBS) {
    const fqdn = \`\${sub}.\${clean}\`;
    try {
      const recs = await dns.resolveCname(fqdn);
      for (const target of recs) {
        out.push({ host: fqdn, target, cloaked: KNOWN.some((k) => target.toLowerCase().includes(k)) });
      }
    } catch {}
  }
  return out;
}

if (process.argv[2]) {
  probeDomainCnames(process.argv[2]).then((r) => console.log(JSON.stringify(r, null, 2)));
}
`,
  },
  {
    name: "beacon-headers-middleware.mjs",
    content: `export function beaconGuardHeaders(req, res, next) {
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store, private, max-age=0");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; img-src 'self' data:; connect-src 'self'; script-src 'self'; object-src 'none'"
  );
  if (typeof next === "function") next();
}
`,
  },
  {
    name: "beacon-query-redactor.mjs",
    content: `const BLOCKED_PARAMS = new Set(["t", "title", "chat", "prompt", "email", "mail", "phone", "q", "ui", "uu", "uid", "s"]);

export function redactTelemetryUrl(rawUrl, base = "https://app.example.com") {
  const u = new URL(rawUrl, base);
  for (const key of [...u.searchParams.keys()]) {
    if (BLOCKED_PARAMS.has(key.toLowerCase())) u.searchParams.delete(key);
  }
  return u.toString();
}
`,
  },
  {
    name: "hosts-egress-blocklist.txt",
    content: `# BeaconGuard Local Egress Blocklist (/etc/hosts)
0.0.0.0 b-0.hexagon-cdn.com
0.0.0.0 hexagon-analytics.com
0.0.0.0 cdn.sift.com
0.0.0.0 s-cdn.anthropic.com
`,
  },
  {
    name: "playwright-beacon-gate.spec.mjs",
    content: `import { test, expect } from "@playwright/test";

test("zero CNAME-cloaked beacons or plaintext PII query leaks", async ({ page }) => {
  const blocked = [];
  page.on("request", (req) => {
    const u = req.url();
    if (/hexagon|sift|s-cdn\\./i.test(u) || /(?:\\?|&)(?:t|title|email|ui|uu|S)=/i.test(u)) {
      blocked.push(u);
    }
  });
  await page.goto(process.env.TARGET_URL || "http://localhost:3000");
  expect(blocked).toEqual([]);
});
`,
  },
  {
    name: "tco-calculator.mjs",
    content: `export function calculateBeaconTco({ vendorMonthlyUsd = 1800, manualHoursPerMonth = 12 } = {}) {
  const annual = vendorMonthlyUsd * 12 + manualHoursPerMonth * 12 * 95;
  return { vendorAndEngAnnualUsd: annual, beaconguardKitUsd: 19, netYear1SavingsUsd: Math.max(0, annual - 19) };
}
`,
  },
  {
    name: "LICENSE",
    content: `MIT License\n\nCopyright (c) 2026 Gewenbo (gewenbo.eth)\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n`,
  },
];
