import assert from "node:assert/strict";
import http from "node:http";
import { spawnSync } from "node:child_process";
import {
  SAMPLE_HARDENED_APP,
  SAMPLE_SIFT_BEACON_PAYLOAD,
  assertSafePublicUrl,
  auditTelemetryArtifact,
  calculateBeaconTco,
  generateMitigationPlan,
  isPrivateIp,
  probeDomainOrUrl,
} from "../src/beaconEngine.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";
import { routeRequest } from "../src/router.js";
import { BEACONGUARD_GUIDES, EVM_PAYMENT_CHAINS, PAY_TO_ADDRESS } from "../src/config.js";

// 1. SSRF checks
assert.equal(isPrivateIp("127.0.0.1"), true);
assert.equal(isPrivateIp("169.254.169.254"), true);
assert.equal(isPrivateIp("10.0.0.5"), true);
assert.equal(isPrivateIp("8.8.8.8"), false);
assert.equal((await assertSafePublicUrl("https://127.0.0.1/")).ok, false);
assert.equal((await assertSafePublicUrl("https://localhost/")).ok, false);
assert.equal((await assertSafePublicUrl("ftp://example.com/")).ok, false);

// 2. CNAME cloaking + Sift beacon + FingerprintJS2 + Electron Cache_Data detection
const siftRes = auditTelemetryArtifact({ text: SAMPLE_SIFT_BEACON_PAYLOAD, filename: "198745b96454e578_0" });
assert.equal(siftRes.verdict, "BLOCK");
assert.equal(siftRes.cnameCloakingDetected, true);
assert.equal(siftRes.piiLeakDetected, true);
assert.equal(siftRes.fingerprintingDetected, true);
assert.equal(siftRes.cachePersistenceRisk, true);
assert.ok(siftRes.findings.some((f) => f.ruleId === "BCN-01"));
assert.ok(siftRes.findings.some((f) => f.ruleId === "BCN-02"));
assert.ok(siftRes.findings.some((f) => f.ruleId === "BCN-03"));
assert.ok(siftRes.findings.some((f) => f.ruleId === "BCN-04"));
assert.ok(siftRes.findings.some((f) => f.ruleId === "BCN-05"));

// 3. Hardened app passes cleanly
const cleanRes = auditTelemetryArtifact({
  text: SAMPLE_HARDENED_APP,
  headers: {
    "cache-control": "no-store, private, max-age=0",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'self'; img-src 'self' data:; connect-src 'self'",
  },
  filename: "headers.js",
});
assert.equal(cleanRes.verdict, "PASS");
assert.equal(cleanRes.privacyScore, 100);

// 4. Mitigation generator + TCO + ZIP + 5-chain EVM verification
const plan = generateMitigationPlan({ domain: "app.acme.dev", appName: "AcmeAI", trackerHost: "s-cdn.acme.dev" });
assert.ok(plan.patches.headersMiddlewareJs.includes("Referrer-Policy"));
assert.ok(plan.patches.queryRedactorJs.includes("BLOCKED_KEYS"));
assert.ok(plan.patches.dnsHostsBlocklist.includes("0.0.0.0 s-cdn.acme.dev"));

const tco = calculateBeaconTco({ monthlyActiveUsers: 25000, vendorMonthlyUsd: 1800, manualHoursPerMonth: 12 });
assert.ok(tco.netYear1SavingsUsd > 35000);

const zip = buildZipBuffer();
assert.equal(zip.readUInt32LE(0), 0x04034b50);
const token = signKitToken({ txHash: "0x" + "a".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(token).valid, true);

const paddedTo = `0x000000000000000000000000${PAY_TO_ADDRESS.slice(2).toLowerCase()}`;
const mockReceipt = {
  status: "0x1",
  logs: [
    {
      address: EVM_PAYMENT_CHAINS.base.tokens.USDC,
      topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", paddedTo, paddedTo],
      data: "0x" + (19000000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt(mockReceipt, EVM_PAYMENT_CHAINS.base, 19).verified, true);

// 5. Mock live DNS CNAME cloaking probe + HTTP router + 402-first + MCP
const mockDns = async () => [{ address: "104.16.132.229", family: 4 }];
const mockCname = async (host) => (host.startsWith("s-cdn.") ? ["b-0.hexagon-cdn.com"] : []);
const mockFetch = async () => ({
  status: 200,
  headers: new Headers({ "content-type": "text/html" }),
  text: async () => `<html><script src="https://s-cdn.example.com/s.js"></script></html>`,
});
const probeRes = await probeDomainOrUrl("https://example.com/", {
  dnsLookupFn: mockDns,
  dnsResolveCnameFn: mockCname,
  fetchFn: mockFetch,
});
assert.equal(probeRes.ok, true);
assert.equal(probeRes.cnameCloakingDetected, true);
assert.equal(probeRes.verdict, "BLOCK");

const server = http.createServer((req, res) =>
  routeRequest(req, res, { dnsLookupFn: mockDns, dnsResolveCnameFn: mockCname, fetchFn: mockFetch })
);
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const homeRes = await fetch(`http://127.0.0.1:${port}/`);
assert.equal(homeRes.status, 200);
const homeHtml = await homeRes.text();
assert.ok(homeHtml.includes("dashboard.psyverse.fun/tracker.js"));

for (const route of ["/api/beacon/audit", "/api/beacon/mitigate", "/api/beacon/tco"]) {
  const r402 = await fetch(`http://127.0.0.1:${port}${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({}),
  });
  assert.equal(r402.status, 402);
  assert.ok(r402.headers.get("payment-required"));
  const g402 = await fetch(`http://127.0.0.1:${port}${route}`);
  assert.equal(g402.status, 402);
}
const fix402 = await fetch(`http://127.0.0.1:${port}/api/beacon/fixtures`);
assert.equal(fix402.status, 402);

for (const g of BEACONGUARD_GUIDES) {
  const gr = await fetch(`http://127.0.0.1:${port}/guides/${g.slug}`);
  assert.equal(gr.status, 200);
}

const mcpRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
});
assert.equal(mcpRes.status, 200);
const mcpJson = await mcpRes.json();
assert.equal(mcpJson.result.tools.length, 4);
assert.ok(mcpJson.result.tools.every((t) => t.annotations?.readOnlyHint === true));

server.close();

// 6. CLI stdio roundtrip
const cliOut = spawnSync("node", ["bin/cli.mjs", "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "get_beaconguard_health", arguments: {} } }) + "\n",
  encoding: "utf8",
});
assert.equal(cliOut.status, 0);
assert.ok(cliOut.stdout.includes("BeaconGuard x402"));

console.log("ALL BEACONGUARD TESTS PASSED");
