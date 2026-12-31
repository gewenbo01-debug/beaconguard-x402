import {
  BASE_USDC_ADDRESS,
  BEACONGUARD_GUIDES,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  SAMPLE_SIFT_BEACON_PAYLOAD,
  calculateBeaconTco,
  generateMitigationPlan,
  getSampleAudit,
} from "./beaconEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      maxAmountRequired: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      resource: resourceUrl,
      description,
      mimeType: "application/json",
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/beacon/audit`,
      pricing: "$0.01 USDC (Base)",
      description:
        "10-rule CNAME cloaking, 1x1 stealth beacon PII leak, FingerprintJS2 & Electron Cache_Data telemetry audit ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.auditAtomic,
        "CNAME Cloaking, 1x1 Beacon PII & Cache_Data Audit ($0.01 Base USDC)",
        `${baseUrl}/api/beacon/audit`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/beacon/mitigate`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Generate strict Referrer-Policy, Cache-Control: no-store, CSP, query PII redactor & /etc/hosts egress blocklist ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.mitigateAtomic,
        "Beacon PII Redactor, Strict CSP & Egress Blocklist Generator ($0.01 Base USDC)",
        `${baseUrl}/api/beacon/mitigate`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/beacon/tco`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Calculate Year-1 savings vs OneTrust/DataGrail ($1,800/mo) and telemetry PII incident exposure avoided ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.tcoAtomic,
        "Privacy & Telemetry Governance TCO Calculator ($0.01 Base USDC)",
        `${baseUrl}/api/beacon/tco`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/beacon/fixtures`,
      pricing: "$0.01 USDC (Base)",
      description:
        "Calibrated CNAME-cloaked 1x1 Sift beacon, Electron Cache_Data & hardened middleware test fixtures ($0.01 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated CNAME Cloaking & Telemetry Leak Test Fixtures ($0.01 Base USDC)",
        `${baseUrl}/api/beacon/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — CNAME Cloaking, Stealth Beacon PII & Cache_Data Telemetry Auditor`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/audit`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "CNAME cloaking, 1x1 stealth beacon PII leak, FingerprintJS2 & Electron Cache_Data telemetry auditor via x402 ($0.01), MCP & CLI.",
    url: baseUrl,
    mcpEndpoint: `${baseUrl}/mcp`,
    transport: "streamable-http",
    repository: GITHUB_REPO_URL,
    paymentPortal: PAYMENT_PORTAL,
    payTo: PAY_TO_ADDRESS,
    hub: HUB_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sample = getSampleAudit("cname_sift_beacon_leak");
  const mitigateSample = generateMitigationPlan({ domain: "app.example.com" });
  const tcoSample = calculateBeaconTco({});

  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "10-rule CNAME cloaking DNS probe, 1x1 stealth beacon query-string PII leak, FingerprintJS2 & Electron Cache_Data telemetry auditor.",
      "x-guidance":
        "Use free GET /api/sample/audit for calibrated demos. Call POST /api/beacon/audit ($0.01 Base USDC) or POST /api/beacon/mitigate ($0.01 Base USDC) for live audits, or connect Streamable HTTP MCP at /mcp.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: { summary: "Service health & pricing metadata", responses: { 200: { description: "Healthy JSON payload" } } },
      },
      "/api/sample/audit": {
        get: {
          summary: "Free calibrated CNAME cloaking & stealth beacon sample audit",
          parameters: [{ name: "scenario", in: "query", schema: { type: "string" } }],
          responses: { 200: { description: "Sample telemetry audit output" } },
        },
      },
      "/api/beacon/audit": {
        post: {
          summary: "10-rule CNAME cloaking, 1x1 beacon PII & Electron Cache_Data telemetry audit",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.auditUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    text: { type: "string" },
                    url: { type: "string", format: "uri" },
                    filename: { type: "string" },
                  },
                },
                example: { text: SAMPLE_SIFT_BEACON_PAYLOAD.slice(0, 140), filename: "beacon.txt" },
              },
            },
          },
          responses: {
            200: { description: "Telemetry audit findings & privacy score", content: { "application/json": { example: sample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/beacon/mitigate": {
        post: {
          summary: "Generate strict CSP, Referrer-Policy, PII query redactor & /etc/hosts egress blocklist",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.mitigateUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    domain: { type: "string" },
                    appName: { type: "string" },
                    trackerHost: { type: "string" },
                  },
                },
                example: { domain: "app.example.com", appName: "AcmeAI", trackerHost: "s-cdn.acme.com" },
              },
            },
          },
          responses: {
            200: { description: "Beacon mitigation patches", content: { "application/json": { example: mitigateSample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/beacon/tco": {
        post: {
          summary: "Calculate Year-1 savings vs OneTrust/DataGrail & PII incident exposure avoided",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.tcoUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    monthlyActiveUsers: { type: "number" },
                    vendorMonthlyUsd: { type: "number" },
                    manualHoursPerMonth: { type: "number" },
                  },
                },
                example: { monthlyActiveUsers: 25000, vendorMonthlyUsd: 1800, manualHoursPerMonth: 12 },
              },
            },
          },
          responses: {
            200: { description: "Privacy TCO report", content: { "application/json": { example: tcoSample } } },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/beacon/fixtures": {
        get: {
          summary: "Fetch calibrated CNAME cloaking, Electron Cache_Data & beacon PII test fixtures",
          "x-payment-info": {
            payable: true,
            amountUsd: PRICING.fixturesUsd,
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            payTo: PAY_TO_ADDRESS,
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            200: { description: "Calibrated fixture pack" },
            402: { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-dependency CNAME cloaking, 1x1 stealth beacon PII leak, FingerprintJS2 & Electron/Chromium Cache_Data telemetry auditor, mitigator & TCO calculator.

- Home & Interactive Auditor: ${baseUrl}/
- Remote MCP (Streamable HTTP): ${baseUrl}/mcp
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- Shareable Report: ${baseUrl}/report?scenario=cname_sift_beacon_leak
- Paid x402 Endpoints (Base USDC -> ${PAY_TO_ADDRESS}):
  - POST ${baseUrl}/api/beacon/audit ($0.01)
  - POST ${baseUrl}/api/beacon/mitigate ($0.01)
  - POST ${baseUrl}/api/beacon/tco ($0.01)
  - GET ${baseUrl}/api/beacon/fixtures ($0.01)
- $19 MIT Privacy & Beacon Kit: ${baseUrl}/#kit-checkout
- Sovereign AI All-125-Kit Bundle ($59): ${HUB_URL}/
- Guides:
${BEACONGUARD_GUIDES.map((g) => `  - ${baseUrl}/guides/${g.slug} — ${g.title}`).join("\n")}
`;
}
