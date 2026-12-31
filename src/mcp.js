import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditTelemetryArtifact,
  calculateBeaconTco,
  generateMitigationPlan,
  getSampleAudit,
  probeDomainOrUrl,
} from "./beaconEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_telemetry_beacons",
    description:
      "Audit HTTP/HAR logs, Chromium Cache_Data strings, JS/HTML snippets, or public HTTPS URLs + CNAME DNS records against 10 CNAME-cloaking, 1x1 beacon PII & fingerprinting rules (BCN-01..BCN-10).",
    annotations: {
      title: "CNAME Cloaking & Stealth Beacon PII Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", description: "Optional public domain or HTTPS URL (SSRF guarded)" },
        text: { type: "string", maxLength: 262144, description: "Raw HAR, Chromium Simple Cache strings, or app code" },
        filename: { type: "string", description: "Optional artifact name (e.g. 198745b96454e578_0)" },
        scenario: { type: "string", description: "Optional calibrated scenario ID" },
      },
    },
  },
  {
    name: "generate_beacon_mitigation",
    description:
      "Generate drop-in Express/Next.js Referrer-Policy: no-referrer & Cache-Control: no-store middleware, PII query-param redactor, /etc/hosts blocklist & Playwright CI beacon gate.",
    annotations: {
      title: "Beacon PII Redactor & Strict CSP Generator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        domain: { type: "string", description: "Application domain (e.g. app.example.com)" },
        appName: { type: "string", description: "Application display name" },
        trackerHost: { type: "string", description: "Cloaked collector host to block (e.g. s-cdn.example.com)" },
      },
    },
  },
  {
    name: "calculate_beacon_tco",
    description:
      "Calculate Year-1 privacy engineering savings vs OneTrust/DataGrail ($1,800/mo) and telemetry PII incident exposure avoided.",
    annotations: {
      title: "Privacy & Telemetry Governance TCO Calculator",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        monthlyActiveUsers: { type: "number", minimum: 100 },
        vendorMonthlyUsd: { type: "number", minimum: 0 },
        manualHoursPerMonth: { type: "number", minimum: 0 },
        incidentExposureUsd: { type: "number", minimum: 0 },
      },
    },
  },
  {
    name: "get_beaconguard_health",
    description: "Return BeaconGuard x402 service metadata, Base USDC settlement address, and rule coverage.",
    annotations: {
      title: "BeaconGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data) {
  return { jsonrpc: "2.0", id, error: data ? { code, message, data } : { code, message } };
}

export async function handleMcpRequest(rpc, req = null, deps = {}) {
  if (!rpc || typeof rpc !== "object") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC payload");
  }
  const { id = null, method, params = {} } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    const requestedVersion = params?.protocolVersion || "2025-03-26";
    return jsonRpcResult(id, {
      protocolVersion: requestedVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: {
        name: SERVICE_ID,
        title: SERVICE_NAME,
        version: SERVICE_VERSION,
      },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};

    if (toolName === "get_beaconguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({ ok: true, service: SERVICE_NAME, version: SERVICE_VERSION, pricing: PRICING }, null, 2),
          },
        ],
      });
    }

    if (toolName === "calculate_beacon_tco") {
      const out = calculateBeaconTco(args);
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    if (toolName === "audit_telemetry_beacons") {
      let out;
      if (args.url) {
        out = await probeDomainOrUrl(args.url, deps);
      } else if (args.text) {
        out = auditTelemetryArtifact({
          text: args.text,
          filename: args.filename || "artifact.txt",
        });
      } else {
        out = getSampleAudit(args.scenario || "cname_sift_beacon_leak");
      }
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    if (toolName === "generate_beacon_mitigation") {
      const paymentHeader = req ? extractPaymentHeader(req) : { raw: "local-stdio" };
      if (req && !paymentHeader && !args.freePreview) {
        const payBody = buildPaymentRequiredBody({
          amountAtomic: PRICING.mitigateAtomic,
          resourceUrl: `${CANONICAL_URL}/api/beacon/mitigate`,
          description: "Beacon PII Redactor, Strict CSP & Egress Blocklist Generator ($0.01 Base USDC)",
        });
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(payBody, null, 2) }],
        });
      }
      if (req && paymentHeader) {
        const settle = await verifyAndSettleX402({
          req,
          amountAtomic: PRICING.mitigateAtomic,
          resourceUrl: `${CANONICAL_URL}/api/beacon/mitigate`,
          description: "Beacon PII Redactor, Strict CSP & Egress Blocklist Generator ($0.01 Base USDC)",
          fetchFn: deps.fetchFn,
        });
        if (!settle.paid) {
          return jsonRpcResult(id, {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: settle.reason }, null, 2) }],
          });
        }
      }
      const out = generateMitigationPlan({
        domain: args.domain || "app.example.com",
        appName: args.appName || "MySaaS",
        trackerHost: args.trackerHost || "s-cdn.example.com",
      });
      return jsonRpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
