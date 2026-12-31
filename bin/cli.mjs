#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditTelemetryArtifact,
  calculateBeaconTco,
  generateMitigationPlan,
  getSampleAudit,
  probeDomainOrUrl,
} from "../src/beaconEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

const SCAN_EXTS = new Set([".js", ".mjs", ".ts", ".tsx", ".html", ".har", ".json", ".txt", ".log", ".conf"]);

function collectFiles(dirPath, limit = 50) {
  const results = [];
  const skip = new Set(["node_modules", ".git", "dist", ".next"]);
  function walk(dir) {
    if (results.length >= limit) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (results.length >= limit) return;
      if (skip.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (SCAN_EXTS.has(path.extname(ent.name).toLowerCase())) results.push(full);
    }
  }
  walk(dirPath);
  return results;
}

function scanSingleFile(filePath) {
  const text = fs.readFileSync(filePath, "utf8");
  return auditTelemetryArtifact({ text, filename: path.basename(filePath), target: filePath });
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--scan")) {
  const filePath = path.resolve(getArg("--scan", "package.json"));
  const res = scanSingleFile(filePath);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--scan-dir")) {
  const dirPath = path.resolve(getArg("--scan-dir", "."));
  const files = collectFiles(dirPath);
  const reports = files.map((f) => scanSingleFile(f));
  const blocked = reports.filter((r) => r.verdict === "BLOCK").length;
  console.log(JSON.stringify({ ok: true, scannedFilesCount: files.length, blockedCount: blocked, reports }, null, 2));
  process.exit(blocked > 0 ? 2 : 0);
} else if (args.includes("--probe-cname")) {
  const target = getArg("--probe-cname", "example.com");
  const res = await probeDomainOrUrl(target);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? (res.verdict === "BLOCK" ? 2 : 0) : 1);
} else if (args.includes("--audit")) {
  const scenario = getArg("--scenario", "cname_sift_beacon_leak");
  const res = getSampleAudit(scenario);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "BLOCK" ? 2 : 0);
} else if (args.includes("--mitigate")) {
  const domain = getArg("--domain", "app.example.com");
  const trackerHost = getArg("--tracker", "s-cdn.app.example.com");
  console.log(JSON.stringify(generateMitigationPlan({ domain, trackerHost }), null, 2));
} else if (args.includes("--tco")) {
  const mau = Number(getArg("--mau", "25000"));
  console.log(JSON.stringify(calculateBeaconTco({ monthlyActiveUsers: mau }), null, 2));
} else {
  console.log(
    JSON.stringify(
      {
        name: "beaconguard-x402",
        usage: [
          "beaconguard-x402 --stdio",
          "beaconguard-x402 --probe-cname example.com",
          "beaconguard-x402 --scan ./network.har",
          "beaconguard-x402 --scan-dir ./src",
          "beaconguard-x402 --audit --scenario cname_sift_beacon_leak",
          "beaconguard-x402 --mitigate --domain app.example.com",
          "beaconguard-x402 --tco --mau 25000",
        ],
      },
      null,
      2
    )
  );
}
