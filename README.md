# BeaconGuard x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-beaconguard-x402-ed7fcfdf/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-beaconguard-x402-ed7fcfdf)

Zero-dependency CNAME cloaking, 1x1 stealth beacon PII leak, FingerprintJS2 & Electron/Chromium `Cache_Data` telemetry auditor via Base USDC x402 (`$0.01/call`), Streamable HTTP & stdio MCP, and CLI.

- **Live Web & Free Scanner**: [https://beaconguard.psyverse.fun](https://beaconguard.psyverse.fun)
- **Remote MCP Endpoint**: `https://beaconguard.psyverse.fun/mcp`
- **Glama Connector**: [glama.ai/mcp/connectors/io.github.gewenbo01-debug/beaconguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/beaconguard-x402)
- **x402 Catalog**: [https://beaconguard.psyverse.fun/.well-known/x402.json](https://beaconguard.psyverse.fun/.well-known/x402.json)
- **$19 MIT Privacy Kit / $59 All-122-Kit Bundle**: [https://sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal**: [https://psyverse.fun/payment](https://psyverse.fun/payment) (`0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C` / `gewenbo.eth`)

## Quick Start (Local Stdio MCP / CLI)

```bash
npx -y github:gewenbo01-debug/beaconguard-x402 --stdio
npx -y github:gewenbo01-debug/beaconguard-x402 --probe-cname anthropic.com
npx -y github:gewenbo01-debug/beaconguard-x402 --scan-dir ./src
npx -y github:gewenbo01-debug/beaconguard-x402 --audit --scenario cname_sift_beacon_leak
```

## Paid x402 Endpoints (`$0.01` Base USDC)

- `POST /api/beacon/audit`
- `POST /api/beacon/mitigate`
- `POST /api/beacon/tco`
- `GET /api/beacon/fixtures`
