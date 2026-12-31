export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/beaconguard-x402";
export const SERVICE_NAME = "BeaconGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://beaconguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/beaconguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/beaconguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/beaconguard-x402/badges/score.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payapi.network";

export const BEACONGUARD_SIGNING_SECRET =
  process.env.BEACONGUARD_SIGNING_SECRET || "beaconguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditUsd: 0.01,
  auditAtomic: "10000",
  mitigateUsd: 0.01,
  mitigateAtomic: "10000",
  tcoUsd: 0.01,
  tcoAtomic: "10000",
  fixturesUsd: 0.01,
  fixturesAtomic: "10000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { id: "cname_sift_beacon_leak", label: "CNAME-Cloaked 1x1 Sift Beacon Leaking Plaintext Chat Title & UUIDs (BLOCK)" },
  { id: "electron_cache_telemetry_leak", label: "Electron Chromium Cache_Data Retaining Beacon URLs + FingerprintJS2 (BLOCK)" },
  { id: "missing_referrer_csp_headers", label: "Analytics Script Missing Referrer-Policy & Strict connect-src CSP (WARN)" },
  { id: "zero_leak_hardened_app", label: "Hardened Zero-Cloak App With no-store, no-referrer & Redacted Telemetry (PASS)" },
];

export const BEACONGUARD_GUIDES = [
  {
    slug: "cname-cloaking-sift-beacon-audit-guide",
    title: "BeaconGuard vs Enterprise Privacy Governance: Auditing CNAME Cloaking & 1x1 Stealth Beacons",
    description:
      "Detect first-party CNAME cloaked trackers (s-cdn.* to hexagon-cdn/Sift) and plaintext query-string PII leaks in <5ms without $1,800/mo SaaS.",
    summary:
      "First-party CNAME cloaking masks third-party fraud and analytics vendors behind trusted subdomains like s-cdn.example.com, allowing 1x1 GIF beacons to transmit plaintext page titles, chat titles, account UUIDs, and 75-parameter browser fingerprints past standard content blockers.",
    competitor: "Enterprise Privacy Governance SaaS ($1,800/mo)",
    competitorRule:
      "Choose enterprise privacy SaaS such as OneTrust or DataGrail if your legal team needs automated DSAR ticket routing across 200 HR and CRM connectors; choose BeaconGuard when engineering teams need sub-5ms CNAME DNS probing, 1x1 beacon query-string PII checks, and CI regression gates for zero recurring fees.",
    pitfalls: [
      "Pointing s-cdn or metrics subdomains at third-party CNAME targets leaks first-party session cookies and bypasses Safari ITP and uBlock Origin lists.",
      "Passing document.title or chat titles via t= parameters in /images/*.gif requests writes sensitive user prompts directly into third-party CDN logs and disk caches.",
      "Omitting subprocessor gating fires fraud scripts on private routes before consent or risk-scoring triggers apply.",
    ],
    rows: [
      ["Pricing & Ownership", "$0/mo self-hosted ($19 MIT kit or $0.01/call)", "$1,800-$3,500/month annual contract"],
      ["CNAME Cloaking DNS Probe", "Resolves s-cdn/metrics/track subdomains in <10ms", "Weekly scheduled web crawler"],
      ["Plaintext Query PII Audit", "Flags t=, title=, email=, ui=, uu=, S= immediately", "Cookie-banner scan only; misses 1x1 GIF URLs"],
      ["CI & Agent Integration", "Zero-dependency Node CLI & stdio MCP server", "Closed web dashboard"],
    ],
    faqs: [
      { q: "What is first-party CNAME cloaking?", a: "CNAME cloaking maps a first-party subdomain such as s-cdn.example.com to a third-party vendor host like b-0.hexagon-cdn.com so browsers treat tracking scripts and pixel beacons as first-party requests." },
      { q: "Why do 1x1 GIF beacons leak private chat titles?", a: "Default tracking snippets copy document.title into the t= query parameter on image pixel GET requests, transmitting private conversation titles or health queries in plaintext URLs." },
      { q: "Does BeaconGuard block legitimate fraud protection?", a: "No. BeaconGuard strips sensitive title and PII query params, enforces Referrer-Policy: no-referrer, and replaces raw browser beacons with server-side risk checks." },
      { q: "Can I run BeaconGuard in GitHub Actions without network access?", a: "Yes. The CLI supports --scan-dir and --scan on source files, HAR captures, and cached strings completely offline." },
      { q: "How does x402 per-call pricing work?", a: "AI agents pay $0.01 USDC on Base per /api/beacon/audit or /api/beacon/mitigate call with zero API keys or monthly subscriptions." },
    ],
  },
  {
    slug: "electron-chromium-cache-data-telemetry-forensics",
    title: "BeaconGuard vs Manual Forensics: Inspecting Electron & Chromium Cache_Data Telemetry Leaks",
    description:
      "Find plaintext tracking beacon URLs, TLS cert chains, and bundled FingerprintJS2 payloads persisted inside macOS Electron Cache_Data directories.",
    summary:
      "Desktop AI and SaaS clients built on Electron or Chromium Simple Cache persist HTTP 200 tracking beacon responses inside Cache_Data/*_0 files when servers omit Cache-Control: no-store. Even months later, raw cache files can expose unredacted conversation titles, account IDs, and embedded vendor certificates.",
    competitor: "Manual Strings & Hex Forensics Tools",
    competitorRule:
      "Choose manual forensic suites if your team needs full-disk court-admissible forensic imaging across offline snapshots; choose BeaconGuard when developers or privacy-conscious users want instant, deterministic detection of Cache_Data beacon retention, query-string PII, and missing no-store headers.",
    pitfalls: [
      "Serving 1x1 GIF tracking pixels without Cache-Control: no-store causes Chromium Simple Cache to write plaintext URLs and query parameters to disk.",
      "Bundling FingerprintJS2 inside a cached s.js script exposes ~75 hardware and canvas entropy signals on every launch.",
      "Sharing raw support bundles or diagnostics logs without scrubbing S=, ui=, and uu= tokens leaks active session identifiers.",
    ],
    rows: [
      ["Execution Speed", "<5ms deterministic binary/text scan", "Hours of manual grep, zlib decompression & triage"],
      ["PII Parameter Detection", "Automatically redacts & flags t=, ui=, uu=, S=", "Manual regex writing per incident"],
      ["Header Root-Cause Fix", "Emits Cache-Control: no-store + CSP middleware", "Read-only reporting with no code patch"],
      ["Desktop + Web Coverage", "Audits HAR, Simple Cache strings & Express/Next code", "Disk-only post-incident tool"],
    ],
    faqs: [
      { q: "Why does Chromium Simple Cache store tracking beacon URLs?", a: "Chromium caches GET responses with HTTP 200 unless Cache-Control: no-store is present, writing the full request URL and TLS certificate chain into *_0 entries." },
      { q: "How do I scrub sensitive tokens before sharing cache evidence?", a: "Redact query parameters such as S=, ui=, uu=, and email= before publishing terminal output or HAR traces." },
      { q: "Which response headers prevent Simple Cache persistence?", a: "Set Cache-Control: no-store, private, max-age=0 and Pragma: no-cache on any telemetry or session endpoint." },
      { q: "Does BeaconGuard upload my local cache files?", a: "No. Running npx beaconguard-x402 --scan or --scan-dir runs 100% locally in Node.js with zero outbound network calls." },
      { q: "Can Electron apps isolate telemetry completely?", a: "Yes, by disabling third-party beacons in desktop builds or proxying sanitized events server-side without document.title or device fingerprints." },
    ],
  },
  {
    slug: "fingerprintjs2-plaintext-query-pii-redaction",
    title: "BeaconGuard vs Browser DevTools: Stopping FingerprintJS2 & Plaintext Query PII Leaks",
    description:
      "Catch FingerprintJS2 canvas/WebGL collectors, sendBeacon() document.title sinks, and unredacted account UUIDs before code reaches production.",
    summary:
      "Browser DevTools only inspects one page click at a time, so regressions slip in whenever marketing or fraud SDKs bundle FingerprintJS2, hook navigator.sendBeacon, or serialize document.title and user emails into third-party GET pixels.",
    competitor: "Manual Browser DevTools Inspection",
    competitorRule:
      "Choose Chrome DevTools if you only need interactive visual debugging of a single DOM event in one tab; choose BeaconGuard when you want automated PR gates across your entire repository and HAR traces to guarantee zero unredacted PII or fingerprinting regressions.",
    pitfalls: [
      "Calling navigator.sendBeacon(url, JSON.stringify({ title: document.title, email })) bypasses synchronous page-unload limits while leaking raw PII.",
      "Bundling canvas.toDataURL(), AudioContext, and WebGLRenderingContext creates durable cross-site device fingerprints without cookies.",
      "Passing ?email= or ?q= in image pixel URLs violates GDPR/CCPA data minimization and exposes secrets in proxy logs.",
    ],
    rows: [
      ["CI/CD Regression Gate", "Blocks PRs automatically on BCN-02/BCN-04", "Manual click-testing easily skipped"],
      ["Fingerprinting Signatures", "Detects FingerprintJS2, canvas, AudioContext & WebGL", "Requires hunting minified vendor chunks"],
      ["Query Redaction Patch", "Generates drop-in URL PII scrubber middleware", "No automated remediation code"],
      ["Multi-File Code Scan", "Scans JS/TS/HTML/HAR in one CLI command", "Single-tab runtime view only"],
    ],
    faqs: [
      { q: "What triggers rule BCN-04 fingerprinting detection?", a: "BeaconGuard flags FingerprintJS/FPJS2 imports alongside combined canvas.toDataURL, AudioContext, WebGLRenderingContext, and hardwareConcurrency collectors." },
      { q: "How do I safely track page views without leaking chat titles?", a: "Send only static route templates like /chat/:id and never include document.title, user prompts, emails, or search queries in beacon URLs." },
      { q: "Are sendBeacon calls checked alongside pixel images?", a: "Yes. Rule BCN-09 inspects navigator.sendBeacon and fetch keepalive sinks for unredacted title, href, and identity payloads." },
      { q: "What does the $19 MIT kit include for redaction?", a: "It includes beacon-redactor.mjs, strict security header middleware, /etc/hosts egress blocklists, and a Playwright CI network gate." },
      { q: "Can AI coding agents call BeaconGuard directly?", a: "Yes, via Streamable HTTP at /mcp or local stdio MCP with readOnlyHint annotations." },
    ],
  },
  {
    slug: "strict-csp-referrer-policy-beacon-firewall",
    title: "BeaconGuard vs Generic Cloud WAFs: Strict CSP, Referrer-Policy & Egress Beacon Firewall",
    description:
      "Lock down img-src, connect-src, Referrer-Policy: no-referrer, and DNS egress blocklists to stop covert telemetry exfiltration.",
    summary:
      "Cloud WAFs focus on inbound SQLi and DDoS traffic while ignoring outbound client-side telemetry leaks. Without strict Referrer-Policy and Content-Security-Policy connect-src/img-src allowlists, embedded scripts can freely beacon private /chat/<uuid> URLs to cloaked subdomains.",
    competitor: "Inbound Cloud WAF ($200-$1,000/mo)",
    competitorRule:
      "Choose an enterprise cloud WAF if your priority is inbound DDoS mitigation, bot rate limiting, and L7 edge caching; choose BeaconGuard to govern outbound client-side beacons, Referrer-Policy headers, CSP directives, and DNS egress blocklists.",
    pitfalls: [
      "Permissive img-src * or https: in CSP lets any third-party script exfiltrate data via dynamically injected 1x1 GIF elements.",
      "Default strict-origin-when-cross-origin still leaks full origin context to subdomains and third-party beacons unless set to no-referrer on sensitive paths.",
      "Allowing unpinned CNAME subdomains in connect-src creates a blind spot even under strict CSP.",
    ],
    rows: [
      ["Focus Area", "Outbound telemetry, CNAME cloaks, CSP & Referrer", "Inbound DDoS, SQLi & edge bot filtering"],
      ["Mitigation Artifacts", "Emits Next/Express headers + /etc/hosts + Playwright", "Dashboard toggle rules only"],
      ["Deployment Cost", "$0/mo self-hosted ($19 MIT kit)", "$200-$1,000/mo per domain"],
      ["Offline Verification", "Runs locally in Node.js CLI & CI", "Cloud-dependent"],
    ],
    faqs: [
      { q: "Which Referrer-Policy prevents leaking private route UUIDs?", a: "Set Referrer-Policy: no-referrer on authenticated chat, admin, and billing routes so no path or origin leaves the browser." },
      { q: "Why does CSP need both img-src and connect-src restrictions?", a: "Trackers use 1x1 image tags (img-src) as well as fetch/sendBeacon calls (connect-src) to exfiltrate telemetry." },
      { q: "Can BeaconGuard generate a local macOS/Linux egress blocklist?", a: "Yes. The mitigation generator emits ready-to-apply /etc/hosts and Little Snitch/LuLu rules for known CNAME-cloaked collector hosts." },
      { q: "Does the live probe check real HTTP response headers?", a: "Yes. Given a public HTTPS URL, BeaconGuard safely verifies Referrer-Policy, Cache-Control, and CSP headers with SSRF protections." },
      { q: "What happens if an internal or localhost URL is passed?", a: "BeaconGuard blocks loopback, RFC1918, and cloud metadata IPs before making any DNS or HTTP request." },
    ],
  },
  {
    slug: "onetrust-datagrail-vs-beaconguard-tco",
    title: "OneTrust & DataGrail ($1,800/mo) vs BeaconGuard ($19 MIT): Privacy Engineering TCO",
    description:
      "Compare annual privacy engineering costs across OneTrust/DataGrail enterprise seats vs deterministic self-hosted BeaconGuard audits.",
    summary:
      "Growing AI startups frequently overpay $21,600+ per year for privacy compliance dashboards that still miss first-party CNAME cloaking and Electron Simple Cache leaks. Deterministic code, DNS, and header gates solve the root technical leak at a fraction of the cost.",
    competitor: "OneTrust / DataGrail Enterprise ($1,800/mo)",
    competitorRule:
      "Choose OneTrust if an enterprise compliance department requires multi-jurisdiction legal workflow approvals and vendor questionnaires; choose BeaconGuard when developers need fast, zero-lock-in CNAME, beacon PII, and cache leak prevention in CI.",
    pitfalls: [
      "Paying $21,600/year for cookie banner software does not catch first-party CNAME cloaking like s-cdn.* -> hexagon-cdn.com.",
      "Manual engineering triage after a viral privacy leak costs 20+ hours of emergency hotfixes and reputational damage.",
      "Vendor SaaS lock-in keeps critical privacy checks outside developer pull-request pipelines.",
    ],
    rows: [
      ["Year-1 Software Cost", "$19 one-time MIT kit (or $59 All-126-Kit)", "$21,600+/yr enterprise subscription"],
      ["Technical CNAME & Cache Checks", "Included in deterministic 10-rule engine", "Often excluded from banner-focused plans"],
      ["Per-API Micro-Billing", "$0.01 Base USDC x402 option", "Annual enterprise contract required"],
      ["Source Code Ownership", "100% MIT licensed Node.js modules", "Closed proprietary SaaS"],
    ],
    faqs: [
      { q: "How much can a startup save in Year 1 by switching technical audits to BeaconGuard?", a: "Replacing a $1,800/mo tracker scanner plus 10 hours/month of manual QA saves over $30,000 in Year 1 for a $19 one-time kit." },
      { q: "What is included in the $59 Sovereign AI All-126-Kit bundle?", a: "Unlocking the bundle includes BeaconGuard plus 124 other self-hosted security, FinOps, and compliance kits worth $2,594 individually." },
      { q: "How are payments verified for the $19 kit?", a: "Submit a $19 USDC/USDT transfer on Base, Arbitrum, Polygon, Optimism, or Ethereum, or pay via PayPal/WeChat/Alipay for instant ZIP download." },
      { q: "Is there a smaller entry option than $59?", a: "Yes, the $9 Top-5 Starter Pack on Sovereign AI Hub bundles 5 flagship kits for $9." },
      { q: "Are all BeaconGuard CLI and MCP tools free to test locally?", a: "Yes. The CLI, sample scenarios, and browser UI audits run free with zero signup." },
    ],
  },
];
