# Grantbound Workforce

**The open-source, firewall-ready AI coworker platform, built natively on [Grantbound](https://grantbound.com).**

## Goal

The future of software is a permissions table, because agents, not humans, will control data reads, writes, and delegations. Software has to be built from the ground up around a permission structure that assumes agents are the ones operating the system.

As your product evolves, your background data structures will grow and change on your terms, while the permissions governing that data must expand across every permutation of roles, delegations, business rules, and regulations like HIPAA. Grantbound scopes that permission structure into your software and database in one consistent, expansible way. You focus on the goal of the system, the business rules, the business logic, and the database structures. Then you hand the permission structure to Grantbound so traditional UIs, generative UIs, APIs, MCP servers, and agentic surfaces can all be built off it simply, consistently, and with full control over every surface.

Grantbound Workforce applies that model to an open-source, self-hostable alternative to **Grok Bot**, **OpenAI Dots**, **Claude Cowork**, and **CopilotKit OpenBot**. It scales smoothly from a **single 16GB Mac mini M4 home/team server** (embedded `node:sqlite`, `launchd`, local MLX/Ollama, Tailscale) all the way to **multi-tenant enterprise VPCs behind your firewall** (AWS, GCP, Azure, or air-gapped on-prem) with **zero dependency on AI labs or proprietary platform backends**.

![Grantbound Workforce Architecture](docs/images/architecture-overview.svg)

---

## Why Grantbound Workforce?

AI labs are racing to launch always-on cloud coworkers (Grok Bot, OpenAI Dots, Claude Cowork), and open-core templates (CopilotKit OpenBot) still couple enterprise governance, memory, and realtime threads to proprietary SaaS services. When agents become the primary operators reading, writing, and delegating across growing company data structures, organizations hit four blockers:

1. **Cloud & Model Lock-In**: Sensitive documents, browser sessions, regulated records (like HIPAA data), and tool credentials cannot live in an AI lab's multi-tenant cloud.
2. **Broken Isolation Boundaries**: Shared per-user computers (where every bot shares the same browser logins and filesystem) collapse least privilege.
3. **The "Lethal Trifecta" (Prompt Injection)**: Always-on agents that read internal systems, browse external content, and hold outbound channels cannot rely on probabilistic prompt-level guardrails.
4. **Bolted-On Governance**: Policy gateways bolted around an agent loop leave gaps between UIs, generative UIs, APIs, MCP tools, subagent handoffs, and audit logs.

**Grantbound Workforce solves all four by building every human and agent surface off `@grantbound/core` as its sole permission structure:**

- **100% Open Source (MIT), Scales from 16GB Mac mini M4 to Enterprise VPC**: Runs single-node on embedded `node:sqlite` + local filesystem (~350 MB RAM + auto-suspending sandboxes) or multi-replica on PostgreSQL + S3. No paid "Intelligence" cloud required.
- **Expansible Permissions Across Every Surface**: Teams own their data structures, connectors, and business rules while Grantbound scopes permissions consistently across workspace UIs, generative views, APIs, MCP tools, and multi-bot delegations, expanding cleanly for complex roles and compliance requirements like HIPAA.
- **Per-Bot Hardware Isolation**: Every bot runs in its own **Firecracker microVM**, **gVisor**, or **Apple Virtualization arm64 microVM** with strict egress allowlisting, IMDS blocking, and zero ambient credentials.
- **Deterministic Priority-50 External-Input Guardrails**: Once untrusted external content (web page, external email, third-party MCP response) enters a run, Grantbound deterministically escalates high-risk capabilities (shell, browser submit, outbound email, CRM writes, subagent handoffs) to mandatory human approval, transitively across bot-to-bot delegations.
- **Cryptographic Approval Binding & Reversible Receipts**: Every sensitive action passes `grantbound.prepare()` -> HMAC-SHA256 `inputHash` -> subject-bound `AuthorizedView` `actionToken` -> `grantbound.execute()`, emitting tamper-evident, reversible audit receipts (`grantbound.reverse()`).
- **Multiplayer Mode (Shared Bots & Group Rooms)**: Share bots with teammates (private 1:1 chats using *their* own credentials/sandbox, never yours), collaborate with multiple humans on a shared bot, or add multiple bots into a group room with `@mention` routing, role-bound approvals, and zero personal-memory bleed.
- **BYOM (Bring Your Own Model)**: Route traffic to local **Apple Silicon MLX / Ollama**, **AWS Bedrock**, **Google Vertex AI**, **Azure AI Foundry**, or self-hosted **vLLM / SGLang**, with optional Zero-Data-Retention frontier fallbacks.

| Capability | Cloud Lab Coworkers | Open-Core Templates | **Grantbound Workforce (MIT)** |
|---|---|---|---|
| **100% Self-Hosted / Zero Telemetry** | No (SaaS only) | Partial (SaaS gateway) | **Yes** (`node:sqlite` or PostgreSQL 16 + S3/MinIO) |
| **Authorization Kernel** | Proprietary / prompt-based | Ad-hoc middleware | **`@grantbound/core` `denyByDefault()`** |
| **Per-Bot Isolated Computers** | Shared per-user VM | Container per user | **Dedicated per-(org, bot, scope)** + IMDS blocker |
| **Priority-50 External-Input Guardrail** | Probabilistic review | None | **Deterministic, persisted & transitive across handoffs** |
| **Cryptographic Approvals & Undo** | UI click only | UI click only | **HMAC-SHA256 `inputHash` + `actionToken` + `.grantbound-trash` Revert** |
| **BYOM + Inline DLP** | Lab models only | Bring your own key | **MLX · Ollama · Bedrock PrivateLink · Vertex PSC · vLLM + DLP** |
| **Hard Out-of-Band Kill Switch** | Chat stop | Manual cancel | **Bot & Org AbortController + grant revocation + VM stop** |

---

## Feature Showcase (Live Screenshots)

### 1. AI Coworker Workspace, Guardrail P50 HMAC Approvals & Live Isolated Computer
Interactive chat paired with a per-bot isolated computer (**Live Screen**, **Terminal PTY**, **Egress Log**, and single-holder **Take Control**). Reading untrusted external content arms the persisted **Priority-50 External-Input Guardrail**, escalating sensitive writes to a structured HMAC-bound approval card while deterministically halting unattended routines.

![Grantbound Workforce Coworker Workspace](docs/images/01-coworker-workspace.png)

### 2. Enterprise Security & Governance Control Plane
Live **Dry-Run Policy Simulator** powered by `@grantbound/core authorize()`, searchable **Grantbound Capability Policy Matrix**, and an **Immutable SHA-256 Hash-Chained Audit Timeline** with a **"Nobody Watching"** filter, **CSV / OCSF / CEF** SIEM exports, and one-click **Checkpoint Revert**.

![Grantbound Workforce Security Control Plane](docs/images/03-security-control-plane.png)

### 3. Multiplayer Group Rooms & Egress / IMDS Containment
Collaborate with multiple humans and bots in shared rooms (`#incident-402`) with `@mention` routing, strict **channel-scoped memory partitioning** (zero personal-memory bleed), and real-time egress enforcement unconditionally blocking cloud metadata endpoints (`169.254.169.254`) and unauthorized hosts.

![Grantbound Workforce Multiplayer Room and Egress Log](docs/images/02-multiplayer-room.png)

### 4. Proactive Routines & Memory Hygiene Review Queue
Run interval and webhook routines under explicit `initiatorKind: "routine" | "webhook"` attribution with per-routine daily USD spend caps, alongside a 1-click **Memory Hygiene Review Queue** displaying provenance URIs and expiration TTLs.

![Grantbound Workforce Routines and Memory Hygiene](docs/images/04-routines-and-memory.png)

### 5. Enterprise Connectors, KMS Secret Broker, SSO & BYOM Model Router
Manage OAuth/OBO vs. Shared Service Account connectors, self-service `AccessRequest` approvals, fail-closed KMS/Vault secret metadata (`--allow mcp:salesforce`, zero plaintext exposed), OIDC/SAML SSO providers, and sovereign BYOM routing with inline DLP.

![Grantbound Workforce Connectors and BYOM Router](docs/images/05-connectors-and-byom.png)

### 6. Installable Desktop & Mobile Home-Screen PWA
Install **Grantbound Workforce** directly as a standalone desktop app (Chrome, Edge, Brave, or macOS Safari *Add to Dock*) or onto your iPhone/Android home screen (*Add to Home Screen*). Features app-shell precaching, fail-closed offline fallback (`/offline.html` — never caches `/api/*` or approvals), OS app badging (`navigator.setAppBadge`), right-click/long-press app shortcuts, slide-over drawer, Chat/Live Computer toggle, and a 5-tab thumb-friendly bottom navigation bar.

<p align="center">
  <img src="docs/images/07-mobile-pwa-chat.png" alt="Grantbound Workforce Mobile PWA Chat" width="320" />
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="docs/images/08-mobile-pwa-approvals.png" alt="Grantbound Workforce Mobile PWA Approvals" width="320" />
</p>

---

## Quick Start (60 Seconds)

### Prerequisites
- **Node.js `>= 22.5`** (uses built-in `node:sqlite` — zero native database install required)
- **npm `>= 10`**

### Install, Build, Test & Run Locally

```bash
git clone https://github.com/Grantbound/workforce.git
cd workforce
npm install
npm run build
npm test
npm start
```

Open **`http://127.0.0.1:4110`** in your browser. A seeded enterprise demo workspace loads automatically with:
- **Principals**: `Alice Chen (Admin)` and `Bob Rivera (RevOps)` (switchable in the sidebar for Multiplayer testing)
- **AI Coworkers**: `Deal Desk Bot`, `SecOps Analyst`, and `Release Manager`
- **Channels**: `Deal Desk (Direct)` (with a live Priority-50 Salesforce approval card, halted routine, and reversible checkpoint) and `#incident-402 (Multiplayer)`

Try these prompts in the chat box (works 100% offline with the built-in sovereign simulator, or configure any BYOM provider below):
- `read external vendor email ext-9914` — arms the persisted Priority-50 External-Input Guardrail
- `write note Q4 renewal summary` — creates a reversible pre-write checkpoint (escalates to HMAC approval if P50 is armed)
- `update salesforce OPP-2026-941` — prepares a guarded Salesforce CRM mutation with HMAC diff card
- `browse https://na142.salesforce.com/opportunity/941` — navigates the isolated bot computer through the egress proxy
- `run shell whoami` — requests approval to run a scrubbed-env PTY command
- `@secops verify compliance posture` — routes specifically to SecOps Analyst in `#incident-402`

---

## Deployment Topologies

![Grantbound Workforce Deployment Topologies](docs/images/deployment-topologies.svg)

### CLI & Daemon Commands

```bash
# Start Control Plane + Web UI (default: 127.0.0.1:4110, SQLite in ~/.grantbound-workforce)
node packages/control-plane/dist/src/cli.js serve --port 4110

# AES-256-GCM encrypted backup & restore
GRANTBOUND_BACKUP_KEY="strong-passphrase" node packages/control-plane/dist/src/cli.js backup workforce.enc.json
GRANTBOUND_BACKUP_KEY="strong-passphrase" node packages/control-plane/dist/src/cli.js restore workforce.enc.json

# Export / import portable declarative .gb-bot.yaml templates
node packages/control-plane/dist/src/cli.js bot export bot_deal_desk > deal-desk.gb-bot.yaml
node packages/control-plane/dist/src/cli.js bot import deal-desk.gb-bot.yaml usr_alice

# Generate native macOS launchd or Linux systemd daemon configs
node packages/control-plane/dist/src/cli.js daemon print-plist
node packages/control-plane/dist/src/cli.js daemon print-systemd

# Build offline air-gapped deployment bundle with SHA-256 manifest
./deploy/airgap/build-bundle.sh ./dist-airgap
```

### Environment Variables (BYOM & Operations)

| Variable | Description | Default |
|---|---|---|
| `HOST` / `PORT` | Control Plane bind address and port | `127.0.0.1` / `4110` |
| `GRANTBOUND_DATA_DIR` | SQLite databases & isolated sandboxes directory | `~/.grantbound-workforce` |
| `GRANTBOUND_BACKUP_KEY` | Passphrase/key for AES-256-GCM encrypted backups | `local-dev-backup-key` |
| `GRANTBOUND_SCIM_TOKEN` | Bearer token for `/scim/v2/Users` provisioning/offboarding | `gb-scim-dev-token` |
| `GRANTBOUND_PUBLIC_URL` | Public URL checked by fail-closed `assertSafeAuthBoot()` | *(unset — loopback allowed)* |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | Local Ollama endpoint (sovereign) | `qwen2.5:14b` |
| `MLX_BASE_URL` / `MLX_MODEL` | Apple Silicon MLX server (16GB Mac mini M4) | `mlx-community/Qwen2.5-14B-Instruct-4bit` |
| `VLLM_BASE_URL` / `VLLM_MODEL` | Self-hosted VPC vLLM / SGLang endpoint | `meta-llama/Llama-3.3-70B-Instruct` |
| `BEDROCK_MODEL` / `BEDROCK_BASE_URL` | AWS Bedrock Runtime Converse (PrivateLink) | `https://bedrock-runtime.us-east-1.amazonaws.com` |
| `VERTEX_MODEL` / `VERTEX_BASE_URL` | Google Vertex AI GenerateContent (PSC) | `https://us-central1-aiplatform.googleapis.com/v1` |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | Optional frontier ZDR fallback endpoints | *(unset)* |

---

## Implementation Status (`0.1.0-alpha.0`)

| Area | Status | Notes |
|---|---|---|
| `@grantbound/core` Kernel, Priority-50 Guardrails, HMAC Approvals & Hash-Chained Audit | **Implemented & Tested** | Persisted in SQLite across restarts; 28 passing unit, adversarial & HTTP E2E tests |
| Multiplayer Rooms, `@mention` Routing, Memory Hygiene Queue & Typed Handoffs | **Implemented & Tested** | Real `@grantbound/core` delegation grants, loop breaker, TTL expiration |
| Control Plane UI, Policy Matrix, Dry-Run Simulator, Checkpoint Revert & Mobile PWA | **Implemented & Live** | Full 5-tab React + Vite UI with live SSE streaming & CSV/OCSF/CEF exports |
| BYOM Model Router, Spend Circuit Breakers & Inline DLP | **Implemented & Tested** | Ollama, MLX, vLLM, Bedrock, Vertex, OpenAI, Anthropic + regex/secret DLP |
| Computer Supervisor, Egress/IMDS Proxy, KMS Secret Broker & SCIM 2.0 | **Wired (Alpha Runtime)** | Enforced in Control Plane; native Firecracker/gVisor VM & cloud KMS SDK drivers next |
| Enterprise Connectors & Omnichannel Bridges | **Catalog & Governance Wired** | Registry, OBO/AccessRequest, MCP SSRF guard & `searchTools` ready; live SaaS API & Slack/Teams bridges next |
| Docker, Helm, Terraform & Air-Gap Packaging | **Reference Blueprints Ready** | Production `Dockerfile`, Helm chart + NetworkPolicy, AWS/GCP/Azure TF starters |

---

## Monorepo Layout

```text
workforce/
├── Dockerfile                          # Non-root multi-stage Control Plane + Web UI image
├── SECURITY.md                         # Core security invariants & vulnerability reporting
├── CONTRIBUTING.md                     # Developer setup & PR security checklist
├── apps/
│   └── web/                            # React + Vite workspace, Control Plane & Mobile PWA
├── packages/
│   ├── control-plane/                  # HTTP/SSE server, GrantboundKernel, SQLite store, PG adapter, routines, handoffs, SIEM, CLI & 28 tests
│   ├── computer-supervisor/            # Per-bot computer lifecycle, derived HMAC tokens, Take Control lock & idle auto-suspend
│   ├── computer-agent/                 # Egress filter proxy, IMDS/SSRF blocker, scrubbed-env PTY & browser state
│   ├── model-router/                   # Sovereign BYOM router (Ollama/MLX/vLLM/Bedrock/Vertex/OpenAI/Anthropic), DLP & circuit breakers
│   ├── connectors/                     # Enterprise connector catalog, AccessRequest, MCP gateway, searchTools & KMS/Vault secret broker
│   └── identity/                       # OIDC/SAML domain routing, encrypted IdP secrets, SCIM 2.0 & fail-closed boot guard
├── deploy/
│   ├── docker/                         # Segmented multi-network Docker Compose (data / control / sandbox)
│   ├── helm/grantbound-workforce/      # Kubernetes Deployment, Service, ServiceAccount, PDB, HPA & NetworkPolicy
│   ├── terraform/{aws,gcp,azure}/      # Zero-public-internet Private VPC, KMS CMEK, WORM & PrivateLink blueprints
│   └── airgap/                         # Offline bundle & SHA-256 manifest builder
├── vendor/                             # Vendored @grantbound/core tarball for offline builds
└── docs/                               # Research, roadmap, technical specs, guides, compliance pack & screenshots
```

---

## Documentation, Guides & Specifications

| Document | Description |
|---|---|
| [Single-Node Mac mini M4 Guide](docs/guides/mac-mini-m4-setup.md) | 16GB Mac mini M4 + Ollama/MLX + `launchd`/`systemd` + Tailscale + encrypted backup guide |
| [Bot Template Schema (`.gb-bot.yaml`)](docs/guides/bot-template-schema.md) | Declarative GitOps bot manifest format, CLI & REST export/import reference |
| [Compliance Evidence Pack](docs/compliance/evidence-pack.md) | Control mapping for SOC 2 Type II, ISO 27001, HIPAA (self-hosted), and FedRAMP / GovCloud |
| [Implementation Roadmap](docs/plans/roadmap.md) | Phased delivery status across Phases 0–5 |
| [System Architecture Spec](docs/specs/architecture.md) | Control plane, computer plane, data plane, durable queue, realtime streaming & topology |
| [Security & Grantbound Kernel Spec](docs/specs/security-and-grantbound.md) | Formal capability model, Priority-50 guardrails, HMAC confirmations, microVM isolation & audit |
| [Enterprise Connectors & BYOM Spec](docs/specs/enterprise-connectors.md) | SSO/SAML/OIDC, SCIM 2.0, connectors, KMS/Vault & BYOM router |
| [Firewall & Multi-Cloud Deployment Spec](docs/specs/deployment.md) | Reference architectures for AWS VPC, GCP VPC, Azure VNet & Air-Gapped On-Premises |
| [Competitive Landscape Research](docs/research/competitive-landscape.md) | Deep analysis of Grok Bot, OpenAI Dots, Claude Cowork & CopilotKit OpenBot |
| [Interactive Visual Explainer](docs/explainers/grantbound-workforce-explainer.html) | Self-contained local HTML architecture explorer & guardrail simulator |
| [Security Policy](SECURITY.md) & [Contributing](CONTRIBUTING.md) | Core security invariants, disclosure process & engineering guidelines |

---

## License

MIT — see [LICENSE](LICENSE). Built on `@grantbound/core` and `@grantbound/agent-harness` ([grantbound.com](https://grantbound.com)).
