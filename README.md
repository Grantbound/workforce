# Grantbound Workforce

**The open-source, firewall-ready AI coworker platform, built natively on [Grantbound](https://grantbound.com).**

## Goal

The future of software is a permissions table, because agents, not humans, will control data reads, writes, and delegations. Software has to be built from the ground up around a permission structure that assumes agents are the ones operating the system.

As your product evolves, your background data structures will grow and change on your terms, while the permissions governing that data must expand across every permutation of roles, delegations, business rules, and regulations like HIPAA. Grantbound scopes that permission structure into your software and database in one consistent, expansible way. You focus on the goal of the system, the business rules, the business logic, and the database structures. Then you hand the permission structure to Grantbound so traditional UIs, generative UIs, APIs, MCP servers, Slack/Teams bridges, and agentic surfaces can all be built off it simply, consistently, and with full control over every surface.

Grantbound Workforce applies that model to an open-source, self-hostable alternative to **Grok Bot**, **OpenAI Dots**, **Claude Cowork**, and **CopilotKit OpenBot**. It scales smoothly from a **single 16GB Mac mini M4 home/team server** (embedded `node:sqlite`, `launchd`, local MLX/Ollama, Tailscale) all the way to **multi-tenant enterprise VPCs behind your firewall** (AWS, GCP, Azure, or air-gapped on-prem) with **zero dependency on AI labs or proprietary platform backends**.

![Grantbound Workforce Architecture](docs/images/architecture-overview.svg)

---

## Why Grantbound Workforce?

AI labs are racing to launch always-on cloud coworkers (Grok Bot, OpenAI Dots, Claude Cowork), and open-core templates (CopilotKit OpenBot) still couple enterprise governance, memory, and realtime threads to proprietary SaaS services. When agents become the primary operators reading, writing, and delegating across growing company data structures, organizations hit four blockers:

1. **Cloud & Model Lock-In**: Sensitive documents, browser sessions, regulated records (like HIPAA data), and tool credentials cannot live in an AI lab's multi-tenant cloud.
2. **Broken Isolation Boundaries**: Shared per-user computers (where every bot shares the same browser logins and filesystem) collapse least privilege.
3. **The "Lethal Trifecta" (Prompt Injection)**: Always-on agents that read internal systems, browse external content, and hold outbound channels cannot rely on probabilistic prompt-level guardrails.
4. **Bolted-On Governance**: Policy gateways bolted around an agent loop leave gaps between UIs, generative UIs, APIs, MCP tools, messaging bridges, subagent handoffs, and audit logs.

**Grantbound Workforce solves all four by building every human and agent surface off `@grantbound/core` as its sole permission structure:**

- **100% Open Source (MIT), Scales from 16GB Mac mini M4 to Enterprise VPC**: Runs single-node on embedded `node:sqlite` + local filesystem (~350 MB RAM + auto-suspending sandboxes) or multi-replica on PostgreSQL + S3. No paid "Intelligence" cloud required.
- **Clean First-Run Setup Wizard + Setup Architect**: Fresh installs start clean (no pre-seeded fake data unless you pass `--demo`). Set up your admin profile, connect any AI model provider (with automatic local Ollama/MLX detection), and either chat with the **Setup Architect** coworker to build your team via approval cards or configure everything manually.
- **Expansible Permissions Across Every Surface**: Teams own their data structures, connectors, and business rules while Grantbound scopes permissions consistently across the Web UI, AG-UI streams, REST API, CLI, MCP Server, Slack & Microsoft Teams bridges, and multi-bot delegations.
- **Per-Bot Hardware Isolation & Collapsible Coworker Computer**: Every coworker runs in its own isolated scope with strict egress allowlisting, IMDS blocking, zero ambient credentials, collapsible **Screen / Terminal / Network Activity** inspection, and single-holder **Take Over Screen** handover.
- **Deterministic Priority-50 External-Input Guardrails (`@grantbound/core` v0.5.0)**: Built natively on `policy.guardrail()` (`effect: 'escalate'`) and `authorizeSync()`. Once untrusted external content (web page, external email, third-party MCP response, or external Slack/Teams sender) enters a run, Grantbound deterministically escalates high-risk capabilities (shell, browser submit, outbound email, CRM writes, subagent handoffs) to mandatory human approval — persisted across restarts and propagated transitively across handoffs.
- **Cryptographic Approval Binding & Reversible Receipts**: Every sensitive action passes `grantbound.prepare()` → persistent HMAC-SHA256 `inputHash` → subject-bound `AuthorizedView` `actionToken` (valid across server restarts) → `grantbound.execute()`, emitting tamper-evident, reversible audit receipts (`grantbound.reverse()` / `.grantbound-trash` Undo).
- **7-Role RBAC, Teams & Fail-Closed Session Auth**: Fine-grained workspace roles (**Owner**, **Admin**, **Security Admin**, **Auditor**, **Team Admin**, **Member**, **Viewer**), **Teams & Groups**, an interactive **Effective Permissions Inspector**, a **Coworker Permissions & Sharing** matrix, and scrypt password authentication with rate limiting and `HttpOnly; SameSite=Strict` session cookies across Web UI, SSE, and MCP.
- **Multiplayer Team Channels & Enforced Channel Permissions**: Pick exactly which **team members** and **AI coworkers** belong in any channel, edit or rename channels inline from the sidebar, and enforce channel-level permissions: approval policy (`Any channel member`, `Workspace admins only`, `Team / group approvers only`, or `Only the person who asked`), optional capability ceilings, bot-to-bot handoff toggle, channel-only vs ephemeral memory, and require-approval-for-all-writes.
- **Coworker Settings & Per-User Shared Isolation**: Edit any coworker's instructions, Personal vs Shared Specialist type, AI model override, daily budget, web access allowlist, and allowed actions (live `@grantbound/core` policy refresh), and share coworkers with teammates, teams, or the whole workspace (each person gets their own isolated 1:1 chat and credentials).
- **Native Slack & Microsoft Teams Coworker Bridges**: Add any coworker directly to Slack (firewall-friendly **Socket Mode** over Node 22 native `WebSocket`, or **Events API** with fail-closed HMAC-SHA256 verification and interactive Block Kit Approve/Deny buttons) or **Microsoft Teams** (Bot Framework + **Adaptive Card v1.4** Approve/Deny actions with SSRF-checked `serviceUrl`).
- **Native AG-UI Streaming, Full CLI & 108-Tool MCP Server Parity**: Every workspace action is available across the Web UI, **AG-UI SSE streaming** (`POST /api/v1/orgs/default/channels/:id/agui`), **CLI**, and **MCP Server** (`npm run mcp` over stdio + `POST /mcp` JSON-RPC 2.0 with **108 RBAC-enforced tools** achieving 100% Web UI parity).
- **Coding-Agent Toolset & Automatic Workspace Archival (30-Day Default)**: Coworkers ship with read-only `workspace_list` and ReDoS-safe `workspace_grep`, targeted reversible `workspace_edit` (escalated by Priority-50 guardrails), and governed human file upload (`workforce_upload_workspace_file`). Inactive workspaces are automatically compressed into searchable, recoverable `.gb-workspace.json.gz` archives after **30 days** (configurable retention days & cleanup sweep interval in Settings, REST, and MCP) and removed from active storage without losing history.
- **BYOM (Bring Your Own Model)**: Route inference to local **Apple Silicon MLX / Ollama**, **AWS Bedrock**, **Google Vertex AI**, **Azure AI Foundry**, **OpenAI**, **Anthropic**, **Google Gemini**, or self-hosted **vLLM / SGLang / sovereign `openai-compat` loopback**, with inline DLP redaction and spend circuit breakers.

| Capability | Cloud Lab Coworkers | Open-Core Templates | **Grantbound Workforce (MIT)** |
|---|---|---|---|
| **100% Self-Hosted / Zero Telemetry** | No (SaaS only) | Partial (SaaS gateway) | **Yes** (`node:sqlite` or PostgreSQL 16 + S3/MinIO) |
| **Authorization Kernel & RBAC** | Proprietary / prompt-based | Ad-hoc middleware | **`@grantbound/core` v0.5.0 `denyByDefault()` + 7-role RBAC & Teams** |
| **Per-Bot Isolated Computers** | Shared per-user VM | Container per user | **Dedicated per-(org, bot, scope)** + IMDS/SSRF blocker + **30-day auto-archival** |
| **Priority-50 External-Input Guardrail** | Probabilistic review | None | **Deterministic `policy.guardrail()`, persisted & transitive across handoffs** |
| **Cryptographic Approvals & Undo** | UI click only | UI click only | **Persistent HMAC-SHA256 `inputHash` + `actionToken` + Undo Revert** |
| **Multiplayer Channels & Permissions** | Basic rooms | Basic rooms | **Member/bot pickers, role/group-bound approvals, capability ceilings, zero memory bleed** |
| **Slack & Microsoft Teams Bridges** | Proprietary SaaS | Custom glue | **Built-in Socket Mode / Events API (Block Kit) & Teams (Adaptive Cards)** |
| **BYOM + Inline DLP** | Lab models only | Bring your own key | **MLX · Ollama · Bedrock · Vertex · OpenAI · Anthropic · Gemini · vLLM + DLP** |
| **CLI, MCP Server & AG-UI Parity** | Partial | Partial | **Full CLI, 108 MCP tools (100% UI parity, stdio + HTTP) & native AG-UI streaming** |

---

## Quick Start (60 Seconds)

### Prerequisites
- **Node.js `>= 22.5`** (uses built-in `node:sqlite` and native `WebSocket` — zero external DB required)
- **npm `>= 10`**

### Install, Build, Test & Run Locally

```bash
git clone https://github.com/Grantbound/workforce.git
cd workforce
npm install
npm run build
npm test          # Full multi-package unit, adversarial & HTTP integration suite across all 7 packages
npm run test:e2e  # Real-browser Playwright E2E suite
npm start
# Later, pull latest code and rebuild in one step:
npm run update
```

Open **`http://127.0.0.1:4110`** in your browser:
1. **Create your Admin account** (password hashed with scrypt, stored locally in `~/.grantbound-workforce`).
2. **Choose your AI Model** (auto-detects running local Ollama / Apple Silicon MLX, or connect OpenAI, Anthropic, Google Gemini, AWS Bedrock, Google Vertex AI, or skip to test offline).
3. **Launch Setup Architect** (chat to create coworkers, channels, and automations through Grantbound approval cards) or click **Set Up Manually**.

> **Want pre-populated demo data instead of starting from scratch?**
> Pass `--demo` (or `--seed-demo` / `GRANTBOUND_DEMO=1`):
> ```bash
> npm start -- --demo
> ```
> Demo sign-in: `alice@acme.local` / `demo-admin-pass-2026` (Admin) or `bob@acme.local` / `demo-member-pass-2026` (Member).

---

## Workspace UI & Capabilities

The web app (`apps/web`) ships as an **installable Desktop & Mobile Home-Screen PWA** with 6 plain-English workspaces:

1. **Workspace Chat**:
   - Clear separation between **Coworkers (Direct Chat)** and **Team Channels** (with inline **Edit** button on sidebar channels), colored coworker icons, rich Markdown rendering, live AG-UI streaming indicators, and strict per-channel message isolation.
   - **Channel Settings** (team channels): Rename, edit topic, add/remove team members and coworkers, set approval rules (including `Team / group approvers only`), restrict channel capabilities, toggle bot handoffs & channel memory, or delete the channel.
   - **Coworker Settings** (1-on-1 chats): Edit instructions, type, AI model override, daily budget, web access/allowlist, allowed actions, **Share With Team** (org / teammate / group), **Export `.gb-bot.yaml`**, or delete.
   - **Collapsible Coworker Computer**: Hidden by default; click **Show Computer** to watch **Screen**, **Terminal**, and **Network Activity**, or click **Take Over Screen** to pause the coworker and take live control.
2. **Approvals**: Centralized inbox for pending Grantbound HMAC-SHA256 approval cards (also usable one-handed on mobile PWA) with one-click Approve / Deny and browser alert opt-in.
3. **Apps & AI Models**:
   - **Messaging Channels (Slack & Microsoft Teams)**: Connect any coworker to Slack (Socket Mode or Events API Webhook) or Microsoft Teams (Bot Framework) with encrypted Vault token storage and interactive approval buttons.
   - **Connected Apps & MCP Servers**: Connect built-in apps or add custom MCP servers (`+ Connect MCP Server`) and toggle per-coworker access badges.
   - **AI Models**: Manage active and fallback BYOM endpoints with encrypted API key storage.
4. **Automations**: Create, run now, or pause scheduled coworker tasks with daily spend caps, and review/approve **Saved Knowledge** entries with provenance and expiration TTLs.
5. **Activity & Safety**: Dry-run **Test a Safety Rule** simulator (`@grantbound/core authorize()`), searchable **Coworker Permissions** matrix, **Recent Activity & Undo** timeline with automatic-run filter, CSV export, one-click **Undo** checkpoint revert, and the **Compliance & Spend Explorer**.
6. **Settings**:
   - **My Preferences**: Update profile name/email, password/session controls, and default Coworker Computer visibility.
   - **Team & Access**: Manage **7-role RBAC** (Owner, Admin, Security Admin, Auditor, Team Admin, Member, Viewer), **Coworker Permissions & Sharing** table, **Teams & Groups**, role matrix, **Effective Permissions Inspector**, active sessions, and instant offboarding.
   - **Workspace & Security**: Activity log hash-chain verification, CSV/OCSF/CEF compliance exports, **Workspace Lifecycle & Archives** (configurable inactivity archival defaulting to 30 days, live archive search, 1-click restore, and permanent delete), **Download Encrypted Backup** (AES-256-GCM `.enc.json`), **Encrypted API Keys** inventory, **+ Configure SSO** (OIDC / SAML 2.0), and **Emergency Controls** (Pause All / Resume All coworkers).

---

## Feature Showcase

### 1. AI Coworker Workspace, Extra-Review Approvals & Isolated Coworker Computer
![Grantbound Workforce Coworker Workspace](docs/images/01-coworker-workspace.png)

### 2. Activity & Safety: Dry-Run Rule Simulator, Coworker Permissions & Undo Timeline
![Grantbound Workforce Activity and Safety](docs/images/03-security-control-plane.png)

### 3. Team & Access: 7-Role RBAC, Coworker Permissions & Teams/Groups
![Grantbound Workforce Teams and Access](docs/images/06-teams-and-access.png)

### 4. Multiplayer Team Channels & Isolated Network / IMDS Containment
![Grantbound Workforce Multiplayer Room and Network Activity](docs/images/02-multiplayer-room.png)

### 5. Automations & Saved Knowledge Review Queue
![Grantbound Workforce Automations and Saved Knowledge](docs/images/04-routines-and-memory.png)

### 6. Apps, MCP Servers, Slack/Teams Bridges & BYOM AI Models
![Grantbound Workforce Apps and AI Models](docs/images/05-connectors-and-byom.png)

### 7. Installable Desktop & Mobile Home-Screen PWA
<p align="center">
  <img src="docs/images/07-mobile-pwa-chat.png" alt="Grantbound Workforce Mobile PWA Chat" width="320" />
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="docs/images/08-mobile-pwa-approvals.png" alt="Grantbound Workforce Mobile PWA Approvals" width="320" />
</p>

---

## CLI, MCP Server & AG-UI Protocol

Everything in the Web UI is also scriptable via the **CLI**, **MCP Server**, and **AG-UI SSE endpoint** — all behind `@grantbound/core`:

```bash
# Start Control Plane + Web UI (default: 127.0.0.1:4110, SQLite in ~/.grantbound-workforce)
node packages/control-plane/dist/src/cli.js serve --port 4110

# Start stdio MCP Server (for Claude Desktop, Cursor, or any MCP client)
npm run mcp
# (Or connect over HTTP JSON-RPC 2.0 at POST http://127.0.0.1:4110/mcp)

# Manage users, coworkers, sharing & team channels with permissions
node packages/control-plane/dist/src/cli.js users add --name "Jordan Lee" --email "jordan@acme.com" --role member
node packages/control-plane/dist/src/cli.js bots create --name "Deal Desk Bot" --web-access allowlist_only --allowlist salesforce.com
node packages/control-plane/dist/src/cli.js bots update <botId> --budget 25 --capabilities workspace_read,workspace_write
node packages/control-plane/dist/src/cli.js bots share <botId> --target-type org --target-id default
node packages/control-plane/dist/src/cli.js channels create --name "#deal-room" --members usr_1,usr_2 --bots bot_1 --approval-policy admins_only --require-write-approval true
node packages/control-plane/dist/src/cli.js channels update <channelId> --name "#revenue-ops" --handoffs false --memory-scope none

# Connect coworkers to Slack (firewall-friendly Socket Mode) or Microsoft Teams
node packages/control-plane/dist/src/cli.js bridges add slack --bot <botId> --mode socket_mode --bot-token xoxb-... --app-token xapp-...
node packages/control-plane/dist/src/cli.js bridges add teams --bot <botId> --app-id <azureAppId> --bot-token <clientSecret>
node packages/control-plane/dist/src/cli.js bridges list

# Chat, approvals, policy simulation & audit
node packages/control-plane/dist/src/cli.js chat send <channelId> "Create coworker named SecOps Bot"
node packages/control-plane/dist/src/cli.js approvals list
node packages/control-plane/dist/src/cli.js approvals approve <requestId>
node packages/control-plane/dist/src/cli.js policies simulate --bot <botId> --capability workspace_write --initiator routine --guardrail true

# AES-256-GCM encrypted backup & restore
GRANTBOUND_BACKUP_KEY="strong-passphrase" node packages/control-plane/dist/src/cli.js backup workforce.enc.json
GRANTBOUND_BACKUP_KEY="strong-passphrase" node packages/control-plane/dist/src/cli.js restore workforce.enc.json

# Export / import portable declarative .gb-bot.yaml templates
node packages/control-plane/dist/src/cli.js bot export <botId> > deal-desk.gb-bot.yaml
node packages/control-plane/dist/src/cli.js bot import deal-desk.gb-bot.yaml <ownerUserId>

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
| `GRANTBOUND_DATA_DIR` | SQLite databases, `vault.key` & isolated sandboxes directory | `~/.grantbound-workforce` |
| `GRANTBOUND_MASTER_KEY` | Optional explicit master key for Vault encryption & persistent HMAC signing | Auto-generated in `vault.key` (`0600`) |
| `GRANTBOUND_DEMO` | Set `1` or `true` (or pass `--demo`) to seed a sample enterprise workspace | `false` (clean first-run wizard) |
| `GRANTBOUND_ALLOW_SIMULATED` | Allow simulated in-process sandbox mode (`true` for `--demo`/local dev; production fails closed) | `false` (fail-closed) |
| `GRANTBOUND_SANDBOX_DRIVER` | Sandbox isolation driver (`firecracker-kata`, `gvisor-docker`, `apple-virt-arm64`, `in-process-sim`) | Fail-closed unless configured |
| `GRANTBOUND_SETUP_TOKEN` | Optional constant-time bootstrap token required on `POST /users` when 0 users exist | *(unset)* |
| `GRANTBOUND_TRUST_PROXY` | Set `true` ONLY behind a trusted TLS-terminating reverse proxy (`X-Forwarded-Proto`/`For`) | `false` |
| `GRANTBOUND_BACKUP_KEY` | Passphrase/key for CLI AES-256-GCM portable encrypted backups (re-wraps vault secrets) | *(required for CLI backup/restore)* |
| `GRANTBOUND_SCIM_TOKEN` | Bearer token for RFC 7643/7644 `/scim/v2/{Users,Groups,Schemas,ResourceTypes,ServiceProviderConfig}` | *(unset — SCIM disabled until set)* |
| `GRANTBOUND_PUBLIC_URL` | Public URL used for CORS, OIDC `redirectUri`, and fail-closed `assertSafeAuthBoot()` | *(unset — loopback allowed)* |
| `DATABASE_URL` | PostgreSQL 16 + pgvector URI (fails closed with `POSTGRES_CONNECTION_FAILED` if unreachable) | *(embedded `node:sqlite`)* |
| `S3_ENDPOINT` / `S3_BUCKET` | S3 / MinIO WORM Object Lock audit archival endpoint & bucket (SigV4 + `Content-MD5`) | *(unset)* |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional OTLP/JSON OpenTelemetry trace collector URL (`/metrics` serves Prometheus v0.0.4) | *(unset)* |
| `GRANTBOUND_DISABLE_BRIDGE_OUTBOUND` | Set `1` in offline tests to suppress outbound Slack/Teams HTTP/WS calls | *(unset)* |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | Local Ollama endpoint (sovereign) | `qwen2.5:14b` |
| `MLX_BASE_URL` / `MLX_MODEL` | Apple Silicon MLX server (16GB Mac mini M4) | `mlx-community/Qwen2.5-14B-Instruct-4bit` |
| `VLLM_BASE_URL` / `VLLM_MODEL` | Self-hosted VPC vLLM / SGLang endpoint | `meta-llama/Llama-3.3-70B-Instruct` |
| `BEDROCK_MODEL` / `BEDROCK_BASE_URL` | AWS Bedrock Runtime Converse (PrivateLink + STS/IRSA `AWS_SESSION_TOKEN`) | `https://bedrock-runtime.us-east-1.amazonaws.com` |
| `VERTEX_MODEL` / `VERTEX_BASE_URL` | Google Vertex AI GenerateContent (PSC + ADC JWT / metadata auth) | `https://us-central1-aiplatform.googleapis.com/v1` |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` | Optional external ZDR frontier endpoints | *(unset)* |

---

## Deployment Topologies

![Grantbound Workforce Deployment Topologies](docs/images/deployment-topologies.svg)

---

## Implementation Status (`0.2.0`)

| Area | Status | Notes |
|---|---|---|
| `@grantbound/harness-engine` Coworker Runtime (`packages/bot-runtime`) | **Implemented & Tested** | Native `runAgentLoop` execution with compaction, parallel read-only tool batching, >40-tool `search_tools` deferral, Grantbound `AuthorizedView` projection, provenance propagation & checkpointed async approval pause/resume |
| `@grantbound/core` v0.5.0 Kernel, Priority-50 Guardrails, Persistent HMAC Approvals & Hash-Chained Audit | **Implemented & Tested** | `registerSystemPolicy()` + `policy.batch()` + `policy.guardrail()` + `authorizeSync()` + `gb.reverse()`, persisted in SQLite/PostgreSQL + `vault.key` across restarts |
| Opt-In Bot Self-Administration (`Manage Grantbound`) | **Implemented & Tested** | Intersects bot capability with messaging user's 7-role permissions, expands `workforce_manage` bundle on approval, and hard-denies in unattended routines/handoffs |
| 7-Role RBAC, Teams/Groups, Password Sessions & Effective Permissions Inspector | **Implemented & Tested** | Owner/Admin/Security Admin/Auditor/Team Admin/Member/Viewer, scrypt password login, `HttpOnly; SameSite=Strict` cookies, `GRANTBOUND_SETUP_TOKEN` bootstrap guard, rate limiting, instant offboarding |
| Multiplayer Channels, Channel Permissions, Coworker Settings/Sharing & Typed Handoffs | **Implemented & Tested** | Member/bot pickers, role/group-bound approvals, enforced capability ceilings, loop breaker, `@grantbound/core` delegation grants, scrollable Coworker Settings modal |
| Slack & Microsoft Teams Coworker Bridges | **Implemented & Tested** | Slack Socket Mode (native Node 22 `WebSocket`), Events API + Block Kit Approve/Deny, Teams Bot Framework + Adaptive Cards v1.4, stripped webhook `actionToken`s & connection tests |
| Workspace UI, AG-UI Streaming, Collapsible Computer, Settings, SSO, Backups & Mobile PWA | **Implemented & Live** | Modular 6-tab React + Vite PWA (`apps/web/src/components/`), persisted AG-UI replay (`GET /channels/:id/events`), portable cross-cluster encrypted backups, & **Playwright real-browser E2E suite** |
| Coding Toolset & Workspace Lifecycle Archives | **Implemented & Tested** | `workspace_list`, ReDoS-safe `workspace_grep`, targeted reversible `workspace_edit` (Priority-50 escalated), governed file upload, `.harness/` sandbox isolation & configurable 30-day compressed searchable/recoverable `.gb-workspace.json.gz` archives |
| Full CLI (`grantbound-workforce`) & MCP Server Parity | **Implemented & Tested** | 108 RBAC-enforced MCP tools (100% Web UI parity) over stdio (`npm run mcp`, fail-closed RBAC) and HTTP (`POST /mcp`) + matching CLI commands |
| BYOM Model Router, SSE Streaming Tool Calls, ZDR & Inline DLP | **Implemented & Tested** | Ollama, MLX, vLLM, Bedrock (STS/IRSA), Vertex (ADC), Azure AI Foundry, OpenAI, Anthropic, Gemini + zero-ReDoS DLP + model tiering |
| Fail-Closed Sandbox Isolation, KMS CMEK, SAML 2.0 XMLDSig, SCIM 2.0, Postgres, S3 WORM & Observability | **Implemented & Tested** | Fail-closed Firecracker/gVisor/Apple Virt/bubblewrap preflights, HashiCorp Vault/AWS/GCP/Azure KMS envelope encryption, real SAML 2.0 RSA-SHA256 XMLDSig, complete RFC 7643/7644 SCIM 2.0 Users/Groups/Discovery, `pg.Pool` PostgreSQL adapter, SigV4 S3 WORM Object Lock archiver, SIEM DLQ, Prometheus `/metrics` & OTLP tracing |
| Docker, Helm, Terraform & Air-Gap Packaging | **Production Ready** | Hardened non-root `Dockerfile`, Helm chart + NetworkPolicy + PodSecurity, full AWS/GCP/Azure Terraform blueprints, CycloneDX SBOM + SHA-256 + Cosign air-gap bundle script |

---

## Monorepo Layout

```text
workforce/
├── Dockerfile                          # Non-root multi-stage Control Plane + Web UI image
├── SECURITY.md                         # Core security invariants & vulnerability reporting
├── CONTRIBUTING.md                     # Developer setup & PR security checklist
├── playwright.config.ts                # Playwright real-browser E2E configuration
├── e2e/
│   └── workforce.spec.ts               # Full real-browser E2E test suite (onboarding, approvals, restarts, channels, bridges, settings)
├── apps/
│   └── web/                            # Modular React + Vite 6-tab Workspace, Teams & Access, Audit & Spend, AG-UI client & Desktop/Mobile PWA
├── packages/
│   ├── bot-runtime/                    # Native @grantbound/harness-engine runAgentLoop integration, ModelRouter adapter & approval checkpoint/resume
│   ├── control-plane/                  # HTTP/SSE/AG-UI/Metrics server, GrantboundKernel, 7-role RBAC, SQLite & PostgreSQL stores, S3 WORM archiver, Slack/Teams bridges, MCP server, routines, handoffs, SIEM DLQ, CLI (`grantbound-workforce`) & tests
│   ├── computer-supervisor/            # Fail-closed Firecracker/gVisor/Apple Virt lifecycle, derived HMAC tokens, Take Control lock & idle auto-suspend
│   ├── computer-agent/                 # Egress filter proxy, IMDS/SSRF blocker, bwrap/sandbox-exec/gVisor PTY confinement & live Playwright/CDP browser hook
│   ├── model-router/                   # Sovereign BYOM router (SSE streaming tool calls, Bedrock STS, Vertex ADC, ZDR/tiering), zero-ReDoS DLP & circuit breakers
│   ├── connectors/                     # Enterprise connector catalog, OAuth2/OBO refresh, DNS-pinned SSRF MCP gateway, searchTools & real Vault/AWS/GCP/Azure KMS envelope broker
│   └── identity/                       # DNS-pinned OIDC, SAML 2.0 XMLDSig verification, encrypted IdP secrets, full RFC 7643/7644 SCIM 2.0 & fail-closed boot guard
├── deploy/
│   ├── docker/                         # Segmented multi-network Docker Compose (data / control / sandbox)
│   ├── helm/grantbound-workforce/      # Kubernetes Deployment, Service, ServiceAccount, PDB, HPA & NetworkPolicy
│   ├── terraform/{aws,gcp,azure}/      # Zero-public-internet Private VPC, KMS CMEK, WORM & PrivateLink Terraform modules
│   └── airgap/                         # Offline bundle, CycloneDX SBOM, SHA-256 manifest & Cosign builder
└── docs/                               # Research, roadmap, technical specs, guides, compliance pack & screenshots
```

---

## Documentation, Guides & Specifications

| Document | Description |
|---|---|
| [Single-Node Mac mini M4 Guide](docs/guides/mac-mini-m4-setup.md) | 16GB Mac mini M4 + Ollama/MLX + `launchd`/`systemd` + Tailscale + Slack Socket Mode + encrypted backups |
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
