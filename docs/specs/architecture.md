# Technical Specification: System Architecture

**Status**: Draft v1.0  
**Scope**: Control Plane, Bot Runtime, Computer Plane, Model Plane, Data Plane, and Realtime Architecture

---

## 1. Architectural Goals

1. **Zero Proprietary Dependencies**: Every component (durable threads, memory, realtime streaming, scheduling, policy engine, audit store, sandboxing) runs strictly on open-source software inside the enterprise's own network.
2. **Single Unified Security Boundary**: `@grantbound/core` is the sole policy evaluation, confirmation, delegation, and receipt layer across the API, bot runtime, browser/terminal proxy, MCP connectors, and Generative UI.
3. **Strict Four-Plane Isolation**: Separate the Control Plane, Computer Sandbox Plane, Data Plane, and Model Plane across distinct network segments so a compromised bot sandbox cannot reach databases, secrets, or other bots' computers.
4. **Horizontally Scalable & Stateless Replicas**: Multiple Control Plane replicas share PostgreSQL (`LISTEN/NOTIFY` + `SELECT ... FOR UPDATE SKIP LOCKED` leases) and S3-compatible object storage.
5. **Single-Machine Friendly (16GB Mac mini M4 Server Mode)**: Every persistence, queue, pub/sub, and sandbox interface ships with an embedded single-node adapter (`node:sqlite` via `@grantbound/core`'s `SqliteGrantboundPersistence`, local filesystem store, in-process event bus, macOS `launchd` / Linux `systemd` daemon, and auto-suspending arm64 microVMs/sandboxes) so the full platform runs comfortably on a single 16GB Mac mini M4 alongside local MLX/Ollama models.

---

## 2. High-Level System Topology

```mermaid
flowchart TB
    subgraph Perimeter["Enterprise Perimeter (Private ALB / Internal Ingress / Tailscale / VPN)"]
        UI["Web App & Admin Control Plane<br/>(React + Vite + AuthorizedView)"]
        IdP["Enterprise IdP<br/>(Okta / Entra ID / Ping)<br/>OIDC / SAML 2.0 / SCIM 2.0"]
    end

    subgraph ControlPlane["Control Plane Subnet (Private VPC)"]
        API["Control Plane API & Realtime Hub<br/>(Hono + SSE / WebSocket)"]
        GB["Grantbound Security Kernel<br/>(@grantbound/core + Policy + Guardrail P50 + Receipts)"]
        Runtime["Bot Runtime<br/>(@grantbound/harness-engine)<br/>Turns · Routines · Handoffs"]
        Conn["Connector & MCP Broker<br/>(OAuth/OBO + KMS Secret Vault)"]
        Router["BYOM Model Router<br/>(DLP / PII Filter + Routing)"]
    end

    subgraph ComputerPlane["Isolated Sandbox Subnet (Default-Deny Egress)"]
        Sup["Computer Supervisor<br/>(Firecracker / gVisor Orchestrator)"]
        VM1["Bot A microVM<br/>Chromium · PTY · /workspace<br/>Egress Filter Proxy"]
        VM2["Bot B microVM<br/>Chromium · PTY · /workspace<br/>Egress Filter Proxy"]
    end

    subgraph DataPlane["Data Subnet (No Sandbox Route)"]
        PG[("PostgreSQL 16+<br/>pgvector · LISTEN/NOTIFY · Work Queue<br/>Policies · Grants · Receipts · Audit")]
        S3[("S3-Compatible Object Store<br/>Versioned Artifacts · Checkpoints · WORM Audit")]
        KMS["Enterprise KMS / Vault<br/>(AWS KMS / GCP KMS / HashiCorp Vault)"]
    end

    subgraph ModelPlane["Sovereign Model Plane (VPC Endpoints / On-Prem)"]
        Bedrock["AWS Bedrock / GCP Vertex / Azure Foundry"]
        vLLM["Self-Hosted vLLM / SGLang / Ollama"]
    end

    UI <-->|"HTTPS / WSS (SSO Session)"| API
    IdP -->|"OIDC/SAML + SCIM 2.0"| API
    API <--> GB
    GB <--> Runtime
    Runtime <--> Conn
    Runtime <--> Router
    GB -->|"mTLS + Derived HMAC Token"| Sup
    Sup --> VM1
    Sup --> VM2
    API <--> PG
    GB <--> PG
    API <--> S3
    Conn <--> KMS
    Router -->|"PrivateLink / PSC"| Bedrock
    Router -->|"Internal VPC"| vLLM
```

---

## 3. Core Services & Responsibilities

| Service | Package | Network Zone | Responsibility |
|---|---|---|---|
| **Web & Control Plane UI** | `apps/web` | Perimeter / CDN | Chat workspace, live computer screen/terminal viewer, "Take Control" handover, Grantbound `AuthorizedView` approval cards, Policy Matrix, Audit/Receipts explorer. |
| **Control Plane API** | `packages/control-plane` | Control Subnet | REST API (`/api/v1/orgs/:orgId/...`, OpenAPI 3.1), WebSocket/SSE hub, Grantbound policy & receipt engine, PostgreSQL work-queue leader/worker, SCIM endpoint, SIEM exporter. |
| **Bot Runtime** | `packages/bot-runtime` | Control Subnet | Built on `@grantbound/harness-engine`. Executes agent turns, maintains external-input guardrail state, manages context compaction, dynamic tool narrowing, routines, and `bot.handoff` / `human.ask`. |
| **Computer Supervisor** | `packages/computer-supervisor` | Control ↔ Sandbox | Provisions, suspends, resets, and terminates per-bot Firecracker microVMs or gVisor containers. Exposed **only** on the internal control network. |
| **Computer Agent** | `packages/computer-agent` | Sandbox Subnet | Runs inside each bot's isolated microVM/container: Chromium (CDP + accessibility snapshots), persistent PTY bash shell, workspace filesystem, and local HTTP/SOCKS egress filter proxy. |
| **Connector & MCP Broker** | `packages/connectors` | Control Subnet | Manages OAuth2/OBO tokens, IT-provisioned service accounts, external MCP servers, and capability-scoped secret injection via KMS/Vault. |
| **BYOM Model Router** | `packages/model-router` | Control Subnet | Unified OpenAI/Anthropic/Bedrock/Vertex/vLLM adapter with per-org/per-bot model policies, token/cost budgets, fallback routing, and optional inline DLP/PII redaction. |

---

## 4. Turn Execution & Realtime Streaming (No External Gateway)

Unlike CopilotKit OpenBot (which requires CopilotKit Intelligence for durable threads and realtime streaming), Grantbound Workforce achieves multi-replica durable streaming using **PostgreSQL alone**:

```mermaid
sequenceDiagram
    actor User
    participant Web as Web UI
    participant API as Control Plane (Replica A)
    participant PG as PostgreSQL
    participant GB as Grantbound Kernel
    participant Bot as Bot Runtime
    participant VM as Bot microVM

    User->>Web: Send message to Deal Desk Bot
    Web->>API: POST /api/v1/orgs/:org/channels/:ch/messages (Idempotency-Key)
    API->>PG: INSERT message + INSERT work_items (kind='turn') + NOTIFY work_offered
    API-->>Web: 202 Accepted (runId, lastEventSeq)

    Note over API,PG: Any replica claims work_item via SELECT ... FOR UPDATE SKIP LOCKED
    Bot->>PG: Claim run + sign run assertion (actor, bot, initiator_kind='person', depth=0)
    Bot->>GB: discover() & read() authorized context + skills
    Bot->>Bot: Stream LLM tokens -> INSERT run_events + NOTIFY run_events:<runId>
    API-->>Web: SSE / WS push (replayable from lastEventSeq)

    Bot->>GB: prepare(capability='salesforce.opportunity.update', input)
    GB->>GB: Evaluate deny-by-default + Priority-50 Guardrail
    GB-->>Bot: Requires explicit confirmation (inputHash = HMAC-SHA256)
    GB->>PG: Persist pending_approval + emit AuthorizedView (actionToken)
    API-->>Web: Push Approval Card with diff & HMAC hash

    User->>Web: Click "Approve Action"
    Web->>API: POST /api/v1/orgs/:org/approvals/:reqId (actionToken, inputHash)
    API->>GB: execute(request, confirmation={inputHash, confirmedBy: user.id})
    GB->>VM: Execute guarded action (if computer tool) or call Connector Broker
    GB->>PG: Write immutable receipt + pre-write checkpoint
    API-->>Web: Push receipt + resume turn
```

### Multi-Replica Consistency via PostgreSQL `LISTEN / NOTIFY`
Replicas subscribe to lightweight invalidation channels:
- `work_offered` — Wakes idle workers immediately to claim queued turns, routines, handoffs, or idle-VM culls.
- `run_events:<runId>` — Fans out streaming deltas, tool events, and approval cards to connected WebSocket/SSE clients.
- `policy_changed:<orgId>` — Forces immediate reload of Grantbound policy sets and enterprise egress/model controls.
- `identity_revoked:<orgId>` — Immediately terminates active WebSocket sessions, revokes delegation grants, and stops bot microVMs for a deprovisioned user.

> **Invariant**: Notifications are *hints*, never the source of truth. Reconnecting clients replay missed events using `lastEventSeq` directly from `run_events`.

---

## 5. Data Model Overview (PostgreSQL 16+ with `pgvector`)

| Table Group | Key Tables | Purpose |
|---|---|---|
| **Tenancy & Identity** | `organizations`, `users`, `groups`, `group_memberships`, `idp_providers`, `scim_tokens`, `api_keys` | Multi-org isolation, SSO domain routing, SCIM 2.0 sync, encrypted IdP secrets. |
| **Bots & Rosters** | `bots`, `bot_identities`, `bot_shares`, `bot_skills`, `bot_computers`, `channels`, `channel_memberships`, `channel_bots`, `messages`, `run_events` | Personal & Specialist Bot definitions, `share` grants, multiplayer channels & rosters, per-(bot, scope) microVM metadata, durable replayable transcripts. |
| **Grantbound Core** | `gb_resources`, `gb_capabilities`, `gb_policies`, `gb_grants`, `gb_pending_approvals`, `gb_receipts`, `gb_checkpoints` | Persistent backing store for `@grantbound/core` (`PostgresPersistence` / `SqliteGrantboundPersistence`), HMAC confirmations, delegations, and undo checkpoints. |
| **Scheduler & Queue** | `routines`, `work_items` | Cron/webhook routines + single transactional lease queue (`FOR UPDATE SKIP LOCKED` / SQLite lease, DB-clock leases, attempt caps). |
| **Connectors & Secrets** | `connectors`, `connector_connections`, `secret_metadata`, `secret_envelopes`, `access_requests` | Per-user OAuth/OBO tokens, KMS-wrapped secret envelopes, self-service access requests. |
| **Memory & Knowledge** | `memories`, `memory_embeddings` (`pgvector` / SQLite vec) | Strictly partitioned `personal` vs. `channel` vs. `org` reviewed memory with provenance (`formed_by_bot`, `confirmed_by_user`). Personal memories never bleed into multiplayer group channels. |
| **Audit & SIEM** | `audit_events` (append-only, hash-chained) | Immutable ledger carrying `actor_id`, `bot_id`, `channel_id`, `initiator_kind`, `credential_kind`, `guardrail_triggered`, `decision`, `receipt_id`, `prev_hash`. |
| **Workspace Lifecycle** | `ws_workspace_archives`, `ws_kv_state` (`workspace_retention`) | Configurable retention policy (default 30 days / 24-hour sweep), compressed `.gb-workspace.json.gz` archive metadata, full-text/filename search index, and restore history. |

---

## 6. Multiplayer Mode: Shared Bots & Group Channels

Grantbound Workforce supports three first-class multiplayer patterns — on both single-node servers (Mac mini M4 over Tailscale/LAN) and enterprise VPC clusters — without ever breaking least-privilege isolation:

```mermaid
flowchart LR
    subgraph ModeA["Mode A: Private Chat w/ Shared Bot"]
        U1["Bob"] -->|"Private Channel<br/>(Uses Bob's OBO Creds)"| SB1["Alice's Shared Bot<br/>(Isolated Bob Profile)"]
    end
    subgraph ModeB["Mode B: Shared Bot Channel"]
        U2["Alice"] --> CH1["#q4-launch<br/>Shared Transcript + Channel Memory"]
        U3["Bob"] --> CH1
        CH1 <--> SB2["Release Manager Bot"]
    end
    subgraph ModeC["Mode C: Multi-Bot Group Room"]
        U4["Alice + Bob"] --> CH2["#incident-402<br/>@mention Routing + Typed Handoffs"]
        CH2 <--> B1["@SecOps Analyst"]
        CH2 <--> B2["@Jira Bot"]
        B1 -.->|"bot.handoff (attenuated)"| B2
    end
```

### 6.1 Three Multiplayer Patterns
1. **Private 1:1 Chat with Someone Else's Shared Bot**:
   - A bot owner (or IT admin) grants `@grantbound/core` `share` permission on a bot to specific users, groups, or the entire org.
   - When Bob starts a chat with Alice's shared bot, he gets a **private channel**, his own **isolated memory scope**, his own **per-user OAuth/OBO connector credentials**, and an **isolated browser/sandbox profile** — he never sees Alice's chats, personal memories, or logged-in browser sessions.
2. **Multiplayer Shared Channel with a Bot**:
   - Multiple humans join a shared channel (`channel_memberships`) with one bot (e.g., `#deal-desk` or `#q4-launch`).
   - All messages stream in real time to every member via the channel's SSE/WebSocket stream (`channel_events:<channelId>`).
   - Live computer viewing and **"Take Control"** use a single-holder lease lock (e.g., *"Bob is currently in control"*) visible to all participants and recorded in the audit log.
3. **Multi-Human + Multi-Bot Group Channels**:
   - Multiple humans and multiple bots (`channel_bots`) collaborate in one room (e.g., `#incident-402` with `@SecOps Analyst`, `@Jira Bot`, and `@Release Manager`).
   - Humans address specific bots via `@mention` (or unambiguous intent routing). Each bot reads the speaker-attributed shared transcript (`messages`) into its own isolated context window and replies under its own identity.
   - Bots can invoke `bot.handoff` directly inside the room so `@SecOps Analyst` hands a structured ticket-creation task to `@Jira Bot`, which posts its result straight into the shared thread.

### 6.2 Multi-Bot Handoffs & Safe Escalation

To enable multi-agent teams without runaway loops or privilege escalation:

1. **Typed `bot.handoff` Capability**:
   - Registered as a Grantbound capability requiring an explicit `delegate` grant from the calling bot to the target bot.
   - Takes a structured payload (`targetBotId`, `objective`, `constraints`, `expectedOutput`) — never freeform prompt relay.
   - Control Plane enforces four invariants (never trusted to the LLM):
     - **Visibility check**: Target bot must be visible to the initiating human principal (and admitted to the group channel when triggered in a group).
     - **Signed run assertion**: Carries `actorId`, `initiatorKind='handoff'`, `originBotId`, `depth + 1`, and `externalInputGuardrail` boolean.
     - **Ceiling enforcement**: `HANDOFF_MAX_DEPTH` (default `3`) and `HANDOFF_MAX_PER_RUN` (default `5`) refuse cleanly rather than truncating.
     - **Attenuated delegation**: `@grantbound/core` issues a time-boxed, `maxDepth: 0` delegation grant revoked immediately when the handoff completes.
2. **`human.ask` Safe Exit**:
   - Always available on every run so a bot facing ambiguity stops and asks the human (or group channel) rather than guessing or fanning out to another bot.

---

## 7. API Conventions

- **REST API**: OpenAPI 3.1 under `/api/v1/orgs/{orgId}/...` (including `/workspaces/retention`, `/workspaces/cleanup`, `/workspaces/active`, `/workspaces/files`, `/workspaces/archive`, and `/workspaces/archives/*`), RFC 9457 `application/problem+json` errors, cursor-based pagination, mandatory `Idempotency-Key` on mutating requests.
- **Realtime API**: AsyncAPI 3.0 WebSocket/SSE endpoints for conversation streams, live microVM screen (MJPEG/WebRTC/VNC-over-WS), and interactive PTY terminal.
- **External Agent Interop**: Full **108-tool MCP Server** (`POST /mcp` JSON-RPC 2.0 and `npm run mcp` stdio) with 100% Web UI parity and 7-role RBAC enforcement, plus native AG-UI SSE streaming so enterprises can connect existing agents (Bedrock AgentCore, LangGraph, Google ADK, CrewAI, Claude Desktop, Cursor) while governing every tool and UI action through `@grantbound/core`.

---

## 8. Omnichannel Bridges, Memory Hygiene, Workspace Archival & Portable Backups

1. **Omnichannel Messaging & Mobile Push Approvals**:
   - Bidirectional adapters for **Slack**, **Microsoft Teams**, **Email (SMTP/IMAP/Webhook)**, and **Telegram / WhatsApp** route messages into the same Grantbound-governed channels.
   - The Web UI ships as an installable **Mobile PWA** with Web Push notifications for pending approvals, allowing 2-second **Approve / Deny / Kill Switch** actions from any phone.
2. **Memory Hygiene (Review Queue, Provenance & Auto-Expiration TTL)**:
   - Bot-formed memories enter a pending review queue and are never recalled until confirmed by the user (or channel admin for shared rooms).
   - Every memory records provenance (`runId`, `sourceUri`, `createdByBot`) and supports pause, edit, and optional auto-expiration TTL to prevent stale assumptions.
3. **Workspace Lifecycle Cleanup & Searchable Archives**:
   - Per-org retention policy (`WorkspaceRetentionPolicy`, defaulting to **30 days** of inactivity and **24-hour** scheduled cleanup sweeps) automatically compresses inactive coworker sandboxes into self-contained `.gb-workspace.json.gz` bundles under `<sandboxesDir>/.archives/` and removes them from active workspace storage while skipping any workspace with a running job.
   - Every archive is indexed in `ws_workspace_archives` (SQLite & PostgreSQL) by filename, text content, coworker name, and scope so users and admins can search archives, inspect individual files directly without extracting, or recover an archived workspace back into active storage in one click (creating reversible checkpoints and audit events).
4. **Encrypted Backups & Git-Synced `.gb-bot.yaml` Templates**:
   - `grantbound-workforce backup` writes AES-256-GCM / KMS-encrypted snapshots of SQLite/PostgreSQL state, policies, memories, and bot configs (re-wrapping vault secrets for cross-cluster portability) to S3, Backblaze B2, NAS, or external SSD.
   - Bots can be exported/imported as declarative `.gb-bot.yaml` bundles (role, skills, least-privilege policy template, routine schedule) for Git-synced team catalogs.
