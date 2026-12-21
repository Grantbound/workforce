# Implementation Roadmap — Grantbound Workforce

This roadmap breaks the build of **Grantbound Workforce** into six incremental, testable phases (Phases 0–5), progressing from a single-node Docker Compose foundation to a multi-cloud, compliance-ready enterprise deployment.

---

## Guiding Principles

- **Reuse Grantbound primitives directly**: Build on `@grantbound/core` (`0.3.0+`) and `@grantbound/harness-engine` rather than re-implementing policy evaluation, external-input guardrails, secret redaction, or receipts.
- **Security before breadth**: Lock down isolation, deny-by-default policies, Priority-50 guardrails, and audit receipts in Phases 0–2 before scaling the connector catalog.
- **Zero proprietary dependencies**: Every phase must run cleanly in a disconnected VPC with PostgreSQL, S3-compatible storage, and a VPC-local LLM endpoint.

---

## Phase 0: Foundation & Sovereign Control Plane (Weeks 1–3)

**Goal**: Runnable workspace both as a **zero-ops single-node server (16GB Mac mini M4 / Linux via `node:sqlite` + `launchd`)** and via Docker Compose with PostgreSQL — with Grantbound as the sole authorization kernel and zero telemetry.

- [x] Monorepo scaffolding (`apps/web`, `packages/control-plane`, `packages/computer-agent`, `packages/computer-supervisor`, `packages/model-router`, `packages/connectors`, `packages/identity`).
- [x] Dual storage schema & SQLite/PostgreSQL implementation: **Embedded `node:sqlite`** (`WorkforceStore` + `SqliteGrantboundPersistence`, single-node Mac mini M4 mode) + **PostgreSQL 16 + pgvector schema, `PostgresWorkforceStore`, `FOR UPDATE SKIP LOCKED` routine claiming, and `PostgresNotifyRealtimeBus` `LISTEN/NOTIFY` fan-out** wired via `DATABASE_URL` in `cli.ts`, `runtime.ts`, and `routines.ts`.
- [x] Wire `@grantbound/core` (persistent `vault.key`-derived HMAC `confirmationKey` & `assertionSigningKey` + `denyByDefault()`).
- [x] Durable SSE streaming hub (`/api/v1/orgs/:orgId/events` with `Last-Event-ID` replay) + native **AG-UI SSE streaming** (`POST /api/v1/orgs/:orgId/channels/:id/agui`) backed by `InProcessRealtimeBus` (single-node) or `PostgresNotifyRealtimeBus` (multi-replica).
- [x] BYOM Model Router v1: Local Apple Silicon **Ollama / MLX** (with automatic local detection), OpenAI-compatible (`/v1/chat/completions`), Anthropic Messages API, **Google Gemini**, AWS Bedrock Runtime (including EventStream `/converse-stream` streaming & double-encoded SigV4), Google Vertex AI, and vLLM — with **live cost/token meter, ZDR enforcement (`GRANTBOUND_ZDR_REQUIRED`), recursive DLP redaction (including tool call arguments), and hard per-bot / per-routine spend circuit breakers**.
- [x] Clean First-Run Setup Wizard + Grantbound-governed **Setup Architect** onboarding coworker (opt-in `--demo` flag for sample data).
- [x] Native `launchd` (macOS: `daemon print-plist` / `daemon install`) & `systemd` (Linux: `daemon print-systemd` / `daemon install`) daemon generators + Tailscale-ready loopback binding (`127.0.0.1` / `.ts.net` fail-closed boot guard) + **zero phone-home telemetry**.
- [x] **Encrypted Backup & Portable Bot Bundles**: `grantbound-workforce backup` / `restore` + in-app **Download Encrypted Backup** (AES-256-GCM encrypted snapshots) and declarative `.gb-bot.yaml` export/import (`bot export` / `bot import` + REST endpoints + UI).
- [x] **Exit Criteria**: Boot locally, create named bots, trigger guarded capabilities requiring HMAC-bound approval, approve via subject-bound `actionToken` (persisting across restarts), inspect durable hash-chained receipts, and verify backup/restore.

---

## Phase 1: Isolated Per-Bot Computers, Kill Switch & Safe Undo (Weeks 4–6)

**Goal**: Every bot gets a hardware/kernel-isolated computer (browser + terminal + workspace FS) with live screen streaming, human takeover, out-of-band kill switch, and deletion protection.

- [x] `packages/computer-agent`: `ComputerAgentRuntime` with scrubbed-env shell execution (`scrubSandboxEnv`), persistent sandbox-clamped `cwd`, interactive browser actions (`navigateAsync`, `clickAsync`, `typeAsync`, `screenshotAsync` with Playwright `page.route` egress re-verification), and a real loopback HTTP/CONNECT **`EgressFilterProxyServer`** enforcing `evaluateEgressUrlWithDns` (unconditional cloud IMDS, expanded IPv6 IMDS, RFC1918, and multicast SSRF blocking).
- [x] `packages/computer-supervisor`: Lifecycle service (`ensure`, `stop`, `suspend`, `stopAllForBot`, `stopAllForScope`, `cullIdle`, `listSnapshots`) with per-(org, bot, scope) isolation, 10-minute idle auto-suspend, `runtime.dispose()` teardown, and fail-closed drivers for `subprocess-jail` (`bwrap`/`sandbox-exec`), `gvisor-docker`, `firecracker-kata`, and `apple-virt-arm64` (never silently downgrading hardware isolation to simulated).
- [x] **Hard Out-of-Band Kill Switch (Emergency Controls)**: Bot-level (`POST /bots/:id/kill` & `/resume`) and org-level (`POST /kill-org` & `/resume-all`) Control Plane endpoints that abort active `AbortController`s, revoke `@grantbound/core` grants, disable routines, and stop bot computers.
- [x] **Soft-Delete Trash & Pre-Destructive Snapshots**: All file mutations capture durable SQLite checkpoints (`ws_checkpoints`), and deletions route to versioned `.grantbound-trash` with one-click `POST /checkpoints/:id/revert`.
- [x] Network segmentation manifests: segmented `data` / `control` / `sandbox` Docker Compose networks and Kubernetes `NetworkPolicy` default-deny sandbox egress + dedicated Helm `grantbound-sandbox` deployment.
- [x] Per-computer derived HMAC tokens (`HMAC-SHA256(MASTER_KEY, "grantbound-computer-token:v1\n" + orgId + ":" + botId + ":" + scopeKey)`).
- [x] Collapsible **Coworker Computer** panel in `apps/web` (Screen, Terminal, Network Activity) with single-holder **"Take Over Screen"** handover lock (`computer.control_taken` / `computer.control_released`) and interactive URL navigation, screenshot capture, click/type controls, and terminal execution gated through Grantbound.

---

## Phase 2: Grantbound Governance, Multiplayer, Memory Hygiene & Multi-Bot Orchestration (Weeks 7–9)

**Goal**: Full formal enterprise governance — solving the "lethal trifecta", unattended routines, multiplayer rooms, memory hygiene, and safe bot-to-bot handoffs.

- [x] **Priority-50 External-Input Guardrails**: Persisted in `ws_channel_guardrails` across restarts; deterministically escalates `workspace_write`, `workspace_delete`, `mail_send`, `computer_shell`, and `connector_invoke` to mandatory `human_review` and halts unattended routines/webhooks outright.
- [x] **Routines & Proactive Scheduler**: `RoutineScheduler` wired into `WorkforceEngine` + REST API (`/routines`, `/run`, `/toggle`) with `initiatorKind: 'routine' | 'webhook'`, Kill Switch checks, and PG `FOR UPDATE SKIP LOCKED` work-item claimer.
- [x] **Initiator Attribution**: Cryptographically signed `SignedRunAssertion` carrying `initiatorKind`, `credentialKind`, `handoffDepth`, and `externalInputGuardrail`.
- [x] **Multiplayer Mode (Shared Bots, Team Channels & Enforced Channel Permissions)**:
  - Coworker Settings & Sharing (`updateBot`, `shareBot`, `revokeBotShare`, `deleteBot`) with per-(user, bot) sandbox isolation and live `@grantbound/core` policy refresh.
  - Full Team Channel creation & editing (choose/edit members & coworkers, rename, topic, delete) with enforced `ChannelPermissions` (`approvalPolicy: any_member | admins_only | actor_only | group_only`, optional `allowedCapabilities` ceiling, `allowBotHandoffs`, `memoryScope: channel | none`, `requireApprovalForAllWrites`), `@mention` quick chips, single-holder "Take Over Screen" lock, and **group-chat loop breaker**.
- [x] **Memory Hygiene (Review Queue, Provenance, Expiration TTL & GDPR Erasure)**:
  - Bot-formed memories enter `pending_review` with provenance URI and optional TTL, exposed in the Automations → Saved Knowledge UI for 1-click approve/pause/delete (`DELETE /memories/:id`).
- [x] **Typed Multi-Bot Handoffs (`bot.handoff`) & Safe Exit (`human.ask`)**:
  - Enforces channel handoff policy, visibility check, `HANDOFF_MAX_DEPTH = 3`, `HANDOFF_MAX_PER_RUN = 5`, real `@grantbound/core` `issueDelegationGrant()` revoked in `finally`, and transitive persisted Priority-50 guardrail propagation.
- [x] **Checkpoints & Reversible Receipts**: Durable pre-write/soft-delete checkpoints and `POST /receipts/:id/reverse` exposed as one-click **"Undo"** / **"Reverse"** directly on Activity & Safety ledger rows.
- [x] **Full Multi-Step `@grantbound/harness-engine` Agent Loop (`packages/bot-runtime`)**: Wired natively into `WorkforceEngine.executeBotTurn` with workspace harness state loading (`AGENTS.md`, `.grantbound/`, `skills/`), deferred approval checkpointing/resume, cumulative tool-call circuit breakers, and upstream `stopReason` preservation.
- [x] **155+ Node Security/Integration Tests + Playwright Real-Browser E2E Suite** covering IMDS/SSRF, sandbox path traversal, prompt injection escalation across restarts, sequential multi-approvals, approval hijacking, channel permissions, Slack/Teams/Email/Telegram/WhatsApp bridges, AG-UI, CLI/MCP parity, OIDC & SAML 2.0, SCIM offboarding, VAPID push, SMTP/IMAP, and SIEM exports.

---

## Phase 3: Enterprise Identity, Secret Vault, Omnichannel & Connector Ecosystem (Weeks 10–13)

**Goal**: Drop-in readiness for enterprise IT, IAM, messaging channels, and systems of record.

- [x] **SSO & Directory Sync (`packages/identity` + `control-plane` + `apps/web`)**:
  - Domain-based OIDC PKCE & SAML 2.0 provider registry (full CRUD in Settings → Workspace & Security) with AES-256-GCM encrypted IdP secrets, JWKS caching, live OIDC & SAML 2.0 browser login handshakes (`/auth/oidc/:id/start|callback`, `/auth/saml/:id/metadata|login|acs` with XMLDSig/C14N/XSW/cert-validity/replay protection), signed `HttpOnly; SameSite=Strict` session cookies, and live `/scim/v2/Users` & `/scim/v2/Groups` provisioning, RFC 7644 complex filter queries, `ws_groups` team sync, and instant deprovisioning.
- [x] **External KMS & Secret Broker (`packages/connectors` + `control-plane`)**:
  - `KmsSecretBroker` with capability-scoped `--allow` target gating, AAD/context MAC binding, provider-migration unwrap, and live HTTP envelope encryption for **AWS KMS**, **GCP Cloud KMS**, **Azure Key Vault**, and **HashiCorp Vault Transit** wired via `GRANTBOUND_KMS_PROVIDER` / `VAULT_*` env config.
- [x] **Omnichannel Messaging Bridges (Slack, Microsoft Teams, Email, Telegram & WhatsApp)**:
  - Native bidirectional **Slack** (Socket Mode + Events API + Block Kit Approve/Deny), **Microsoft Teams** (Bot Framework + Adaptive Cards), **Email** (signed inbound webhook + zero-dep SMTP/IMAP), **Telegram** (Bot API webhook + inline keyboard Approve/Deny), and **WhatsApp** (Meta Cloud API challenge/HMAC webhook + interactive Approve/Deny) — exposed across UI, HTTP API, CLI, and MCP.
- [x] **Full MCP Server & CLI Parity**: 109 MCP tools over stdio (`npm run mcp`) and HTTP (`POST /mcp`) plus matching CLI commands (`setup`/`init`, `models`/`model`, `daemon install`, `bridges`, etc.).
- [x] **Git-Synced Bot Template Schema**: Declarative `.gb-bot.yaml` export/import CLI + REST API + UI export & import modal + schema documentation (`docs/guides/bot-template-schema.md`).
- [x] **Connector Registry, Governed MCP Gateway & Tool Narrowing**:
  - Built-in catalog with real upstream REST API executors for all 7 SaaS connectors (**M365, Google Workspace, Slack, Salesforce, Jira, GitHub, Snowflake**), live OAuth2 Authorization Code + PKCE flow (`/connectors/:id/oauth/start`, `/connectors/oauth/callback`) with encrypted token persistence, custom MCP JSON-RPC 2.0 discovery & invocation with fail-closed SSRF validation, self-service `AccessRequest` workflow, and `searchTools` dynamic tool narrowing.

---

## Phase 4: Enterprise Admin UX, Mobile Push PWA, Generative UI & SIEM Observability (Weeks 14–16)

**Goal**: Production-grade admin console, mobile approval experience, declarative Generative UI cards, and security operations integration.

- [x] **Plain-English 6-Tab Workspace, Governance & Settings UI (`apps/web`)**:
  - Dynamic `orgId` routing, Workspace Chat (rich Markdown, colored coworker avatars, live AG-UI working indicators, strict per-channel isolation, `@coworker` chips, Channel/Coworker Settings & YAML import/export, interactive Coworker Computer).
  - Interactive Coworker Permissions Matrix, Live Safety Rule Dry-Run Simulator (all core + admin capabilities), and Recent Activity & Undo timeline with verified SHA-256 hash-chain badge, formula-safe CSV / OCSF / CEF exports, S3 WORM archive trigger, and one-click Undo/Reverse.
  - Settings console (**My Preferences**, **Team & Access** RBAC, **Workspace & Security** with OIDC/SAML SSO management, Active Workspaces & Archive file inspection, Encrypted Backup download, and Emergency Controls).
- [x] **Installable Desktop & Mobile PWA with Real VAPID Web Push Approval Inbox**:
  - `manifest.webmanifest`, fail-closed `sw.js`, persistent `ws_push_subscriptions`, RFC 8291/8292 `WebPushService` (VAPID P-256 ES256 JWT + `aes128gcm` encryption) wired to `GET /push/vapid-public-key`, `POST/DELETE /push/subscribe`, browser `PushManager.subscribe()`, and live approval push delivery.
- [x] **Declarative Generative UI (`AuthorizedView` Catalog)**:
  - Grantbound-projected `AuthorizedView` widgets (`diff_editor`, `sql_table`, `incident_triage`, `record_card`, `approval_card`) with automatic sensitive-field redaction rendered inline in chat and approval cards (`AuthorizedViewCard.tsx`).
- [x] **SIEM & Compliance Export, OTLP Tracing, S3 WORM & Inline DLP**:
  - Structured **OCSF v1.3.0 JSONL**, **CEF**, and formula-injection-safe **CSV** endpoints (`/audit/export.{csv,ocsf,cef}`), `SiemPushForwarder` with persistent SQLite DLQ, `WorkforceTracer` OTLP/JSON span instrumentation across bot turns/routines/computer actions, `S3WormArchiver` SigV4 Object Lock archival (manual + scheduled `S3_ARCHIVE_INTERVAL_MS`), and inline recursive DLP middleware in `@grantbound/workforce-model-router`.

---

## Phase 5: Multi-Cloud Firewall Deployment & Compliance Hardening (Weeks 17–20)

**Goal**: One-command private VPC deployment across AWS, GCP, Azure, and air-gapped on-premises environments.

- [x] **Production Dockerfile & Helm Chart (`Dockerfile`, `deploy/helm/grantbound-workforce`)**:
  - Multi-stage non-root `Dockerfile` (with `bubblewrap` for `subprocess-jail`), Kubernetes `Deployment`, dedicated `grantbound-sandbox` plane Deployment/Service, `ServiceAccount` (`automountServiceAccountToken: false`), `PodDisruptionBudget`, `HPA`, and default-deny sandbox `NetworkPolicy`.
- [x] **Terraform Reference Blueprints (`deploy/terraform/{aws,gcp,azure}`)**:
  - Private VPC, KMS CMEK, S3 Object Lock WORM, Bedrock/KMS PrivateLink, internal ALB with HTTPS/HTTP alignment, GKE Sandbox (gVisor), and Private AKS with Kata pod sandboxing (`KataMshvVmIsolation`) and locked WORM storage immutability.
- [x] **Air-Gapped On-Premises Bundle (`deploy/airgap/build-bundle.sh`)**: Full production `node_modules` offline tarball + container image tarball export + CycloneDX SBOM + SHA-256 manifest + Cosign signing support.
- [x] **Compliance Evidence Pack (`docs/compliance/evidence-pack.md`)**: Control mapping for **SOC 2 Type II**, **ISO 27001**, **HIPAA**, and **FedRAMP / GovCloud**.

