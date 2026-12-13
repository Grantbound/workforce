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
- [x] Dual storage schema & SQLite implementation: **Embedded `node:sqlite`** (`WorkforceStore` + `SqliteGrantboundPersistence`, single-node Mac mini M4 mode) + **PostgreSQL 16 schema & `SKIP LOCKED` / `LISTEN/NOTIFY` adapter** (`WORKFORCE_POSTGRES_SCHEMA`, `PostgresNotifyRealtimeBus`). *(Remaining: full `PostgresPersistence` repository driver wiring for live PG instances.)*
- [x] Wire `@grantbound/core` (HMAC `confirmationKey` + `denyByDefault()`).
- [x] Durable SSE streaming hub (`/api/v1/orgs/:orgId/events` with `Last-Event-ID` replay) backed by `InProcessRealtimeBus` (single-node) or `PostgresNotifyRealtimeBus` (multi-replica).
- [x] BYOM Model Router v1: Local Apple Silicon **Ollama / MLX**, OpenAI-compatible (`/v1/chat/completions`), Anthropic Messages API, AWS Bedrock Runtime, Google Vertex AI, and vLLM — with **live cost/token meter and hard per-bot / per-routine spend circuit breakers**.
- [x] Native `launchd` (macOS: `daemon print-plist`) & `systemd` (Linux: `daemon print-systemd`) daemon generators + Tailscale-ready loopback binding (`127.0.0.1` / `.ts.net` fail-closed boot guard) + **zero phone-home telemetry**.
- [x] **Encrypted Backup & Portable Bot Bundles**: `grantbound-workforce backup` / `restore` (AES-256-GCM encrypted snapshots) and declarative `.gb-bot.yaml` export/import (`bot export` / `bot import` + REST endpoints).
- [x] **Exit Criteria**: Boot locally, create named bots, trigger guarded capabilities requiring HMAC-bound approval, approve via subject-bound `actionToken`, inspect durable hash-chained receipts, and verify backup/restore.

---

## Phase 1: Isolated Per-Bot Computers, Kill Switch & Safe Undo (Weeks 4–6)

**Goal**: Every bot gets a hardware/kernel-isolated computer (browser + terminal + workspace FS) with live screen streaming, human takeover, out-of-band kill switch, and deletion protection.

- [x] `packages/computer-agent`: `ComputerAgentRuntime` with scrubbed-env PTY execution (`scrubSandboxEnv`), browser state/activity tracking, and outbound egress filter proxy (`evaluateEgressUrl`, unconditional cloud IMDS & RFC1918 SSRF blocking). *(Remaining: real containerized Chromium/CDP & PTY process daemon.)*
- [x] `packages/computer-supervisor`: Lifecycle service (`ensure`, `stop`, `suspend`, `stopAllForBot`, `stopAllForScope`, `cullIdle`, `listSnapshots`) with per-(org, bot, scope) isolation and 10-minute idle auto-suspend. *(Remaining: native Firecracker/Kata, Docker/gVisor, and Apple Virtualization.framework hypervisor drivers.)*
- [x] **Hard Out-of-Band Kill Switch ("Big Red Stop")**: Bot-level (`POST /bots/:id/kill`) and org-level (`POST /kill-org`) Control Plane endpoints that abort active `AbortController`s, revoke `@grantbound/core` grants, disable routines, and stop bot computers.
- [x] **Soft-Delete Trash & Pre-Destructive Snapshots**: All file mutations capture durable SQLite checkpoints (`ws_checkpoints`), and deletions route to versioned `.grantbound-trash` with one-click `POST /checkpoints/:id/revert`.
- [x] Network segmentation manifests: segmented `data` / `control` / `sandbox` Docker Compose networks and Kubernetes `NetworkPolicy` default-deny sandbox egress.
- [x] Per-computer derived HMAC tokens (`HMAC-SHA256(MASTER_KEY, "grantbound-computer-token:v1\n" + orgId + ":" + botId + ":" + scopeKey)`).
- [x] Live Isolated Computer panel in `apps/web` (Live Screen, Terminal PTY, Egress Log) with single-holder **"Take Control"** handover lock (`computer.control_taken` / `computer.control_released`). *(Remaining: binary WebSocket framebuffer streaming from containerized Chromium.)*

---

## Phase 2: Grantbound Governance, Multiplayer, Memory Hygiene & Multi-Bot Orchestration (Weeks 7–9)

**Goal**: Full formal enterprise governance — solving the "lethal trifecta", unattended routines, multiplayer rooms, memory hygiene, and safe bot-to-bot handoffs.

- [x] **Priority-50 External-Input Guardrails**: Persisted in `ws_channel_guardrails` across restarts; deterministically escalates `workspace_write`, `workspace_delete`, `mail_send`, `computer_shell`, and `connector_invoke` to mandatory `human_review` and halts unattended routines outright.
- [x] **Routines & Proactive Scheduler**: `RoutineScheduler` wired into `WorkforceEngine` + REST API (`/routines`, `/run`, `/toggle`) with `initiatorKind: 'routine' | 'webhook'`, Kill Switch checks, and PG `SKIP LOCKED` work-item claimer.
- [x] **Initiator Attribution**: Cryptographically signed `SignedRunAssertion` carrying `initiatorKind`, `credentialKind`, `handoffDepth`, and `externalInputGuardrail`.
- [x] **Multiplayer Mode (Shared Bots & Group Channels)**:
  - Bot sharing (`shareBot`) with per-(user, bot) sandbox isolation.
  - Multi-human + multi-bot group rooms (`#incident-402`), `@mention` routing, strict channel-scoped memory partitioning (zero personal-memory bleed), role-bound group approval cards, single-holder "Take Control" lock, and **group-chat loop breaker**.
- [x] **Memory Hygiene (Review Queue, Provenance & Expiration TTL)**:
  - Bot-formed memories enter `pending_review` with provenance URI and optional TTL, exposed in the Control Plane / Routines & Memory UI for 1-click approve/pause.
- [x] **Typed Multi-Bot Handoffs (`bot.handoff`) & Safe Exit (`human.ask`)**:
  - Enforces visibility check, `HANDOFF_MAX_DEPTH = 3`, real `@grantbound/core` `issueDelegationGrant()` revoked in `finally`, and transitive persisted Priority-50 guardrail propagation.
- [x] **Checkpoints & Reversible Receipts**: Durable pre-write/soft-delete checkpoints exposed as one-click **"Revert"** directly on audit ledger rows.
- [x] **28 Adversarial & HTTP E2E Security Tests** (`workspace.test.ts`, `enterprise-security.test.ts`, `red-team-e2e.test.ts`) covering IMDS/SSRF, sandbox path traversal, prompt injection escalation across restarts, approval hijacking, forged `actionToken`s, multiplayer memory isolation, SCIM offboarding, and SIEM exports.
- [ ] Full multi-step `@grantbound/harness-engine` agent loop & context compaction integration (`packages/bot-runtime`).

---

## Phase 3: Enterprise Identity, Secret Vault, Omnichannel & Connector Ecosystem (Weeks 10–13)

**Goal**: Drop-in readiness for enterprise IT, IAM, messaging channels, and systems of record.

- [x] **SSO & Directory Sync (`packages/identity`)**:
  - Domain-based OIDC/SAML 2.0 provider registry with AES-256-GCM encrypted IdP secrets, fail-closed public URL boot guard, and live `/scim/v2/Users` provisioning & instant deprovisioning (revokes sessions, OAuth tokens, freezes personal bots, and stops bot computers).
  - [ ] Live OIDC/SAML browser login handshake & signed HTTP session cookies.
- [x] **External KMS & Secret Broker (`packages/connectors`)**:
  - `KmsSecretBroker` with capability-scoped `--allow` target gating (`mcp:salesforce`), fail-closed `SECRET_NOT_AUTHORIZED`, and zero-plaintext metadata API wired into `connector_invoke`.
  - [ ] Live cloud SDK adapters for AWS KMS, GCP Cloud KMS, Azure Key Vault, and HashiCorp Vault.
- [ ] **Omnichannel Messaging Bridges**: Native bidirectional adapters for Slack, Microsoft Teams, Email (SMTP/IMAP/Webhook), and Telegram / WhatsApp.
- [x] **Git-Synced Bot Template Schema**: Declarative `.gb-bot.yaml` export/import CLI + REST API + schema documentation (`docs/guides/bot-template-schema.md`).
- [x] **Connector Registry, Governed MCP Gateway & Tool Narrowing**:
  - Built-in catalog (M365, Google Workspace, Slack, Salesforce, Jira, GitHub, Snowflake), custom MCP HTTPS/SSRF validator, OBO vs. Shared Service Account state resolver, self-service `AccessRequest` workflow, and `searchTools` dynamic tool narrowing.
  - [ ] Live OAuth2/OBO token exchange & upstream SaaS API / MCP client executors.

---

## Phase 4: Enterprise Admin UX, Mobile Push PWA, Generative UI & SIEM Observability (Weeks 14–16)

**Goal**: Production-grade admin console, mobile approval experience, declarative Generative UI cards, and security operations integration.

- [x] **Enterprise Security & Governance Control Plane UI (`apps/web`)**:
  - Interactive Grantbound Capability Policy Matrix (Bots × Resources × Capabilities).
  - Live Security Guardrail & Policy Simulator ("Dry-Run" mode via `POST /policies/simulate`).
  - Immutable Audit & Receipts Timeline with **"Nobody Watching"** filter, verified SHA-256 hash-chain badge, formula-safe CSV / OCSF / CEF exports, and one-click Checkpoint Revert.
- [x] **Installable Mobile PWA with Push Approval Inbox**:
  - `manifest.webmanifest`, `sw.js`, `POST /push/subscribe`, and dedicated Mobile PWA Approvals view for 2-second **Approve / Deny / Kill Switch**. *(Remaining: VAPID push delivery server for closed-tab mobile notifications.)*
- [ ] **Declarative Generative UI (`AuthorizedView` Catalog)**: Expand inline approval cards into a full catalog of Grantbound-projected interactive widgets (SQL views, incident triage dashboards, multi-field diff editors).
- [x] **SIEM & Compliance Export + Inline DLP**:
  - Structured **OCSF v1.3.0 JSONL**, **CEF**, and formula-injection-safe **CSV** endpoints (`/audit/export.{csv,ocsf,cef}`) + inline DLP middleware (`SSN`, `AWS_KEY`, `API_SECRET`, `CARD`, custom secrets) in `@grantbound/workforce-model-router`.
  - [ ] OpenTelemetry OTLP exporter, push forwarders (Splunk HEC / Datadog / Sentinel), and live S3 Object Lock WORM archive writer.

---

## Phase 5: Multi-Cloud Firewall Deployment & Compliance Hardening (Weeks 17–20)

**Goal**: One-command private VPC deployment across AWS, GCP, Azure, and air-gapped on-premises environments.

- [x] **Production Dockerfile & Helm Chart (`Dockerfile`, `deploy/helm/grantbound-workforce`)**:
  - Multi-stage non-root `Dockerfile`, Kubernetes `Deployment`, `Service`, `ServiceAccount` (`automountServiceAccountToken: false`), `PodDisruptionBudget`, `HPA`, and default-deny sandbox `NetworkPolicy`.
- [x] **Terraform Reference Blueprints (`deploy/terraform/{aws,gcp,azure}`)**:
  - Private VPC, KMS CMEK, S3 Object Lock WORM, Bedrock/KMS PrivateLink, GKE Sandbox (gVisor), and Private AKS starter modules. *(Remaining: full end-to-end EKS/Aurora/Cloud SQL/Key Vault production modules.)*
- [x] **Air-Gapped On-Premises Bundle (`deploy/airgap/build-bundle.sh`)**: Offline tarball + SHA-256 manifest builder. *(Remaining: container image tarball export + SPDX/CycloneDX SBOM & Cosign signing.)*
- [x] **Compliance Evidence Pack (`docs/compliance/evidence-pack.md`)**: Control mapping for **SOC 2 Type II**, **ISO 27001**, **HIPAA**, and **FedRAMP / GovCloud**.

