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

- [ ] Monorepo scaffolding (`apps/web`, `packages/control-plane`, `packages/bot-runtime`, `packages/model-router`, `packages/identity`).
- [ ] Dual storage backend behind one interface: **Embedded `node:sqlite`** (`SqliteGrantboundPersistence`, single-node Mac mini M4 mode) + **PostgreSQL 16** (`PostgresPersistence`, multi-replica enterprise mode).
- [ ] Wire `@grantbound/core` (HMAC `confirmationKey` + `denyByDefault()`).
- [ ] Durable SSE/WebSocket streaming hub backed by in-process bus (single-node) or PostgreSQL `LISTEN/NOTIFY` (multi-replica), with full replay on reload and zero external gateway.
- [ ] BYOM Model Router v1: Local Apple Silicon **Ollama / MLX**, OpenAI-compatible (`/v1/chat/completions`), Anthropic Messages API, AWS Bedrock Runtime, Google Vertex AI, and vLLM — with **live cost/token meter and hard per-bot / per-routine spend circuit breakers**.
- [ ] Native `launchd` (macOS) / `systemd` (Linux) daemon installer + Tailscale-ready private binding (`127.0.0.1` / private LAN) + **zero phone-home telemetry**.
- [ ] **Encrypted Backup & Portable Bot Bundles**: `grantbound-workforce backup` / `restore` (encrypted snapshots to S3, Backblaze B2, NAS, or external SSD) and declarative `.gb-bot.yaml` export/import.
- [ ] **Exit Criteria**: Boot on a 16GB Mac mini M4 (< 500 MB RAM excluding local LLM) or Docker Compose, create a named bot, trigger a guarded capability requiring HMAC-bound approval, approve via `AuthorizedView` `actionToken`, inspect the durable receipt, and verify backup/restore.

---

## Phase 1: Isolated Per-Bot Computers, Kill Switch & Safe Undo (Weeks 4–6)

**Goal**: Every bot gets a hardware/kernel-isolated computer (browser + terminal + workspace FS) with live screen streaming, human takeover, out-of-band kill switch, and deletion protection.

- [ ] `packages/computer-agent`: Containerized headed/headless Chromium (CDP + accessibility snapshots), persistent PTY bash session, workspace file tools, and outbound egress filter proxy.
- [ ] `packages/computer-supervisor`: Lifecycle service (`ensure`, `stop`, `suspend`, `reset`, `list`) supporting:
  - **Apple Silicon / macOS Single-Node**: Lightweight arm64 Linux microVMs (Apple Virtualization.framework / OrbStack / Lima) or macOS `sandbox-exec` with **10-minute idle auto-suspend** to keep 16GB Mac mini RAM usage minimal.
  - **Linux / Standard Kubernetes**: Docker + **gVisor (`runsc`)**.
  - **Enterprise Bare-Metal / Cloud**: **Firecracker microVM** driver (via Kata Containers or direct Firecracker jailer).
- [ ] **Hard Out-of-Band Kill Switch ("Big Red Stop")**: Control Plane & Supervisor endpoint (per bot, routine, or org) that immediately aborts active turns, revokes `@grantbound/core` delegation grants, drops the microVM egress proxy, and freezes routines — never relying on the LLM to obey a chat "stop".
- [ ] **Soft-Delete Trash & Pre-Destructive Snapshots**: All file deletions route to versioned `.grantbound-trash` with mandatory pre-write checkpoints (preventing irreversible bulk deletion).
- [ ] Network segmentation: Control network (Control Plane ↔ Supervisor), Data network (Control Plane ↔ Postgres/S3), Sandbox network (egress-filtered, IMDS `169.254.169.254` blocked, zero access to DB/Supervisor).
- [ ] Per-computer derived HMAC tokens (`HMAC-SHA256(MASTER_KEY, "computer:v1:" + orgId + ":" + botId)`).
- [ ] Live WebSocket screen & terminal proxy in `apps/web` with **"Take Control"** button (pauses bot actions immediately, audits `computer.control_taken` / `computer.control_released`, handles CAPTCHAs/MFA cleanly).
- [ ] **Exit Criteria**: Two bots owned by the same user run simultaneously in separate isolated sandboxes; neither can read the other's cookies, filesystem, or environment; Kill Switch halts an active runaway bot in < 250 ms; deleted workspace files restore cleanly from `.grantbound-trash`.

---

## Phase 2: Grantbound Governance, Multiplayer, Memory Hygiene & Multi-Bot Orchestration (Weeks 7–9)

**Goal**: Full formal enterprise governance — solving the "lethal trifecta", unattended routines, multiplayer rooms, memory hygiene, and safe bot-to-bot handoffs.

- [ ] **Priority-50 External-Input Guardrails**: Flag runs that read external web pages, external emails, or untrusted MCP responses (`externalInputGuardrail = true`); deterministically escalate `computer.shell`, `computer.browser.submit`, `connector.*.write`, `mail.send`, and `bot.handoff` to mandatory `human_review`.
- [ ] **Routines & Proactive Scheduler**: PostgreSQL advisory-lock leader + `SELECT ... FOR UPDATE SKIP LOCKED` `work_items` queue for cron routines, webhook triggers, and idle computer suspension — with per-routine spend and tool-call circuit breakers.
- [ ] **Initiator Attribution**: Cryptographically signed run assertions carrying `initiator_kind` (`person`, `routine`, `handoff`, `webhook`, `directory_scim`, `deployment`), `credential_kind`, and `handoff_depth`.
- [ ] **Multiplayer Mode (Shared Bots & Group Channels)**:
  - Bot sharing via `@grantbound/core` `share` grants (private 1:1 chats with another user's shared bot using the requester's own OBO credentials, memory scope, and isolated browser profile).
  - Multi-human shared channels and multi-human + multi-bot group rooms (`channel_memberships`, `channel_bots`, `@mention` routing, channel-scoped memory isolation, role-bound group approval cards, single-holder "Take Control" lock, and **group-chat loop breaker**).
- [ ] **Memory Hygiene (Review Queue, Provenance & Expiration TTL)**:
  - Bot-formed memories wait in a 1-click review queue before recall, display full provenance (run/source), and support pause, edit, and auto-expiration TTL so stale assumptions never silently corrupt recurring tasks.
- [ ] **Typed Multi-Bot Handoffs (`bot.handoff`) & Safe Exit (`human.ask`)**:
  - Governed via `@grantbound/core` `delegate` grants (`maxDepth`, `validDuring`, immediate `revokeGrant()` on completion, transitive guardrail propagation).
- [ ] **Checkpoints & Reversible Receipts**: Pre-write snapshots for workspace files and reversible connector mutations, exposed as one-click **"Revert Checkpoint"** in the Audit Control Plane.
- [ ] **26+ Adversarial Security Test Suite** (extending `@grantbound/agent-harness` red-team suite to cover browser SSRF, prompt injection exfiltration, cross-bot lateral movement, multiplayer credential/memory bleed, and forged `actionToken`s).
- [ ] **Exit Criteria**: Automated red-team test suite passes 100%; an unattended routine exposed to an untrusted external webpage is deterministically halted by the Priority-50 guardrail before sending an email or running a shell command; two users can collaborate with multiple bots in a shared room with zero personal-memory or credential leakage.

---

## Phase 3: Enterprise Identity, Secret Vault, Omnichannel & Connector Ecosystem (Weeks 10–13)

**Goal**: Drop-in readiness for enterprise IT, IAM, messaging channels, and systems of record.

- [ ] **SSO & Directory Sync (`packages/identity`)**:
  - SAML 2.0 & OIDC (Okta, Microsoft Entra ID, Google Workspace, Ping, Keycloak) with domain-based routing and encrypted IdP secrets.
  - **SCIM 2.0** provisioning & instant deprovisioning (revokes sessions, retires OAuth tokens, suspends bot microVMs).
  - **Specialist Bot Identities**: IT-provisioned organizational bots with dedicated service principals, RBAC/ABAC group scoping, and budget quotas.
- [ ] **External KMS & Secret Broker (`packages/connectors`)**:
  - Pluggable envelope encryption (CMEK) via **AWS KMS**, **GCP Cloud KMS**, **Azure Key Vault**, and **HashiCorp Vault**.
  - Capability-scoped secrets (`--allow mcp:salesforce`) with fail-closed resolution and output redaction (`[REDACTED:SECRET:NAME]`).
- [ ] **Omnichannel Messaging Bridges**:
  - Native bidirectional adapters for **Slack**, **Microsoft Teams**, **Email (SMTP/IMAP/Webhook)**, and **Telegram / WhatsApp** so users can message bots and receive approval prompts where they already work.
- [ ] **Git-Synced Bot Template Library**:
  - Version-controlled `.gb-bot.yaml` templates (role, skills, least-privilege Grantbound policy template, routine schedule) installable via Git PRs or internal org catalog.
- [ ] **First-Party Enterprise Connectors & Governed MCP Gateway**:
  - Tier 1: Microsoft 365 (Graph: Mail, Calendar, SharePoint, Teams), Google Workspace (Drive, Gmail, Calendar), Slack, GitHub / GitLab, Jira / Confluence.
  - Tier 2: Salesforce, ServiceNow, Snowflake, BigQuery, Databricks, PostgreSQL/Read-Only SQL.
  - Dual auth modes: Per-user OAuth2/OBO vs. Admin-approved Shared Service Account, plus self-service `AccessRequest` workflow.
  - Dynamic tool narrowing (`search_tools` + skill-scoped discovery) so bots with 500+ enterprise tools maintain high tool-selection accuracy.
- [ ] **Exit Criteria**: Okta/Entra SSO + SCIM user offboarding immediately terminates active bot microVMs; a Deal Desk Bot reads Salesforce via OBO OAuth and proposes an update requiring human approval via Slack or Web UI.

---

## Phase 4: Enterprise Admin UX, Mobile Push PWA, Generative UI & SIEM Observability (Weeks 14–16)

**Goal**: Production-grade admin console, mobile approval experience, declarative Generative UI cards, and security operations integration.

- [ ] **Enterprise Security & Governance Control Plane UI**:
  - Interactive Grantbound Capability Policy Matrix (Bots × Resources × Operations).
  - Live Security Guardrail & Policy Simulator ("Dry-Run" mode for testing policy changes against historical traffic).
  - Immutable Audit & Receipts Explorer with "Nobody Watching" filter, live Cost/Token breakdown, CSV/JSON export (formula-injection safe), and one-click Checkpoint Revert.
- [ ] **Installable Mobile PWA with Push Notifications**:
  - Mobile-first approval inbox with Web Push notifications so users can inspect a canonical diff and tap **Approve / Deny / Kill Switch** from their phone in 2 seconds.
- [ ] **Declarative Generative UI (`AuthorizedView` Catalog)**:
  - Sandboxed, Grantbound-projected UI cards (diff previews, approval tables, incident triage dashboards, SQL result views) where every button binds to a subject-scoped `actionToken`.
- [ ] **SIEM & Compliance Streaming**:
  - OpenTelemetry traces/metrics + structured **OCSF / CEF** audit streaming to Splunk, Datadog, Microsoft Sentinel, AWS Security Lake, and Chronicle.
  - Immutable WORM archive export to S3 Object Lock / GCS Bucket Lock.
  - Optional inline DLP / PII redaction middleware (Microsoft Presidio / regex + custom classifiers) before prompts leave the VPC.
- [ ] **Exit Criteria**: Full SOC workflow verified end-to-end (alert in Splunk on guardrail-blocked unattended run, admin inspects receipt, exports signed audit bundle, and approves/kills a guarded run from mobile PWA).

---

## Phase 5: Multi-Cloud Firewall Deployment & Compliance Hardening (Weeks 17–20)

**Goal**: One-command private VPC deployment across AWS, GCP, Azure, and air-gapped on-premises environments.

- [ ] **Production Helm Chart (`deploy/helm/grantbound-workforce`)**:
  - Kubernetes `NetworkPolicy` (default-deny egress for sandboxes), `PodSecurityStandards: restricted`, Kata/gVisor `RuntimeClass`, HPA, PDB, mTLS service mesh support.
- [ ] **Terraform Reference Modules (`deploy/terraform/`)**:
  - **AWS**: Private EKS + VPC PrivateLink (Bedrock, KMS, Secrets Manager, S3, RDS Aurora PostgreSQL) + zero public IPs.
  - **GCP**: Private GKE Autopilot/Standard + Private Service Connect (Vertex AI, Cloud KMS, Secret Manager, GCS, Cloud SQL) + VPC Service Controls.
  - **Azure**: Private AKS + Private Link (Azure AI Foundry, Key Vault, Blob Storage, PostgreSQL Flexible Server).
- [ ] **Air-Gapped On-Premises Bundle**:
  - Offline container image tarball + Helm chart + local vLLM/SGLang model serving + MinIO + PostgreSQL + offline SBOM (SPDX/CycloneDX) & Cosign image signatures.
- [ ] **Compliance Evidence Pack**:
  - Mapping documentation for **SOC 2 Type II**, **ISO 27001**, **HIPAA** (BAA-free self-hosted posture), and **FedRAMP / GovCloud** deployment guides.
- [ ] **Exit Criteria**: Clean `terraform apply` deploys a zero-public-internet Grantbound Workforce on both AWS and GCP using Bedrock/Vertex AI in under 25 minutes.
