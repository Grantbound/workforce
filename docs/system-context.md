# System Context & Production Profile — Grantbound Workforce

> Concise operational profile (~65 lines) for coding agents. Pair with auto-generated `docs/code-map.md` and `PSP.md`.

## 1. Current Scale, Stage & Budgets

<!-- PROD-STATS:START -->
| Metric | Current Reality | 6-Month Target |
|---|---|---|
| **Architecture Stage** | Stage 1 (Self-hosted MIT platform v0.2.0: single-node + VPC Helm/Terraform) | Stage 2 (Multi-tenant enterprise VPC rollouts) |
| **Active Users (DAU / MAU)** | Self-hosted deployments (no central multi-tenant SaaS; 1-50 team seats per node or 500+ in VPC) | Multi-org enterprise clusters |
| **Traffic (Avg / Peak RPS)** | Low-moderate interactive chat/AG-UI SSE + scheduled routines + Slack/Teams webhooks | Burst webhook + routine concurrency across replicas |
| **Primary Data Size** | Single-node `~/.grantbound-workforce` SQLite (~350 MB RAM) OR PostgreSQL 16 + pgvector + S3/MinIO | Tens of GB per enterprise org + `.gb-workspace.json.gz` 30-day archives |
| **Latency Budget (p50 / p95 / p99)** | <50ms control-plane REST/RBAC/approval APIs; streaming first-token bounded by BYOM provider | Maintain <50ms control-plane overhead |
| **Availability SLO & Error Budget** | Customer-operated self-hosted SLO (target 99.9% on multi-replica Helm deployments) | Zero-downtime rolling Helm upgrades |
| **Telemetry & Error Providers** | Built-in OTLP span export + CSV/OCSF/CEF SIEM audit exports (zero phone-home telemetry) | Operator-owned OTel / SIEM collectors |
| **Monthly Infra & AI Budget** | $0 central infra (runs on customer 16GB Mac mini M4 or customer AWS/GCP/Azure VPC + BYOM) | Customer-controlled BYOM spend caps |
<!-- PROD-STATS:END -->

**Scale Rule for Agents:** Preserve zero-external-DB single-node boot (`node:sqlite` + local filesystem) AND multi-replica PostgreSQL 16 (`SKIP LOCKED`) safety simultaneously. Never introduce Redis-only or cloud-vendor-only mandatory dependencies.

## 2. Production Runtime & Deployment Topology

| Service / Component | Runtime & Hosting | Replicas / Workers | State / External Connections |
|---|---|---|---|
| Control Plane + Web PWA (`packages/control-plane`, `apps/web`) | Node.js >= 22.5 (Mac mini `launchd`, Docker, or K8s Helm) | 1 (single-node) or 2+ replicas (VPC Helm) | `node:sqlite` or PostgreSQL 16 (`SKIP LOCKED`), S3/MinIO, BYOM HTTPS, Slack/Teams |
| Bot Runtime & Model Router (`packages/bot-runtime`, `packages/model-router`) | Embedded in control-plane worker loop | Per-replica concurrent runs | `@grantbound/core` + `@grantbound/harness-engine` + inline DLP + BYOM providers |
| Bot Computers (`packages/computer-supervisor`, `packages/computer-agent`) | Isolated per-(org, bot, scope) sandbox (process/container/Firecracker/gVisor) | 1 per active coworker scope (auto-suspended & 30d archived) | Strictly zero ambient DB/KMS/OAuth secrets; egress allowlist + IMDS block |
| Primary DB & Object Storage | Local `node:sqlite` + disk OR PostgreSQL 16 + pgvector + S3/MinIO | Primary + backups | Stores `ws_*` tables, `gb_receipts` hash chain, routine work queue, encrypted Vault |

**Multi-Process / Multi-Replica Warning:** Enterprise Helm deployments run `>1` control-plane replica against PostgreSQL 16. Never rely on in-process maps for routine work-queue claims, Takeover Locks, SAML replay protection, or approval consumption — use `PostgresWorkforceStore` (`SELECT ... FOR UPDATE SKIP LOCKED`) and persisted Grantbound confirmations.

## 3. State Ownership & Non-Negotiable Invariants

- **Single authorization boundary:** Every REST, CLI, 108-tool MCP, AG-UI, Slack, Teams, routine, and handoff action executes through `@grantbound/core` (`denyByDefault()`).
- **Priority-50 external-input escalation:** Untrusted external inputs persist taint across restarts and escalate transitively across bot handoffs.
- **Zero ambient secrets in sandboxes:** All connector OAuth tokens, DB credentials, KMS keys, and Browser Login Vault secrets remain in the control plane.
- **Air-gap & zero-lock-in:** `deploy/airgap/build-bundle.sh`, Terraform (`aws`/`gcp`/`azure`), and Helm charts must stay 100% open-source with zero proprietary SaaS dependencies.

## 4. Live Telemetry, Incident Polling & Prod Stats Scripts

Self-hosted customer deployments export OTLP traces and OCSF/CEF audit streams to customer-owned observability stacks; no central production telemetry credentials live in this repository.

## 5. Pointers for Coding Agents

- **Auto-generated Code Map:** `docs/code-map.md` (regenerate via `python3 -B .agents/jstack/skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md`)
- **Product Strategy:** `PSP.md`
- **Specs:** `docs/specs/architecture.md`, `docs/specs/security-and-grantbound.md`, `docs/specs/enterprise-connectors.md`, `docs/specs/deployment.md`
- **Visual Human Cockpit:** `docs/factory-cockpit.html`
