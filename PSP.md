# Grantbound Workforce — Product Strategy Philosophy (PSP)

> **For Coding Agents, Engineers & APMs**: Read Section 0 (Quick-Ref) first.
> Use this document to filter feature requests, avoid bandaids, enforce security boundaries, and make In/Out decisions without guessing.
>
> **Last Updated**: 2026-12-27 | **Owner**: John Shearin | **Stage**: Stage 1 (Self-Hosted Single-Node & Multi-Tenant VPC Platform v0.2.0)
> **Epistemic Tags**: `[Validated]` = proven by shipped code/tests | `[Conviction / Bet]` = deliberate strategic bet | `[Hypothesis]` = unproven, test before heavy build | `[Invalidated]` = disproven.

---

## 0. Agent Quick-Reference (Read First)

- **North Star**: Deliver the 100% open-source (MIT), firewall-ready AI coworker platform that scales smoothly from a single 16GB Mac mini M4 (`node:sqlite` + local MLX/Ollama) to air-gapped enterprise VPCs (PostgreSQL 16 + S3 + BYOM), with `@grantbound/core` as the sole permission boundary across Web UI, AG-UI, CLI, 108-tool MCP, and Slack/Teams bridges. `[Conviction / Bet]`
- **Top Anti-Goals (Instant `REJECT`)**:
  1. NOT a proprietary cloud SaaS or lab-locked coworker host (zero paid "Intelligence" cloud, vendor telemetry, or proprietary runtime dependencies).
  2. NOT a shared per-user desktop with ambient credentials (every coworker runs in an isolated per-(org, bot, scope) computer with zero ambient DB/KMS/OAuth secrets).
  3. NOT probabilistic prompt-only safety (every read, write, browser action, shell command, connector call, memory write, routine trigger, and bot handoff executes through `@grantbound/core` `denyByDefault()` + Priority-50 external-input guardrails).
- **Top Even-Over Trade-Offs**:
  - **100% self-hostable zero-lock-in portability (SQLite -> Postgres/S3 + BYOM)** *even over* **managed-cloud-only features**.
  - **Single Grantbound authorization kernel across Web, CLI, MCP, and Slack/Teams** *even over* **faster UI-only route checks (`if (isAdmin)`)**.
  - **Clean zero-fake-data first run and plain-English approval UX** *even over* **flashy pre-seeded demo screens**.
- **Stop & Escalate If**: Adding any `if (isAdmin)` bypass outside `@grantbound/core`, placing raw OAuth/DB/KMS secrets inside a bot sandbox, weakening Priority-50 transitive handoff escalation, or breaking SQLite <-> PostgreSQL store parity.

---

## 1. North Star & Working Backwards

- **Our Unfair Truth**: Enterprises cannot hand regulated data, browser logins, and outbound messaging channels to an AI lab's multi-tenant cloud, nor can they trust prompt-level safety against the Lethal Trifecta (internal reads + untrusted external input + outbound actions). Only a self-hostable coworker platform built natively on a deterministic permissions table solves both sovereignty and prompt injection. `[Conviction / Bet]`
- **3-Year Future Narrative**: A small team boots Workforce on a Mac mini in 60 seconds with local Ollama/MLX; an enterprise security team deploys the exact same codebase into an air-gapped VPC with Terraform/Helm, PostgreSQL 16 + pgvector, OIDC/SAML, Firecracker/gVisor bot computers, and Slack/Teams bridges. Every coworker action across chat, routines, and bot handoffs carries a cryptographic approval trail and one-click undo.
- **The Moment of Magic**: A coworker reads an external email or web page (triggering Priority-50 untrusted-input taint), proposes an outbound reply or CRM edit, pauses deterministically on an HMAC-bound Approval Card (in Web PWA, Slack Block Kit, or Teams Adaptive Card), executes only after verified human sign-off, and records a reversible hash-chained receipt. `[Validated]`
- **North Star Outcome Metric**: Weekly active governed coworker runs completed across self-hosted workspaces with zero unauthorized side effects. | **Counter-Metrics**: 100% UI/CLI/MCP parity on workspace actions, zero ambient secret leaks in sandboxes, <350 MB idle single-node control-plane memory.

---

## 2. Anti-Goals, Anti-Personas & Temptation Traps

- **What We Are NOT**:
  - **NOT a cloud-only hosted SaaS**: Requests to depend on a hosted control plane, proprietary vector DB, or mandatory telemetry are rejected; every feature must run air-gapped on open-source primitives.
  - **NOT a shared browser/filesystem box per human**: Running multiple bots in one shared desktop collapses least privilege and lets a prompt-injected bot steal another bot's cookies. Isolation is strictly per-(org, bot, scope).
  - **NOT a coding-IDE replacement**: Coworkers have governed workspace tools (`workspace_list`, `workspace_grep`, `workspace_edit`) and sandboxed terminals, but deep local developer IDE workflows belong in `agent-harness`.
- **Anti-Personas**: Teams wanting an unmanaged "give an agent my laptop cookies and API keys" autonomous script without approval gates or auditability.
- **Temptation Traps**:
  - Adding an "admin quick-bypass" in a REST handler instead of a `@grantbound/core` policy -> creates surface drift between Web UI, CLI, and 108-tool MCP.
  - Pre-seeding fake coworkers/data on fresh installs -> confuses real operators (fake data belongs strictly behind `--demo`).
  - Passing connector OAuth tokens as sandbox env vars -> violates zero-ambient-secrets; always broker credentialed calls through the control plane.
- **Non-Negotiable Guardrails**: Priority-50 external-input escalation persists across restarts and propagates transitively across bot-to-bot handoffs; single-holder Takeover Lock governs interactive Coworker Computer takeover; SSRF/IMDS preflight blocks private/metadata endpoints.

---

## 3. Users, Jobs-to-be-Done & Pains

- **Primary User**: IT/Security-conscious engineering leads, operations teams, and founders who want persistent AI coworkers inside Slack, Teams, email, and internal tools without surrendering data sovereignty. `[Conviction / Bet]`
- **Current Workarounds**: Copy-pasting sensitive data into consumer AI chats, brittle Zapier/n8n scripts with shared admin API keys, or cloud coworker betas blocked by InfoSec. `[Validated]`
- **Jobs-to-be-Done**:
  - *Functional*: Deploy persistent AI coworkers with team channels, routines, isolated computers, and enterprise connectors under enforceable 7-role RBAC and spend caps. `[Validated]`
  - *Emotional*: Eliminate anxiety about rogue outbound messages or data leaks; feel in command via plain-English approvals, live computer inspection, and instant kill switches. `[Conviction / Bet]`
  - *Social*: Roll out AI automation that InfoSec and compliance auditors actively endorse. `[Hypothesis]`
- **Switching Forces**: Push: lab lock-in, InfoSec blocks, prompt-injection fear | Pull: MIT self-hosting from Mac mini to VPC + deterministic approvals/undo | Anxiety: setup complexity | Habit: manual ops + fragmented SaaS bots.

---

## 4. Even-Over Trade-Offs & Root-Cause Discipline

| Priority A (Wins) | Even Over Priority B (Sacrificed) | Practical Behavior | Tag |
| :--- | :--- | :--- | :--- |
| **Control-plane credential brokering & sandbox isolation** | Faster direct-from-sandbox API calls | Never place DB creds, KMS keys, or raw connector OAuth tokens inside bot computers. | `[Validated]` |
| **Single `@grantbound/core` boundary across all surfaces** | Shipping a UI-only shortcut faster | New capabilities wire through Grantbound policies and maintain Web UI, CLI, and MCP parity. | `[Validated]` |
| **SQLite single-node + Postgres multi-replica parity** | Postgres-only shortcuts that break local installs | Every store change preserves `node:sqlite` zero-setup local boot AND Postgres 16 `SKIP LOCKED` multi-replica safety. | `[Validated]` |
| **Plain-English operational UI** | Exposing raw internal policy jargon in user screens | Hide Coworker Computer by default (`Show Computer`), surface one-handed Approvals, and use plain labels. | `[Conviction / Bet]` |

- **Abstraction Laddering Mandate**: Climb `Level 0 (Ask)` -> `Level 1 (Friction)` -> `Level 2 (Core Job)` -> `Level 3 (Systemic Resolution)`.
- **Bandaid Hall of Shame**:
  - Hard-coding role checks (`if (user.role === 'owner')`) in route handlers -> model in the 7-role RBAC policy engine in `@grantbound/core`.
  - Adding per-bot secret env vars -> register in encrypted Vault and broker through `packages/connectors` + `packages/control-plane`.
  - Leaving stale sandboxes consuming disk forever -> handled systematically by 30-day `.gb-workspace.json.gz` auto-archival and restore.

---

## 5. Concrete Taste & Interaction Standards

- **"This, Not That" Pairs**:
  - **THIS**: Clean first-run setup wizard + Setup Architect proposing real approval cards — **NOT THAT**: cluttered fake-data dashboard on first boot.
  - **THIS**: Collapsible Coworker Computer with single-holder `Take Over Screen` lock — **NOT THAT**: noisy always-open terminal panes or race-prone shared remote desktops.
  - **THIS**: Inline DLP redaction + budget circuit breakers in `model-router` — **NOT THAT**: uncapped model spend or raw secret leakage to external LLMs.
- **References**: Emulate Tailscale's effortless single-node-to-enterprise setup and Linear's calm plain-English hierarchy; avoid multi-cloud SaaS control planes that require 5 managed services just to boot locally.
- **Quantified Craft Bars**: Single-node boot in <60s on Node 22.5+ (`~350 MB` RAM); 100% Web UI <-> 108-tool MCP parity; mobile PWA one-handed Approve/Deny with `>=44px` tap targets; 5-state UI completeness (Ideal/Empty/Loading/Edge/Error).
- **Key Moment Targets**: First 60s: `npm start` -> admin setup + auto-detected Ollama/MLX -> Setup Architect | Core Loop: chat or routine -> Priority-50 approval card -> reversible receipt | Emergency: instant Out-of-Band Kill Switch (Pause All).
- **UX & Architecture Smell Tests (Stop-the-Line)**:
  - [ ] Adds an authorization check outside `@grantbound/core`
  - [ ] Exposes raw secrets or OAuth tokens to a bot computer or browser DOM
  - [ ] Ships a control-plane mutation without CLI + MCP coverage or audit receipt
  - [ ] Breaks zero-external-DB local boot on `node:sqlite`

---

## 6. Triage Verdicts & Decision Precedents

Every incoming request receives one verdict:
`REJECT (Anti-Goal)` | `REFRAME (Bandaid -> Root Cause)` | `DEFER (Aligned, Not Now + Trigger)` | `ACCEPT & SHAPE (+ Constraints & Out-of-Scope)` | `NEEDS DISCOVERY (+ Test)`

### Precedent Log (Real Past Calls)

| ID | Ask / Situation | Verdict | Governing Rule / Precedent Takeaway |
| :--- | :--- | :--- | :--- |
| `PDR-001` | Bots need to log into web apps without exposing plaintext passwords (`Wave 7.4`) | `ACCEPT & SHAPE` | Built Zero-Exposure Browser Login Vault bound strictly to active hostname; passwords never enter model context or plaintext logs. |
| `PDR-002` | External AG-UI agents and Slack/Teams webhooks could be abused for SSRF (`Waves 4.5, 7.1`) | `REFRAME` | Added SSRF/IMDS preflight, HMAC webhook signature checks, and forced every external agent tool call through `@grantbound/core`. |
| `PDR-003` | Inactive coworker sandboxes accumulate disk over time | `ACCEPT & SHAPE` | Implemented automatic 30-day `.gb-workspace.json.gz` compression archival with live archive search and 1-click restore instead of manual cleanup. |

---

## 7. Assumptions Register (Epistemic Tracker)

| ID | Claim | Status | Evidence / Falsification Test |
| :--- | :--- | :--- | :--- |
| `A-01` | One codebase can serve both 16GB Mac mini (`node:sqlite`) and multi-replica VPCs (PostgreSQL 16 `SKIP LOCKED`) cleanly. | `[Validated]` | 128 control-plane tests + PostgreSQL 16 + pgvector schema/work-queue CI job in `.github/workflows/ci.yml`. |
| `A-02` | Full Web UI / CLI / 108-tool MCP parity makes Workforce dramatically easier for enterprises to integrate and automate. | `[Conviction / Bet]` | Measure real operator usage across Web vs. MCP vs. Slack/Teams bridges after initial deployments. |
| `A-03` | Setup Architect onboarding via real approval cards converts faster than manual multi-page configuration. | `[Hypothesis]` | Compare time-to-first-active-coworker between Setup Architect and manual wizard in user onboarding sessions. |
