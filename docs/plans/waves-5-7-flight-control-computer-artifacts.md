# Plan Specification: Waves 5–7 — Watchtower, Tasks & Subagents, Computer 2.0 & Artifacts

**Status:** Proposed (Awaiting Approval)  
**Target Repository:** `Grantbound/workforce`  
**Date:** December 21, 2026  
**Builds On:** Phases 0–5 / Waves 1–4 (`@grantbound/core` v0.5.0, `@grantbound/harness-engine` v1.1.0, 7-role RBAC, OIDC/SAML/SCIM, KMS, SIEM/WORM, 109 MCP tools, 5 messaging bridges)

---

## 1. Executive Summary & Core Mental Model

Grantbound Workforce already leads on **formal enterprise security, sovereign self-hosting, and zero vendor lock-in**. Waves 5–7 add the operator experience, task orchestration, interactive computer control, and rich artifacts needed for daily use — organized around **three simple, non-overlapping concepts**:

| Surface | The One Question It Answers | What Happens Here |
|---|---|---|
| **Chat** | *"Where do I talk to a coworker?"* | Normal conversation. Quick questions stay plain chat. Multi-step work automatically creates an inline **Task checklist** (or proposes an inline **Plan** to approve before spinning up parallel helper subagents). |
| **Tasks** | *"What work is planned, in progress, or done?"* | Single list of all tracked Tasks showing **Goal**, **Lead Coworker**, **Progress (`3 of 4 steps`)**, and **Status**. Every Task is backed by one dedicated conversation thread. |
| **Watchtower** | *"What is happening right now, and what needs my call?"* | Live triage only: **Needs You** (approvals, decisions, browser login prompts, budget pauses), **Running Now**, and **Working for Others** (shared bots teammates are running). Finished work leaves Watchtower and stays in **Tasks**. |

### Core Engineering Invariants (Non-Negotiable)
1. **Grantbound is the sole authorization boundary:** Every new capability (`task_*`, `subagent_*`, `decision_*`, `computer_input`, `computer_request_human`, `artifact_*`, `skill_*`, `remote_agui_*`, `vault_browser_fill`) executes strictly through `@grantbound/core` (`denyByDefault()`). No ad-hoc `if (isAdmin)` bypasses outside `WorkforceKernel`.
2. **Priority-50 External-Input Guardrails propagate transitively:** Armed channel/run guardrails inherit unconditionally into spawned subagents, task threads, and remote AG-UI turns, and cannot be stripped by the caller or LLM.
3. **Zero ambient secrets in sandboxes:** Browser Login Vault autofill and remote AG-UI auth tokens remain exclusively inside the Control Plane / KMS broker; plaintext credentials never enter prompts, screenshots, sandbox env vars, or memory.
4. **Zero proprietary runtime dependencies:** Every feature runs 100% MIT open source inside an isolated VPC or single-node deployment using SQLite or PostgreSQL, S3-compatible storage, and BYOM inference.

---

## 2. Navigation & Visibility Architecture

### Desktop Sidebar (`apps/web/src/components/Sidebar.tsx`)
- **Workspace Navigation:**
  - **Watchtower** — live triage (`Needs You`, `Running Now`, `Working for Others`), with a single amber badge showing the `Needs You` count.
  - **Tasks** — all active, planned, and completed Tasks.
  - **Artifacts** — clean list of decks, reports, dashboards, and spreadsheets created by coworkers.
  - **Apps & Skills** — Connectors, MCP Servers, AI Models, External AG-UI Agents, and `SKILL.md` Skills.
  - **Automations** — Cron/Interval/Webhook/Event-filtered (`Only if`) Routines, Goals, and Saved Knowledge review queue.
  - **Activity & Safety** — tamper-evident audit ledger, safety rule simulator, spend charts, SIEM/WORM export.
  - **Settings** — Preferences, Team & Access (7-role RBAC), Workspace & Security.
- **Coworkers:** Each coworker supports **multiple threads** (including threads created for Tasks), cleanly nested beneath that coworker.
- **Team Channels:** Multiplayer channels with explicit visibility controls and private-in-shared personal-app replies.

### Explicit Visibility Controls (4 Plain-English Levels)
Users should never have to guess who can see their chats or watch their bots’ progress in Watchtower:

1. **`Private (Off)` (`none`):** Only participants in this chat see it. Hidden from everyone else’s Watchtower (including the bot owner).
2. **`Status only` (`metadata`):** Bot owner and team admins see *progress & safety metadata only* (requester, running/waiting state, tools used, spend, guardrail status) in Watchtower — **never** prompts, messages, or personal-app outputs.
3. **`Read` (`read`):** Allowed teammates or channel members can watch live progress and read the full conversation (read-only).
4. **`Read & reply` (`read_reply`):** Allowed teammates or channel members can watch, read, and participate.

**Two simple places to inspect and toggle it:**
- **In every Chat header (`Visibility: Private` / `Visibility: 3 people`):** Lists the **actual named people** (bot owner, team admins, channel members, org auditors — never vague labels like "Leads"), lets you switch across all 4 levels (`Private`, `Status only`, `Read only (cannot reply)`, `Read & reply`), and renders a live **"Example: What they see"** preview showing exactly what appears in their Watchtower or chat view.
- **In Watchtower (`Visibility: Status only`) & Bot Settings:** Sets your default Watchtower visibility across all 4 levels with the same named-person list and live preview, plus per-bot defaults for bots you own. (Immutable compliance receipts for named Org Auditors are always disclosed transparently.)

---

## 3. Wave 5: Watchtower, Tasks, Parallel Subagents & Decision Cards

### 3.1 Watchtower (Master–Detail Triage View)
To avoid cluttered walls of cards, Watchtower uses a calm **Master–Detail** layout showing **one tab at a time** (`Needs You`, `Running Now`, `Working for Others`). Each list row shows only the **Coworker**, **Title**, **1 status pill**, and **elapsed time**; clicking a row opens its focused right-side inspector.

- **Needs You (Unified Queue):**
  - `approval` — HMAC-bound Grantbound capability approvals (`PendingApproval`).
  - `decision` — Structured `human_ask` decision cards (selectable options + Recommended tag + Skip + custom reply).
  - `computer_takeover` — Proactive `computer_request_human` prompts (SSO, MFA, CAPTCHA, passkey).
  - `budget_pause` — Runs paused at a soft spend threshold (**Keep Going** vs. **Stop & Summarize**).
- **Running Now:** Live interactive turns, task runs, and active routines with 1-click **Open Chat** or **Stop Run**.
- **Working for Others:** Privacy-safe owner/admin view of shared bots running for teammates (metadata-only when the teammate's thread is `Status only`; hidden when `Private`; linkable when shared).

### 3.2 Tasks & Plan-Then-Start Flow
- **How a Task is created:**
  1. **In Chat:** Ask a coworker for multi-step work. The coworker calls `task_create` (starts immediately with an inline checklist) or `task_plan_create` (posts an inline **Plan Card** naming the Lead Coworker, each step, and any parallel helper subagents; nothing executes until you click **Approve & Start**).
  2. **From the Tasks page (`+ New Task`):** Pick the Lead Coworker, enter the goal, choose *Start immediately* or *Draft a plan first* → automatically opens a dedicated Task thread with that coworker.
- **Data Model (`ws_tasks`, `ws_task_steps`, `ws_human_decisions`, `ws_read_cursors`):**
  - `ws_tasks`: `id`, `org_id`, `title`, `description`, `requires_plan_approval`, `status` (`'plan_pending' | 'running' | 'waiting_on_human' | 'in_review' | 'done' | 'failed' | 'canceled'`), `lead_bot_id`, `channel_id` (1-to-1 dedicated chat thread), `owner_user_id`, `budget_usd`, `spent_usd`, `plan_approved_by`, `plan_approved_at`, `created_at`, `updated_at`, `completed_at`.
  - `ws_task_steps`: `id`, `task_id`, `org_id`, `ordinal`, `title`, `description`, `helper_name` (human-readable label such as `Release Manager / Schema`), `worktree_branch`, `status` (`'pending' | 'running' | 'in_review' | 'done' | 'failed' | 'skipped'`), `depends_on_json`, `output_summary`, `artifact_ids_json`, `started_at`, `completed_at`.
  - `ws_channels` additions: `parent_bot_id`, `task_id`, `watchtower_visibility` (`'none' | 'metadata' | 'read' | 'read_reply'`), `archived`, `last_message_at`.
  - `ws_bots` additions: `default_watchtower_visibility` (`'none' | 'metadata' | 'read' | 'read_reply'`).

### 3.3 Native Grantbound Subagents, Isolated Worktrees & Peer Reviewer
- Wire `@grantbound/harness-engine`’s existing subagent tools (`subagent.ts`, `run-subagent.ts`, `subagent-tool.ts`) into `WorkforceKernel` and `packages/bot-runtime`:
  - `subagent_run` supports parallel fan-out up to `MAX_PARALLEL_SUBAGENTS` (default `4`).
  - **Grantbound Attenuation Rules:**
    1. Child capabilities MUST be a strict subset of `parentBot.allowedCapabilities ∩ channel.allowedCapabilities`.
    2. Recursive delegation (`subagent_run`, `bot_handoff`, `workforce_admin_high_risk`) is forbidden (`maxDepth = 0`).
    3. Priority-50 guardrails propagate bidirectionally (parent → child, and child external read → parent + channel).
    4. Child runs share the parent's spend circuit breaker, cancel on parent stop/kill, and revoke `@grantbound/core` delegation grants in `finally`.
- **Isolated Parallel Worktrees (`packages/computer-agent`):** Parallel subagents working on a git repo receive dedicated git worktrees (`.grantbound-worktrees/<subagent-run-id>`) so edits never collide.
- **Peer Reviewer Step:** Optional read-only + test `Reviewer` helper verifies diffs/outputs and loops feedback to a failing helper (max 2 loops) before escalating a **Decision Card** to the human.

### 3.4 Key Wave 5 Endpoints & Events
- `GET /api/v1/orgs/:orgId/watchtower`
- `GET /api/v1/orgs/:orgId/tasks`, `POST /api/v1/orgs/:orgId/tasks`, `POST /api/v1/orgs/:orgId/tasks/:taskId/approve-plan`
- `POST /api/v1/orgs/:orgId/runs/:runId/stop`
- `POST /api/v1/orgs/:orgId/decisions/:decisionId/resolve`
- `GET|PATCH /api/v1/orgs/:orgId/channels/:channelId/visibility` & `PATCH /api/v1/orgs/:orgId/bots/:botId/visibility`
- `POST /api/v1/orgs/:orgId/channels/:channelId/move-bot` (gated by approval card)
- SSE events: `task_updated`, `subagent_updated`, `decision_required`, `decision_resolved`, `takeover_required`, `takeover_resolved`, `artifact_created`, `visibility_updated`.

---

## 4. Wave 6: Computer 2.0 & Artifacts Viewer

### 4.1 Coworker Computer 2.0 (`packages/computer-agent` + `ComputerPanel.tsx`)
- **Live Interactive Browser Canvas:** CDP `Page.startScreencast` (adaptive 5–15 fps WebP/JPEG over authenticated WebSocket/SSE when visible) + direct pointer/keyboard input (`POST /bots/:id/computer/input`) under the single-holder Takeover Lock — replacing raw CSS-selector input fields.
- **Proactive "Computer Needs You" Prompt (`computer_request_human`):** Pauses cleanly on SSO/MFA/CAPTCHA/passkey and posts a persistent Takeover card to Chat, Watchtower, and Mobile Push.
- **Streaming Terminal (`xterm.js` + PTY):** Real-time ANSI output streaming + interactive stdin during takeover.
- **Files & Preview Tabs inside `ComputerPanel`:** Interactive sandbox file list with upload/download and 1-click `.grantbound-trash` / checkpoint restore, plus a CSP-isolated reverse proxy (`Preview` tab) for local sandbox web servers (`localhost:3000`).

### 4.2 First-Class Artifacts (`ws_artifacts`, `ws_artifact_versions`, `ws_artifact_comments`)
- Governed `artifact_create`, `artifact_update`, `artifact_export` capabilities supporting `slide_deck`, `document`, `spreadsheet`, `dashboard`, `html_app`, `diagram`, and `code_bundle`.
- **Clean Split-Pane Viewer + Artifacts Page:** Right pane toggles smoothly between `Computer` and `Artifact` (with version picker and exports to `.pptx`, `.docx`, `.xlsx`, `.pdf`, `.md`, `.html`).
- **Security Hardening:**
  - Sandboxed `<iframe sandbox="allow-scripts">` with zero-exfil CSP (`default-src 'none'; connect-src 'none'; img-src 'self' data: blob:`) and bundled local libraries (works air-gapped).
  - **External Media Click-to-Load Gate** in `MarkdownText.tsx` and Artifact views so untrusted external image/video/audio URLs never auto-fetch.

---

## 5. Wave 7: Ecosystem, Skills, Conditional Routines & Team Scale

- **External AG-UI Agent Adapter:** Register external LangGraph, Google ADK, CrewAI, Claude Agent SDK, Mastra, or Bedrock AgentCore endpoints (`bot.runtimeKind = 'remote_agui'`) with SSRF/IMDS preflight and a **Grantbound Tool Proxy** so every remote tool call still enforces `@grantbound/core`, Priority-50 guardrails, approvals, and audit receipts.
- **Skills Registry (`ws_skills`) & `/skill` Composer Picker:** Personal / Bot / Org `SKILL.md` bundles, `/` slash-command picker in `ChatComposer.tsx`, step recording during takeover, and proposed-skill review queue.
- **Goal-Driven & Conditional (`Only if`) Routines:** Extend `RoutineDefinition` with `mode: 'act' | 'notify_only'`, `untilCriteria`, deterministic field rules / 5s LLM gate (`onlyIf`), and thread routing (`same_thread | new_per_run | per_event_key`).
- **Zero-Exposure Browser Login Vault:** KMS-brokered website login autofill into Playwright without exposing passwords to LLM prompts, screenshots, or memory.
- **Team Channel & Composer Polish:** Replies in a Team Channel post directly to the channel by default (if a user wants a private answer, they use their 1-on-1 chat), clearly noting which connector/source was read while keeping Priority-50 guardrails active on subsequent outbound actions; plus drag-and-drop file attachments, voice input, and Coworker Templates.

---

## 6. Verification & Exit Criteria

- **Wave 5 Tests:** Cross-user Watchtower visibility isolation (`none` vs `metadata` vs `read`), subagent capability attenuation & `maxDepth=0`, bidirectional Priority-50 guardrail inheritance, single-run `stop`, Task plan approval & Decision Card resume, Playwright E2E across Watchtower, Tasks, and Chat.
- **Wave 6 Tests:** Takeover lock enforcement on `/computer/input`, CDP screencast visibility checks, artifact CSP headers, external media click-to-load gate, `.pptx`/`.docx`/`.xlsx` exports.
- **Wave 7 Tests:** Remote AG-UI SSRF rejection & Grantbound tool proxy enforcement, `Only if` rule & fail-closed timeout behavior, browser login vault zero-exposure autofill.
