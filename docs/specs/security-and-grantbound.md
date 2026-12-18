# Technical Specification: Security Model & Grantbound Kernel

**Status**: Draft v1.0  
**Scope**: `@grantbound/core` Integration, Priority-50 External-Input Guardrails, Cryptographic Confirmations, Per-Bot microVM Isolation, Egress Control, and Tamper-Evident Audit

---

## 1. Security Philosophy

> **Prompts are requests. Grantbound policies are boundaries.**

Always-on AI coworkers operate in an adversarial environment: they read external emails, browse arbitrary websites, query third-party SaaS tools, and execute autonomously when no human is watching. Grantbound Workforce rejects probabilistic prompt-based safety as a primary control and instead builds on **deterministic capability-based security** powered by `@grantbound/core`.

---

## 2. The Grantbound Capability Kernel

Every entity and action in Grantbound Workforce is modeled as a typed `@grantbound/core` primitive:

### 2.1 Principals (`Subject`)
| Principal Type | Format | Description |
|---|---|---|
| Human User | `user:<orgId>:<userId>` | Authenticated via OIDC/SAML SSO; carries `groups`, `roles`, `department`, `clearance`. |
| Personal Bot | `bot:personal:<orgId>:<botId>` | Acts on behalf of its owner (`delegatedBy: user:...`); never exceeds owner's permissions. |
| Specialist Bot | `bot:specialist:<orgId>:<botId>` | IT-provisioned organizational principal with its own RBAC/ABAC grants, service credentials, and budget caps. |
| System / Routine | `system:scheduler:<orgId>` | Never holds broad authority; claims routines and executes strictly under the routine owner's attenuated delegation grant. |

### 2.2 Deny-by-Default Operations
All ten `@grantbound/core` operations are enforced with `denyByDefault()` and **explicit deny precedence at equal priority**:
- `discover` — Controls whether a bot even *sees* a resource or tool in its catalog (prevents schema/roster enumeration).
- `inspect` / `read` — Applies field-level `Projector.redact()` obligations (e.g., stripping SSNs, salary fields, or API keys before data enters LLM context).
- `create` / `update` / `delete` / `move` — Mutating data operations; automatically capture pre-write checkpoints when reversible.
- `execute` — Guarded side-effecting capabilities (`computer.shell`, `computer.browser.submit`, `mail.send`, `salesforce.opportunity.update`, `mcp:<server>:<tool>`).
- `share` / `delegate` — Controls channel sharing, artifact publication, and `bot.handoff` delegation chains.

### 2.3 Policy Priority Hierarchy
All workspace approval modes compile purely into Grantbound policies (never hardcoded `if` statements):

| Priority | Layer | Purpose |
|---:|---|---|
| **100** | **Org Hard Deny (Compliance Floor)** | Immutable enterprise denies (e.g., IMDS access, forbidden domains, prod DB writes, disabled connectors). Cannot be overridden by any workspace or user rule. |
| **80** | **Unattended Run Guardrail** | Restricts `initiator_kind != 'person'` (cron routines, webhooks, handoffs) from executing destructive or external-egress actions without pre-approved scoped grants. |
| **50** | **Priority-50 External-Input Guardrail** | **Deterministic prompt-injection defense.** Automatically escalates high-risk capabilities to mandatory `human_review` once a run reads untrusted external content. |
| **30** | **Team / Bot Allowlists** | Scoped allowlists approved by admins or bot owners (e.g., read-only SQL, internal Jira comments). |
| **20** | **Workspace Approval Mode** | `ask` (default), `allowlist`, or `supervised_autonomous` for low-risk capabilities. |
| **0** | **Default Deny** | `@grantbound/core` `denyByDefault()` — anything not explicitly permitted is refused. |

---

## 3. Solving the "Lethal Trifecta": Priority-50 External-Input Guardrails

OpenAI, Anthropic, and security researchers have identified the **Lethal Trifecta** for always-on agents:
1. Access to **private internal data** (CRM, email, Drive, internal wikis)
2. Exposure to **untrusted external content** (web pages, inbound external emails, third-party tickets/PRs)
3. Ability to **exfiltrate or mutate state** (send email, post to external URL, submit web forms, run shell `curl`, write to CRM)

```mermaid
flowchart LR
    A["1. Bot reads untrusted source<br/>(External Web / Inbound Email / Untrusted MCP)"] -->|"Arm Guardrail: externalInputGuardrail = true<br/>Record guardrail_trigger_uri"| B["2. LLM Context Compromised<br/>(Indirect Prompt Injection)"]
    B -->|"Attempts exfiltration:<br/>mail.send / computer.shell / browser.submit"| C{"Grantbound Policy Engine<br/>(Priority-50 Guardrail)"}
    C -->|"Interactive Run"| D["Escalate to Mandatory Human Review<br/>Emit HMAC-Bound Approval Card + Diff"]
    C -->|"Unattended Routine<br/>(initiator_kind='routine')"| E["HALT & Quarantine Run<br/>Notify Owner + Emit SIEM Alert"]
    B -->|"Attempts lateral move:<br/>bot.handoff(OtherBot)"| F["Transitive Guardrail Propagation<br/>OtherBot inherits externalInputGuardrail = true"]
    F --> C
```

### Formal Guardrail Invariants
1. **Automatic Guardrail Arming**: Reading any resource classified as `trust: 'untrusted'` (public web browser navigation, inbound external email, public GitHub issues, unverified MCP servers) sets `context.externalInputGuardrail = true` in the signed run assertion.
2. **Irreversible Within a Run**: Once armed, a run *cannot* disarm the guardrail itself. Only starting a fresh, clean session (or explicit human review of a sanitized artifact) resets the guardrail state.
3. **Transitive Across Multi-Bot Handoffs**: If Bot A (guardrail armed) invokes `bot.handoff` to Bot B, Bot B's signed run assertion inherits `externalInputGuardrail = true` — closing the confused-deputy bypass.
4. **Deterministic Escalation**: At Priority 50 (above all user/workspace allowlists at Priority 20–30), any capability tagged `sideEffects: ['external_message' | 'network_egress' | 'shell_exec' | 'state_mutation']` requires explicit HMAC-bound human approval. If `initiator_kind` is unattended (`routine` / `webhook`), the run pauses immediately and notifies the owner.

---

## 4. Cryptographic Approval Binding & `AuthorizedView`

To prevent TOCTOU (time-of-check to time-of-use) tampering, LLM parameter rewriting, or UI clickjacking:

1. **Two-Phase Guarded Execution**:
   - Bot calls `grantbound.prepare({ subject, capability, input, purpose, context })`.
   - Grantbound computes `inputHash = HMAC-SHA256(confirmationKey, canonicalJSON(capability + input + subject + orgId))` and stores a time-limited pending approval record.
2. **Subject-Bound Generative UI**:
   - The Control Plane projects an `AuthorizedView` for the reviewing human, minting a single-use, subject-bound `actionToken` tied to `userId + requestId + inputHash`.
   - The UI renders the exact canonical diff/parameters (never LLM-summarized text alone).
3. **Verified Execution**:
   - When the human clicks **Approve**, `grantbound.execute()` verifies the `actionToken`, `confirmedBy`, and `inputHash` byte-for-byte. If the bot alters even a single character of the recipient email or SQL query, execution fails closed.

### 4.1 Multiplayer Security Boundaries (Shared Bots & Group Channels)
Sharing bots and collaborating in group rooms creates classic confused-deputy risks unless strictly governed by Grantbound:

| Risk in Multiplayer | Grantbound Workforce Enforcement |
|---|---|
| **Credential Hijack** (Bob uses Alice's shared bot to read Alice's Gmail/Drive) | **Zero Owner-Credential Bleed**: Per-user OAuth/OBO connectors always resolve for the *active requesting actor* (`Bob`), never the bot's creator (`Alice`). Specialist Bot service accounts enforce Grantbound scope filters intersected with the requester's RBAC/ABAC groups. |
| **Memory Leakage** (Shared bot recalls Alice's private facts in Bob's chat or `#team`) | **Strict Memory Partitioning**: Personal memories are readable *only* in private 1:1 channels with that user. Multiplayer group channels can read only explicitly approved `channel`-scoped or `org`-scoped memories. |
| **Shared Browser Cookie Leakage** (Bob inherits Alice's logged-in browser session) | **Per-(User, Bot) Sandbox Isolation**: Personal shared bots never share a browser profile across users; each user interacting with a shared bot gets an isolated browser profile/microVM. |
| **Unauthorized Group Approval** (Non-approver clicks "Approve" in a group channel) | **Subject- & Role-Bound `actionToken`s**: Approval cards in multiplayer channels mint `actionToken`s strictly for authorized approvers (the requester, or members of an approver group such as `group:finance-approvers` for dual-control workflows). Non-approvers see a read-only status view. |
| **Concurrent Browser Control** (Two users fight over live screen) | **Single-Holder Control Lock**: "Take Control" acquires an audited lease lock (`computer.control_taken`) tied to one user principal; all bot inputs and other users' inputs are rejected until released. |

---

## 5. Per-Bot Hardware Isolation (Solving Grok Bot's Shared-Computer Flaw)

Grok Bot runs all of a user's bots on a *single* shared cloud computer, meaning a compromised web-research bot can read cookies and files belonging to a finance bot.

**Grantbound Workforce isolates at the per-bot level:**

| Isolation Layer | Mechanism | Guarantee |
|---|---|---|
| **Compute Kernel** | **Firecracker microVM** (production) or **gVisor `runsc`** (lightweight/dev) per Bot | Separate Linux kernel, memory space, filesystem, and Chromium profile per bot. |
| **Token Derivation** | `HMAC-SHA256(MASTER_KEY, "computer:v1:" + orgId + ":" + botId)` | Even if a bot has root inside its microVM and reads its own token, that token cannot authenticate to any other bot's microVM or the Control Plane. |
| **Zero Ambient Secrets** | Control Plane holds all DB creds, KMS keys, and OAuth tokens; microVM gets **none** | Shell/browser compromise yields zero enterprise credentials. |
| **Egress Filter Proxy** | Mandatory per-microVM HTTP/HTTPS proxy + Kubernetes `NetworkPolicy` | Supports `deny_all`, `allowlist_only` (default for enterprise), and `internal_only`. Always blocks cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`). |
| **Human Handover** | "Take Control" lock on live screen/terminal | While a human holds control (e.g., solving SSO MFA or a CAPTCHA), all bot input events are rejected at the gateway; `computer.control_taken` and `computer.control_released` are audited. |

---

## 6. Immutable, Reversible Audit Ledger & SIEM Integration

Every decision (`allow`, `deny`, `prepare`, `confirm`, `execute`, `reverse`, `handoff`, `control_taken`, `export`) writes an append-only row to `audit_events`:

- **Cryptographic Hash Chaining**: Each row includes `sha256(prev_hash || canonical_event)` per org, enabling tamper-evidence verification.
- **Full Attribution**: Records `actor_id`, `bot_id`, `initiator_kind` (`person` vs. `routine` vs. `handoff` vs. `webhook`), `credential_kind` (`sso_session`, `api_key`, `scim`), `guardrail_triggered` flag, `policy_id`, and `receipt_id`.
- **Reversible Receipts**: File writes and reversible connector mutations capture pre-image checkpoints in PostgreSQL / versioned S3, enabling one-click `grantbound.reverse(receiptId)` rollback.
- **Zero Secret Leakage**: All outputs, audit payloads, and CSV exports pass through Grantbound's secret redactor (`[REDACTED:SECRET:NAME]`) and CSV formula-injection sanitizer.
- **SIEM & WORM Export**: Native OCSF/CEF streaming to Splunk, Datadog, Microsoft Sentinel, AWS Security Lake, and immutable WORM archival to S3 Object Lock / GCS Bucket Lock.

---

## 7. Operational Safety Invariants

1. **Hard Out-of-Band Kill Switch**: Stopping a bot, routine, or entire org executes directly in the Control Plane & Supervisor — canceling the active LLM stream, revoking all active `@grantbound/core` delegation grants, terminating the microVM egress proxy, and pausing scheduled routines within < 250 ms. It **never** relies on asking the LLM to stop in chat.
2. **Soft-Delete Trash, `.harness/` Isolation & Reversible Edits**: Workspace file mutations (`workspace_write`, targeted `workspace_edit`, and governed `uploadWorkspaceFile`) capture automatic pre-write checkpoints; deletions move targets into versioned `.grantbound-trash` and `workspace_edit` is escalated under Priority-50 external-input guardrails. Internal `.harness/` harness session metadata is strictly blocked from sandbox reads/writes (`SANDBOX_HARNESS_DENIED`).
3. **Scoped Workspace Lifecycle Archival (Default 30 Days)**: Scheduled cleanup moves inactive workspaces into compressed `.gb-workspace.json.gz` bundles under `<sandboxesDir>/.archives/` and removes active directories. Archive search, file inspection, and restore enforce the exact same per-user/per-channel/role scoping as active sandboxes; updating retention settings, running org-wide cleanup, or permanently deleting archives requires Admin or Security Admin role.
4. **Budget & Loop Circuit Breakers**: Hard per-bot and per-routine daily/monthly token/spend caps and group-chat loop detection automatically pause runaway runs and alert the owner.
5. **Zero Telemetry / Zero Phone-Home**: Grantbound Workforce emits zero external product analytics, crash reports, or license check-ins. All observability stays strictly inside the customer's own Prometheus/OpenTelemetry/SIEM stack.
