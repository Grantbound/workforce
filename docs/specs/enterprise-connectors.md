# Technical Specification: Enterprise Connectors, Identity & BYOM Router

**Status**: Draft v1.0  
**Scope**: SSO/SAML/OIDC, SCIM 2.0, Specialist Bot Identities, KMS/Vault Secret Broker, Connector Catalog, MCP Governance, and Sovereign BYOM Model Routing

---

## 1. Enterprise Identity & Access Management (`packages/identity`)

### 1.1 SSO (SAML 2.0 & OIDC)
- **Supported IdPs**: Microsoft Entra ID, Okta, Google Workspace, Ping Identity, OneLogin, Keycloak, and any standards-compliant OIDC/SAML 2.0 provider.
- **Domain-Based Routing**: Multi-tenant email domain discovery routes users automatically to their organization's configured IdP.
- **Hardened Storage**: IdP client secrets and SAML signing certificates are envelope-encrypted at rest via KMS/CMEK (never plaintext JSON in PostgreSQL).
- **Fail-Closed Production Boot**: If no IdP is configured, the server refuses to start on any non-loopback address unless explicitly in local single-user dev mode.

### 1.2 SCIM 2.0 Provisioning & Instant Offboarding
- Full `/scim/v2/Users` and `/scim/v2/Groups` endpoints for automated lifecycle management.
- **Group-Driven Policy Binding**: IdP groups (`eng-prod`, `finance-approvers`, `secops`) map directly to Grantbound `Subject.attributes.groups` for ABAC capability policies and network egress tiers.
- **Instant Deprovisioning**: When a user is deactivated in Okta/Entra ID:
  1. All active web/API sessions are immediately invalidated (`identity_revoked` NOTIFY).
  2. All user-granted OAuth/OBO connector tokens are revoked and purged.
  3. All running personal bot microVMs are stopped and suspended.
  4. All active routines owned by the user are paused and flagged for manager reassignment.

### 1.3 Personal Bots vs. Specialist Organizational Bots
Inspired by OpenAI's Personal vs. Specialist Dots — but governed natively via Grantbound:
- **Personal Bot**: Owned by an individual employee; inherits an attenuated subset of that employee's permissions; uses per-user OAuth/OBO tokens.
- **Specialist Bot**: Provisioned by IT/Admins to own an organizational function (e.g., *SecOps Triage Bot*, *Deal Desk Bot*, *IT Helpdesk Bot*). Has its own cryptographic principal (`bot:specialist:...`), IT-managed service credentials (stored in KMS/Vault), dedicated Slack/Teams/email identity, RBAC visibility rules, and hard monthly token/compute budgets.

---

## 2. KMS / Vault Secret Broker & CMEK (`packages/connectors`)

Grantbound Workforce supports **Customer-Managed Encryption Keys (CMEK)** out of the box — something cloud AI lab workspaces frequently restrict or exclude:

| Provider | Envelope Key Encryption (KMS) | External Secret Reference |
|---|---|---|
| **AWS** | AWS KMS (`kms:GenerateDataKey`, `kms:Decrypt`) | AWS Secrets Manager |
| **GCP** | Cloud KMS | GCP Secret Manager |
| **Azure** | Azure Key Vault (HSM-backed) | Azure Key Vault Secrets |
| **On-Prem / Hybrid** | HashiCorp Vault Transit Engine | HashiCorp Vault KV v2 |
| **Local Dev** | AES-256-GCM master key (`0600`) | Encrypted local envelope |

### Capability-Scoped Secret Injection
- Every secret is registered as a `restricted` Grantbound resource (`secret:<NAME>`) with an explicit `--allow` target list (e.g., `mcp:salesforce`, `connector:github`).
- Secrets are **never** returned by APIs, **never** placed in microVM environment variables, and **never** injected into LLM prompts.
- All tool outputs, logs, and audit events pass through automatic secret scrubbing (`[REDACTED:SECRET:<NAME>]`).

---

## 3. Enterprise Connector & MCP Architecture

### 3.1 Connector Authorization Modes
Each connector explicitly declares its credential model:
1. **Per-User OAuth 2.0 / OBO (On-Behalf-Of)**: Bot acts strictly with the requesting user's scoped OAuth token (e.g., Google Drive, Gmail, Microsoft Graph, Notion, Jira). The bot can *never* see a document the human cannot see.
2. **Admin-Approved Shared Service Account**: Used for Specialist Bots (e.g., ServiceNow ticket intake, Datadog alert triage) with strict Grantbound row/scope filters and mandatory admin sign-off.
3. **Self-Service Access Request Workflow**: If a user asks a bot to use a disabled or ungranted connector, the server returns a deterministic state (`not_connected`, `not_granted`, `disabled`, `pending_admin_approval`) and lets the user file a one-click `AccessRequest` routed to IT admins.

### 3.2 First-Party Enterprise Connector Catalog

| Category | Connectors | Key Guarded Capabilities |
|---|---|---|
| **Collaboration & Email** | Microsoft 365 (Graph: Mail, Calendar, Teams, SharePoint), Google Workspace (Gmail, Drive, Calendar), Slack | `read` (free/scoped), `draft` (low risk), `send`/`post_external` (`explicit` confirmation + Guardrail P50) |
| **Engineering & DevOps** | GitHub Enterprise, GitLab Self-Managed, Jira, Confluence, Linear, PagerDuty, Datadog | `issue.read`, `pr.comment`, `pr.merge` (`explicit`), `incident.ack` |
| **CRM & Revenue** | Salesforce, HubSpot, Zendesk, Gong | `record.read` (PII redacted), `opportunity.update` (`prepare` + diff + `explicit`) |
| **IT & HR Systems** | ServiceNow, Okta (Read-Only / Ticketed), Workday | `ticket.triage`, `access.request` (`explicit` + dual approval) |
| **Data & Analytics** | Snowflake, Google BigQuery, Databricks, Read-Only PostgreSQL | `sql.query` (strict read-only role, row limits, column-level `Projector.redact()`) |
| **Custom Internal APIs** | Any internal **MCP (Model Context Protocol)** server over private VPC HTTP/SSE | Admin allowlist, URL/SSRF validation, unknown tools classified as `write` + `explicit` by default |

### 3.3 Dynamic Tool Narrowing (500+ Enterprise Tools)
Enterprise bots connected to Salesforce, M365, and Jira can easily hold 300+ tools, degrading LLM tool selection and hitting provider limits:
- **Skill-Scoped Discovery**: Skills declare the subset of capabilities they require; before a turn, the runtime intersects skill tools with Grantbound's `discover()` grants.
- **Deferred `search_tools`**: When a bot holds >40 tools, non-core tools wait behind a single `search_tools` capability. Discovering a tool via search still enforces full Grantbound `execute()` policy and audit — narrowing is purely for model accuracy, never a security boundary.

---

## 4. Sovereign BYOM (Bring Your Own Model) Router (`packages/model-router`)

Enterprises deploy Grantbound Workforce specifically to avoid lock-in to any single AI lab. The BYOM Model Router abstracts inference behind a policy-governed internal gateway:

```mermaid
flowchart LR
    Bot["Bot Runtime"] --> Router["BYOM Model Router"]
    Router --> DLP["Optional Inline DLP / PII Redactor<br/>(Presidio / Custom Regex)"]
    DLP --> Policy{"Org & Data-Classification<br/>Routing Policy"}
    Policy -->|"Confidential / Restricted<br/>(VPC-Only)"| VPC["VPC-Private Cloud Inference<br/>AWS Bedrock · GCP Vertex AI · Azure Foundry"]
    Policy -->|"Air-Gapped / Sovereign<br/>(On-Prem GPU)"| Local["Self-Hosted Open Weights<br/>vLLM · SGLang · Ollama<br/>(Llama / Qwen / DeepSeek / Mistral)"]
    Policy -->|"Public / Approved ZDR<br/>(Optional)"| Frontier["ZDR Frontier APIs<br/>(Anthropic / OpenAI / xAI)"]
```

### Key Router Capabilities
- **Data-Classification-Aware Routing**: Resources tagged `sensitivity: 'restricted'` in `@grantbound/core` can be hard-pinned to VPC-only (Bedrock/Vertex) or on-prem (vLLM, Ollama, MLX, or sovereign loopback `openai-compat`) models, mathematically preventing restricted data from ever leaving the firewall.
- **Zero-Data-Retention (ZDR) Enforcement**: Admin toggle to block any provider endpoint without a verified ZDR contract/header.
- **Per-Org / Per-Bot Budgets & Rate Limits**: Hard token and dollar caps per day/month on unattended routines to prevent runaway loops.
- **Model Tiering**: Assign fast/cheap local models for tool-narrowing and routine classification, and frontier/VPC models for complex reasoning.
