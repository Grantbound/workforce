# Grantbound Workforce

**The open-source, firewall-ready AI coworker platform, built natively on [Grantbound](https://grantbound.com).**

## Goal

The future of software is a permissions table, because agents, not humans, will control data reads, writes, and delegations. Software has to be built from the ground up around a permission structure that assumes agents are the ones operating the system.

As your product evolves, your background data structures will grow and change on your terms, while the permissions governing that data must expand across every permutation of roles, delegations, business rules, and regulations like HIPAA. Grantbound scopes that permission structure into your software and database in one consistent, expansible way. You focus on the goal of the system, the business rules, the business logic, and the database structures. Then you hand the permission structure to Grantbound so traditional UIs, generative UIs, APIs, MCP servers, and agentic surfaces can all be built off it simply, consistently, and with full control over every surface.

Grantbound Workforce applies that model to an open-source, self-hostable alternative to **Grok Bot**, **OpenAI Dots**, **Claude Cowork**, and **CopilotKit OpenBot**. It scales smoothly from a **single 16GB Mac mini M4 home/team server** (embedded `node:sqlite`, `launchd`, local MLX/Ollama, Tailscale) all the way to **multi-tenant enterprise VPCs behind your firewall** (AWS, GCP, Azure, or air-gapped on-prem) with **zero dependency on AI labs or proprietary platform backends**.

---

## Why Grantbound Workforce?

AI labs are racing to launch always-on cloud coworkers (Grok Bot, OpenAI Dots, Claude Cowork), and open-core templates (CopilotKit OpenBot) still couple enterprise governance, memory, and realtime threads to proprietary SaaS services. When agents become the primary operators reading, writing, and delegating across growing company data structures, organizations hit four blockers:

1. **Cloud & Model Lock-In**: Sensitive documents, browser sessions, regulated records (like HIPAA data), and tool credentials cannot live in an AI lab's multi-tenant cloud.
2. **Broken Isolation Boundaries**: Shared per-user computers (where every bot shares the same browser logins and filesystem) collapse least privilege.
3. **The "Lethal Trifecta" (Prompt Injection)**: Always-on agents that read internal systems, browse external content, and hold outbound channels cannot rely on probabilistic prompt-level guardrails.
4. **Bolted-On Governance**: Policy gateways bolted around an agent loop leave gaps between UIs, generative UIs, APIs, MCP tools, subagent handoffs, and audit logs.

**Grantbound Workforce solves all four by building every human and agent surface off `@grantbound/core` as its sole permission structure:**

- **100% Open Source (MIT), Scales from 16GB Mac mini M4 to Enterprise VPC**: Runs single-node on embedded `node:sqlite` + local filesystem (~350 MB RAM + auto-suspending sandboxes) or multi-replica on PostgreSQL + S3. No paid "Intelligence" cloud required.
- **Expansible Permissions Across Every Surface**: Teams own their data structures, connectors, and business rules while Grantbound scopes permissions consistently across workspace UIs, generative views, APIs, MCP tools, and multi-bot delegations, expanding cleanly for complex roles and compliance requirements like HIPAA.
- **Per-Bot Hardware Isolation**: Every bot runs in its own **Firecracker microVM**, **gVisor**, or **Apple Virtualization arm64 microVM** with strict egress allowlisting, IMDS blocking, and zero ambient credentials.
- **Deterministic Priority-50 External-Input Guardrails**: Once untrusted external content (web page, external email, third-party MCP response) enters a run, Grantbound deterministically escalates high-risk capabilities (shell, browser submit, outbound email, CRM writes, subagent handoffs) to mandatory human approval, transitively across bot-to-bot delegations.
- **Cryptographic Approval Binding & Reversible Receipts**: Every sensitive action passes `grantbound.prepare()` -> HMAC-SHA256 `inputHash` -> subject-bound `AuthorizedView` `actionToken` -> `grantbound.execute()`, emitting tamper-evident, reversible audit receipts (`grantbound.reverse()`).
- **Multiplayer Mode (Shared Bots & Group Rooms)**: Share bots with teammates (private 1:1 chats using *their* own credentials/sandbox, never yours), collaborate with multiple humans on a shared bot, or add multiple bots into a group room with `@mention` routing, role-bound approvals, and zero personal-memory bleed.
- **BYOM (Bring Your Own Model)**: Route traffic to local **Apple Silicon MLX / Ollama**, **AWS Bedrock**, **Google Vertex AI**, **Azure AI Foundry**, or self-hosted **vLLM / SGLang**, with optional Zero-Data-Retention frontier fallbacks.

---

## UI Mockups

### 1. AI Coworker Workspace & Live Isolated Computer
![Grantbound Workforce Coworker UI](docs/mockups/workspace-coworker-ui.jpg)

### 2. Enterprise Security, Policy & Audit Control Plane
![Grantbound Workforce Control Plane UI](docs/mockups/enterprise-control-plane-ui.jpg)

---

## Documentation & Specifications

| Document | Description |
|---|---|
| [Competitive Landscape Research](docs/research/competitive-landscape.md) | Deep analysis of Grok Bot, OpenAI Dots, Claude Cowork, and CopilotKit OpenBot vs. Grantbound Workforce |
| [Implementation Roadmap](docs/plans/roadmap.md) | Phased execution plan (Phases 0–5) from core runtime to multi-cloud Terraform/Helm & compliance |
| [System Architecture Spec](docs/specs/architecture.md) | Control plane, computer plane, data plane, durable queue, realtime streaming, and monorepo topology |
| [Security & Grantbound Kernel Spec](docs/specs/security-and-grantbound.md) | Formal capability model, Priority-50 external-input guardrails, HMAC confirmations, microVM isolation, and audit |
| [Enterprise Connectors & BYOM Spec](docs/specs/enterprise-connectors.md) | SSO/SAML/OIDC, SCIM 2.0, M365/Google/Slack/Salesforce/Jira/Snowflake connectors, KMS/Vault, and BYOM router |
| [Firewall & Multi-Cloud Deployment Spec](docs/specs/deployment.md) | Reference architectures for AWS VPC, GCP VPC, Azure VNet, and Air-Gapped On-Premises |
| [Interactive Visual Explainer](docs/explainers/grantbound-workforce-explainer.html) | Self-contained interactive HTML architecture explorer, competitive matrix, and guardrail simulator |

---

## Planned Monorepo Layout

```text
grantbound-workforce/
├── apps/
│   ├── web/                  # React + Vite workspace & admin control plane (AuthorizedView native)
│   └── desktop/              # Optional Electron thin client for OS notifications & local-folder bridge
├── packages/
│   ├── control-plane/        # Hono API, SSE/WebSocket hub, Grantbound policy & receipt engine, PG queue
│   ├── bot-runtime/          # Built on @grantbound/harness-engine; multi-bot loop, routines, handoffs
│   ├── computer-supervisor/  # Firecracker microVM / gVisor lifecycle manager + egress filter proxy
│   ├── computer-agent/       # Headed/headless Chromium, PTY terminal, workspace FS inside microVM
│   ├── model-router/         # VPC-native BYOM router (Bedrock, Vertex, Foundry, vLLM, OpenAI/Anthropic)
│   ├── connectors/           # Enterprise OAuth/OBO & MCP connector catalog + KMS/Vault secret broker
│   └── identity/             # OIDC/SAML SSO, SCIM 2.0 directory sync, per-bot & specialist identities
├── deploy/
│   ├── docker/               # Local & single-node Docker Compose (PostgreSQL + MinIO + gVisor)
│   ├── helm/                 # Production Kubernetes Helm chart (NetworkPolicies, PodSecurity)
│   └── terraform/            # AWS (EKS/VPC/Bedrock/KMS), GCP (GKE/VPC/Vertex/KMS), Azure (AKS)
└── docs/                     # Research, roadmap, technical specs, mockups, and visual explainers
```

---

## License

MIT — see [LICENSE](LICENSE). Built on `@grantbound/core` and `@grantbound/agent-harness` ([grantbound.com](https://grantbound.com)).
