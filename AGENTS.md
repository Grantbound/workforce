# Agent Guidelines — Grantbound Workforce

You are working on **Grantbound Workforce**, an open-source, firewall-ready enterprise AI coworker platform built natively on `@grantbound/core` and `@grantbound/agent-harness`.

Read [`PSP.md`](PSP.md), [`docs/system-context.md`](docs/system-context.md), and [`docs/code-map.md`](docs/code-map.md) before designing features, modifying policies, or editing packages. Keep this file concise (~80 lines); enforce rules via `@grantbound/core`, tests, and CI.

## Core Engineering Invariants

1. **Grantbound is the sole authorization boundary.** Every read, write, browser action, shell command, connector call, memory write, routine trigger, and bot-to-bot handoff MUST execute through `@grantbound/core` (`denyByDefault()`). Never add ad-hoc `if (isAdmin)` bypasses outside policy evaluation.
2. **Priority-50 External-Input Guardrails are non-negotiable.** Any untrusted external input triggers the run's external-input guardrail and transitively escalates high-risk capabilities and handoffs to `human_review`.
3. **Zero ambient secrets in sandboxes.** Bot computers (Firecracker microVMs / gVisor) must never hold database credentials, KMS keys, or raw connector OAuth tokens. All credentialed calls broker through the control plane.
4. **Zero proprietary runtime dependencies.** Everything must run 100% open-source inside an isolated VPC or air-gapped cluster using PostgreSQL, S3-compatible storage, and BYOM inference (while preserving single-node `node:sqlite` local boot).

## Repository Map

- `packages/control-plane/` — HTTP API, AG-UI SSE, 108-tool MCP server, SQLite & PostgreSQL (`SKIP LOCKED`) stores, CLI, approvals, and archival.
- `packages/bot-runtime/` — Coworker execution loop bridging `@grantbound/harness-engine` and `@grantbound/workforce-model-router`.
- `packages/model-router/` — BYOM provider routing (MLX, Ollama, Bedrock, Vertex, OpenAI, Anthropic, Gemini, vLLM), inline DLP, and spend circuit breakers.
- `packages/computer-agent/` & `packages/computer-supervisor/` — Isolated per-bot sandboxes, egress/IMDS blocking, persistent PTYs, and Takeover Lock.
- `packages/identity/` & `packages/connectors/` — 7-role RBAC, OIDC/SAML 2.0, SCIM 2.0, Slack/Teams bridges, and encrypted connector Vault.
- `apps/web/` — React + Vite desktop/mobile installable PWA.
- `deploy/` — Terraform (AWS/GCP/Azure), Helm charts, and air-gap bundle scripts.
- `docs/system-context.md`, `docs/code-map.md`, `docs/factory-cockpit.html` — Production profile, auto-generated module map, and editorial Factory Brief.
- `.agents/skills/` -> `.agents/jstack/skills/` — Vendored `jstack` Open Agent Skills (git subtree).

## Cold-Start Verification Commands

```bash
npm run check
npm run build
npm test
# Optional real-browser E2E & air-gap script check:
# npm run test:e2e && bash -n deploy/airgap/build-bundle.sh

# jstack subtree & deterministic code-map regeneration
node .agents/jstack/scripts/validate-jstack.mjs
python3 -B .agents/jstack/skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md
```

## Key Pointers & Default Workflow (`jstack-mode`)

- `docs/research/competitive-landscape.md` — Competitive analysis (Grok Bot, OpenAI Dots, Claude Cowork, CopilotKit OpenBot)
- `docs/plans/roadmap.md` — Phased delivery plan
- `docs/specs/` — Architecture, Security/Grantbound, Enterprise Connectors/BYOM, and Multi-Cloud Deployment specs
- Start non-trivial tasks via `.agents/skills/jstack-mode/SKILL.md` (`PSP.md` gate -> playbook -> proof before edit -> verification).
- Keep `.agents/jstack/` clean for subtree syncs (`git subtree pull --prefix=.agents/jstack https://github.com/jshearin01/jstack.git main --squash`). Store per-PR review surfaces in `.audit/` and throwaway mockups in `prototypes/` (both gitignored and dockerignored).
- **Human Merge Gate:** Open PRs and confirm CI passes before merging unless explicitly instructed otherwise. Merge subtree PRs with **merge commits**.
