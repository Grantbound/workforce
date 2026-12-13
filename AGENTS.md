# Agent Guidelines — Grantbound Workforce

You are working on **Grantbound Workforce**, an open-source, firewall-ready enterprise AI coworker platform built natively on `@grantbound/core` and `@grantbound/agent-harness`.

## Core Engineering Invariants

1. **Grantbound is the sole authorization boundary.** Every read, write, browser action, shell command, connector call, memory write, routine trigger, and bot-to-bot handoff MUST execute through `@grantbound/core` (`denyByDefault()`). Never add ad-hoc `if (isAdmin)` bypasses outside policy evaluation.
2. **Priority-50 External-Input Guardrails are non-negotiable.** Any untrusted external input triggers the run's external-input guardrail and transitively escalates high-risk capabilities and handoffs to `human_review`.
3. **Zero ambient secrets in sandboxes.** Bot computers (Firecracker microVMs / gVisor) must never hold database credentials, KMS keys, or raw connector OAuth tokens. All credentialed calls broker through the control plane.
4. **Zero proprietary runtime dependencies.** Everything must run 100% open-source inside an isolated VPC or air-gapped cluster using PostgreSQL, S3-compatible storage, and BYOM inference.

## Key Pointers

- `docs/research/competitive-landscape.md` — Competitive analysis (Grok Bot, OpenAI Dots, Claude Cowork, CopilotKit OpenBot)
- `docs/plans/roadmap.md` — Phased delivery plan
- `docs/specs/` — Architecture, Security/Grantbound, Enterprise Connectors/BYOM, and Multi-Cloud Deployment specs
