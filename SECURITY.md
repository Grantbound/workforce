# Security Policy — Grantbound Workforce

## Core Security Invariants

Grantbound Workforce is built on deterministic capability-based security powered by `@grantbound/core` (`denyByDefault()`). The following invariants are strictly enforced across every release:

1. **Grantbound is the sole authorization boundary.** Every capability discovery, policy decision, channel permission check (`approvalPolicy`, `allowedCapabilities` ceiling, `requireApprovalForAllWrites`, `allowBotHandoffs`, `memoryScope`), approval confirmation, delegation grant, Slack/Teams bridge action, MCP tool call, and audit receipt executes through `@grantbound/core`.
2. **Priority-50 External-Input Guardrails are non-negotiable.** Once untrusted external content (external email, untrusted webpage, third-party MCP output, or external Slack/Teams sender under `guardrail_p50`) enters a channel or run, high-risk capabilities (`workspace_write`, `workspace_delete`, `mail_send`, `computer_shell`, `connector_invoke`, and bot handoffs) deterministically escalate to mandatory `human_review`, and unattended routines/webhooks are halted outright. Guardrail state is persisted across restarts and propagated transitively across handoffs.
3. **Zero ambient secrets in sandboxes.** Bot computers run with scrubbed environments (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TERM`, proxy vars only), unique per-(org, bot, scope) derived HMAC tokens, unconditional cloud IMDS (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`) blocking, and fail-closed AES-256-GCM KMS/Vault secret brokering in the Control Plane (covering model keys, MCP server tokens, and Slack/Teams bridge credentials).
4. **Persistent cryptographic approvals & verified webhooks.** HMAC `confirmationKey` and `assertionSigningKey` are derived from the persisted `0600` `vault.key` (or `GRANTBOUND_MASTER_KEY`) so pending approval `actionToken`s verify reliably across Control Plane restarts while rejecting forged hashes/tokens. Slack webhooks enforce `X-Slack-Signature` HMAC-SHA256 with 5-minute replay protection; Teams webhooks support timing-safe shared-secret verification.
5. **Fail-closed boot & tamper-evident audit.** Unauthenticated single-user mode is refused on public internet URLs (`assertSafeAuthBoot`), deactivated users fail closed across UI and messaging bridges, and all audit entries are SHA-256 hash-chained with formula-safe CSV, OCSF, and CEF exports.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead:
- Report privately via GitHub Security Advisories for `Grantbound/workforce`, or
- Email `security@grantbound.com` with steps to reproduce, affected package/file, and impact assessment.

We aim to acknowledge reports within 24 hours and publish a patched release with regression tests in `packages/control-plane/test/` as quickly as possible.
