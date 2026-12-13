# Contributing to Grantbound Workforce

Thank you for contributing to **Grantbound Workforce**!

## Prerequisites

- **Node.js `>= 22.5`** (required for built-in `node:sqlite` and native `WebSocket`)
- **npm `>= 10`**

## Local Development Workflow

```bash
npm install
npm run build
npm test          # 41 Node unit, adversarial & HTTP integration tests
npm run test:e2e  # Real-browser Playwright E2E suite
npm start
```

Open `http://127.0.0.1:4110` to walk through the clean **First-Run Setup Wizard** (create your Admin account, connect an AI model provider, and launch the Setup Architect or configure manually). To boot with pre-populated sample data instead, pass `--demo`:

```bash
npm start -- --demo
```

For hot-reloading frontend work in `apps/web`:

```bash
# Terminal 1: Control Plane API (port 4110)
npm start

# Terminal 2: Vite dev server (port 5173, proxies /api -> 127.0.0.1:4110)
npm run dev -w @grantbound/workforce-web
```

To test the stdio MCP server directly:

```bash
npm run mcp
```

## Engineering Invariants (Required for All PRs)

1. **Never bypass `@grantbound/core`.** All new tools, capabilities, channel permissions, and bridge actions must be evaluated under `denyByDefault()`.
2. **Preserve Priority-50 External-Input Guardrails.** Any new untrusted read capability must set `metadata: { trust: 'untrusted' }` and any state-mutating or outbound capability must be protected by Priority-50 escalation.
3. **Never inject credentials into sandboxes.** Keep secret resolution strictly inside `KmsSecretBroker` in the Control Plane.
4. **Zero proprietary runtime dependencies.** Everything must run cleanly offline / air-gapped with SQLite or PostgreSQL and BYOM inference.
5. **Keep UI, API, CLI & MCP in parity.** Expose new workspace management capabilities consistently across REST, CLI (`cli.ts`), and MCP (`mcp.ts`).
6. **Add tests for every security, UI, or API change.** Run `npm run build && npm test && npm run test:e2e` before opening a pull request.
