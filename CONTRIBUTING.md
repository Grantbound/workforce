# Contributing to Grantbound Workforce

Thank you for contributing to **Grantbound Workforce**!

## Prerequisites

- **Node.js `>= 22.5`** (required for built-in `node:sqlite`)
- **npm `>= 10`**

## Local Development Workflow

```bash
npm install
npm run build
npm test
npm start
```

Open `http://127.0.0.1:4110` to explore the seeded demo workspace (`Alice Chen (Admin)` and `Bob Rivera (RevOps)`).

For hot-reloading frontend work in `apps/web`:

```bash
# Terminal 1: Control Plane API (port 4110)
npm start

# Terminal 2: Vite dev server (port 5173, proxies /api -> 127.0.0.1:4110)
npm run dev -w @grantbound/workforce-web
```

## Engineering Invariants (Required for All PRs)

1. **Never bypass `@grantbound/core`.** All new tools/capabilities must be registered via `defineCapability()` and evaluated under `denyByDefault()`.
2. **Preserve Priority-50 External-Input Guardrails.** Any new untrusted read capability must set `metadata: { trust: 'untrusted' }` and any state-mutating or outbound capability must be protected by Priority-50 escalation.
3. **Never inject credentials into sandboxes.** Keep secret resolution strictly inside `KmsSecretBroker` in the Control Plane.
4. **Zero proprietary runtime dependencies.** Everything must run cleanly offline / air-gapped with SQLite or PostgreSQL and BYOM inference.
5. **Add tests for every security or API change.** Run `npm run build && npm test` before opening a pull request.
