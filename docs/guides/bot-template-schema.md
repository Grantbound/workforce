# Portable Bot Template Schema (`.gb-bot.yaml`)

Every AI coworker in Grantbound Workforce can be exported and version-controlled as a declarative `.gb-bot.yaml` manifest for GitOps PR reviews and migration between a single-node Mac mini M4 and enterprise Kubernetes clusters.

## Example `.gb-bot.yaml`

```yaml
apiVersion: grantbound.workforce/v1
kind: BotTemplate
metadata:
  name: "Deal Desk Bot"
  slug: "deal-desk"
  botKind: "specialist"
spec:
  rolePrompt: "You review enterprise deals, draft CRM updates, and obey Grantbound approval policies."
  egressPolicy: "allowlist_only"
  dailyBudgetUsd: 10
  dailyBudgetTokens: 500000
  allowedCapabilities:
    - "workspace_read"
    - "workspace_write"
    - "workspace_delete"
    - "external_inbox_read"
    - "mail_send"
    - "computer_navigate"
    - "connector_search_tools"
    - "connector_invoke"
```

## CLI Export & Import

```bash
# Export an existing bot
node packages/control-plane/dist/src/cli.js bot export bot_deal_desk > deal-desk.gb-bot.yaml

# Import a bot template
node packages/control-plane/dist/src/cli.js bot import deal-desk.gb-bot.yaml usr_alice
```

## REST API

- `GET /api/v1/orgs/:orgId/bots/:botId/yaml` — exports `.gb-bot.yaml`
- `POST /api/v1/orgs/:orgId/bots/import-yaml` — `{ "yaml": "...", "ownerUserId": "usr_alice" }`
