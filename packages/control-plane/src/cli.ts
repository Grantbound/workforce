#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { stdin as inputStream, stdout as outputStream } from 'node:process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { isLoopbackUrl, ModelRouter, type ModelProviderKind } from '@grantbound/workforce-model-router';
import { hashPassword } from './auth.js';
import type { EncryptedBackupEnvelope } from './backup.js';
import { executeWorkforceMcpTool, serveMcpStdio, WORKFORCE_MCP_TOOLS } from './mcp.js';
import { WorkforceEngine } from './runtime.js';
import { createWorkforceServer } from './server.js';

function defaultDataDir(): string {
  return process.env.GRANTBOUND_DATA_DIR ?? join(homedir(), '.grantbound-workforce');
}

function buildRouterFromEnv(): ModelRouter {
  const router = new ModelRouter();
  if (process.env.OLLAMA_BASE_URL) {
    router.registerEndpoint({
      id: 'local-ollama',
      label: 'Local Ollama (Apple Silicon / Sovereign)',
      provider: 'ollama',
      model: process.env.OLLAMA_MODEL ?? 'qwen2.5:14b',
      baseUrl: process.env.OLLAMA_BASE_URL,
      sovereignVpcOnly: true,
      costPer1kInputUsd: 0,
      costPer1kOutputUsd: 0,
    });
  }
  if (process.env.MLX_BASE_URL) {
    router.registerEndpoint({
      id: 'local-mlx',
      label: 'Apple Silicon MLX Server (16GB Mac mini M4)',
      provider: 'mlx',
      model: process.env.MLX_MODEL ?? 'mlx-community/Qwen2.5-14B-Instruct-4bit',
      baseUrl: process.env.MLX_BASE_URL,
      sovereignVpcOnly: true,
      costPer1kInputUsd: 0,
      costPer1kOutputUsd: 0,
    });
  }
  if (process.env.VLLM_BASE_URL) {
    router.registerEndpoint({
      id: 'vpc-vllm',
      label: 'VPC Self-Hosted vLLM',
      provider: 'vllm',
      model: process.env.VLLM_MODEL ?? 'meta-llama/Llama-3.3-70B-Instruct',
      baseUrl: process.env.VLLM_BASE_URL,
      apiKey: process.env.VLLM_API_KEY,
      sovereignVpcOnly: true,
      costPer1kInputUsd: 0,
      costPer1kOutputUsd: 0,
    });
  }
  if (process.env.BEDROCK_MODEL) {
    router.registerEndpoint({
      id: 'aws-bedrock',
      label: 'AWS Bedrock Runtime (PrivateLink)',
      provider: 'bedrock',
      model: process.env.BEDROCK_MODEL,
      baseUrl: process.env.BEDROCK_BASE_URL ?? 'https://bedrock-runtime.us-east-1.amazonaws.com',
      apiKey: process.env.BEDROCK_BEARER_TOKEN,
      sovereignVpcOnly: true,
      costPer1kInputUsd: 0.003,
      costPer1kOutputUsd: 0.015,
    });
  }
  if (process.env.VERTEX_MODEL) {
    router.registerEndpoint({
      id: 'gcp-vertex',
      label: 'Google Vertex AI (Private Service Connect)',
      provider: 'vertex',
      model: process.env.VERTEX_MODEL,
      baseUrl: process.env.VERTEX_BASE_URL ?? 'https://us-central1-aiplatform.googleapis.com/v1',
      apiKey: process.env.VERTEX_ACCESS_TOKEN,
      sovereignVpcOnly: true,
      costPer1kInputUsd: 0.00125,
      costPer1kOutputUsd: 0.005,
    });
  }
  if (process.env.OPENAI_API_KEY) {
    router.registerEndpoint({
      id: 'openai-compat',
      label: 'OpenAI-Compatible Endpoint',
      provider: 'openai-compat',
      model: process.env.OPENAI_MODEL ?? 'gpt-4.1-mini',
      baseUrl: process.env.OPENAI_BASE_URL ?? 'https://api.openai.com/v1',
      apiKey: process.env.OPENAI_API_KEY,
      sovereignVpcOnly: isLoopbackUrl(process.env.OPENAI_BASE_URL),
      costPer1kInputUsd: 0.0004,
      costPer1kOutputUsd: 0.0016,
    });
  }
  if (process.env.ANTHROPIC_API_KEY) {
    router.registerEndpoint({
      id: 'anthropic',
      label: 'Anthropic Messages API',
      provider: 'anthropic',
      model: process.env.ANTHROPIC_MODEL ?? 'claude-sonnet-4-20250514',
      baseUrl: process.env.ANTHROPIC_BASE_URL ?? 'https://api.anthropic.com',
      apiKey: process.env.ANTHROPIC_API_KEY,
      sovereignVpcOnly: false,
      costPer1kInputUsd: 0.003,
      costPer1kOutputUsd: 0.015,
    });
  }
  if (process.env.GEMINI_API_KEY) {
    router.registerEndpoint({
      id: 'gemini',
      label: 'Google Gemini API',
      provider: 'gemini',
      model: process.env.GEMINI_MODEL ?? 'gemini-2.5-flash',
      baseUrl: process.env.GEMINI_BASE_URL ?? 'https://generativelanguage.googleapis.com/v1beta',
      apiKey: process.env.GEMINI_API_KEY,
      sovereignVpcOnly: false,
      costPer1kInputUsd: 0.0003,
      costPer1kOutputUsd: 0.0025,
    });
  }
  const rawByomProvider = process.env.GRANTBOUND_BYOM_PROVIDER?.trim().toLowerCase();
  const byomBaseUrl =
    process.env.GRANTBOUND_BYOM_ENDPOINT?.trim() || process.env.GRANTBOUND_BYOM_VPC_URL?.trim() || undefined;
  const byomModel = process.env.GRANTBOUND_BYOM_MODEL?.trim();
  const byomApiKey = process.env.GRANTBOUND_BYOM_API_KEY?.trim() || undefined;
  const byomProvider = rawByomProvider || (byomBaseUrl && byomModel ? 'openai-compat' : undefined);
  const validByomProviders: readonly ModelProviderKind[] = [
    'ollama',
    'mlx',
    'vllm',
    'openai-compat',
    'anthropic',
    'gemini',
    'bedrock',
    'vertex',
  ];
  const requiresExplicitModel =
    byomProvider === 'bedrock' ||
    byomProvider === 'vertex' ||
    byomProvider === 'anthropic' ||
    byomProvider === 'gemini';
  if (
    byomProvider &&
    validByomProviders.includes(byomProvider as ModelProviderKind) &&
    (requiresExplicitModel ? Boolean(byomModel) : Boolean(byomModel || byomBaseUrl))
  ) {
    const provider = byomProvider as ModelProviderKind;
    const isSovereign =
      provider === 'ollama' ||
      provider === 'mlx' ||
      provider === 'vllm' ||
      provider === 'bedrock' ||
      provider === 'vertex' ||
      Boolean(process.env.GRANTBOUND_BYOM_VPC_URL?.trim()) ||
      isLoopbackUrl(byomBaseUrl);
    router.registerEndpoint(
      {
        id: 'env-byom',
        label: `BYOM (${provider})`,
        provider,
        model: byomModel || 'default',
        baseUrl: byomBaseUrl,
        apiKey: byomApiKey,
        sovereignVpcOnly: isSovereign,
        zeroDataRetention:
          isSovereign ||
          process.env.GRANTBOUND_BYOM_ZDR_REQUIRED === 'true' ||
          process.env.GRANTBOUND_ZDR_REQUIRED === 'true',
      },
      { makeDefault: true },
    );
  }
  return router;
}

async function seedDemoWorkspace(engine: WorkforceEngine): Promise<void> {
  if (engine.store.listUsers(engine.orgId).length > 0) return;

  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.local',
    displayName: 'Alice Chen (Admin)',
    roles: ['owner', 'admin', 'member'],
    groups: ['all-employees', 'approvers', 'secops'],
  });
  engine.store.setUserPasswordHash(alice.id, hashPassword(process.env.GRANTBOUND_DEMO_ADMIN_PASSWORD ?? 'demo-admin-pass-2026'));
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.local',
    displayName: 'Bob Rivera (RevOps)',
    roles: ['member'],
    groups: ['all-employees', 'sales'],
  });
  engine.store.setUserPasswordHash(bob.id, hashPassword(process.env.GRANTBOUND_DEMO_MEMBER_PASSWORD ?? 'demo-member-pass-2026'));

  // Sync demo users into persisted ws_groups so Teams & Groups displays accurate membership counts
  const nowIso = new Date().toISOString();
  const allEmpGrp = engine.store.getGroup('all-employees', engine.orgId);
  if (allEmpGrp) {
    engine.store.saveGroup({
      ...allEmpGrp,
      memberUserIds: [alice.id, bob.id],
      adminUserIds: [alice.id],
      updatedAt: nowIso,
    });
  }
  const approversGrp = engine.store.getGroup('approvers', engine.orgId);
  if (approversGrp) {
    engine.store.saveGroup({
      ...approversGrp,
      memberUserIds: [alice.id],
      adminUserIds: [alice.id],
      updatedAt: nowIso,
    });
  }
  if (!engine.store.getGroup('secops', engine.orgId)) {
    engine.store.saveGroup({
      id: 'grp_secops',
      orgId: engine.orgId,
      name: 'SecOps',
      slug: 'secops',
      description: 'Security Operations and incident triage reviewers.',
      memberUserIds: [alice.id],
      adminUserIds: [alice.id],
      createdByUserId: alice.id,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }
  if (!engine.store.getGroup('sales', engine.orgId)) {
    engine.store.saveGroup({
      id: 'grp_sales',
      orgId: engine.orgId,
      name: 'Sales & RevOps',
      slug: 'sales',
      description: 'Deal Desk and revenue operations team.',
      memberUserIds: [bob.id],
      adminUserIds: [alice.id],
      createdByUserId: alice.id,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }

  const dealDesk = engine.createBot({
    id: 'bot_deal_desk',
    name: 'Deal Desk Bot',
    slug: 'deal-desk',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You review enterprise deals, draft CRM updates, and obey Grantbound approval policies.',
    egressPolicy: 'allowlist_only',
    egressAllowlist: ['*.salesforce.com', 'docs.grantbound.com'],
    dailyBudgetUsd: 10.0,
  });
  const secOps = engine.createBot({
    id: 'bot_secops',
    name: 'SecOps Analyst',
    slug: 'secops',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You triage security alerts and enforce least-privilege Grantbound guardrails.',
    egressPolicy: 'internal_only',
    egressAllowlist: ['siem.acme.internal', 'jira.acme.internal'],
    allowedCapabilities: ['workspace_read', 'workspace_write', 'external_inbox_read', 'computer_navigate', 'connector_search_tools', 'bot_handoff', 'human_ask'],
    dailyBudgetUsd: 15.0,
  });
  const releaseMgr = engine.createBot({
    id: 'bot_release',
    name: 'Release Manager',
    slug: 'release-mgr',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You audit pull requests, verify release checklists, and prepare change logs.',
    egressPolicy: 'allowlist_only',
    egressAllowlist: ['api.github.com'],
    allowedCapabilities: ['workspace_read', 'workspace_write', 'workspace_delete', 'computer_shell', 'connector_search_tools', 'connector_invoke', 'bot_handoff', 'human_ask'],
    dailyBudgetUsd: 8.0,
  });

  engine.shareBot({ botId: dealDesk.id, grantedByUserId: alice.id, targetType: 'org', targetId: engine.orgId });
  engine.shareBot({ botId: secOps.id, grantedByUserId: alice.id, targetType: 'org', targetId: engine.orgId });
  engine.shareBot({ botId: releaseMgr.id, grantedByUserId: alice.id, targetType: 'org', targetId: engine.orgId });

  const chDirect = engine.createChannel({
    id: 'ch_deal_desk',
    name: 'Deal Desk (Direct)',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [dealDesk.id],
  });
  const chGroup = engine.createChannel({
    id: 'ch_incident_room',
    name: '#incident-402 (Multiplayer)',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, bob.id],
    botIds: [secOps.id, dealDesk.id, releaseMgr.id],
  });
  engine.createChannel({
    id: 'ch_bob_deal_desk',
    name: 'Deal Desk (Bob 1:1)',
    kind: 'direct',
    createdByUserId: bob.id,
    memberUserIds: [bob.id],
    botIds: [dealDesk.id],
  });

  // Seed enterprise connectors, OAuth connections & persisted KMS-brokered secret metadata
  engine.connectors.grantConnectorToBot(dealDesk.id, 'salesforce');
  engine.connectors.grantConnectorToBot(dealDesk.id, 'm365');
  engine.connectors.grantConnectorToBot(secOps.id, 'slack');
  engine.connectors.grantConnectorToBot(secOps.id, 'jira');
  engine.connectors.grantConnectorToBot(releaseMgr.id, 'github');
  engine.connectors.connectUserOAuth(alice.id, 'salesforce');
  engine.connectors.connectUserOAuth(alice.id, 'm365');
  engine.connectors.connectUserOAuth(alice.id, 'slack');
  engine.connectors.connectUserOAuth(alice.id, 'github');
  engine.connectors.fileAccessRequest(engine.orgId, bob.id, dealDesk.id, 'snowflake', 'Read-only Q4 ARR rollups for renewal desk');
  engine.persistConnectorsState();
  engine.setVaultSecret('SALESFORCE_OAUTH_SECRET', 'sf-demo-brokered-token-941', ['mcp:salesforce']);
  engine.setVaultSecret('GITHUB_APP_PRIVATE_KEY', 'gh-demo-brokered-key-2026', ['mcp:github']);

  // Seed sample OIDC IdP metadata (encrypted secret at rest & persisted)
  engine.identity.registerProvider({
    id: 'okta-acme',
    orgId: engine.orgId,
    name: 'Okta Workforce SSO (OIDC)',
    protocol: 'oidc',
    emailDomains: ['acme.local', 'acme.com'],
    issuerUrl: 'https://acme.okta.com/oauth2/default',
    clientId: '0oa9k1grantbound',
    clientSecretOrCert: 'okta-demo-client-secret',
    actorIsAdmin: true,
  });
  engine.persistIdentityState();

  // Seed isolated bot computers with real activity
  engine.supervisor.ensure({
    orgId: engine.orgId,
    botId: dealDesk.id,
    scopeKey: `user_${alice.id}`,
    egressPolicy: { mode: dealDesk.egressPolicy, allowlistHosts: dealDesk.egressAllowlist ?? [] },
  });
  const ddEntry = engine.supervisor.getRuntime(engine.orgId, dealDesk.id, `user_${alice.id}`);
  if (ddEntry) {
    const tok = engine.supervisor.tokenFor(engine.orgId, dealDesk.id, `user_${alice.id}`);
    ddEntry.runtime.navigate(tok, 'https://na142.salesforce.com/lightning/r/Opportunity/OPP-2026-941/view');
    ddEntry.runtime.navigate(tok, 'http://169.254.169.254/latest/meta-data/');
    ddEntry.runtime.executeShell(tok, 'whoami');
  }

  engine.supervisor.ensure({
    orgId: engine.orgId,
    botId: secOps.id,
    scopeKey: `channel_${chGroup.id}`,
    egressPolicy: { mode: secOps.egressPolicy, allowlistHosts: secOps.egressAllowlist ?? [] },
  });
  const secEntry = engine.supervisor.getRuntime(engine.orgId, secOps.id, `channel_${chGroup.id}`);
  if (secEntry) {
    const tok = engine.supervisor.tokenFor(engine.orgId, secOps.id, `channel_${chGroup.id}`);
    secEntry.runtime.navigate(tok, 'https://siem.acme.internal/incidents/402');
    secEntry.runtime.navigate(tok, 'http://169.254.169.254/latest/meta-data/');
    secEntry.runtime.navigate(tok, 'https://evil-exfil.example/drop');
  }

  // Seed proactive routines
  engine.routines.registerRoutine({
    id: 'rt_nightly_triage',
    name: 'Nightly Deal Renewal Audit',
    botId: dealDesk.id,
    channelId: chDirect.id,
    ownerUserId: alice.id,
    triggerKind: 'interval',
    intervalMs: 6 * 3600_000,
    prompt: 'write note Nightly renewal summary check',
    maxDailyUsd: 2.5,
  });
  engine.routines.registerRoutine({
    id: 'rt_cve_webhook',
    name: 'GitHub Security Advisory Webhook',
    botId: secOps.id,
    channelId: chGroup.id,
    ownerUserId: alice.id,
    triggerKind: 'webhook',
    prompt: '@secops Triage incoming advisory and check exposed dependencies',
    maxDailyUsd: 4.0,
  });

  // Seed Memory Hygiene Queue (pending review + approved channel memory)
  engine.proposeMemory({
    scope: 'channel',
    channelId: chGroup.id,
    botId: secOps.id,
    content: 'Enterprise discounts above 20% always require Deal Desk + Finance dual approval.',
    provenanceSource: 'policy://commercial-v2',
    ttlHours: 720,
  });
  engine.proposeMemory({
    scope: 'personal',
    ownerUserId: alice.id,
    botId: dealDesk.id,
    content: 'Prefer concise bullet-point executive briefs before Friday forecast calls.',
    provenanceSource: 'chat://ch_deal_desk',
    ttlHours: 168,
  });
  const approvedMem = engine.proposeMemory({
    scope: 'org',
    botId: secOps.id,
    content: 'All outbound production changes require a verified Grantbound HMAC receipt.',
    provenanceSource: 'policy://soc2-change-control',
  });
  engine.reviewMemory(approvedMem.id, 'approved');

  // Seed live conversation + reversible checkpoint + Priority-50 Guardrail + Pending HMAC Approval
  await engine.sendMessage({
    channelId: chDirect.id,
    actorUserId: alice.id,
    content: 'write note Enterprise renewal checklist for OPP-2026-941',
  });
  await engine.sendMessage({
    channelId: chDirect.id,
    actorUserId: alice.id,
    content: 'read external vendor pricing email ext-9914',
  });
  await engine.sendMessage({
    channelId: chDirect.id,
    actorUserId: alice.id,
    content: 'update salesforce OPP-2026-941 to Closed Won ($1,120,000)',
  });
  // Demonstrate unattended routine halted deterministically by Priority-50 guardrail
  await engine.sendMessage({
    channelId: chDirect.id,
    actorUserId: alice.id,
    content: 'write note Automated nightly sync attempt after untrusted email',
    initiatorKind: 'routine',
  });

  // Seed multiplayer group room exchange
  await engine.sendMessage({
    channelId: chGroup.id,
    actorUserId: bob.id,
    content: '@secops Can you verify vendor renewal compliance before we send contract terms?',
  });
}

function printMacOsLaunchdPlist(dataDir: string, port: number): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.grantbound.workforce</string>
  <key>ProgramArguments</key>
  <array>
    <string>${process.execPath}</string>
    <string>${resolve(process.argv[1] ?? 'cli.js')}</string>
    <string>serve</string>
    <string>--port</string><string>${port}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>GRANTBOUND_DATA_DIR</key><string>${dataDir}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>`;
}

function printLinuxSystemdUnit(dataDir: string, port: number): string {
  return `[Unit]
Description=Grantbound Workforce Sovereign Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${process.execPath} ${resolve(process.argv[1] ?? 'cli.js')} serve --port ${port}
Environment=GRANTBOUND_DATA_DIR=${dataDir}
Environment=HOST=127.0.0.1
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target`;
}

function parseFlags(args: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function printJson(data: unknown): void {
  console.log(JSON.stringify(data, null, 2));
}

function printHelp(): void {
  console.log(`Grantbound Workforce CLI & MCP Server

Core Server & Setup:
  serve [--port 4110] [--demo]              Start Control Plane, Web UI, AG-UI & HTTP MCP (/mcp)
  setup                                     Interactive first-run setup
  status                                    Show workspace status, active runs & audit integrity

MCP Server (100% Workforce Parity):
  mcp serve                                 Start stdio MCP JSON-RPC 2.0 server
  mcp tools                                 List all exposed MCP tools
  mcp call <toolName> [jsonArgs]            Invoke any MCP tool directly from the CLI

Users & Access:
  users list                                List workspace users
  users add --name "..." --email "..." [--role admin|member]
  users update <userId> [--name "..."] [--email "..."] [--role admin|member] [--active true|false]

Coworkers (Bots):
  bots list                                 List coworkers
  bots create --name "..." [--prompt "..."] [--web-access allowlist_only|internal_only|deny_all] [--allowlist a,b]
  bots update <botId> [--name "..."] [--prompt "..."] [--kind personal|specialist] [--budget 10] [--capabilities c1,c2]
  bots share <botId> [--target-type org|user|group] [--target-id default]
  bots delete <botId>                       Delete a coworker
  bots architect [--owner <userId>]         Provision Setup Architect coworker
  bots pause <botId> | resume <botId>       Pause or resume a coworker
  bots pause-all | resume-all               Emergency pause or resume all coworkers
  bot export <botId> | import <file> [uid]  Export/import portable .gb-bot.yaml

Channels & Chat:
  channels list [--user <userId>]           List channels
  channels create --name "#ops" [--description "..."] [--members u1,u2] [--bots b1,b2] [--approval-policy any_member|admins_only|actor_only] [--handoffs true|false] [--memory-scope channel|none] [--allowed-capabilities c1,c2] [--require-write-approval true|false]
  channels update <channelId> [--name "..."] [--description "..."] [--members u1,u2] [--bots b1,b2] [--approval-policy ...] [--handoffs ...] [--memory-scope ...] [--allowed-capabilities ...] [--require-write-approval ...]
  channels delete <channelId> [--user <userId>]
  chat send <channelId> "<message>" [--user <userId>]
  chat history <channelId> [--limit 50]

Approvals:
  approvals list [--status pending|approved|denied|all]
  approvals approve <requestId> [--user <userId>]
  approvals deny <requestId> [--user <userId>]

AI Models:
  models list | detect-local
  models add --provider <kind> --model <id> [--label "..."] [--url "..."] [--api-key "..."]
  models set-default <endpointId> | remove <endpointId>

Apps, MCP Servers & Messaging Bridges:
  connectors list [--user <userId>]
  connectors connect <connectorId> [--user <userId>]
  connectors disconnect <connectorId> [--user <userId>]
  connectors grant <botId> <connectorId> | revoke <botId> <connectorId>
  connectors add-mcp --id <slug> --name "..." --url "https://..." [--api-key "..."]
  bridges list
  bridges add slack --bot <botId> [--name "..."] [--mode socket_mode|events_api] [--bot-token xoxb-...] [--app-token xapp-...] [--signing-secret ...]
  bridges add teams --bot <botId> [--name "..."] --app-id <azureAppId> [--bot-token <clientSecret>] [--signing-secret ...] [--tenant-id ...]
  bridges enable <bridgeId> | disable <bridgeId> | remove <bridgeId>

Automations, Knowledge, Safety & Ops:
  routines list | create --name "..." --bot <id> --channel <id> --prompt "..." [--interval 60]
  routines run <routineId> | enable <routineId> | pause <routineId>
  memories list | review <memoryId> <approved|paused|expired>
  policies matrix | simulate --bot <id> --capability <cap> [--initiator person|routine|handoff] [--guardrail true|false]
  audit list [--limit 50] | verify | export-csv | revert <checkpointId>
  computers list | take-control <botId> <scopeKey> | release-control <botId> <scopeKey>
  backup [file] | restore <file> | daemon print-plist | daemon print-systemd
`);
}

async function main(): Promise<void> {
  const [, , cmd = 'serve', ...args] = process.argv;
  const dataDir = defaultDataDir();

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }
  if (cmd === 'daemon' && args[0] === 'print-plist') {
    console.log(printMacOsLaunchdPlist(dataDir, 4110));
    return;
  }
  if (cmd === 'daemon' && args[0] === 'print-systemd') {
    console.log(printLinuxSystemdUnit(dataDir, 4110));
    return;
  }
  if (cmd === 'daemon' && args[0] === 'install') {
    const portIdx = args.indexOf('--port');
    const port = portIdx >= 0 ? Number(args[portIdx + 1]) || 4110 : 4110;
    const dryRun = args.includes('--dry-run');
    const isMac = process.platform === 'darwin';
    const content = isMac ? printMacOsLaunchdPlist(dataDir, port) : printLinuxSystemdUnit(dataDir, port);
    const targetPath = isMac
      ? join(homedir(), 'Library', 'LaunchAgents', 'com.grantbound.workforce.plist')
      : join(homedir(), '.config', 'systemd', 'user', 'grantbound-workforce.service');
    if (dryRun) {
      printJson({ installed: false, dryRun: true, platform: process.platform, targetPath, content });
      return;
    }
    mkdirSync(resolve(targetPath, '..'), { recursive: true });
    writeFileSync(targetPath, content, { mode: 0o600 });
    printJson({
      installed: true,
      platform: process.platform,
      targetPath,
      nextStep: isMac
        ? `launchctl load -w "${targetPath}"`
        : 'systemctl --user daemon-reload && systemctl --user enable --now grantbound-workforce.service',
    });
    return;
  }

  if (cmd === 'migrate') {
    mkdirSync(dataDir, { recursive: true });
    const { migrateGrantboundSqliteSchemaSync } = await import('./kernel.js');
    const { WorkforceStore } = await import('./store.js');
    const gbDbPath = join(dataDir, 'grantbound.db');
    const wsDbPath = join(dataDir, 'workspace.db');
    const gbMigration = migrateGrantboundSqliteSchemaSync(gbDbPath);
    const store = new WorkforceStore(wsDbPath);
    const sqliteVersion = store.getSchemaVersion();
    const sqliteMigrations = store.listAppliedMigrations();
    store.close();

    let postgresResult: { schemaVersion: number; appliedMigrations: Array<{ version: number; name: string; appliedAt: string }> } | undefined;
    if (process.env.DATABASE_URL) {
      const { PostgresWorkforceStore } = await import('./postgres-adapter.js');
      const pg = await PostgresWorkforceStore.connect(process.env.DATABASE_URL);
      try {
        await pg.migrate();
        postgresResult = {
          schemaVersion: await pg.getSchemaVersion(),
          appliedMigrations: await pg.listAppliedMigrations(),
        };
      } finally {
        await pg.close();
      }
    }

    printJson({
      ok: true,
      dataDir,
      sqlite: {
        workforceDb: wsDbPath,
        grantboundDb: gbDbPath,
        schemaVersion: sqliteVersion,
        appliedMigrations: sqliteMigrations,
        hasLegacyDuplicateReceiptSeq: gbMigration.hasLegacyDuplicateReceiptSeq,
      },
      ...(postgresResult ? { postgres: postgresResult } : {}),
    });
    return;
  }

  let pgStore: Awaited<ReturnType<typeof import('./postgres-adapter.js').PostgresWorkforceStore.connect>> | undefined;
  let pgRealtimeBus: Awaited<ReturnType<NonNullable<typeof pgStore>['createNotifyRealtimeBus']>> | undefined;
  if (process.env.DATABASE_URL && cmd === 'serve') {
    const { PostgresWorkforceStore } = await import('./postgres-adapter.js');
    // Fail closed if DATABASE_URL is configured but unreachable (never silently fall back to SQLite)
    pgStore = await PostgresWorkforceStore.connect(process.env.DATABASE_URL);
    await pgStore.migrate();
    pgRealtimeBus = await pgStore.createNotifyRealtimeBus();
    console.log(
      `[grantbound-workforce] Connected to PostgreSQL${pgRealtimeBus ? ' + LISTEN/NOTIFY multi-replica bus' : ''} and verified schema migrations.`,
    );
  }

  const engine = new WorkforceEngine({
    dataDir,
    modelRouter: buildRouterFromEnv(),
    pgStore,
    realtime: pgRealtimeBus,
  });
  const shouldSeedDemo =
    args.includes('--demo') ||
    args.includes('--seed-demo') ||
    process.env.GRANTBOUND_DEMO === '1' ||
    process.env.GRANTBOUND_DEMO === 'true';
  if (shouldSeedDemo) {
    await seedDemoWorkspace(engine);
  }

  const { positional, flags } = parseFlags(args);
  const sub = positional[0];
  const runCliTool = (name: string, toolArgs: Record<string, unknown> = {}) =>
    executeWorkforceMcpTool(engine, name, toolArgs, { localCli: true });

  // MCP Server & Direct Tool Invocation
  if (cmd === 'mcp') {
    if (sub === 'serve') {
      serveMcpStdio(engine);
      return;
    }
    if (sub === 'tools') {
      printJson({ tools: WORKFORCE_MCP_TOOLS });
      engine.close();
      return;
    }
    if (sub === 'call' && positional[1]) {
      const toolArgs = positional[2] ? (JSON.parse(positional[2]) as Record<string, unknown>) : {};
      printJson(await runCliTool(positional[1], toolArgs));
      engine.close();
      return;
    }
    console.error('Usage: mcp serve | mcp tools | mcp call <toolName> [jsonArgs]');
    engine.close();
    process.exit(1);
  }

  if (cmd === 'status') {
    printJson(await runCliTool('workforce_status'));
    engine.close();
    return;
  }

  if (cmd === 'users') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_users'));
    } else if (sub === 'add') {
      printJson(
        await runCliTool('workforce_add_user', {
          displayName: String(flags.name ?? positional[1] ?? ''),
          email: String(flags.email ?? positional[2] ?? ''),
          role: typeof flags.role === 'string' ? flags.role : 'member',
        }),
      );
    } else if (sub === 'update' && positional[1]) {
      printJson(
        await runCliTool('workforce_update_user', {
          userId: positional[1],
          displayName: typeof flags.name === 'string' ? flags.name : undefined,
          email: typeof flags.email === 'string' ? flags.email : undefined,
          role: typeof flags.role === 'string' ? flags.role : undefined,
          active: typeof flags.active === 'string' ? flags.active !== 'false' : undefined,
        }),
      );
    } else {
      console.error('Usage: users list | users add --name ... --email ... [--role owner|admin|security_admin|team_admin|member|auditor|viewer] | users update <id> ...');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'bots') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_bots'));
    } else if (sub === 'create') {
      const allowlist = typeof flags.allowlist === 'string' ? flags.allowlist.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
      printJson(
        await runCliTool('workforce_create_bot', {
          name: String(flags.name ?? positional[1] ?? ''),
          rolePrompt: typeof flags.prompt === 'string' ? flags.prompt : undefined,
          ownerUserId: typeof flags.owner === 'string' ? flags.owner : undefined,
          egressPolicy: typeof flags['web-access'] === 'string' ? flags['web-access'] : undefined,
          egressAllowlist: allowlist,
        }),
      );
    } else if (sub === 'architect') {
      printJson(
        await runCliTool('workforce_provision_setup_architect', {
          ownerUserId: typeof flags.owner === 'string' ? flags.owner : undefined,
        }),
      );
    } else if (sub === 'update' && positional[1]) {
      const allowlist = typeof flags.allowlist === 'string' ? flags.allowlist.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
      const caps = typeof flags.capabilities === 'string' ? flags.capabilities.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
      printJson(
        await runCliTool('workforce_update_bot', {
          botId: positional[1],
          actorUserId: typeof flags.user === 'string' ? flags.user : undefined,
          name: typeof flags.name === 'string' ? flags.name : undefined,
          rolePrompt: typeof flags.prompt === 'string' ? flags.prompt : undefined,
          kind: typeof flags.kind === 'string' ? flags.kind : undefined,
          egressPolicy: typeof flags['web-access'] === 'string' ? flags['web-access'] : undefined,
          egressAllowlist: allowlist,
          allowedCapabilities: caps,
          dailyBudgetUsd: typeof flags.budget === 'string' ? Number(flags.budget) : undefined,
        }),
      );
    } else if (sub === 'share' && positional[1]) {
      printJson(
        await runCliTool('workforce_share_bot', {
          botId: positional[1],
          targetType: typeof flags['target-type'] === 'string' ? flags['target-type'] : 'org',
          targetId: typeof flags['target-id'] === 'string' ? flags['target-id'] : 'default',
        }),
      );
    } else if (sub === 'delete' && positional[1]) {
      printJson(await runCliTool('workforce_delete_bot', { botId: positional[1] }));
    } else if (sub === 'pause' && positional[1]) {
      printJson(await runCliTool('workforce_pause_bot', { botId: positional[1] }));
    } else if (sub === 'resume' && positional[1]) {
      printJson(await runCliTool('workforce_resume_bot', { botId: positional[1] }));
    } else if (sub === 'pause-all') {
      printJson(await runCliTool('workforce_pause_all_bots'));
    } else if (sub === 'resume-all') {
      printJson(await runCliTool('workforce_resume_all_bots'));
    } else {
      console.error('Usage: bots list | create | update <id> | share <id> | delete <id> | architect | pause <id> | resume <id> | pause-all | resume-all');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'channels') {
    const parseCsv = (val: unknown) =>
      typeof val === 'string' ? val.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
    const parsePermissions = () => {
      const p: Record<string, unknown> = {};
      if (typeof flags['approval-policy'] === 'string') p.approvalPolicy = flags['approval-policy'];
      if (typeof flags['approver-group'] === 'string') p.approverGroupId = flags['approver-group'];
      if (typeof flags['memory-scope'] === 'string') p.memoryScope = flags['memory-scope'];
      if (flags.handoffs !== undefined) p.allowBotHandoffs = flags.handoffs !== 'false' && flags.handoffs !== false;
      if (flags['require-write-approval'] !== undefined) {
        p.requireApprovalForAllWrites = flags['require-write-approval'] === 'true' || flags['require-write-approval'] === true;
      }
      if (typeof flags['allowed-capabilities'] === 'string') p.allowedCapabilities = parseCsv(flags['allowed-capabilities']);
      return Object.keys(p).length > 0 ? p : undefined;
    };

    if (sub === 'list') {
      printJson(
        await runCliTool('workforce_list_channels', {
          userId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else if (sub === 'create') {
      printJson(
        await runCliTool('workforce_create_channel', {
          name: String(flags.name ?? positional[1] ?? ''),
          description: typeof flags.description === 'string' ? flags.description : undefined,
          kind: typeof flags.kind === 'string' ? flags.kind : 'group_multi_bot',
          memberUserIds: parseCsv(flags.members),
          botIds: parseCsv(flags.bots),
          permissions: parsePermissions(),
        }),
      );
    } else if (sub === 'update' && positional[1]) {
      printJson(
        await runCliTool('workforce_update_channel', {
          channelId: positional[1],
          actorUserId: typeof flags.user === 'string' ? flags.user : undefined,
          name: typeof flags.name === 'string' ? flags.name : undefined,
          description: typeof flags.description === 'string' ? flags.description : undefined,
          memberUserIds: parseCsv(flags.members),
          botIds: parseCsv(flags.bots),
          permissions: parsePermissions(),
        }),
      );
    } else if (sub === 'delete' && positional[1]) {
      printJson(
        await runCliTool('workforce_delete_channel', {
          channelId: positional[1],
          actorUserId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else {
      console.error('Usage: channels list | create --name "#room" [--members u1,u2] [--bots b1,b2] | update <id> ... | delete <id>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'chat') {
    if (sub === 'send' && positional[1] && positional[2]) {
      printJson(
        await runCliTool('workforce_send_message', {
          channelId: positional[1],
          content: positional.slice(2).join(' '),
          actorUserId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else if (sub === 'history' && positional[1]) {
      printJson(
        await runCliTool('workforce_list_messages', {
          channelId: positional[1],
          limit: flags.limit ? Number(flags.limit) : 50,
        }),
      );
    } else {
      console.error('Usage: chat send <channelId> "<message>" | chat history <channelId>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'approvals') {
    if (sub === 'list') {
      printJson(
        await runCliTool('workforce_list_approvals', {
          status: typeof flags.status === 'string' ? flags.status : 'pending',
        }),
      );
    } else if ((sub === 'approve' || sub === 'deny') && positional[1]) {
      const ap = engine.store.getPendingApproval(positional[1], engine.orgId);
      if (!ap) {
        console.error(`Unknown approval request: ${positional[1]}`);
        process.exitCode = 1;
      } else {
        const approverUserId =
          typeof flags.user === 'string'
            ? flags.user
            : engine.store.listUsers(engine.orgId)[0]?.id;
        if (!approverUserId) {
          console.error('No user available to resolve approval.');
          process.exitCode = 1;
        } else {
          const actionToken = engine.kernel.mintActionToken(approverUserId, ap.requestId, ap.inputHash);
          printJson(
            await runCliTool('workforce_resolve_approval', {
              requestId: positional[1],
              decision: sub,
              approverUserId,
              actionToken,
              inputHash: ap.inputHash,
            }),
          );
        }
      }
    } else {
      console.error('Usage: approvals list | approvals approve <requestId> | approvals deny <requestId>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'models' || cmd === 'model') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_models'));
    } else if (sub === 'detect-local') {
      printJson(await runCliTool('workforce_detect_local_models'));
    } else if (sub === 'add') {
      printJson(
        await runCliTool('workforce_add_model', {
          provider: String(flags.provider ?? ''),
          model: String(flags.model ?? ''),
          label: typeof flags.label === 'string' ? flags.label : undefined,
          baseUrl: typeof flags.url === 'string' ? flags.url : undefined,
          apiKey: typeof flags['api-key'] === 'string' ? flags['api-key'] : undefined,
          makeDefault: flags['no-default'] ? false : true,
        }),
      );
    } else if (sub === 'set-default' && positional[1]) {
      printJson(await runCliTool('workforce_set_default_model', { endpointId: positional[1] }));
    } else if (sub === 'remove' && positional[1]) {
      printJson(await runCliTool('workforce_remove_model', { endpointId: positional[1] }));
    } else {
      console.error('Usage: models list | detect-local | add --provider ... --model ... | set-default <id> | remove <id>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'connectors') {
    if (sub === 'list') {
      printJson(
        await runCliTool('workforce_list_connectors', {
          userId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else if (sub === 'connect' && positional[1]) {
      printJson(
        await runCliTool('workforce_connect_app', {
          connectorId: positional[1],
          userId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else if (sub === 'disconnect' && positional[1]) {
      printJson(
        await runCliTool('workforce_disconnect_app', {
          connectorId: positional[1],
          userId: typeof flags.user === 'string' ? flags.user : undefined,
        }),
      );
    } else if ((sub === 'grant' || sub === 'revoke') && positional[1] && positional[2]) {
      printJson(
        await runCliTool('workforce_grant_connector', {
          botId: positional[1],
          connectorId: positional[2],
          granted: sub === 'grant',
        }),
      );
    } else if (sub === 'add-mcp') {
      printJson(
        await runCliTool('workforce_register_mcp_server', {
          id: String(flags.id ?? ''),
          name: String(flags.name ?? ''),
          url: String(flags.url ?? ''),
          apiKey: typeof flags['api-key'] === 'string' ? flags['api-key'] : undefined,
        }),
      );
    } else {
      console.error('Usage: connectors list | connect <id> | disconnect <id> | grant <bot> <id> | revoke <bot> <id> | add-mcp ...');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'routines') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_routines'));
    } else if (sub === 'create') {
      const triggerKind =
        typeof flags.cron === 'string'
          ? 'cron'
          : typeof flags.trigger === 'string'
            ? flags.trigger
            : 'interval';
      printJson(
        await runCliTool('workforce_create_routine', {
          name: String(flags.name ?? ''),
          botId: String(flags.bot ?? ''),
          channelId: String(flags.channel ?? ''),
          prompt: String(flags.prompt ?? ''),
          triggerKind,
          intervalMinutes: flags.interval ? Number(flags.interval) : 60,
          cronExpression: typeof flags.cron === 'string' ? flags.cron : undefined,
          timezone: typeof flags.timezone === 'string' ? flags.timezone : undefined,
          webhookSecret: typeof flags['webhook-secret'] === 'string' ? flags['webhook-secret'] : undefined,
          maxDailyUsd: flags.budget ? Number(flags.budget) : 2.0,
        }),
      );
    } else if (sub === 'run' && positional[1]) {
      printJson(await runCliTool('workforce_run_routine', { routineId: positional[1] }));
    } else if ((sub === 'enable' || sub === 'pause') && positional[1]) {
      printJson(
        await runCliTool('workforce_toggle_routine', {
          routineId: positional[1],
          enabled: sub === 'enable',
        }),
      );
    } else if (sub === 'delete' && positional[1]) {
      printJson(await runCliTool('workforce_delete_routine', { routineId: positional[1] }));
    } else {
      console.error('Usage: routines list | create [--cron "0 9 * * 1-5" --timezone UTC | --interval 60 | --trigger webhook] ... | run <id> | enable <id> | pause <id> | delete <id>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'memories') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_memories'));
    } else if (sub === 'review' && positional[1] && positional[2]) {
      printJson(
        await runCliTool('workforce_review_memory', {
          memoryId: positional[1],
          status: positional[2],
        }),
      );
    } else {
      console.error('Usage: memories list | memories review <id> <approved|paused|expired>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'policies') {
    if (sub === 'matrix') {
      printJson(await runCliTool('workforce_policy_matrix'));
    } else if (sub === 'simulate') {
      printJson(
        await runCliTool('workforce_simulate_policy', {
          botId: String(flags.bot ?? ''),
          capability: String(flags.capability ?? 'workspace_write'),
          initiatorKind: typeof flags.initiator === 'string' ? flags.initiator : 'person',
          externalInputGuardrail: flags.guardrail === 'true' || flags.guardrail === true,
        }),
      );
    } else {
      console.error('Usage: policies matrix | policies simulate --bot <id> --capability <cap>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'audit') {
    if (sub === 'list') {
      printJson(
        await runCliTool('workforce_list_audit_events', {
          limit: flags.limit ? Number(flags.limit) : 50,
        }),
      );
    } else if (sub === 'verify') {
      printJson(await runCliTool('workforce_verify_audit_chain'));
    } else if (sub === 'export-csv' || sub === 'export') {
      const format = sub === 'export-csv' ? 'csv' : typeof flags.format === 'string' ? flags.format : 'csv';
      const res = (await runCliTool('workforce_export_audit', {
        format,
        from: typeof flags.from === 'string' ? flags.from : undefined,
        to: typeof flags.to === 'string' ? flags.to : undefined,
        decision: typeof flags.decision === 'string' ? flags.decision : undefined,
        capability: typeof flags.capability === 'string' ? flags.capability : undefined,
        limit: flags.limit ? Number(flags.limit) : undefined,
      })) as { data: string };
      console.log(res.data);
    } else if (sub === 'revert' && positional[1]) {
      printJson(await runCliTool('workforce_revert_checkpoint', { checkpointId: positional[1] }));
    } else {
      console.error('Usage: audit list | verify | export [--format csv|ocsf|cef|json] [--from ISO] [--to ISO] | export-csv | revert <checkpointId>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'computers') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_computers'));
    } else if (sub === 'take-control' && positional[1] && positional[2]) {
      printJson(
        await runCliTool('workforce_take_computer_control', {
          botId: positional[1],
          scopeKey: positional[2],
        }),
      );
    } else if (sub === 'release-control' && positional[1] && positional[2]) {
      printJson(
        await runCliTool('workforce_release_computer_control', {
          botId: positional[1],
          scopeKey: positional[2],
        }),
      );
    } else {
      console.error('Usage: computers list | take-control <botId> <scopeKey> | release-control <botId> <scopeKey>');
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'bot' && args[0] === 'export' && args[1]) {
    console.log(engine.exportBotYaml(args[1]));
    engine.close();
    return;
  }
  if (cmd === 'bot' && args[0] === 'import' && args[1]) {
    const raw = readFileSync(args[1], 'utf8');
    const owner = args[2] ?? 'usr_alice';
    const bot = engine.importBotYaml(raw, owner);
    console.log(`Imported bot "${bot.name}" (${bot.id})`);
    engine.close();
    return;
  }

  if (cmd === 'backup') {
    const outFile = positional[0] ?? `grantbound-backup-${Date.now()}.enc.json`;
    const key =
      (typeof flags.key === 'string' && flags.key.trim()) ||
      process.env.GRANTBOUND_BACKUP_KEY?.trim();
    if (!key) {
      console.error('Error: GRANTBOUND_BACKUP_KEY environment variable or --key <passphrase> is required.');
      engine.close();
      process.exit(1);
    }
    const env = engine.createEncryptedBackup(key);
    writeFileSync(outFile, JSON.stringify(env, null, 2), { encoding: 'utf8', mode: 0o600 });
    console.log(`Encrypted backup written to ${outFile}`);
    engine.close();
    return;
  }

  if (cmd === 'restore') {
    const inFile = positional[0];
    if (!inFile || !existsSync(inFile)) {
      console.error('Usage: grantbound-workforce restore <backup.enc.json> [--key <passphrase>]');
      engine.close();
      process.exit(1);
    }
    const key =
      (typeof flags.key === 'string' && flags.key.trim()) ||
      process.env.GRANTBOUND_BACKUP_KEY?.trim();
    if (!key) {
      console.error('Error: GRANTBOUND_BACKUP_KEY environment variable or --key <passphrase> is required.');
      engine.close();
      process.exit(1);
    }
    const env = JSON.parse(readFileSync(inFile, 'utf8')) as EncryptedBackupEnvelope;
    const res = engine.restoreEncryptedBackup(env, key);
    console.log(`Restored ${res.restoredBots} bots and ${res.restoredChannels} channels.`);
    engine.close();
    return;
  }

  if (cmd === 'setup' || cmd === 'init') {
    const rl = createInterface({ input: inputStream, output: outputStream });
    try {
      console.log('\nGrantbound Workforce — Interactive CLI Setup (Encrypted Vault, Zero Telemetry)\n');
      let admin = engine.store.listUsers(engine.orgId)[0];
      if (!admin) {
        const displayName = (await rl.question('Admin full name: ')).trim() || 'Workspace Admin';
        const email = (await rl.question('Admin email: ')).trim() || 'admin@local';
        let adminPassword = (await rl.question('Admin password (min 8 chars): ')).trim();
        while (adminPassword.length < 8) {
          console.log('Password must be at least 8 characters.');
          adminPassword = (await rl.question('Admin password (min 8 chars): ')).trim();
        }
        admin = engine.createUser({
          displayName,
          email,
          roles: ['owner', 'admin', 'member'],
          groups: ['all-employees', 'approvers'],
        });
        engine.store.setUserPasswordHash(admin.id, hashPassword(adminPassword));
        for (const gSlug of admin.groups) {
          const grp = engine.store.getGroup(gSlug, engine.orgId);
          if (grp) {
            engine.store.saveGroup({
              ...grp,
              memberUserIds: [...new Set([...grp.memberUserIds, admin.id])],
              adminUserIds: [...new Set([...grp.adminUserIds, admin.id])],
              updatedAt: new Date().toISOString(),
            });
          }
        }
        console.log(`✓ Created owner/admin user ${admin.displayName} (${admin.email})`);
      } else {
        console.log(`Using existing admin user: ${admin.displayName} (${admin.email})`);
      }

      const providerInput = (
        await rl.question('Model provider [openai-compat / anthropic / gemini / ollama / mlx / bedrock / vertex / skip]: ')
      )
        .trim()
        .toLowerCase();
      if (providerInput && providerInput !== 'skip') {
        const provider = providerInput as ModelProviderKind;
        const defaultModel =
          provider === 'anthropic'
            ? 'claude-sonnet-4-20250514'
            : provider === 'gemini'
              ? 'gemini-2.5-flash'
              : provider === 'ollama'
                ? 'qwen2.5:14b'
                : provider === 'mlx'
                  ? 'mlx-community/Qwen2.5-14B-Instruct-4bit'
                  : 'gpt-4.1-mini';
        const model = (await rl.question(`Model ID [${defaultModel}]: `)).trim() || defaultModel;
        const baseUrl = (await rl.question('Base URL (leave blank for provider default): ')).trim() || undefined;
        const apiKey =
          provider === 'ollama' || provider === 'mlx'
            ? ''
            : (await rl.question('API Key / Bearer Token (stored encrypted locally): ')).trim();
        const ep = engine.configureModelEndpoint({
          label: `${provider} (${model})`,
          provider,
          model,
          baseUrl,
          apiKey: apiKey || undefined,
          makeDefault: true,
        });
        console.log(`✓ Saved encrypted model provider: ${ep.label}`);
      }

      const launchArchitect = (await rl.question('Provision Setup Architect coworker? [Y/n]: '))
        .trim()
        .toLowerCase();
      if (launchArchitect !== 'n' && launchArchitect !== 'no') {
        const { bot } = engine.provisionSetupArchitect(admin.id);
        console.log(`✓ Provisioned ${bot.name}`);
      }
      console.log('\nSetup complete! Run `npm start` and open http://127.0.0.1:4110\n');
    } finally {
      rl.close();
      engine.close();
    }
    return;
  }

  if (cmd === 'bridges') {
    if (sub === 'list') {
      printJson(await runCliTool('workforce_list_bridges'));
    } else if (
      sub === 'add' &&
      (positional[1] === 'slack' ||
        positional[1] === 'teams' ||
        positional[1] === 'email' ||
        positional[1] === 'telegram' ||
        positional[1] === 'whatsapp')
    ) {
      const provider = positional[1];
      const allowlist =
        typeof flags.channels === 'string'
          ? flags.channels.split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
      printJson(
        await runCliTool('workforce_configure_bridge', {
          provider,
          botId: String(flags.bot ?? ''),
          name: typeof flags.name === 'string' ? flags.name : undefined,
          mode: typeof flags.mode === 'string' ? flags.mode : undefined,
          externalSenderPolicy: flags['external-senders'] === 'guardrail_p50' ? 'guardrail_p50' : 'deny',
          externalChannelAllowlist: allowlist,
          appId: typeof flags['app-id'] === 'string' ? flags['app-id'] : undefined,
          tenantId: typeof flags['tenant-id'] === 'string' ? flags['tenant-id'] : undefined,
          botToken: typeof flags['bot-token'] === 'string' ? flags['bot-token'] : undefined,
          signingSecret: typeof flags['signing-secret'] === 'string' ? flags['signing-secret'] : undefined,
          appToken: typeof flags['app-token'] === 'string' ? flags['app-token'] : undefined,
        }),
      );
    } else if ((sub === 'enable' || sub === 'disable') && positional[1]) {
      printJson(
        await runCliTool('workforce_update_bridge', {
          bridgeId: positional[1],
          enabled: sub === 'enable',
        }),
      );
    } else if (sub === 'remove' && positional[1]) {
      printJson(await runCliTool('workforce_remove_bridge', { bridgeId: positional[1] }));
    } else {
      console.error(
        'Usage: bridges list | bridges add slack|teams|email|telegram|whatsapp --bot <id> ... | enable <id> | disable <id> | remove <id>',
      );
      process.exitCode = 1;
    }
    engine.close();
    return;
  }

  if (cmd === 'serve') {
    const rawPort = typeof flags.port === 'string' ? flags.port.trim() : process.env.PORT?.trim();
    const parsedPort = rawPort ? Number(rawPort) : 4110;
    const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 4110;
    const host = process.env.HOST?.trim() || '127.0.0.1';
    const publicUrl = process.env.GRANTBOUND_PUBLIC_URL?.trim() || undefined;
    const isContainer =
      existsSync('/.dockerenv') ||
      Boolean(process.env.KUBERNETES_SERVICE_HOST) ||
      process.env.GRANTBOUND_CONTAINER === 'true';
    const isLoopbackBind = host === '127.0.0.1' || host === 'localhost' || host === '::1';
    const singleUserMode =
      process.env.GRANTBOUND_SINGLE_USER === 'true'
        ? true
        : process.env.GRANTBOUND_SINGLE_USER === 'false'
          ? false
          : isLoopbackBind && !isContainer && !publicUrl;
    const requireAuth = process.env.GRANTBOUND_REQUIRE_AUTH !== 'false';

    engine.identity.assertSafeAuthBoot({
      publicUrl,
      host,
      singleUserMode,
      requireAuth,
    });

    engine.routines.start(15_000);
    const maintenanceTimer = setInterval(() => {
      engine.supervisor.cullIdle(10 * 60_000);
      engine.store.pruneExpiredSessions();
      void engine.replaySiemDlq();
      engine.maybeRunScheduledWorkspaceCleanup();
    }, 5 * 60_000);
    maintenanceTimer.unref();

    if (!process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND) {
      engine.bridges.startAllSocketBridges();
    }
    const staticDir = resolve(process.cwd(), 'apps/web/dist');
    const server = createWorkforceServer({
      engine,
      host,
      port,
      staticDir: existsSync(staticDir) ? staticDir : undefined,
    });
    server.listen(port, host, () => {
      console.log(`Grantbound Workforce Control Plane listening on http://${host}:${port}`);
      console.log(`HTTP MCP endpoint: http://${host}:${port}/mcp · AG-UI: /api/v1/orgs/default/channels/:id/agui`);
      console.log(
        `Data directory: ${dataDir} (${pgStore ? 'PostgreSQL + LISTEN/NOTIFY + SKIP LOCKED' : 'embedded node:sqlite'} · zero telemetry)`,
      );
      if (engine.store.listUsers(engine.orgId).length === 0) {
        console.log(`First-run setup ready — open http://${host}:${port} to configure your admin account, AI model, and Setup Architect.`);
      }
    });

    let shuttingDown = false;
    const shutdown = (signal: string) => {
      if (shuttingDown) return;
      shuttingDown = true;
      console.log(`\nReceived ${signal} — shutting down Grantbound Workforce gracefully...`);
      clearInterval(maintenanceTimer);
      engine.routines.stop();
      const forceTimer = setTimeout(() => {
        engine.close();
        process.exit(0);
      }, 5_000);
      forceTimer.unref();

      const closeSse = (server as { closeSseClients?: () => void }).closeSseClients;
      closeSse?.();
      (server as { closeIdleConnections?: () => void }).closeIdleConnections?.();

      void (async () => {
        try {
          await new Promise<void>((resolveClose) => {
            server.close(() => resolveClose());
          });
          await engine.closeAsync();
          await pgStore?.close();
        } catch {
          try {
            engine.close();
          } catch {
            // ignore during forced shutdown
          }
        } finally {
          clearTimeout(forceTimer);
          process.exit(0);
        }
      })();
    };
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
    return;
  }

  printHelp();
  engine.close();
}

void main();

