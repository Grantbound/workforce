#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { stdin as inputStream, stdout as outputStream } from 'node:process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { ModelRouter, type ModelProviderKind } from '@grantbound/workforce-model-router';
import type { EncryptedBackupEnvelope } from './backup.js';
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
      sovereignVpcOnly: Boolean(process.env.OPENAI_BASE_URL?.includes('127.0.0.1')),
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
  return router;
}

async function seedDemoWorkspace(engine: WorkforceEngine): Promise<void> {
  if (engine.store.listUsers(engine.orgId).length > 0) return;

  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.local',
    displayName: 'Alice Chen (Admin)',
    roles: ['admin', 'member'],
    groups: ['all-employees', 'approvers', 'secops'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.local',
    displayName: 'Bob Rivera (RevOps)',
    roles: ['member'],
    groups: ['all-employees', 'sales'],
  });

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
    allowedCapabilities: ['workspace_read', 'workspace_write', 'external_inbox_read', 'computer_navigate', 'connector_search_tools'],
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
    allowedCapabilities: ['workspace_read', 'workspace_write', 'workspace_delete', 'computer_shell', 'connector_search_tools', 'connector_invoke'],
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

  // Seed enterprise connectors, OAuth connections & KMS-brokered secret metadata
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
  engine.vault.setSecret(engine.orgId, 'SALESFORCE_OAUTH_SECRET', 'sf-demo-brokered-token-941', ['mcp:salesforce']);
  engine.vault.setSecret(engine.orgId, 'GITHUB_APP_PRIVATE_KEY', 'gh-demo-brokered-key-2026', ['mcp:github']);

  // Seed sample OIDC IdP metadata (encrypted secret at rest)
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

async function main(): Promise<void> {
  const [, , cmd = 'serve', ...args] = process.argv;
  const dataDir = defaultDataDir();

  if (cmd === 'daemon' && args[0] === 'print-plist') {
    console.log(printMacOsLaunchdPlist(dataDir, 4110));
    return;
  }
  if (cmd === 'daemon' && args[0] === 'print-systemd') {
    console.log(printLinuxSystemdUnit(dataDir, 4110));
    return;
  }

  const engine = new WorkforceEngine({
    dataDir,
    modelRouter: buildRouterFromEnv(),
  });
  const shouldSeedDemo =
    args.includes('--demo') ||
    args.includes('--seed-demo') ||
    process.env.GRANTBOUND_DEMO === '1' ||
    process.env.GRANTBOUND_DEMO === 'true';
  if (shouldSeedDemo) {
    await seedDemoWorkspace(engine);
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
    const outFile = args[0] ?? `grantbound-backup-${Date.now()}.enc.json`;
    const key = process.env.GRANTBOUND_BACKUP_KEY ?? 'local-dev-backup-key';
    const env = engine.createEncryptedBackup(key);
    writeFileSync(outFile, JSON.stringify(env, null, 2), 'utf8');
    console.log(`Encrypted backup written to ${outFile}`);
    engine.close();
    return;
  }

  if (cmd === 'restore') {
    const inFile = args[0];
    if (!inFile || !existsSync(inFile)) {
      console.error('Usage: grantbound-workforce restore <backup.enc.json>');
      process.exit(1);
    }
    const key = process.env.GRANTBOUND_BACKUP_KEY ?? 'local-dev-backup-key';
    const env = JSON.parse(readFileSync(inFile, 'utf8')) as EncryptedBackupEnvelope;
    const res = engine.restoreEncryptedBackup(env, key);
    console.log(`Restored ${res.restoredBots} bots and ${res.restoredChannels} channels.`);
    engine.close();
    return;
  }

  if (cmd === 'setup') {
    const rl = createInterface({ input: inputStream, output: outputStream });
    try {
      console.log('\nGrantbound Workforce — Interactive CLI Setup (Encrypted Vault, Zero Telemetry)\n');
      let admin = engine.store.listUsers(engine.orgId)[0];
      if (!admin) {
        const displayName = (await rl.question('Admin full name: ')).trim() || 'Workspace Admin';
        const email = (await rl.question('Admin email: ')).trim() || 'admin@local';
        admin = engine.createUser({
          displayName,
          email,
          roles: ['admin', 'member'],
          groups: ['all-employees', 'approvers'],
        });
        console.log(`✓ Created admin user ${admin.displayName} (${admin.email})`);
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
            : (await rl.question('API Key / Bearer Token (stored AES-256-GCM encrypted in Control Plane Vault): ')).trim();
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

      const launchArchitect = (await rl.question('Provision Setup Architect bot to help configure coworkers & channels? [Y/n]: '))
        .trim()
        .toLowerCase();
      if (launchArchitect !== 'n' && launchArchitect !== 'no') {
        const { bot } = engine.provisionSetupArchitect(admin.id);
        console.log(`✓ Provisioned ${bot.name} (HMAC-gated Grantbound approvals enabled)`);
      }
      console.log('\nSetup complete! Run `npm start` and open http://127.0.0.1:4110\n');
    } finally {
      rl.close();
      engine.close();
    }
    return;
  }

  if (cmd === 'serve') {
    const portIdx = args.indexOf('--port');
    const port = portIdx >= 0 ? Number(args[portIdx + 1]) : Number(process.env.PORT ?? 4110);
    const host = process.env.HOST ?? '127.0.0.1';
    const publicUrl = process.env.GRANTBOUND_PUBLIC_URL;
    engine.identity.assertSafeAuthBoot({
      publicUrl,
      singleUserMode: process.env.GRANTBOUND_SINGLE_USER !== 'false',
    });

    engine.routines.start(15_000);
    const staticDir = resolve(process.cwd(), 'apps/web/dist');
    const server = createWorkforceServer({
      engine,
      host,
      port,
      staticDir: existsSync(staticDir) ? staticDir : undefined,
    });
    server.listen(port, host, () => {
      console.log(`Grantbound Workforce Control Plane listening on http://${host}:${port}`);
      console.log(`Data directory: ${dataDir} (embedded node:sqlite · zero telemetry)`);
      if (engine.store.listUsers(engine.orgId).length === 0) {
        console.log(`First-run setup ready — open http://${host}:${port} to configure your admin account, model provider, and Setup Architect bot.`);
      }
    });
    return;
  }

  console.log(
    'Commands: serve [--port 4110] [--demo] | setup | backup [file] | restore <file> | bot export <id> | bot import <file> [ownerId] | daemon print-plist | daemon print-systemd',
  );
  engine.close();
}

void main();
