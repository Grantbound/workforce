#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { ModelRouter } from '@grantbound/workforce-model-router';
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
  return router;
}

function seedDemoWorkspace(engine: WorkforceEngine): void {
  if (engine.store.listUsers(engine.orgId).length > 0) return;

  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.local',
    displayName: 'Alice (Admin)',
    roles: ['admin', 'member'],
    groups: ['all-employees', 'approvers', 'secops'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.local',
    displayName: 'Bob (RevOps)',
    roles: ['member'],
    groups: ['all-employees', 'sales'],
  });

  const dealDesk = engine.createBot({
    id: 'bot_deal_desk',
    name: 'Deal Desk Bot',
    slug: 'deal-desk',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You review enterprise deals, draft updates, and obey Grantbound approval policies.',
    egressPolicy: 'allowlist_only',
  });
  const secOps = engine.createBot({
    id: 'bot_secops',
    name: 'SecOps Analyst',
    slug: 'secops',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You triage security alerts and enforce least-privilege Grantbound guardrails.',
    egressPolicy: 'internal_only',
  });

  engine.shareBot({ botId: dealDesk.id, grantedByUserId: alice.id, targetType: 'org', targetId: engine.orgId });
  engine.shareBot({ botId: secOps.id, grantedByUserId: alice.id, targetType: 'org', targetId: engine.orgId });

  engine.createChannel({
    id: 'ch_deal_desk',
    name: 'Deal Desk (Direct)',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [dealDesk.id],
  });
  engine.createChannel({
    id: 'ch_incident_room',
    name: '#incident-402 (Multiplayer)',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, bob.id],
    botIds: [secOps.id, dealDesk.id],
  });

  engine.proposeMemory({
    scope: 'channel',
    channelId: 'ch_incident_room',
    botId: secOps.id,
    content: 'Enterprise discounts above 20% always require Deal Desk + Finance dual approval.',
    provenanceSource: 'policy://commercial-v2',
    ttlHours: 720,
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

async function main(): Promise<void> {
  const [, , cmd = 'serve', ...args] = process.argv;
  const dataDir = defaultDataDir();

  if (cmd === 'daemon' && args[0] === 'print-plist') {
    console.log(printMacOsLaunchdPlist(dataDir, 4110));
    return;
  }

  const engine = new WorkforceEngine({
    dataDir,
    modelRouter: buildRouterFromEnv(),
  });
  seedDemoWorkspace(engine);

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

  if (cmd === 'serve') {
    const portIdx = args.indexOf('--port');
    const port = portIdx >= 0 ? Number(args[portIdx + 1]) : Number(process.env.PORT ?? 4110);
    const host = process.env.HOST ?? '127.0.0.1';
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
    });
    return;
  }

  console.log('Commands: serve [--port 4110] | backup [file] | restore <file> | daemon print-plist');
  engine.close();
}

void main();
