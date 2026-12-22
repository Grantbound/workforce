import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { evaluateEgressUrl, scrubSandboxEnv } from '@grantbound/workforce-computer-agent';
import { ComputerSupervisor } from '@grantbound/workforce-computer-supervisor';
import { EnterpriseIdentityManager } from '@grantbound/workforce-identity';
import { isLoopbackUrl, redactText, validateOutboundUrlSync } from '@grantbound/workforce-model-router';
import { generateSessionToken, hashPassword, SESSION_COOKIE_NAME } from '../src/auth.js';
import { parseBotYaml } from '../src/backup.js';
import { isAllowedTeamsServiceUrl } from '../src/bridges.js';
import { executeTypedBotHandoff } from '../src/handoff.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { sanitizeCsvCell, toCefLine } from '../src/siem.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(__dirname, '../src/cli.js');

function mintSessionCookie(engine: WorkforceEngine, userId: string): string {
  const { token, tokenHash } = generateSessionToken();
  const now = new Date();
  engine.store.saveSession({
    tokenHash,
    orgId: engine.orgId,
    userId,
    expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
    createdAt: now.toISOString(),
  });
  return `${SESSION_COOKIE_NAME}=${token}`;
}

async function startServer(engine: WorkforceEngine, staticDir?: string): Promise<{
  server: Server;
  origin: string;
  api: string;
  close: () => Promise<void>;
}> {
  const server = createWorkforceServer({ engine, staticDir });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const { port } = server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  return {
    server,
    origin,
    api: `${origin}/api/v1/orgs/${engine.orgId}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

test('WF-C1: Global fail-closed auth across API, SSE, MCP, admin RBAC, and anti-spoofing', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Admin',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Member',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const memberCookie = mintSessionCookie(engine, member.id);

    // 1. All protected endpoints fail closed with 401 when unauthenticated
    const unauthChecks = [
      fetch(`${srv.api}/state`),
      fetch(`${srv.api}/events`),
      fetch(`${srv.origin}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      }),
      fetch(`${srv.api}/bots`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Rogue Bot' }),
      }),
      fetch(`${srv.api}/kill-org`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${srv.api}/audit/export.csv`),
      fetch(`${srv.api}/models`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${srv.api}/bridges`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${srv.api}/backup/export`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
    ];
    for (const res of await Promise.all(unauthChecks)) {
      assert.equal(res.status, 401, `Expected 401 on unauthenticated request to ${res.url}, got ${res.status}`);
    }

    // Health endpoint remains accessible with minimal non-sensitive payload
    const healthRes = await fetch(`${srv.origin}/api/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as Record<string, unknown>;
    assert.equal(health.status, 'healthy');

    // 2. Non-admin member is denied (403) on all admin routes
    const memberAdminChecks = [
      fetch(`${srv.api}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ displayName: 'Evil', email: 'evil@acme.test', password: 'password123', roles: ['admin'] }),
      }),
      fetch(`${srv.api}/kill-org`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ actorUserId: admin.id }),
      }),
      fetch(`${srv.api}/resume-all`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ actorUserId: admin.id }),
      }),
      fetch(`${srv.api}/models`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ provider: 'openai-compat', model: 'gpt-4.1-mini' }),
      }),
      fetch(`${srv.api}/bridges`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ provider: 'slack', botId: 'bot_1' }),
      }),
      fetch(`${srv.api}/backup/export`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
        body: JSON.stringify({ passphrase: 'long-passphrase-123' }),
      }),
      fetch(`${srv.api}/audit/export.csv`, { headers: { Cookie: memberCookie } }),
    ];
    for (const res of await Promise.all(memberAdminChecks)) {
      assert.equal(res.status, 403, `Expected 403 for non-admin on ${res.url}, got ${res.status}`);
    }

    // 3. Non-admin member cannot call admin MCP tools
    const mcpAdminRes = await fetch(`${srv.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'workforce_pause_all_bots', arguments: {} },
      }),
    });
    assert.equal(mcpAdminRes.status, 200);
    const mcpBody = (await mcpAdminRes.json()) as { error?: { message: string } };
    assert.ok(mcpBody.error, 'Non-admin MCP call to admin tool must return JSON-RPC error');
    assert.match(mcpBody.error.message, /MCP_FORBIDDEN/);

    // 4. Member cannot spoof ?userId=admin.id on /state
    const stateRes = await fetch(`${srv.api}/state?userId=${admin.id}`, { headers: { Cookie: memberCookie } });
    assert.equal(stateRes.status, 200);
    const state = (await stateRes.json()) as { activeUser: { id: string } };
    assert.equal(state.activeUser.id, member.id);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('WF-C2 & M7: Strict CORS allowlist, CSRF blocking, SameSite=Lax cookies, and security headers', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    // Signup first admin and inspect cookie flags & security headers
    const signupRes = await fetch(`${srv.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayName: 'Alex Admin',
        email: 'alex@acme.test',
        password: 'strong-password-123',
        roles: ['admin', 'member'],
      }),
    });
    assert.equal(signupRes.status, 201);
    const setCookie = signupRes.headers.get('set-cookie') ?? '';
    // SameSite=Lax allows top-level OIDC/SAML/OAuth callback redirects while blocking cross-site POSTs
    assert.match(setCookie, /SameSite=Lax/i);
    assert.match(setCookie, /HttpOnly/i);
    assert.equal(signupRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(signupRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(signupRes.headers.get('content-security-policy'));
    assert.equal(signupRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    const adminCookie = setCookie.split(';')[0]!.trim();

    // Disallowed Origin is NOT reflected and OPTIONS returns 403
    const evilPreflight = await fetch(`${srv.api}/state`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evilPreflight.status, 403);
    assert.equal(evilPreflight.headers.get('access-control-allow-origin'), null);

    // Allowed exact origin IS reflected
    const goodPreflight = await fetch(`${srv.api}/state`, {
      method: 'OPTIONS',
      headers: { Origin: srv.origin },
    });
    assert.equal(goodPreflight.status, 204);
    assert.equal(goodPreflight.headers.get('access-control-allow-origin'), srv.origin);

    // Cross-site Sec-Fetch-Site on cookie-authed POST returns 403
    const csrfFetchSite = await fetch(`${srv.api}/kill-org`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: adminCookie,
        'Sec-Fetch-Site': 'cross-site',
      },
      body: '{}',
    });
    assert.equal(csrfFetchSite.status, 403);

    // Cross-origin Origin header on cookie-authed POST returns 403
    const csrfOrigin = await fetch(`${srv.api}/kill-org`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: adminCookie,
        Origin: 'https://evil.example',
      },
      body: '{}',
    });
    assert.equal(csrfOrigin.status, 403);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('WF-C3: MCP approval refuses auto-fill and actionToken is strictly subject-bound per approver', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const alice = engine.createUser({
      email: 'alice@acme.test',
      displayName: 'Alice',
      roles: ['admin', 'member'],
      groups: ['approvers'],
    });
    const carol = engine.createUser({
      email: 'carol@acme.test',
      displayName: 'Carol',
      roles: ['admin', 'member'],
      groups: ['approvers'],
    });
    const bob = engine.createUser({
      email: 'bob@acme.test',
      displayName: 'Bob',
      roles: ['member'],
      groups: ['sales'],
    });
    const aliceCookie = mintSessionCookie(engine, alice.id);
    const carolCookie = mintSessionCookie(engine, carol.id);
    const bobCookie = mintSessionCookie(engine, bob.id);

    const { channel } = engine.provisionSetupArchitect(alice.id);
    const msgRes = await engine.sendMessage({
      channelId: channel.id,
      actorUserId: alice.id,
      content: 'Create coworker named Secret Bot',
    });
    const ap = msgRes.pendingApprovals[0]!;

    // 1. MCP workforce_resolve_approval without actionToken/inputHash MUST fail closed (no auto-fill!)
    const mcpAutoFillRes = await fetch(`${srv.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'workforce_resolve_approval',
          arguments: { requestId: ap.requestId, decision: 'approve' },
        },
      }),
    });
    const mcpAutoFillJson = (await mcpAutoFillRes.json()) as { error?: { message: string } };
    assert.ok(mcpAutoFillJson.error, 'MCP approval without actionToken/inputHash must fail closed');
    assert.match(mcpAutoFillJson.error.message, /MISSING_APPROVAL_PROOF/);

    // 2. Unauthorized Bob does NOT see Alice's private approval in /state
    const bobState = (await (await fetch(`${srv.api}/state`, { headers: { Cookie: bobCookie } })).json()) as {
      approvals: Array<{ requestId: string }>;
    };
    assert.equal(bobState.approvals.some((p) => p.requestId === ap.requestId), false);

    // 3. Carol (even though admin) CANNOT replay Alice's leaked actionToken
    const replayRes = await fetch(`${srv.api}/approvals/${ap.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: carolCookie },
      body: JSON.stringify({
        decision: 'approve',
        actionToken: ap.actionToken,
        inputHash: ap.inputHash,
      }),
    });
    assert.equal(replayRes.status, 403);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('WF-C4: No hardcoded SCIM token, random :memory: master key, and required CLI backup key', async () => {
  const prevScim = process.env.GRANTBOUND_SCIM_TOKEN;
  delete process.env.GRANTBOUND_SCIM_TOKEN;
  const engine1 = new WorkforceEngine({ dataDir: ':memory:' });
  const engine2 = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine1);
  try {
    // SCIM fails closed when GRANTBOUND_SCIM_TOKEN is unset (old hardcoded dev token rejected)
    const scimRes = await fetch(`${srv.origin}/scim/v2/Users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer gb-scim-dev-token' },
      body: JSON.stringify({ id: 'usr_x', userName: 'x@acme.test', displayName: 'X' }),
    });
    assert.equal(scimRes.status, 403);

    // Distinct random master keys across :memory: engines
    engine1.vault.setSecret('default', 'K1', 'secret-val', ['mcp:test']);
    const rec = engine1.vault.getSecretRecord('default', 'K1')!;
    engine2.vault.importSecretRecord(rec);
    assert.throws(() => engine2.vault.resolveSecretForTarget('default', 'K1', 'mcp:test'));

    // CLI backup without GRANTBOUND_BACKUP_KEY or --key exits non-zero
    const tmpDir = mkdtempSync(join(tmpdir(), 'gb-wf-nobackupkey-'));
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, GRANTBOUND_DATA_DIR: tmpDir };
      delete env.GRANTBOUND_BACKUP_KEY;
      assert.throws(() => {
        execFileSync(process.execPath, [CLI_PATH, 'backup', join(tmpDir, 'out.enc.json')], {
          env,
          stdio: 'pipe',
        });
      });
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  } finally {
    if (prevScim !== undefined) process.env.GRANTBOUND_SCIM_TOKEN = prevScim;
    await srv.close();
    engine1.close();
    engine2.close();
  }
});

test('WF-C5: Slack & Teams webhooks fail closed without signingSecret and block Teams serviceUrl SSRF', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({ email: 'admin@acme.test', displayName: 'Admin', roles: ['admin', 'member'] });
    const bot = engine.createBot({ name: 'Ops Bot', ownerUserId: admin.id, rolePrompt: 'Ops' });

    // Slack bridge WITHOUT signingSecret must fail closed (401)
    const unsignedSlack = engine.bridges.configureBridge({
      provider: 'slack',
      botId: bot.id,
      name: 'Unsigned Slack',
      mode: 'events_api',
    });
    const slackEvRes = await fetch(`${srv.origin}${unsignedSlack.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'url_verification', challenge: 'abc' }),
    });
    assert.equal(slackEvRes.status, 401);

    const slackIntRes = await fetch(`${srv.origin}${unsignedSlack.interactivePath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'block_actions', user: { id: 'U1', email: 'admin@acme.test' }, actions: [] }),
    });
    assert.equal(slackIntRes.status, 401);

    // Teams bridge WITHOUT signingSecret must fail closed (401)
    const unsignedTeams = engine.bridges.configureBridge({
      provider: 'teams',
      botId: bot.id,
      name: 'Unsigned Teams',
      appId: 'app-1',
    });
    const teamsUnsecRes = await fetch(`${srv.origin}${unsignedTeams.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'message', text: 'hi', from: { id: '1', userPrincipalName: 'admin@acme.test' } }),
    });
    assert.equal(teamsUnsecRes.status, 401);

    // Teams bridge WITH signingSecret rejects malicious serviceUrl (400) before sending OAuth tokens
    const signedTeams = engine.bridges.configureBridge({
      provider: 'teams',
      botId: bot.id,
      name: 'Signed Teams',
      appId: 'app-2',
      signingSecret: 'teams-secret-123',
      botToken: 'azure-client-secret',
    });
    for (const badUrl of [
      'https://evil.example/steal-token',
      'http://169.254.169.254/latest/meta-data',
      'https://botframework.com.evil.example/',
      'http://smba.trafficmanager.net/amer/',
    ]) {
      assert.equal(isAllowedTeamsServiceUrl(badUrl), false, `Should reject serviceUrl ${badUrl}`);
      const ssrfRes = await fetch(`${srv.origin}${signedTeams.webhookPath}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Teams-Bridge-Secret': 'teams-secret-123' },
        body: JSON.stringify({
          type: 'message',
          text: 'hello',
          serviceUrl: badUrl,
          from: { id: 't1', userPrincipalName: 'admin@acme.test' },
          conversation: { id: 'c1' },
        }),
      });
      assert.equal(ssrfRes.status, 400, `Expected 400 on malicious Teams serviceUrl ${badUrl}`);
    }
    assert.equal(isAllowedTeamsServiceUrl('https://smba.trafficmanager.net/amer/'), true);
    assert.equal(isAllowedTeamsServiceUrl('https://directline.botframework.com/'), true);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('WF-H1 & WF-H2: Grantbound delegation fails closed, non-admins blocked from setup caps, webhook routines arm P50', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({ email: 'admin@acme.test', displayName: 'Admin', roles: ['admin', 'member'] });
    const member = engine.createUser({ email: 'member@acme.test', displayName: 'Member', roles: ['member'] });
    const adminCookie = mintSessionCookie(engine, admin.id);

    // Non-admin cannot add privileged SETUP_CAPABILITY_IDS to their own bot
    const memberBot = engine.createBot({ name: 'Member Bot', ownerUserId: member.id, rolePrompt: 'Helper' });
    assert.throws(
      () =>
        engine.updateBot(memberBot.id, member.id, {
          allowedCapabilities: ['workspace_read', 'workforce_add_user'],
        }),
      /PRIVILEGED_CAPABILITY_DENIED/,
    );

    // Handoff fails closed when fromBot has no delegatable capabilities in @grantbound/core
    const emptyBot = engine.createBot({
      name: 'Empty Bot',
      ownerUserId: admin.id,
      rolePrompt: 'No caps',
      allowedCapabilities: [],
    });
    const targetBot = engine.createBot({ name: 'Target Bot', ownerUserId: admin.id, rolePrompt: 'Target' });
    const ch = engine.createChannel({
      name: '#handoff-room',
      kind: 'group_multi_bot',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [emptyBot.id, targetBot.id],
    });
    const deniedHandoff = await executeTypedBotHandoff(engine, {
      channelId: ch.id,
      fromBotId: emptyBot.id,
      targetBotId: targetBot.id,
      actorUserId: admin.id,
      objective: 'Try delegating without grant',
      constraints: [],
      expectedOutput: 'none',
    });
    assert.equal(deniedHandoff.allowed, false);
    assert.equal(deniedHandoff.reason, 'DELEGATION_GRANT_DENIED');

    // Webhook routine ALWAYS arms Priority-50 channel guardrail before running
    const webhookCh = engine.createChannel({
      name: '#webhook-room',
      kind: 'direct',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [targetBot.id],
    });
    const rt = engine.routines.registerRoutine({
      name: 'Inbound Webhook',
      botId: targetBot.id,
      channelId: webhookCh.id,
      ownerUserId: admin.id,
      triggerKind: 'webhook',
      prompt: 'write note from untrusted webhook',
    });
    assert.equal(engine.getChannelGuardrail(webhookCh.id)?.armed ?? false, false);
    await engine.routines.fireRoutine(rt.id, JSON.stringify({ payload: 'external untrusted data' }));
    assert.equal(engine.getChannelGuardrail(webhookCh.id)?.armed, true, 'Webhook routine must arm Priority-50');

    // POST /handoff cannot strip an armed channel guardrail
    const srcBot = engine.createBot({ name: 'Src Bot', ownerUserId: admin.id, rolePrompt: 'Src' });
    const armedCh = engine.createChannel({
      name: '#armed-handoff',
      kind: 'group_multi_bot',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [srcBot.id, targetBot.id],
    });
    engine.armChannelGuardrail(armedCh.id, 'external://untrusted');
    const handoffHttpRes = await fetch(`${srv.api}/handoff`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        channelId: armedCh.id,
        fromBotId: srcBot.id,
        targetBotId: targetBot.id,
        objective: 'Analyze external payload',
        externalInputGuardrail: false,
      }),
    });
    assert.equal(handoffHttpRes.status, 200);
    const handoffHttpJson = (await handoffHttpRes.json()) as { inheritedGuardrail: boolean };
    assert.equal(handoffHttpJson.inheritedGuardrail, true, 'Armed channel guardrail cannot be stripped');

    // computer_navigate escalates to human_review under Priority-50
    const navSim = await engine.kernel.simulatePolicy({
      bot: targetBot,
      actorUser: admin,
      capability: 'computer_navigate',
      initiatorKind: 'person',
      externalInputGuardrail: true,
    });
    assert.equal(navSim.requiresHumanApproval, true);
    assert.ok(navSim.matchedObligations.includes('require_confirmation'));
  } finally {
    await srv.close();
    engine.close();
  }
});

test('WF-H3 & WF-H4: SSRF blocking, fdic.gov non-false-positive, sovereign hostname check, symlink/trash sandbox blocks, env proxy scrubbing', () => {
  // SSRF validator blocks IMDS, IPv4-mapped IPv6, IPv6 IMDS, RFC1918, embedded credentials, HTTP external
  for (const blocked of [
    'http://169.254.169.254/latest/meta-data/',
    'https://[::ffff:169.254.169.254]/latest/meta-data/',
    'https://[fd00:ec2::254]/latest/meta-data/',
    'http://100.100.100.200/latest/meta-data/',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://10.0.0.1/internal',
    'https://172.16.5.4/internal',
    'https://192.168.1.1/admin',
    'http://api.openai.com/v1',
    'https://user:pass@api.openai.com/v1',
  ]) {
    assert.throws(() => validateOutboundUrlSync(blocked), `Expected SSRF validator to block ${blocked}`);
  }
  assert.doesNotThrow(() => validateOutboundUrlSync('https://api.openai.com/v1'));
  assert.doesNotThrow(() => validateOutboundUrlSync('http://127.0.0.1:11434', { allowHttpLoopback: true }));

  // Egress proxy does NOT false-positive on domains starting with fd/fc like fdic.gov
  const fdicCheck = evaluateEgressUrl('https://fdic.gov/resources', {
    mode: 'allowlist_only',
    allowlistHosts: ['fdic.gov'],
  });
  assert.equal(fdicCheck.allowed, true);
  assert.equal(
    evaluateEgressUrl('http://[fd00:ec2::254]/latest/meta-data/', { mode: 'allowlist_only', allowlistHosts: ['*'] })
      .allowed,
    false,
  );

  // Sovereign VPC URL detection uses strict hostname parsing (not .includes('localhost'))
  assert.equal(isLoopbackUrl('https://localhost.evil.com/v1'), false);
  assert.equal(isLoopbackUrl('https://evil.com/?redirect=127.0.0.1'), false);
  assert.equal(isLoopbackUrl('http://127.0.0.1:11434'), true);
  assert.equal(isLoopbackUrl('http://localhost:8080/v1'), true);

  // BotWorkspaceSandbox blocks symlinks (file, directory, dangling) and direct .grantbound-trash access
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-sbx-'));
  const outsideFile = join(dataDir, 'outside-secret.txt');
  writeFileSync(outsideFile, 'TOP SECRET', 'utf8');
  const engine = new WorkforceEngine({ dataDir });
  try {
    engine.sandbox.writeFile('bot_1', 'scope_1', 'hello.txt', 'ok');
    const root = engine.sandbox.sandboxRoot('bot_1', 'scope_1');
    symlinkSync(outsideFile, join(root, 'escape-file.txt'));
    symlinkSync(dataDir, join(root, 'escape-dir'));
    symlinkSync(join(dataDir, 'does-not-exist.txt'), join(root, 'dangling.txt'));

    assert.throws(() => engine.sandbox.readFile('bot_1', 'scope_1', 'escape-file.txt'), /SANDBOX_SYMLINK_DENIED/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'scope_1', 'escape-file.txt', 'x'), /SANDBOX_SYMLINK_DENIED/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'scope_1', 'escape-dir/pwn.txt', 'x'), /SANDBOX_SYMLINK_DENIED/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'scope_1', 'dangling.txt', 'x'), /SANDBOX_SYMLINK_DENIED/);
    assert.throws(() => engine.sandbox.readFile('bot_1', 'scope_1', '.grantbound-trash/any'), /SANDBOX_TRASH_DENIED/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'scope_1', '.grantbound-trash/evil', 'x'), /SANDBOX_TRASH_DENIED/);
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }

  // scrubSandboxEnv strips embedded proxy credentials
  const scrubbed = scrubSandboxEnv({
    PATH: '/usr/bin',
    HTTPS_PROXY: 'http://alice:supersecret@proxy.internal:3128',
    HTTP_PROXY: 'http://bob:pw@proxy.internal:3128',
  });
  assert.equal(scrubbed.HTTPS_PROXY, 'http://proxy.internal:3128');
  assert.equal(scrubbed.HTTP_PROXY, 'http://proxy.internal:3128');
  assert.equal(scrubbed.HTTPS_PROXY?.includes('supersecret'), false);

  // ComputerSupervisor honestly reports simulated isolationMode
  const sup = new ComputerSupervisor({ masterKey: 'test-key' });
  const comp = sup.ensure({
    orgId: 'acme',
    botId: 'bot_1',
    scopeKey: 'user_1',
    egressPolicy: { mode: 'deny_all', allowlistHosts: [] },
  });
  assert.equal(comp.isolationMode, 'simulated');
});

test('WF-H5 & WF-H6: Login rate limiting and cross-user IDOR isolation (memories, messages, bot YAML, computers)', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const alice = engine.createUser({ email: 'alice@acme.test', displayName: 'Alice', roles: ['admin', 'member'] });
    const bob = engine.createUser({ email: 'bob@acme.test', displayName: 'Bob', roles: ['member'] });
    engine.store.setUserPasswordHash(alice.id, hashPassword('alice-password-123'));
    engine.store.setUserPasswordHash(bob.id, hashPassword('bob-password-123'));

    const bobCookie = mintSessionCookie(engine, bob.id);
    const aliceBot = engine.createBot({ name: 'Alice Private Bot', ownerUserId: alice.id, rolePrompt: 'Private' });
    const aliceCh = engine.createChannel({
      name: 'Alice Direct',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [aliceBot.id],
    });
    await engine.sendMessage({ channelId: aliceCh.id, actorUserId: alice.id, content: 'Secret merger plan' });
    const aliceMem = engine.proposeMemory({
      scope: 'personal',
      ownerUserId: alice.id,
      botId: aliceBot.id,
      content: 'Alice confidential salary',
    });
    engine.reviewMemory(aliceMem.id, 'approved', alice.id);
    engine.supervisor.ensure({
      orgId: engine.orgId,
      botId: aliceBot.id,
      scopeKey: `user_${alice.id}`,
      egressPolicy: { mode: 'deny_all', allowlistHosts: [] },
    });

    // Bob cannot see Alice's personal memory in /state
    const bobState = (await (await fetch(`${srv.api}/state`, { headers: { Cookie: bobCookie } })).json()) as {
      memories: Array<{ content: string }>;
      computers: Array<{ scopeKey: string }>;
    };
    assert.equal(bobState.memories.some((m) => m.content.includes('confidential salary')), false);
    assert.equal(bobState.computers.some((c) => c.scopeKey === `user_${alice.id}`), false);

    // Bob cannot read Alice's direct channel messages (403)
    const chMsgsRes = await fetch(`${srv.api}/channels/${aliceCh.id}/messages`, { headers: { Cookie: bobCookie } });
    assert.equal(chMsgsRes.status, 403);

    // Bob cannot export Alice's unshared bot YAML (403)
    const yamlRes = await fetch(`${srv.api}/bots/${aliceBot.id}/yaml`, { headers: { Cookie: bobCookie } });
    assert.equal(yamlRes.status, 403);

    // Bob cannot take control of Alice's personal computer (403)
    const takeRes = await fetch(`${srv.api}/computers/${aliceBot.id}/take-control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: bobCookie },
      body: JSON.stringify({ scopeKey: `user_${alice.id}` }),
    });
    assert.equal(takeRes.status, 403);

    // Login rate limiter kicks in after repeated failed attempts (429)
    let saw429 = false;
    for (let i = 0; i < 18; i++) {
      const r = await fetch(`${srv.api}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'alice@acme.test', password: `wrong-pw-${i}` }),
      });
      if (r.status === 429) {
        saw429 = true;
        break;
      }
    }
    assert.equal(saw429, true, 'Repeated login failures must trigger 429 rate limiting');
  } finally {
    await srv.close();
    engine.close();
  }
});

test('M1, M2, M4, M5, L1, L2: Salted scrypt backup, static traversal, CEF/CSV injection, 0.0.0.0 boot check, DLP, YAML hardening', async () => {
  // M1: Salted scrypt backup envelope
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  try {
    const backup = engine.createEncryptedBackup('my-strong-backup-passphrase');
    assert.equal(backup.kdf, 'scrypt-v1');
    assert.ok(backup.saltBase64 && backup.saltBase64.length > 10);
    assert.throws(() => engine.restoreEncryptedBackup(backup, 'wrong-passphrase'));
    assert.doesNotThrow(() => engine.restoreEncryptedBackup(backup, 'my-strong-backup-passphrase'));

    // M2: Static traversal via symlink or .. does not read outside staticDir
    const baseDir = mkdtempSync(join(tmpdir(), 'gb-wf-static-'));
    const staticDir = join(baseDir, 'dist');
    mkdirSync(staticDir, { recursive: true });
    writeFileSync(join(staticDir, 'index.html'), '<html>ok</html>', 'utf8');
    writeFileSync(join(baseDir, 'secret.txt'), 'OUTSIDE_SECRET', 'utf8');
    symlinkSync(join(baseDir, 'secret.txt'), join(staticDir, 'leak.txt'));
    const srv = await startServer(engine, staticDir);
    try {
      const res = await fetch(`${srv.origin}/leak.txt`);
      const text = await res.text();
      assert.equal(text.includes('OUTSIDE_SECRET'), false, 'Symlink outside staticDir must never be served');
    } finally {
      await srv.close();
      rmSync(baseDir, { recursive: true, force: true });
    }
  } finally {
    engine.close();
  }

  // M4: CEF newline escaping & CSV leading whitespace formula neutralization
  const cef = toCefLine({
    seq: 1,
    id: 'aud_1',
    orgId: 'acme',
    actorId: 'usr_1',
    initiatorKind: 'person',
    credentialKind: 'local_session',
    guardrailTriggered: false,
    capability: 'workspace_write',
    decision: 'allowed',
    summary: 'line1\r\nCEF:0|Forged|Event',
    prevHash: '0',
    eventHash: 'h',
    createdAt: new Date().toISOString(),
  });
  assert.equal(cef.includes('\n'), false);
  assert.equal(cef.includes('\r'), false);
  assert.equal(sanitizeCsvCell('   =CMD|calc'), "'   =CMD|calc");
  assert.equal(sanitizeCsvCell('\t+1+1'), "'\t+1+1");

  // M5: assertSafeAuthBoot refuses 0.0.0.0 without requireAuth/IdP
  const idm = new EnterpriseIdentityManager({ masterKey: 'm' });
  assert.throws(
    () => idm.assertSafeAuthBoot({ host: '0.0.0.0', singleUserMode: true, requireAuth: false }),
    /SINGLE_USER_NON_LOOPBACK_FORBIDDEN/,
  );
  assert.doesNotThrow(() => idm.assertSafeAuthBoot({ host: '0.0.0.0', singleUserMode: true, requireAuth: true }));

  // L1: DLP redacts PEM private keys and JWTs
  const dlpOut = redactText(
    'key=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY----- jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456',
  );
  assert.match(dlpOut.text, /\[REDACTED:PRIVATE_KEY\]/);
  assert.match(dlpOut.text, /\[REDACTED:JWT\]/);

  // L2: parseBotYaml strips privileged SETUP_CAPABILITY_IDS and rejects invalid budgets
  const parsed = parseBotYaml(`apiVersion: grantbound.workforce/v1
kind: BotTemplate
metadata:
  name: "Imported Bot"
  slug: "imported-bot"
  botKind: "specialist"
spec:
  dailyBudgetUsd: 10
  dailyBudgetTokens: 100000
  egressPolicy: "deny_all"
  rolePrompt: "Helpful bot"
  allowedCapabilities:
    - "workspace_read"
    - "workforce_add_user"
    - "workforce_create_bot"`);
  assert.deepEqual(parsed.spec.allowedCapabilities, ['workspace_read']);

  assert.throws(
    () =>
      parseBotYaml(`apiVersion: grantbound.workforce/v1
kind: BotTemplate
metadata:
  name: "Bad Budget"
  slug: "bad-budget"
  botKind: "specialist"
spec:
  dailyBudgetUsd: -5
  dailyBudgetTokens: 100000
  egressPolicy: "deny_all"
  rolePrompt: "Bad"
  allowedCapabilities:
    - "workspace_read"`),
    /INVALID_BOT_YAML: dailyBudgetUsd/,
  );
});
