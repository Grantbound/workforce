import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WorkforceEngine } from '../src/runtime.js';

test('Encrypted BYOM model endpoints persist across restarts without storing plaintext keys', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-byom-'));
  try {
    const engine1 = new WorkforceEngine({ dataDir });
    const fakeKey = 'sk-secret-super-sensitive-test-key-98765';
    const ep = engine1.configureModelEndpoint({
      id: 'openai-primary',
      label: 'OpenAI Primary',
      provider: 'openai-compat',
      model: 'gpt-4.1-mini',
      baseUrl: 'https://api.openai.com/v1',
      apiKey: fakeKey,
      makeDefault: true,
    });
    assert.equal(ep.id, 'openai-primary');
    assert.equal(ep.hasApiKey, true);
    assert.equal(ep.isDefault, true);
    engine1.close();

    // Ensure raw API key does not appear in plaintext inside workspace.db
    const rawDbBytes = readFileSync(join(dataDir, 'workspace.db'));
    assert.equal(rawDbBytes.includes(Buffer.from(fakeKey)), false, 'API key must be encrypted at rest');

    // Reopen engine on same dataDir and verify endpoint + encrypted key reloaded
    const engine2 = new WorkforceEngine({ dataDir });
    const reloaded = engine2.modelRouter.listEndpoints();
    const match = reloaded.find((e) => e.id === 'openai-primary');
    assert.ok(match, 'Model endpoint should persist across restarts');
    assert.equal(match.hasApiKey, true);
    assert.equal(match.isDefault, true);
    assert.equal(match.model, 'gpt-4.1-mini');

    // Verify encrypted vault secret resolves strictly for its bound target and fails closed for others
    const secretMeta = engine2.vault.listMetadata(engine2.orgId).find((s) => s.allowTargets.includes('model:openai-primary'));
    assert.ok(secretMeta);
    assert.equal(engine2.vault.resolveSecretForTarget(engine2.orgId, secretMeta.name, 'model:openai-primary'), fakeKey);
    assert.throws(() => engine2.vault.resolveSecretForTarget(engine2.orgId, secretMeta.name, 'mcp:salesforce'), /SECRET_NOT_AUTHORIZED/);
    engine2.close();
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('Setup Architect proposes coworker creation via Grantbound HMAC approval card before executing', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Rivera',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const { bot, channel } = engine.provisionSetupArchitect(admin.id);
    assert.equal(bot.slug, 'setup-architect');
    assert.equal(engine.store.listBots(engine.orgId).length, 1);

    // Ask Setup Architect to create a new coworker
    const res = await engine.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Create coworker named Deal Desk Bot',
    });

    // Must require explicit HMAC approval — bot must NOT exist yet
    assert.equal(res.pendingApprovals.length, 1);
    const ap = res.pendingApprovals[0]!;
    assert.equal(ap.capability, 'workforce_create_bot');
    assert.equal(engine.store.listBots(engine.orgId).length, 1);

    // Approve with verified HMAC inputHash + subject-bound actionToken
    const resolved = await engine.resolveApproval({
      requestId: ap.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: ap.actionToken,
      inputHash: ap.inputHash,
    });
    assert.equal(resolved.status, 'approved');

    // Coworker + its Direct channel now exist
    const bots = engine.store.listBots(engine.orgId);
    assert.equal(bots.length, 2);
    assert.ok(bots.some((b) => b.name === 'Deal Desk Bot'));
    assert.ok(engine.store.listChannelsForUser(engine.orgId, admin.id).some((c) => c.name === 'Deal Desk Bot (Direct)'));
  } finally {
    engine.close();
  }
});

test('Multiple queued approvals succeed sequentially even after policyVersion advances', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Rivera',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const { channel } = engine.provisionSetupArchitect(admin.id);

    // Queue two coworker creation approvals back-to-back before approving either
    const r1 = await engine.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Create coworker named Sales Assistant',
    });
    const r2 = await engine.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Create coworker named Support Assistant',
    });
    assert.equal(r1.pendingApprovals.length, 1);
    assert.equal(r2.pendingApprovals.length, 1);

    const ap1 = r1.pendingApprovals[0]!;
    const ap2 = r2.pendingApprovals[0]!;

    // Approving #1 installs new policies and bumps kernel policyVersion
    const res1 = await engine.resolveApproval({
      requestId: ap1.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: ap1.actionToken,
      inputHash: ap1.inputHash,
    });
    assert.equal(res1.status, 'approved');

    // Approving #2 must still succeed cleanly under the updated policyVersion
    const res2 = await engine.resolveApproval({
      requestId: ap2.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: ap2.actionToken,
      inputHash: ap2.inputHash,
    });
    assert.equal(res2.status, 'approved');

    const bots = engine.store.listBots(engine.orgId);
    assert.equal(bots.length, 3);
    assert.ok(bots.some((b) => b.name === 'Sales Assistant'));
    assert.ok(bots.some((b) => b.name === 'Support Assistant'));
  } finally {
    engine.close();
  }
});

test('HTTP server supports user PATCH, app/MCP connect & grant, and resume-all', async () => {
  const { createWorkforceServer } = await import('../src/server.js');
  const { generateSessionToken, SESSION_COOKIE_NAME } = await import('../src/auth.js');
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const base = `http://127.0.0.1:${port}/api/v1/orgs/default`;

  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Admin',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const { token, tokenHash } = generateSessionToken();
    const now = new Date();
    engine.store.saveSession({
      tokenHash,
      orgId: engine.orgId,
      userId: admin.id,
      expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
      createdAt: now.toISOString(),
    });
    const adminCookie = `${SESSION_COOKIE_NAME}=${token}`;
    const authJson = { 'Content-Type': 'application/json', Cookie: adminCookie };

    const member = engine.createUser({
      email: 'jordan@acme.test',
      displayName: 'Jordan Lee',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const bot = engine.createBot({
      name: 'Ops Bot',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Ops helper',
    });

    // PATCH user role & name
    const patchRes = await fetch(`${base}/users/${encodeURIComponent(member.id)}`, {
      method: 'PATCH',
      headers: authJson,
      body: JSON.stringify({ displayName: 'Jordan Lead', roles: ['admin', 'member'] }),
    });
    assert.equal(patchRes.status, 200);
    const patched = (await patchRes.json()) as { user: { displayName: string; roles: string[] } };
    assert.equal(patched.user.displayName, 'Jordan Lead');
    assert.ok(patched.user.roles.includes('admin'));

    // Connect MCP server with encrypted API key
    const mcpRes = await fetch(`${base}/connectors/mcp`, {
      method: 'POST',
      headers: authJson,
      body: JSON.stringify({
        id: 'linear',
        name: 'Linear MCP',
        url: 'https://mcp.linear.app/sse',
        apiKey: 'lin_api_secret_12345',
        grantAllBots: true,
      }),
    });
    assert.equal(mcpRes.status, 201);

    // Connect built-in app & verify state reflects userConnected + bot grant toggle
    const connRes = await fetch(`${base}/connectors/connect`, {
      method: 'POST',
      headers: authJson,
      body: JSON.stringify({ connectorId: 'slack', grantAllBots: true }),
    });
    assert.equal(connRes.status, 200);

    const stateRes = await fetch(`${base}/state`, { headers: { Cookie: adminCookie } });
    const state = (await stateRes.json()) as {
      connectors: Array<{ id: string; userConnected: boolean; accessByBot: Record<string, string> }>;
      secrets: Array<{ name: string; allowTargets: string[] }>;
    };
    const slack = state.connectors.find((c) => c.id === 'slack');
    assert.equal(slack?.userConnected, true);
    assert.equal(slack?.accessByBot[bot.id], 'ready');
    assert.ok(state.secrets.some((s) => s.name === 'MCP_KEY_LINEAR'));

    // Revoke grant for bot
    await fetch(`${base}/connectors/grant`, {
      method: 'POST',
      headers: authJson,
      body: JSON.stringify({ botId: bot.id, connectorId: 'slack', granted: false }),
    });
    assert.equal(engine.connectors.resolveAccessState(admin.id, bot.id, 'slack'), 'not_granted');

    // Kill all & resume-all
    await engine.killOrg(admin.id);
    assert.equal(engine.store.getBot(bot.id)?.frozen, true);
    const resumeRes = await fetch(`${base}/resume-all`, {
      method: 'POST',
      headers: authJson,
      body: JSON.stringify({}),
    });
    assert.equal(resumeRes.status, 200);
    assert.equal(engine.store.getBot(bot.id)?.frozen, false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    engine.close();
  }
});

test('Pending approval actionTokens remain valid across Control Plane restarts', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-restart-ap-'));
  try {
    const engine1 = new WorkforceEngine({ dataDir });
    const admin = engine1.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Rivera',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const { channel } = engine1.provisionSetupArchitect(admin.id);
    const res = await engine1.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Create coworker named Post-Restart Bot',
    });
    assert.equal(res.pendingApprovals.length, 1);
    const ap = res.pendingApprovals[0]!;
    engine1.close();

    // Restart engine on the same dataDir — actionToken must still verify without INVALID_ACTION_TOKEN
    const engine2 = new WorkforceEngine({ dataDir });
    await assert.rejects(
      () =>
        engine2.resolveApproval({
          requestId: ap.requestId,
          approverUserId: admin.id,
          decision: 'approve',
          actionToken: 'forged-token',
          inputHash: ap.inputHash,
        }),
      /INVALID_ACTION_TOKEN/,
    );

    const resolved = await engine2.resolveApproval({
      requestId: ap.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: ap.actionToken,
      inputHash: ap.inputHash,
    });
    assert.equal(resolved.status, 'approved');
    assert.ok(engine2.store.listBots(engine2.orgId).some((b) => b.name === 'Post-Restart Bot'));
    engine2.close();
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
});


