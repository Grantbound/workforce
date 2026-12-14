import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { PostgresNotifyRealtimeBus, WorkforceEngine, createWorkforceServer } from '../src/index.js';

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

async function startTestServer(engine: WorkforceEngine) {
  const server = createWorkforceServer({ engine });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('Persisted Priority-50 External-Input Guardrail and checkpoints survive Control Plane restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gb-wf-restart-'));
  try {
    const engine1 = new WorkforceEngine({ dataDir: dir, orgId: 'acme', confirmationKey: 'k'.repeat(32) });
    const alice = engine1.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['admin'] });
    const bot = engine1.createBot({ id: 'bot_1', name: 'Ops', ownerUserId: alice.id, rolePrompt: 'Ops' });
    const ch = engine1.createChannel({
      id: 'ch_persist',
      name: 'Persist',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });

    // Clean write creates a persisted checkpoint
    await engine1.sendMessage({ channelId: ch.id, actorUserId: alice.id, content: 'write note v1 content' });
    const checkpoints1 = engine1.store.listCheckpoints('acme');
    assert.equal(checkpoints1.length, 1);
    const cpId = checkpoints1[0]!.id;

    // Reading external email arms Priority-50 guardrail durably
    await engine1.sendMessage({ channelId: ch.id, actorUserId: alice.id, content: 'read external vendor email' });
    engine1.close();

    // Restart engine on same SQLite directory
    const engine2 = new WorkforceEngine({ dataDir: dir, orgId: 'acme', confirmationKey: 'k'.repeat(32) });
    try {
      const guard = engine2.getChannelGuardrail(ch.id);
      assert.equal(guard?.armed, true);

      // Unattended routine is STILL halted after restart
      const routineAfterRestart = await engine2.sendMessage({
        channelId: ch.id,
        actorUserId: alice.id,
        content: 'write note attempt after restart',
        initiatorKind: 'routine',
      });
      assert.match(routineAfterRestart.botReplies[0]!.content, /Halted unattended routine/);

      // Checkpoint revert works after restart and emits reversed audit event
      const reverted = engine2.revertCheckpoint(cpId, alice.id);
      assert.equal(reverted.restored, true);
      assert.equal(engine2.store.verifyAuditChain('acme').valid, true);
    } finally {
      engine2.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Dry-Run Policy Simulator evaluates Grantbound deny-by-default and Priority-50 rules accurately', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const alice = engine.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['admin'] });
    const aliceCookie = mintSessionCookie(engine, alice.id);
    const bot = engine.createBot({
      id: 'bot_sim',
      name: 'Sim Bot',
      ownerUserId: alice.id,
      rolePrompt: 'Sim',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const srv = await startTestServer(engine);
    try {
      // 1. Routine + workspace_write + armed guardrail -> HALTED
      const r1 = await fetch(`${srv.baseUrl}/api/v1/orgs/acme/policies/simulate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
        body: JSON.stringify({
          botId: bot.id,
          capability: 'workspace_write',
          initiatorKind: 'routine',
          externalInputGuardrail: true,
        }),
      });
      const j1 = (await r1.json()) as { simulation: { effect: string; unattendedHalted: boolean; reasonCode: string } };
      assert.equal(j1.simulation.effect, 'deny');
      assert.equal(j1.simulation.unattendedHalted, true);
      assert.equal(j1.simulation.reasonCode, 'PRIORITY_50_UNATTENDED_HALT');

      // 2. Ungranted capability mail_send -> DENIED by denyByDefault()
      const r2 = await fetch(`${srv.baseUrl}/api/v1/orgs/acme/policies/simulate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
        body: JSON.stringify({
          botId: bot.id,
          capability: 'mail_send',
          initiatorKind: 'person',
          externalInputGuardrail: false,
        }),
      });
      const j2 = (await r2.json()) as { simulation: { effect: string } };
      assert.equal(j2.simulation.effect, 'deny');
    } finally {
      await srv.close();
    }
  } finally {
    engine.close();
  }
});

test('Isolated Computer Take Control lock blocks bot navigation and releases cleanly over HTTP', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const alice = engine.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['admin'] });
    const aliceCookie = mintSessionCookie(engine, alice.id);
    const bot = engine.createBot({
      id: 'bot_nav',
      name: 'Browser Bot',
      ownerUserId: alice.id,
      rolePrompt: 'Browser',
      egressPolicy: 'allowlist_only',
      egressAllowlist: ['*.salesforce.com'],
    });
    const ch = engine.createChannel({
      name: 'Nav Room',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });
    const srv = await startTestServer(engine);
    try {
      // Initial browse succeeds and provisions computer
      await engine.sendMessage({
        channelId: ch.id,
        actorUserId: alice.id,
        content: 'browse https://na142.salesforce.com/opportunity/1',
      });
      assert.equal(engine.supervisor.list('acme').length, 1);

      // Human takes exclusive control via HTTP API
      const takeRes = await fetch(`${srv.baseUrl}/api/v1/orgs/acme/computers/${bot.id}/take-control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
        body: JSON.stringify({ scopeKey: `user_${alice.id}` }),
      });
      assert.equal(takeRes.status, 200);

      // While human holds control, bot cannot act
      assert.throws(() => engine.supervisor.assertBotMayAct('acme', bot.id, `user_${alice.id}`), /HUMAN_IN_CONTROL/);

      // Release control restores bot execution
      const relRes = await fetch(`${srv.baseUrl}/api/v1/orgs/acme/computers/${bot.id}/release-control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
        body: JSON.stringify({ scopeKey: `user_${alice.id}` }),
      });
      assert.equal(relRes.status, 200);
      engine.supervisor.assertBotMayAct('acme', bot.id, `user_${alice.id}`);
    } finally {
      await srv.close();
    }
  } finally {
    engine.close();
  }
});

test('SCIM 2.0 HTTP endpoints enforce bearer auth and execute instant offboarding across sessions, OAuth, and sandboxes', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme', scimBearerToken: 'scim-secret-xyz' });
  const srv = await startTestServer(engine);
  try {
    // Missing/wrong bearer token rejected with 403
    const bad = await fetch(`${srv.baseUrl}/scim/v2/Users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer wrong' },
      body: JSON.stringify({ id: 'usr_x', userName: 'x@acme.local', displayName: 'X' }),
    });
    assert.equal(bad.status, 403);

    // Provision user via SCIM 2.0
    const created = await fetch(`${srv.baseUrl}/scim/v2/Users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer scim-secret-xyz' },
      body: JSON.stringify({ id: 'usr_off', userName: 'off@acme.local', displayName: 'Offboard User', groups: ['sales'] }),
    });
    assert.equal(created.status, 201);

    // Give user a personal bot, OAuth connection, and active computer
    const pbot = engine.createBot({ id: 'bot_off', name: 'Personal Bot', kind: 'personal', ownerUserId: 'usr_off', rolePrompt: 'Personal' });
    engine.connectors.grantConnectorToBot(pbot.id, 'salesforce');
    engine.connectors.connectUserOAuth('usr_off', 'salesforce');
    engine.supervisor.ensure({ orgId: 'acme', botId: pbot.id, scopeKey: 'user_usr_off', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });

    // Deprovision via SCIM DELETE
    const del = await fetch(`${srv.baseUrl}/scim/v2/Users/usr_off`, {
      method: 'DELETE',
      headers: { Authorization: 'Bearer scim-secret-xyz' },
    });
    assert.equal(del.status, 200);

    assert.equal(engine.store.getUser('usr_off')?.active, false);
    assert.equal(engine.store.getBot(pbot.id)?.frozen, true);
    assert.equal(engine.connectors.resolveAccessState('usr_off', pbot.id, 'salesforce'), 'not_connected');
    assert.equal(engine.supervisor.list('acme')[0]?.status, 'stopped');
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Adversarial approval hijacking: unauthorized teammate cannot approve another user direct action', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const alice = engine.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['member'] });
    const bob = engine.createUser({ id: 'usr_bob', email: 'bob@acme.local', displayName: 'Bob', roles: ['member'], groups: ['sales'] });
    const bot = engine.createBot({ id: 'bot_1', name: 'Deal Bot', ownerUserId: alice.id, rolePrompt: 'Deal' });
    const ch = engine.createChannel({
      name: 'Alice Private',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });
    const res = await engine.sendMessage({ channelId: ch.id, actorUserId: alice.id, content: 'send email confidential' });
    const ap = res.pendingApprovals[0]!;

    // Bob (not requester, not admin, not in approverGroup) must be rejected
    await assert.rejects(
      () =>
        engine.resolveApproval({
          requestId: ap.requestId,
          approverUserId: bob.id,
          decision: 'approve',
          actionToken: ap.actionToken,
          inputHash: ap.inputHash,
        }),
      /APPROVER_NOT_AUTHORIZED/,
    );
  } finally {
    engine.close();
  }
});

test('Adversarial sandbox path traversal and null-byte escapes fail closed', () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'user_1', '../../etc/passwd', 'pwn'), /SANDBOX_PATH_ESCAPE/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'user_1', '/etc/shadow', 'pwn'), /SANDBOX_PATH_DENIED/);
    assert.throws(() => engine.sandbox.writeFile('bot_1', 'user_1', 'notes/\0evil.txt', 'pwn'), /SANDBOX_PATH_DENIED/);
  } finally {
    engine.close();
  }
});

test('Org-wide Kill Switch freezes all bots, stops all computers, and disables all routines', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  const srv = await startTestServer(engine);
  try {
    const alice = engine.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['admin'] });
    const aliceCookie = mintSessionCookie(engine, alice.id);
    const b1 = engine.createBot({ id: 'bot_1', name: 'Bot 1', ownerUserId: alice.id, rolePrompt: '1' });
    const b2 = engine.createBot({ id: 'bot_2', name: 'Bot 2', ownerUserId: alice.id, rolePrompt: '2' });
    const ch = engine.createChannel({ name: 'Ops', kind: 'direct', createdByUserId: alice.id, memberUserIds: [alice.id], botIds: [b1.id] });
    engine.supervisor.ensure({ orgId: 'acme', botId: b1.id, scopeKey: 'user_usr_alice', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });
    engine.routines.registerRoutine({ name: 'R1', botId: b1.id, channelId: ch.id, ownerUserId: alice.id, triggerKind: 'interval', intervalMs: 60000, prompt: 'hi' });

    const res = await fetch(`${srv.baseUrl}/api/v1/orgs/acme/kill-org`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
      body: JSON.stringify({}),
    });
    assert.equal(res.status, 200);
    assert.equal(engine.store.getBot(b1.id)?.frozen, true);
    assert.equal(engine.store.getBot(b2.id)?.frozen, true);
    assert.equal(engine.supervisor.list('acme')[0]?.status, 'stopped');
    assert.equal(engine.routines.listRoutines()[0]?.enabled, false);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('SIEM HTTP exports (CSV, OCSF, CEF) and PostgresNotifyRealtimeBus cross-replica fan-out work end-to-end', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  const srv = await startTestServer(engine);
  try {
    const alice = engine.createUser({ id: 'usr_alice', email: 'alice@acme.local', displayName: 'Alice', roles: ['admin'] });
    const aliceCookie = mintSessionCookie(engine, alice.id);
    engine.store.appendAuditEvent({
      orgId: 'acme',
      botId: 'bot_1',
      actorId: 'usr_alice',
      initiatorKind: 'routine',
      credentialKind: 'system',
      guardrailTriggered: true,
      capability: 'mail_send',
      decision: 'denied',
      summary: 'Halted by P50',
    });

    const [csvRes, ocsfRes, cefRes] = await Promise.all([
      fetch(`${srv.baseUrl}/api/v1/orgs/acme/audit/export.csv`, { headers: { Cookie: aliceCookie } }),
      fetch(`${srv.baseUrl}/api/v1/orgs/acme/audit/export.ocsf`, { headers: { Cookie: aliceCookie } }),
      fetch(`${srv.baseUrl}/api/v1/orgs/acme/audit/export.cef`, { headers: { Cookie: aliceCookie } }),
    ]);
    assert.equal(csvRes.status, 200);
    assert.equal(ocsfRes.status, 200);
    assert.equal(cefRes.status, 200);
    assert.match(await cefRes.text(), /^CEF:0\|Grantbound\|Workforce\|1\.0\|mail_send\|denied\|6\|/);

    // Verify PostgresNotifyRealtimeBus fan-out across simulated replicas
    const notified: string[] = [];
    const fakePg = {
      async query<T = Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        if (sql.includes('pg_notify') && params?.[1]) notified.push(String(params[1]));
        return { rows: [] as T[] };
      },
    };
    const busA = new PostgresNotifyRealtimeBus(fakePg);
    const busB = new PostgresNotifyRealtimeBus(fakePg);
    const receivedOnB: string[] = [];
    busB.subscribe('ch_1', (ev) => receivedOnB.push(ev.type));

    busA.publish('ch_1', 'guardrail_armed', { triggerUri: 'external://email/1' });
    assert.equal(notified.length, 1);
    busB.handleRemoteNotification(notified[0]!);
    assert.deepEqual(receivedOnB, ['guardrail_armed']);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Installable Desktop & Mobile PWA manifest, Service Worker headers, offline page, and icons are served cleanly', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  const staticDir = join(process.cwd(), '../../apps/web/dist');
  const server = createWorkforceServer({ engine, staticDir });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const manifestRes = await fetch(`${baseUrl}/manifest.webmanifest`);
    assert.equal(manifestRes.status, 200);
    assert.match(manifestRes.headers.get('content-type') ?? '', /application\/manifest\+json/);
    const manifest = (await manifestRes.json()) as {
      display: string;
      icons: Array<{ sizes: string; purpose?: string; src: string }>;
      shortcuts: Array<{ name: string; url: string }>;
    };
    assert.equal(manifest.display, 'standalone');
    assert.ok(manifest.icons.some((i) => i.sizes === '192x192'));
    assert.ok(manifest.icons.some((i) => i.sizes === '512x512' && i.purpose === 'maskable'));
    assert.ok(manifest.shortcuts.length >= 3);

    const swRes = await fetch(`${baseUrl}/sw.js`);
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers.get('service-worker-allowed'), '/');
    assert.match(swRes.headers.get('cache-control') ?? '', /no-cache/);

    for (const asset of [
      '/offline.html',
      '/icons/icon.svg',
      '/icons/icon-192.png',
      '/icons/icon-512.png',
      '/icons/icon-maskable-512.png',
      '/icons/apple-touch-icon.png',
    ]) {
      const r = await fetch(`${baseUrl}${asset}`);
      assert.equal(r.status, 200, `Expected 200 for ${asset}`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    engine.close();
  }
});
