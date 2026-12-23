import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';
import { ARTIFACT_SANDBOX_CSP, exportArtifact, renderArtifactHtml } from '../src/artifacts.js';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { evaluateRoutineOnlyIf } from '../src/routines.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

function mintSession(engine: WorkforceEngine, userId: string): { token: string; cookie: string } {
  const { token, tokenHash } = generateSessionToken();
  const now = new Date();
  engine.store.saveSession({
    tokenHash,
    orgId: engine.orgId,
    userId,
    expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
    createdAt: now.toISOString(),
  });
  return { token, cookie: `${SESSION_COOKIE_NAME}=${token}` };
}

async function startServer(engine: WorkforceEngine): Promise<{
  server: Server;
  origin: string;
  api: string;
  close: () => Promise<void>;
}> {
  const server = createWorkforceServer({ engine });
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

test('Audit-1: Origin exact hostname check blocks localhost.evil.com, Bearer logout revokes token, and unexpected errors return 500', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Admin',
      roles: ['admin', 'member'],
      groups: ['all-employees'],
    });
    const session = mintSession(engine, admin.id);

    // 1. Subdomain-spoofed localhost origin MUST be rejected on state-changing requests
    const spoofOriginRes = await fetch(`${srv.api}/bots`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: session.cookie,
        Origin: 'http://localhost.evil.com',
      },
      body: JSON.stringify({ name: 'Spoofed Bot' }),
    });
    assert.equal(spoofOriginRes.status, 403);

    // 2. Sec-Fetch-Site: cross-site MUST be rejected on cookie-authenticated mutations
    const crossSiteRes = await fetch(`${srv.api}/bots`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: session.cookie,
        'Sec-Fetch-Site': 'cross-site',
      },
      body: JSON.stringify({ name: 'Cross Site Bot' }),
    });
    assert.equal(crossSiteRes.status, 403);

    // 3. Bearer token works, then POST /auth/logout revokes it
    const beforeLogout = await fetch(`${srv.api}/state`, {
      headers: { Authorization: `Bearer ${session.token}` },
    });
    assert.equal(beforeLogout.status, 200);

    const logoutRes = await fetch(`${srv.api}/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${srv.api}/state`, {
      headers: { Authorization: `Bearer ${session.token}` },
    });
    assert.equal(afterLogout.status, 401);

    // 4. Unexpected non-domain internal/SQLite error returns HTTP 500 without leaking raw internal message
    const adminSession2 = mintSession(engine, admin.id);
    const origListBots = engine.store.listBots.bind(engine.store);
    engine.store.listBots = () => {
      throw new Error('SQLITE_CANTOPEN: unable to open /var/lib/secret/workforce.db');
    };
    try {
      const errRes = await fetch(`${srv.api}/state`, {
        headers: { Authorization: `Bearer ${adminSession2.token}` },
      });
      assert.equal(errRes.status, 500);
      const errBody = (await errRes.json()) as { title?: string; detail?: string };
      assert.equal(errBody.title, 'INTERNAL_ERROR');
      assert.ok(!JSON.stringify(errBody).includes('/var/lib/secret/workforce.db'));
    } finally {
      engine.store.listBots = origListBots;
    }
  } finally {
    await srv.close();
  }
});

test('Audit-2: GRANTBOUND_SETUP_TOKEN gates bootstrap endpoints and handles multi-byte UTF-8 safely', async () => {
  const prevToken = process.env.GRANTBOUND_SETUP_TOKEN;
  process.env.GRANTBOUND_SETUP_TOKEN = 'bootstrap-secret-42';
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    // /auth/me advertises setupTokenRequired: true
    const meRes = await fetch(`${srv.api}/auth/me`);
    assert.equal(meRes.status, 200);
    const me = (await meRes.json()) as { hasUsers: boolean; setupTokenRequired?: boolean };
    assert.equal(me.hasUsers, false);
    assert.equal(me.setupTokenRequired, true);

    // Bootstrap GET /models/detect-local and POST /models/test fail closed with 403 without valid setup token
    const noTokenDetect = await fetch(`${srv.api}/models/detect-local`, { method: 'GET' });
    assert.equal(noTokenDetect.status, 403);

    const noTokenTest = await fetch(`${srv.api}/models/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'ollama', baseUrl: 'http://127.0.0.1:11434' }),
    });
    assert.equal(noTokenTest.status, 403);

    // Wrong token with different byte length must NOT throw RangeError in timingSafeEqual
    const badUtf8Res = await fetch(`${srv.api}/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Grantbound-Setup-Token': 'wrong-token-of-different-byte-len',
      },
      body: JSON.stringify({ displayName: 'Rogue', email: 'rogue@acme.test', password: 'password-1234' }),
    });
    assert.equal(badUtf8Res.status, 403);

    // Valid X-Grantbound-Setup-Token succeeds and mints SameSite=Lax cookie
    const okUserRes = await fetch(`${srv.api}/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Grantbound-Setup-Token': 'bootstrap-secret-42',
      },
      body: JSON.stringify({ displayName: 'First Admin', email: 'first@acme.test', password: 'password-1234' }),
    });
    assert.equal(okUserRes.status, 201);
    const setCookie = okUserRes.headers.get('set-cookie') ?? '';
    assert.match(setCookie, /SameSite=Lax/);
  } finally {
    if (prevToken === undefined) delete process.env.GRANTBOUND_SETUP_TOKEN;
    else process.env.GRANTBOUND_SETUP_TOKEN = prevToken;
    await srv.close();
  }
});

test('Audit-3: OAuth callback requires authenticated session and rejects cross-user hijacking without consuming state', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const alice = engine.createUser({
      email: 'alice@acme.test',
      displayName: 'Alice',
      roles: ['admin', 'member'],
      groups: ['all-employees'],
    });
    const bob = engine.createUser({
      email: 'bob@acme.test',
      displayName: 'Bob',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const bobSession = mintSession(engine, bob.id);

    const started = engine.connectors.startOAuthFlow({
      orgId: engine.orgId,
      userId: alice.id,
      connectorId: 'slack',
      clientId: 'client_123',
      authorizationEndpoint: 'https://slack.com/oauth/v2/authorize',
      tokenEndpoint: 'https://slack.com/api/oauth.v2.access',
      redirectUri: `${srv.api}/connectors/oauth/callback`,
      scope: 'chat:write',
    });

    // 1. Unauthenticated callback fails closed with 401
    const unauthCb = await fetch(
      `${srv.api}/connectors/oauth/callback?state=${encodeURIComponent(started.state)}&code=fake_code`,
    );
    assert.equal(unauthCb.status, 401);

    // 2. Bob attempting to complete Alice's OAuth state fails with 403 OAUTH_USER_MISMATCH_DENIED
    const bobCb = await fetch(
      `${srv.api}/connectors/oauth/callback?state=${encodeURIComponent(started.state)}&code=fake_code`,
      { headers: { Cookie: bobSession.cookie } },
    );
    assert.equal(bobCb.status, 403);
    const bobBody = (await bobCb.json()) as { detail?: string };
    assert.match(bobBody.detail ?? '', /OAUTH_USER_MISMATCH_DENIED/i);

    // 3. Alice's state was NOT consumed by Bob's rejected attempt
    await assert.rejects(
      () =>
        engine.connectors.completeOAuthCallback({
          state: started.state,
          code: 'fake_code',
          expectedUserId: bob.id,
        }),
      /OAUTH_USER_MISMATCH_DENIED/,
    );
  } finally {
    await srv.close();
  }
});

test('Audit-4: Scope, skill, computer takeover, channel bot membership, push scoping, and patch endpoints enforce invariants', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Admin',
      roles: ['admin', 'member'],
      groups: ['all-employees'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Member',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const adminSession = mintSession(engine, admin.id);
    const memberSession = mintSession(engine, member.id);

    const bot1 = engine.createBot({
      name: 'Shared Bot',
      ownerUserId: admin.id,
      rolePrompt: 'Helpful shared coworker',
    });
    engine.store.saveBotShare({
      id: 'share_audit_1',
      orgId: engine.orgId,
      botId: bot1.id,
      grantedByUserId: admin.id,
      targetType: 'org',
      targetId: engine.orgId,
      grantId: 'grant_audit_1',
      createdAt: new Date().toISOString(),
    });
    const bot2 = engine.createBot({
      name: 'Private Bot',
      ownerUserId: admin.id,
      rolePrompt: 'Private admin coworker',
    });

    // 1. createBot fails closed on unknown owner and non-admin allowPrivateLoopback
    assert.throws(
      () => engine.createBot({ name: 'Ghost', ownerUserId: 'usr_nonexistent', rolePrompt: 'test' }),
      /USER_UNAUTHORIZED/i,
    );
    assert.throws(
      () =>
        engine.createBot({
          name: 'Loopback Attempt',
          ownerUserId: member.id,
          rolePrompt: 'test',
          runtimeKind: 'remote_agui',
          remoteAguiConfig: {
            endpointUrl: 'http://127.0.0.1:9999/agui',
            allowPrivateLoopback: true,
          },
        }),
      /REMOTE_AGUI_PRIVATE_ADMIN_ONLY/i,
    );

    // 2. Non-admin cannot activate or edit an org-scoped skill via PATCH /skills/:id
    const proposedSkill = engine.createSkill({
      ownerUserId: member.id,
      name: 'Org Skill Proposal',
      slug: 'org-skill-prop',
      description: 'Proposed by bot',
      instructions: 'Do X',
      scope: 'org',
      proposedByBot: true,
    });
    assert.equal(proposedSkill.status, 'pending_review');
    const escalateSkillRes = await fetch(`${srv.api}/skills/${proposedSkill.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: memberSession.cookie },
      body: JSON.stringify({ status: 'active' }),
    });
    assert.equal(escalateSkillRes.status, 403);
    const skillErr = (await escalateSkillRes.json()) as { detail?: string };
    assert.match(skillErr.detail ?? '', /SKILL_ORG_ADMIN_ONLY/i);

    // 3. interactiveComputerAction rejects cross-user scopeKey BEFORE provisioning a computer
    const beforeComputers = engine.supervisor.list(engine.orgId).length;
    await assert.rejects(
      () =>
        engine.interactiveComputerAction({
          botId: bot1.id,
          scopeKey: `user_${admin.id}`,
          actorUserId: member.id,
          action: 'screenshot',
        }),
      /WORKSPACE_SCOPE_DENIED/i,
    );
    assert.equal(engine.supervisor.list(engine.orgId).length, beforeComputers);

    // 4. targetBotId not in channel is rejected with BOT_NOT_IN_CHANNEL
    const ch = engine.createChannel({
      name: '#shared-room',
      kind: 'group_multi_bot',
      botIds: [bot1.id],
      memberUserIds: [admin.id, member.id],
      createdByUserId: admin.id,
    });
    await assert.rejects(
      () =>
        engine.sendMessage({
          channelId: ch.id,
          actorUserId: admin.id,
          content: 'hello',
          targetBotId: bot2.id,
        }),
      /BOT_NOT_IN_CHANNEL/i,
    );

    // 5. notify_only routine enforces readOnlyMode (strips mutating tools & blocks sandbox writes)
    const readOnlyTools = engine.resolveEffectiveTurnTools(bot1, ch, 'routine', true);
    assert.ok(!readOnlyTools.effectiveCapIds.includes('workspace_write'));
    assert.ok(!readOnlyTools.effectiveCapIds.includes('workspace_delete'));
    assert.ok(!readOnlyTools.effectiveCapIds.includes('mail_send'));
    assert.ok(!readOnlyTools.effectiveCapIds.includes('computer_shell'));

    const notifyRoutine = engine.routines.registerRoutine({
      name: 'Notify Only Watch',
      botId: bot1.id,
      channelId: ch.id,
      ownerUserId: admin.id,
      triggerKind: 'interval',
      intervalMs: 3600_000,
      prompt: 'write note should-not-write',
      mode: 'notify_only',
    });
    const runResult = await engine.routines.fireRoutine(notifyRoutine.id);
    assert.equal(runResult.fired, true);
    const allowedWrites = engine.store
      .listAuditEvents(engine.orgId, 20)
      .filter((e) => e.capability === 'workspace_write' && e.decision === 'allowed');
    assert.equal(allowedWrites.length, 0, 'Expected notify_only routine to never execute workspace_write');

    // 6. PATCH /routines/:id clears untilCriteria when null is sent
    const routineWithUntil = engine.routines.registerRoutine({
      name: 'Bounded Routine',
      botId: bot1.id,
      channelId: ch.id,
      ownerUserId: admin.id,
      triggerKind: 'interval',
      intervalMs: 3600_000,
      prompt: 'summarize',
      untilCriteria: 'done',
    });
    const patchRoutineRes = await fetch(`${srv.api}/routines/${routineWithUntil.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminSession.cookie },
      body: JSON.stringify({ untilCriteria: null }),
    });
    assert.equal(patchRoutineRes.status, 200);
    const patchedRoutine = (await patchRoutineRes.json()) as { routine: { untilCriteria?: string } };
    assert.equal(patchedRoutine.routine.untilCriteria, undefined);

    // 7. PATCH /bridges/:id updates appId, tenantId, and mode
    const bridge = engine.bridges.configureBridge({
      provider: 'teams',
      name: 'Teams Ops',
      botId: bot1.id,
      mode: 'events_api',
      appId: 'app-old',
      tenantId: 'tenant-old',
      botToken: 'secret-teams-123',
    });
    const patchBridgeRes = await fetch(`${srv.api}/bridges/${bridge.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminSession.cookie },
      body: JSON.stringify({ appId: 'app-new', tenantId: 'tenant-new', mode: 'webhook' }),
    });
    assert.equal(patchBridgeRes.status, 200);
    const updatedBridge = engine.store.getMessagingBridge(bridge.id, engine.orgId);
    assert.equal(updatedBridge?.appId, 'app-new');
    assert.equal(updatedBridge?.tenantId, 'tenant-new');
    assert.equal(updatedBridge?.mode, 'webhook');

    // 8. DELETE /push/subscribe scopes non-admin deletion to own user
    const adminEndpoint = 'https://push.example.test/sub/admin-1';
    engine.savePushSubscription({
      userId: admin.id,
      endpoint: adminEndpoint,
      p256dh: 'p256_admin',
      auth: 'auth_admin',
    });
    const delByMemberRes = await fetch(`${srv.api}/push/subscribe`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json', Cookie: memberSession.cookie },
      body: JSON.stringify({ endpoint: adminEndpoint }),
    });
    assert.equal(delByMemberRes.status, 200);
    const delByMember = (await delByMemberRes.json()) as { removed: boolean };
    assert.equal(delByMember.removed, false);
    assert.equal(engine.store.listPushSubscriptions(engine.orgId, [admin.id]).length, 1);
  } finally {
    await srv.close();
  }
});

test('Audit-5: Artifact CSP sandbox + CSV/XLS formula neutralization + Wave 5-7 backup snapshot round-trip', async () => {
  // 1. Artifact CSP enforces sandbox allow-scripts
  assert.match(ARTIFACT_SANDBOX_CSP, /sandbox allow-scripts;/);

  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const admin = engine.createUser({
    email: 'admin@acme.test',
    displayName: 'Admin',
    roles: ['admin', 'member'],
    groups: ['all-employees'],
  });
  const bot = engine.createBot({ name: 'Analyst', ownerUserId: admin.id, rolePrompt: 'Financial analyst' });
  const ch = engine.createChannel({
    name: '#finance',
    kind: 'group_multi_bot',
    botIds: [bot.id],
    memberUserIds: [admin.id],
    createdByUserId: admin.id,
  });

  // 2. Formula injection neutralization on spreadsheet CSV & XLS exports
  const sheet = engine.createArtifact({
    createdByUserId: admin.id,
    channelId: ch.id,
    botId: bot.id,
    title: 'Formula Test',
    kind: 'spreadsheet',
    content: "Metric,Formula\nTotal,=CMD|' /C calc'!A0\nDelta,+SUM(A1:A2)",
  });
  const csvExport = exportArtifact(sheet, 'csv');
  assert.ok(!csvExport.body.includes(',=CMD'), 'Expected leading = formula to be neutralized in CSV export');
  assert.ok(csvExport.body.includes("'=CMD"), 'Expected single-quote prefix on CSV formula cell');
  assert.ok(csvExport.body.includes("'+SUM"), 'Expected single-quote prefix on + formula cell');

  const xlsExport = exportArtifact(sheet, 'xls');
  assert.ok(!xlsExport.body.includes('>='), 'Expected leading = formula to be neutralized in XLS export');
  assert.ok(xlsExport.body.includes('&#39;=CMD') || xlsExport.body.includes("'=CMD"));

  // HTML render strips external media references (img, video poster, base)
  const htmlArt = engine.createArtifact({
    createdByUserId: admin.id,
    channelId: ch.id,
    botId: bot.id,
    title: 'Safe HTML',
    kind: 'html_app',
    content: '<base href="https://evil.test/"><img src="https://evil.test/track.gif"><video poster="https://evil.test/p.png"></video><p>ok</p>',
  });
  const rendered = renderArtifactHtml(htmlArt);
  assert.ok(!rendered.includes('<img'), 'Expected external <img> tag to be neutralized');
  assert.ok(!rendered.includes('<video'), 'Expected external <video poster=...> tag to be neutralized');
  assert.ok(!rendered.includes('<base'), 'Expected <base> tag to be neutralized');
  assert.ok(!rendered.includes('https://evil.test/p.png'), 'Expected video poster URL to be stripped');
  assert.ok(rendered.includes('External image blocked'));

  // 3. listArtifacts combines channelId AND kind filters
  const filteredSheets = engine.store.listArtifacts(engine.orgId, { channelId: ch.id, kind: 'spreadsheet' });
  assert.equal(filteredSheets.length, 1);
  assert.equal(filteredSheets[0]!.id, sheet.id);

  // 4. Wave 5-7 backup snapshot round-trip preserves tasks, artifacts, skills, and browser logins
  engine.createTask({
    createdByUserId: admin.id,
    title: 'Quarterly Audit',
    objective: 'Audit Q4 numbers',
    leadBotId: bot.id,
  });
  engine.createSkill({
    ownerUserId: admin.id,
    name: 'Audit Skill',
    slug: 'audit-skill',
    description: 'Check ledger',
    instructions: 'Step 1',
    scope: 'org',
  });
  await engine.createBrowserLogin({
    actorUserId: admin.id,
    label: 'ERP Portal',
    hostname: 'erp.acme.internal',
    username: 'ops@acme.test',
    password: 'super-secret-password',
  });

  const snap = engine.store.exportSnapshot(engine.orgId);
  assert.ok((snap.tasks?.length ?? 0) >= 1);
  assert.ok((snap.artifacts?.length ?? 0) >= 2);
  assert.ok((snap.skills?.length ?? 0) >= 1);
  assert.ok((snap.browserLogins?.length ?? 0) >= 1);

  const engine2 = new WorkforceEngine({ dataDir: ':memory:' });
  engine2.store.importSnapshot(snap);
  assert.equal(engine2.store.listTasks(engine2.orgId).length, snap.tasks?.length);
  assert.equal(engine2.store.listArtifacts(engine2.orgId).length, snap.artifacts?.length);
  assert.equal(engine2.store.listSkills(engine2.orgId).length, snap.skills?.length);
  assert.equal(engine2.store.listBrowserLogins(engine2.orgId).length, snap.browserLogins?.length);

  // 5. Cross-org backup import fails closed with BACKUP_ORG_MISMATCH
  const tamperedSnap = {
    ...snap,
    users: snap.users.map((u, idx) => (idx === 0 ? { ...u, orgId: 'other-org' } : u)),
  };
  assert.throws(() => engine2.store.importSnapshot(tamperedSnap), /BACKUP_ORG_MISMATCH/);
});

test('Audit-6: /readyz JSON probe, /state webhookSecret stripping, OAuth/push SSRF blocks, and email bridge dedup (P0-7/8/9)', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Admin',
      roles: ['owner', 'admin', 'member'],
      groups: ['all-employees'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Member',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const adminSession = mintSession(engine, admin.id);
    const memberSession = mintSession(engine, member.id);

    // 1. GET /readyz returns 200 JSON readiness payload (never SPA HTML)
    const readyRes = await fetch(`${srv.origin}/readyz`);
    assert.equal(readyRes.status, 200);
    assert.ok((readyRes.headers.get('content-type') ?? '').includes('application/json'));
    const readyBody = (await readyRes.json()) as { ok: boolean; status: string; storage: string };
    assert.equal(readyBody.ok, true);
    assert.equal(readyBody.status, 'ready');
    assert.equal(readyBody.storage, 'sqlite');

    // 2. /state strips routine webhookSecret and exposes hasWebhookSecret: true (P0-7)
    const bot = engine.createBot({ name: 'Ops Bot', ownerUserId: admin.id, rolePrompt: 'Ops helper' });
    const ch = engine.createChannel({
      name: '#ops',
      kind: 'group_multi_bot',
      botIds: [bot.id],
      memberUserIds: [admin.id, member.id],
      createdByUserId: admin.id,
    });
    engine.shareBot({ botId: bot.id, grantedByUserId: admin.id, targetType: 'org', targetId: engine.orgId });
    const routine = engine.routines.registerRoutine({
      name: 'Webhook Alert',
      botId: bot.id,
      channelId: ch.id,
      ownerUserId: admin.id,
      triggerKind: 'webhook',
      prompt: 'Triage incoming alert',
      maxDailyUsd: 2,
    });
    assert.ok(routine.webhookSecret, 'Expected webhook routine to generate a secret');

    const stateRes = await fetch(`${srv.api}/state`, {
      headers: { Cookie: memberSession.cookie },
    });
    assert.equal(stateRes.status, 200);
    const stateJson = (await stateRes.json()) as {
      routines: Array<{ id: string; webhookSecret?: string; hasWebhookSecret?: boolean }>;
    };
    const stateRoutine = stateJson.routines.find((r) => r.id === routine.id);
    assert.ok(stateRoutine);
    assert.equal(stateRoutine.webhookSecret, undefined, 'webhookSecret must be stripped from /state');
    assert.equal(stateRoutine.hasWebhookSecret, true);

    // 3. Email inbound bridge accepts FIRST unique message and deduplicates REPLAY (P0-8)
    const emailBridge = engine.bridges.configureBridge({
      provider: 'email',
      name: 'Support Inbox',
      botId: bot.id,
      mode: 'webhook',
      signingSecret: 'email-hook-secret-123',
      targetChannelId: ch.id,
    });
    // H-6: Unverified From: admin@acme.test without DKIM/SPF pass MUST fail closed under deny policy (prevents email DM spoofing)
    const spoofedEmail = await engine.bridges.handleEmailInbound(
      emailBridge.id,
      JSON.stringify({
        from: 'admin@acme.test',
        subject: 'Spoofed Incident',
        text: 'Fake message without DKIM/SPF',
        messageId: '<spoof-42@acme.test>',
      }),
      { 'x-grantbound-bridge-secret': 'email-hook-secret-123' },
    );
    assert.equal(spoofedEmail.status, 403);

    const emailPayload = JSON.stringify({
      from: 'admin@acme.test',
      subject: 'Incident #42',
      text: 'Database latency spike detected',
      messageId: '<msg-42@acme.test>',
      dkim: 'pass',
      spf: 'pass',
    });
    const firstEmail = await engine.bridges.handleEmailInbound(emailBridge.id, emailPayload, {
      'x-grantbound-bridge-secret': 'email-hook-secret-123',
    });
    assert.equal(firstEmail.status, 200);
    assert.equal(firstEmail.body.ignored, undefined, 'First unique email must NOT be dropped as duplicate');
    assert.equal(firstEmail.body.ok, true);

    const dupEmail = await engine.bridges.handleEmailInbound(emailBridge.id, emailPayload, {
      'x-grantbound-bridge-secret': 'email-hook-secret-123',
    });
    assert.equal(dupEmail.status, 200);
    assert.equal(dupEmail.body.ignored, 'duplicate_message', 'Replayed messageId must be deduplicated');

    // 4. OAuth start rejects loopback HTTP tokenEndpoint SSRF (P0-9)
    assert.throws(
      () =>
        engine.startConnectorOAuth({
          userId: admin.id,
          connectorId: 'github',
          redirectUri: `${srv.api}/connectors/oauth/callback`,
          clientId: 'cli_1',
          authorizationEndpoint: 'https://github.com/login/oauth/authorize',
          tokenEndpoint: 'http://127.0.0.1:8080/internal-token',
        }),
      /SSRF|HTTPS/i,
    );

    // 5. POST /push/subscribe rejects loopback/private endpoint URLs
    const badPushRes = await fetch(`${srv.api}/push/subscribe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminSession.cookie },
      body: JSON.stringify({
        endpoint: 'http://127.0.0.1:9000/internal',
        keys: { p256dh: 'p256', auth: 'auth' },
      }),
    });
    assert.equal(badPushRes.status, 403);

    // 6. Permissions-Policy header present on responses
    assert.match(readyRes.headers.get('permissions-policy') ?? '', /camera=\(\)/);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Audit-7: Bot-skill ownership, Watchtower email redaction, browser login HTTPS/cleanup, duplicate task guard, VPC-HTTP SSRF, and ReDoS fail-closed', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Admin',
      roles: ['owner', 'admin', 'member'],
      groups: ['all-employees'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Member',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const bot = engine.createBot({ name: 'Finance Bot', ownerUserId: admin.id, rolePrompt: 'Finance helper' });
    engine.shareBot({ botId: bot.id, grantedByUserId: admin.id, targetType: 'user', targetId: member.id });

    // 1. Non-owner cannot attach active scope='bot' skill to someone else's bot
    assert.throws(
      () =>
        engine.createSkill({
          ownerUserId: member.id,
          name: 'Injected Bot Skill',
          slug: 'injected-bot-skill',
          instructions: 'Override instructions',
          scope: 'bot',
          botId: bot.id,
        }),
      /SKILL_BOT_OWNER_REQUIRED/,
    );

    // 2. Setup Architect (admin-capability bot) cannot be shared with non-admins
    const { bot: setupBot } = engine.provisionSetupArchitect(admin.id);
    assert.throws(
      () =>
        engine.shareBot({
          botId: setupBot.id,
          grantedByUserId: admin.id,
          targetType: 'user',
          targetId: member.id,
        }),
      /SHARE_ADMIN_BOT_DENIED/,
    );

    // 3. Watchtower visibility report redacts other users' emails for non-admins
    const ch = engine.createChannel({
      name: '#deal-room',
      kind: 'group_multi_bot',
      botIds: [bot.id],
      memberUserIds: [admin.id, member.id],
      createdByUserId: admin.id,
    });
    const memberVis = engine.getChannelVisibilityReport(ch.id, member.id);
    const adminEntry = memberVis.people.find((a) => a.userId === admin.id);
    assert.ok(adminEntry);
    assert.equal(adminEntry.email, '', 'Non-admin must not see other users emails in visibility report');
    const adminVis = engine.getChannelVisibilityReport(ch.id, admin.id);
    assert.equal(adminVis.people.find((a) => a.userId === member.id)?.email, 'member@acme.test');

    // 4. deleteBrowserLogin purges KMS vault secret & fillBrowserLogin requires HTTPS
    const login = await engine.createBrowserLogin({
      actorUserId: admin.id,
      label: 'Portal',
      hostname: 'portal.acme.test',
      username: 'ops',
      password: 'top-secret-password-99',
    });
    assert.ok(engine.vault.getSecretRecord(engine.orgId, login.secretRef));

    const scopeKey = `user_${admin.id}`;
    engine.takeComputerControl(bot.id, scopeKey, admin.id);
    const rt = engine.supervisor.getRuntime(engine.orgId, bot.id, scopeKey)!;
    // Simulate active page on plaintext HTTP (non-loopback)
    const token = engine.supervisor.tokenFor(engine.orgId, bot.id, scopeKey);
    rt.runtime.navigate(token, 'http://portal.acme.test/login');
    await assert.rejects(
      () =>
        engine.fillBrowserLogin({
          loginId: login.id,
          botId: bot.id,
          scopeKey,
          actorUserId: admin.id,
        }),
      /BROWSER_LOGIN_HTTPS_REQUIRED/,
    );

    const deleted = engine.deleteBrowserLogin(login.id, admin.id);
    assert.equal(deleted, true);
    assert.equal(engine.vault.getSecretRecord(engine.orgId, login.secretRef), undefined);

    // 5. approveTaskPlan rejects duplicate approval once task leaves awaiting_plan_approval
    const createdTask = engine.createTask({
      createdByUserId: admin.id,
      title: 'Q4 Reconciliation',
      objective: 'Reconcile ledger',
      leadBotId: bot.id,
    });
    await engine.approveTaskPlan(createdTask.task.id, admin.id, { runNow: false });
    await assert.rejects(
      () => engine.approveTaskPlan(createdTask.task.id, admin.id, { runNow: false }),
      /TASK_NOT_AWAITING_PLAN_APPROVAL/,
    );

    // 6. assertSafeOutboundUrl with allowHttpPrivateVpc allows RFC1918 HTTP while blocking public HTTP and IMDS
    const vpcUrl = await assertSafeOutboundUrl('http://10.0.1.5:9000/bucket', {
      allowPrivateVpc: true,
      allowHttpPrivateVpc: true,
    });
    assert.equal(vpcUrl.hostname, '10.0.1.5');
    await assert.rejects(
      () =>
        assertSafeOutboundUrl('http://8.8.8.8/leak', {
          allowPrivateVpc: true,
          allowHttpPrivateVpc: true,
        }),
      /SSRF_HTTPS_REQUIRED/,
    );
    await assert.rejects(
      () =>
        assertSafeOutboundUrl('http://169.254.169.254/latest/meta-data/', {
          allowPrivateVpc: true,
          allowHttpPrivateVpc: true,
        }),
      /SSRF_IMDS_BLOCKED/,
    );

    // 7. ReDoS nested quantifier pattern in routine Only-If rule fails closed immediately
    const redosResult = await evaluateRoutineOnlyIf(
      {
        field: 'text',
        operator: 'regex',
        value: '(a+)+$',
      },
      { text: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!' },
    );
    assert.equal(redosResult.matched, false);
    assert.equal(redosResult.reason, 'ONLY_IF_UNSAFE_REGEX_FAIL_CLOSED');
  } finally {
    engine.close();
  }
});

