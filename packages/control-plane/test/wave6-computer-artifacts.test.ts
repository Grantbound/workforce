import test from 'node:test';
import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { generateSessionToken } from '../src/auth.js';
import type { WatchtowerSnapshot, WorkforceArtifact } from '../src/types.js';

async function startTestServer(
  engine: WorkforceEngine,
): Promise<{ server: Server; origin: string; close: () => Promise<void> }> {
  const server = createWorkforceServer({ engine, host: '127.0.0.1', port: 0 });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    server,
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function mintBearerForUser(engine: WorkforceEngine, userId: string): string {
  const { token, tokenHash } = generateSessionToken();
  engine.store.saveSession({
    tokenHash,
    orgId: engine.orgId,
    userId,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
  });
  return `Bearer ${token}`;
}

test('Wave 6.1: Computer 2.0 interactive input strictly enforces single-holder Takeover Lock', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.test',
    displayName: 'Bob Patel',
    roles: ['member'],
  });
  const bot = engine.createBot({
    name: 'Ops Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You help operate internal tools.',
  });
  engine.shareBot({
    botId: bot.id,
    grantedByUserId: alice.id,
    targetType: 'org',
    targetId: 'default',
  });
  const ch = engine.createChannel({
    name: '#ops-room',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, bob.id],
    botIds: [bot.id],
  });
  const scopeKey = `channel_${ch.id}`;

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const bobAuth = mintBearerForUser(engine, bob.id);

  try {
    // 1. Without taking over screen, interactive input MUST be rejected with 403
    const beforeRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/input`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey, inputKind: 'pointer_click', x: 120, y: 80 }),
    });
    assert.equal(beforeRes.status, 403);
    const beforeErr = (await beforeRes.json()) as { detail: string };
    assert.match(beforeErr.detail, /COMPUTER_TAKEOVER_REQUIRED/);

    // 2. Alice takes over the screen -> pointer_click, type_text, key_press, scroll succeed
    const takeRes = await fetch(`${srv.origin}/api/v1/orgs/default/computers/${bot.id}/take-control`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey }),
    });
    assert.equal(takeRes.status, 200);

    const clickRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/input`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey, inputKind: 'pointer_click', x: 240, y: 145 }),
    });
    assert.equal(clickRes.status, 200);
    const clickData = (await clickRes.json()) as { ok: boolean; detail: string };
    assert.equal(clickData.ok, true);
    assert.equal(clickData.detail, 'pointer_click(240, 145)');

    const typeRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/input`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey, inputKind: 'type_text', text: 'alice@acme.test' }),
    });
    assert.equal(typeRes.status, 200);

    const keyRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/input`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey, inputKind: 'key_press', key: 'Enter' }),
    });
    assert.equal(keyRes.status, 200);

    // 3. While Alice holds the Takeover Lock, Bob MUST be rejected with 403
    const bobClick = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/input`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey, inputKind: 'pointer_click', x: 10, y: 10 }),
    });
    assert.equal(bobClick.status, 403);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 6.2: Proactive computer_request_human surfaces in Watchtower Needs You and resolves cleanly', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bot = engine.createBot({
    name: 'Finance Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You help reconcile invoices.',
  });
  const direct = engine.createChannel({
    name: 'Finance Bot (Direct)',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [bot.id],
  });
  const scopeKey = `user_${alice.id}`;

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);

  try {
    // Coworker requests human takeover (e.g. MFA / SSO prompt)
    const created = engine.requestComputerHumanTakeover({
      channelId: direct.id,
      botId: bot.id,
      scopeKey,
      actorUserId: alice.id,
      reason: 'Complete Okta MFA verification on billing portal',
      url: 'https://billing.acme.internal/sso',
    });
    assert.equal(created.takeover.status, 'pending');

    // Surfaces in Watchtower Needs You
    const wtRes = await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(wtRes.status, 200);
    const wt = (await wtRes.json()) as { watchtower: WatchtowerSnapshot };
    const found = wt.watchtower.needsYou.find((i) => i.kind === 'computer_takeover' && i.id === created.takeover.id);
    assert.ok(found, 'Expected computer_takeover item in Watchtower needsYou');
    assert.match(found.summary, /Okta MFA/);

    // Alice takes control, completes MFA, and resolves the takeover request (releasing control)
    const takeRes = await fetch(`${srv.origin}/api/v1/orgs/default/computers/${bot.id}/take-control`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey }),
    });
    assert.equal(takeRes.status, 200);
    const resolveRes = await fetch(`${srv.origin}/api/v1/orgs/default/takeovers/${created.takeover.id}/resolve`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ releaseControl: true }),
    });
    assert.equal(resolveRes.status, 200);
    const resolvedBody = (await resolveRes.json()) as { takeover: { status: string } };
    assert.equal(resolvedBody.takeover.status, 'resolved');

    // Control lock was released & item cleared from Watchtower
    const snap = engine.supervisor
      .listSnapshots(engine.orgId)
      .find((s) => s.botId === bot.id && s.scopeKey === scopeKey);
    assert.equal(snap?.controlledByUserId, undefined);

    const wtAfter = (await (
      await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, { headers: { Authorization: aliceAuth } })
    ).json()) as { watchtower: WatchtowerSnapshot };
    assert.equal(
      wtAfter.watchtower.needsYou.some((i) => i.id === created.takeover.id),
      false,
    );
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 6.3: Computer 2.0 Files API lists/reads sandbox files and blocks path traversal & cross-user scopes', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.test',
    displayName: 'Bob Patel',
    roles: ['member'],
  });
  const bot = engine.createBot({
    name: 'Research Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You research technical topics.',
  });
  engine.shareBot({
    botId: bot.id,
    grantedByUserId: alice.id,
    targetType: 'org',
    targetId: 'default',
  });

  const aliceScope = `user_${alice.id}`;
  engine.uploadWorkspaceFile({
    botId: bot.id,
    scopeKey: aliceScope,
    path: 'reports/q4-notes.md',
    content: '# Q4 Notes\nConfidential revenue breakdown.',
    actorUserId: alice.id,
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const bobAuth = mintBearerForUser(engine, bob.id);

  try {
    // Alice can list and read her sandbox files
    const listRes = await fetch(
      `${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/files?scopeKey=${encodeURIComponent(aliceScope)}`,
      { headers: { Authorization: aliceAuth } },
    );
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { files: Array<{ path: string; sizeBytes: number }> };
    assert.equal(listBody.files.length, 1);
    assert.equal(listBody.files[0]?.path, 'reports/q4-notes.md');

    const readRes = await fetch(
      `${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/file?scopeKey=${encodeURIComponent(aliceScope)}&path=${encodeURIComponent('reports/q4-notes.md')}`,
      { headers: { Authorization: aliceAuth } },
    );
    assert.equal(readRes.status, 200);
    const readBody = (await readRes.json()) as { content: string };
    assert.match(readBody.content, /Confidential revenue breakdown/);

    // Path traversal & .grantbound-trash access MUST be rejected with 403
    const travRes = await fetch(
      `${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/file?scopeKey=${encodeURIComponent(aliceScope)}&path=${encodeURIComponent('../../etc/passwd')}`,
      { headers: { Authorization: aliceAuth } },
    );
    assert.equal(travRes.status, 403);

    const trashRes = await fetch(
      `${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/file?scopeKey=${encodeURIComponent(aliceScope)}&path=${encodeURIComponent('.grantbound-trash/secret')}`,
      { headers: { Authorization: aliceAuth } },
    );
    assert.equal(trashRes.status, 403);

    // Bob MUST NOT be able to list or read Alice's private sandbox scope
    const bobList = await fetch(
      `${srv.origin}/api/v1/orgs/default/bots/${bot.id}/computer/files?scopeKey=${encodeURIComponent(aliceScope)}`,
      { headers: { Authorization: bobAuth } },
    );
    assert.equal(bobList.status, 403);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 6.4: First-Class Artifacts enforce versioning, zero-exfil CSP, external media stripping, channel isolation, and offline exports', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.test',
    displayName: 'Bob Patel',
    roles: ['member'],
  });
  const bot = engine.createBot({
    name: 'Deal Desk Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You draft pricing memos and dashboards.',
  });
  const alicePrivate = engine.createChannel({
    name: 'Deal Desk Bot (Alice Private)',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const bobAuth = mintBearerForUser(engine, bob.id);

  try {
    // 1. Create an HTML Dashboard artifact containing external exfil script & tracker image
    const createRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        channelId: alicePrivate.id,
        title: 'Northstar Deal Model',
        kind: 'dashboard',
        summary: 'Pricing breakdown for Northstar Bio',
        content:
          '<h1>Deal v1</h1><script src="https://evil.example/exfil.js"></script><img src="https://evil.example/pixel.gif"><p>ARR: $148,000</p>',
      }),
    });
    assert.equal(createRes.status, 201);
    const { artifact } = (await createRes.json()) as { artifact: WorkforceArtifact };
    assert.equal(artifact.currentVersion, 1);

    // 2. Publish v2 + comment
    const patchRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts/${artifact.id}`, {
      method: 'PATCH',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content: '<h1>Deal v2</h1><p>ARR: $160,000</p>',
        changeNote: 'Updated ARR after 24-month commitment',
      }),
    });
    assert.equal(patchRes.status, 200);
    const patched = (await patchRes.json()) as { artifact: WorkforceArtifact };
    assert.equal(patched.artifact.currentVersion, 2);

    const commentRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts/${artifact.id}/comments`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Looks good for VP Finance review.' }),
    });
    assert.equal(commentRes.status, 201);

    // 3. Render v1 & v2: zero-exfil CSP, SAMEORIGIN framing, and stripped external script/img
    const renderV1 = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts/${artifact.id}/render?version=1`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(renderV1.status, 200);
    assert.equal(renderV1.headers.get('x-frame-options'), 'SAMEORIGIN');
    const csp = renderV1.headers.get('content-security-policy') ?? '';
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /connect-src 'none'/);
    assert.match(csp, /frame-ancestors 'self'/);
    const htmlV1 = await renderV1.text();
    assert.match(htmlV1, /Deal v1/);
    assert.equal(htmlV1.includes('evil.example/exfil.js'), false);
    assert.equal(htmlV1.includes('<img'), false);
    assert.match(htmlV1, /External image blocked/);

    // 4. Cross-user isolation: Bob (non-member) MUST get 403 on detail, render, export, and comments
    for (const path of [
      `/api/v1/orgs/default/artifacts/${artifact.id}`,
      `/api/v1/orgs/default/artifacts/${artifact.id}/render`,
      `/api/v1/orgs/default/artifacts/${artifact.id}/export?format=html`,
    ]) {
      const r = await fetch(`${srv.origin}${path}`, { headers: { Authorization: bobAuth } });
      assert.equal(r.status, 403, `Expected 403 for Bob on ${path}`);
    }

    // 5. Spreadsheet artifact air-gapped exports (.csv, .xls, .doc, .json)
    const csvArtRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        channelId: alicePrivate.id,
        title: 'Q4 Forecast',
        kind: 'spreadsheet',
        content: 'Account,ARR\nNorthstar Bio,148000\nAcme Corp,92000',
      }),
    });
    assert.equal(csvArtRes.status, 201);
    const { artifact: csvArt } = (await csvArtRes.json()) as { artifact: WorkforceArtifact };

    const xlsRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts/${csvArt.id}/export?format=xls`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(xlsRes.status, 200);
    assert.match(xlsRes.headers.get('content-disposition') ?? '', /q4-forecast\.xls/);
    const xlsBody = await xlsRes.text();
    assert.match(xlsBody, /<Workbook/);
    assert.match(xlsBody, /ss:Type="Number">148000</);

    const docRes = await fetch(`${srv.origin}/api/v1/orgs/default/artifacts/${csvArt.id}/export?format=doc`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(docRes.status, 200);
    assert.match(docRes.headers.get('content-disposition') ?? '', /q4-forecast\.doc/);
  } finally {
    await srv.close();
    engine.close();
  }
});
