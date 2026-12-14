import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

async function startHttpServer(dataDir: string): Promise<{ engine: WorkforceEngine; server: Server; origin: string; api: string }> {
  const engine = new WorkforceEngine({ dataDir });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const origin = `http://127.0.0.1:${port}`;
  return { engine, server, origin, api: `${origin}/api/v1/orgs/default` };
}

async function stopHttpServer(server: Server, engine: WorkforceEngine): Promise<void> {
  await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  engine.close();
}

function extractCookieHeader(res: Response): string {
  const raw = res.headers.get('set-cookie') ?? '';
  return raw.split(';')[0]?.trim() ?? '';
}

test('Role & per-user scoping enforces zero cross-user leakage across /state, activity, apps, approvals, routines, and admin APIs', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-role-scope-'));
  const ctx = await startHttpServer(dataDir);

  try {
    // 1. Create Admin Alex (gets session cookie) and Member Sam
    const alexRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayName: 'Alex Admin',
        email: 'alex@acme.test',
        password: 'admin-password-123',
        roles: ['admin', 'member'],
        groups: ['all-employees', 'approvers'],
      }),
    });
    assert.equal(alexRes.status, 201);
    const alexCookie = extractCookieHeader(alexRes);
    const { user: alex } = (await alexRes.json()) as { user: { id: string } };

    const samRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        displayName: 'Sam Member',
        email: 'sam@acme.test',
        password: 'sam-password-123',
        roles: ['member'],
        groups: ['all-employees'],
      }),
    });
    assert.equal(samRes.status, 201);
    const { user: sam } = (await samRes.json()) as { user: { id: string } };

    // 2. Alex creates Private Bot A (unshared) and Shared Bot B (shared with org)
    const privBotRes = await fetch(`${ctx.api}/bots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ name: 'Private Exec Bot', slug: 'private-exec-bot', ownerUserId: alex.id }),
    });
    assert.equal(privBotRes.status, 201);
    const { bot: privBot, channel: privBotDirect } = (await privBotRes.json()) as {
      bot: { id: string };
      channel: { id: string };
    };

    const sharedBotRes = await fetch(`${ctx.api}/bots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ name: 'Shared Ops Bot', slug: 'shared-ops-bot', ownerUserId: alex.id }),
    });
    assert.equal(sharedBotRes.status, 201);
    const { bot: sharedBot, channel: sharedBotAlexDirect } = (await sharedBotRes.json()) as {
      bot: { id: string };
      channel: { id: string };
    };

    const shareRes = await fetch(`${ctx.api}/bots/${sharedBot.id}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ targetType: 'org', targetId: 'default' }),
    });
    assert.equal(shareRes.status, 201);

    // 3. Alex creates Private Channel C (Alex only) and Shared Channel D (Alex + Sam, admins_only)
    const privChRes = await fetch(`${ctx.api}/channels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        name: '#exec-private',
        kind: 'group_multi_bot',
        memberUserIds: [alex.id],
        botIds: [privBot.id],
      }),
    });
    assert.equal(privChRes.status, 201);
    const { channel: privCh } = (await privChRes.json()) as { channel: { id: string } };

    const sharedChRes = await fetch(`${ctx.api}/channels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        name: '#team-shared',
        kind: 'group_multi_bot',
        memberUserIds: [alex.id, sam.id],
        botIds: [sharedBot.id],
        permissions: { approvalPolicy: 'admins_only' },
      }),
    });
    assert.equal(sharedChRes.status, 201);
    const { channel: sharedCh } = (await sharedChRes.json()) as { channel: { id: string } };

    // 4. Alex connects Slack, registers an MCP server with a secret, chats privately on both bots, and adds a private routine
    const alexSlackRes = await fetch(`${ctx.api}/connectors/connect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ connectorId: 'slack', userId: alex.id }),
    });
    assert.equal(alexSlackRes.status, 200);

    const mcpRes = await fetch(`${ctx.api}/connectors/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        id: 'linear-internal',
        name: 'Linear Internal',
        url: 'https://mcp.linear.app/sse',
        apiKey: 'lin_secret_admin_only',
      }),
    });
    assert.equal(mcpRes.status, 201);

    // Private direct messages on Private Bot A and Shared Bot B (generating private audit events + pending approval)
    await fetch(`${ctx.api}/channels/${privBotDirect.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ content: 'write note Secret board memo for Alex' }),
    });
    await fetch(`${ctx.api}/channels/${sharedBotAlexDirect.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({ content: 'send email to cfo@acme.test about executive comp' }),
    });

    const privRoutineRes = await fetch(`${ctx.api}/routines`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        name: 'Alex Private Digest',
        botId: privBot.id,
        channelId: privBotDirect.id,
        prompt: 'write note daily private exec digest',
        intervalMs: 3600_000,
      }),
    });
    assert.equal(privRoutineRes.status, 201);

    // 5. Sam signs in as a non-admin Member
    const samLogin = await fetch(`${ctx.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'sam@acme.test', password: 'sam-password-123' }),
    });
    assert.equal(samLogin.status, 200);
    const samCookie = extractCookieHeader(samLogin);

    // 6. Inspect GET /state as Sam -> ZERO leakage of Alex's private data!
    const samStateRes = await fetch(`${ctx.api}/state`, {
      headers: { Cookie: samCookie, 'X-Require-Session': '1' },
    });
    assert.equal(samStateRes.status, 200);
    const samState = (await samStateRes.json()) as {
      activeUser: { id: string };
      bots: Array<{ id: string; name: string }>;
      channels: Array<{ id: string; name: string }>;
      approvals: Array<{ requestId: string; channelId: string }>;
      auditEvents: Array<{ id: string; botId?: string; channelId?: string; summary: string }>;
      computers: Array<{ botId: string; scopeKey: string }>;
      checkpoints: Array<{ botId: string; scopeKey: string }>;
      routines: Array<{ id: string; name: string }>;
      secrets: unknown[];
      connectors: Array<{ id: string; userConnected?: boolean; accessByBot: Record<string, string> }>;
      policyMatrix: Array<{ botId: string }>;
    };

    assert.equal(samState.activeUser.id, sam.id);
    assert.deepEqual(
      samState.bots.map((b) => b.id),
      [sharedBot.id],
      'Sam should only see Shared Ops Bot, never Private Exec Bot',
    );
    assert.deepEqual(
      samState.channels.map((c) => c.id),
      [sharedCh.id],
      'Sam should only see #team-shared, never #exec-private or Alex direct channels',
    );
    assert.equal(samState.approvals.length, 0, 'Sam must not see Alex private direct approval on Shared Ops Bot');
    assert.equal(
      samState.auditEvents.some(
        (ev) =>
          ev.botId === privBot.id ||
          ev.channelId === privBotDirect.id ||
          ev.channelId === sharedBotAlexDirect.id ||
          ev.summary.includes('cfo@acme.test'),
      ),
      false,
      'Sam activity log must never leak Alex private direct chats even on a shared coworker',
    );
    assert.equal(samState.computers.length, 0, 'Sam must not see Alex user-scoped sandbox computers');
    assert.equal(samState.checkpoints.length, 0, 'Sam must not see Alex user-scoped checkpoints');
    assert.equal(samState.routines.length, 0, 'Sam must not see Alex private routines');
    assert.equal(samState.secrets.length, 0, 'Non-admin must never receive org vault secret metadata');
    assert.equal(
      samState.policyMatrix.every((row) => row.botId === sharedBot.id),
      true,
      'Policy matrix must be scoped only to coworkers Sam can access',
    );
    const samSlack = samState.connectors.find((c) => c.id === 'slack');
    assert.equal(samSlack?.userConnected, false, 'Slack must show Not Connected for Sam even when Alex connected it');
    assert.equal(samSlack?.accessByBot[privBot.id], undefined, 'accessByBot must not leak unshared bot IDs');

    // 7. Verify strict 403 enforcement on admin-only & cross-user endpoints for Sam
    const forbiddenChecks: Array<{ label: string; res: Response }> = [
      {
        label: 'POST /users',
        res: await fetch(`${ctx.api}/users`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ displayName: 'Hacker', email: 'h@acme.test', password: 'password123' }),
        }),
      },
      {
        label: 'PATCH /users/:sam (self-promotion)',
        res: await fetch(`${ctx.api}/users/${sam.id}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ roles: ['admin', 'member'] }),
        }),
      },
      {
        label: 'PATCH /users/:alex (modify another user)',
        res: await fetch(`${ctx.api}/users/${alex.id}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ active: false }),
        }),
      },
      {
        label: 'POST /kill-org',
        res: await fetch(`${ctx.api}/kill-org`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ reason: 'unauthorized' }),
        }),
      },
      {
        label: 'POST /resume-all',
        res: await fetch(`${ctx.api}/resume-all`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({}),
        }),
      },
      {
        label: 'POST /connectors/mcp',
        res: await fetch(`${ctx.api}/connectors/mcp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ name: 'Rogue', endpointUrl: 'https://example.com/sse' }),
        }),
      },
      {
        label: 'POST /models',
        res: await fetch(`${ctx.api}/models`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ provider: 'openai', model: 'gpt-4o' }),
        }),
      },
      {
        label: 'POST /idp',
        res: await fetch(`${ctx.api}/idp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ name: 'Rogue SSO', issuerUrl: 'https://evil.example', emailDomains: ['acme.test'] }),
        }),
      },
      {
        label: 'POST /backup/export',
        res: await fetch(`${ctx.api}/backup/export`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ passphrase: 'long-enough-passphrase' }),
        }),
      },
      {
        label: 'GET /audit/export.csv',
        res: await fetch(`${ctx.api}/audit/export.csv`, { headers: { Cookie: samCookie } }),
      },
      {
        label: 'GET /audit/export.ocsf',
        res: await fetch(`${ctx.api}/audit/export.ocsf`, { headers: { Cookie: samCookie } }),
      },
      {
        label: 'GET /audit/export.cef',
        res: await fetch(`${ctx.api}/audit/export.cef`, { headers: { Cookie: samCookie } }),
      },
      {
        label: 'GET /channels/:privCh/messages',
        res: await fetch(`${ctx.api}/channels/${privCh.id}/messages`, { headers: { Cookie: samCookie } }),
      },
      {
        label: 'GET /channels/:sharedBotAlexDirect/messages',
        res: await fetch(`${ctx.api}/channels/${sharedBotAlexDirect.id}/messages`, { headers: { Cookie: samCookie } }),
      },
      {
        label: 'POST /bots/:privBot/kill',
        res: await fetch(`${ctx.api}/bots/${privBot.id}/kill`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Cookie: samCookie },
          body: JSON.stringify({ reason: 'unauthorized' }),
        }),
      },
    ];

    for (const check of forbiddenChecks) {
      assert.equal(check.res.status, 403, `Expected 403 for non-admin on ${check.label}, got ${check.res.status}`);
    }

    // 8. Sam CAN connect his own Slack, create his own personal coworker, and chat in his own direct channel
    const samConnectSlack = await fetch(`${ctx.api}/connectors/connect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: samCookie },
      body: JSON.stringify({ connectorId: 'slack', userId: alex.id }), // even if body tries alex.id, server binds to sam.id
    });
    assert.equal(samConnectSlack.status, 200);

    const samBotRes = await fetch(`${ctx.api}/bots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: samCookie },
      body: JSON.stringify({ name: 'Sam Personal Bot', slug: 'sam-personal-bot' }),
    });
    assert.equal(samBotRes.status, 201);
    const { bot: samBot } = (await samBotRes.json()) as { bot: { id: string; ownerUserId: string } };
    assert.equal(samBot.ownerUserId, sam.id);

    // 9. In #team-shared (admins_only), Sam triggers an approval -> Sam CANNOT approve it, Admin Alex CAN!
    const sharedMsgRes = await fetch(`${ctx.api}/channels/${sharedCh.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: samCookie },
      body: JSON.stringify({ content: '@shared-ops-bot send email to team@acme.test with sprint notes' }),
    });
    assert.equal(sharedMsgRes.status, 201);

    const samState2 = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: samCookie } })).json()) as {
      approvals: Array<{ requestId: string; channelId: string; status: string; actionToken: string; inputHash: string }>;
    };
    const sharedAp = samState2.approvals.find((a) => a.channelId === sharedCh.id && a.status === 'pending');
    assert.ok(sharedAp, 'Sam should see pending approval in his shared channel');
    assert.equal(sharedAp.actionToken, '', 'Non-approver Sam must not receive a signed actionToken');

    const samApproveAttempt = await fetch(`${ctx.api}/approvals/${sharedAp.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: samCookie },
      body: JSON.stringify({
        approverUserId: alex.id, // spoofed in body — must be overridden by samCookie!
        decision: 'approve',
        actionToken: sharedAp.actionToken,
        inputHash: sharedAp.inputHash,
      }),
    });
    assert.equal(samApproveAttempt.status, 403, 'Non-admin Sam must not be able to approve an admins_only channel action');

    const alexState = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: alexCookie } })).json()) as {
      approvals: Array<{ requestId: string; channelId: string; status: string; actionToken: string; inputHash: string }>;
    };
    const alexAp = alexState.approvals.find((a) => a.requestId === sharedAp.requestId);
    assert.ok(alexAp && alexAp.actionToken, 'Admin Alex should receive his own subject-bound actionToken');

    const alexApprove = await fetch(`${ctx.api}/approvals/${alexAp.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: alexCookie },
      body: JSON.stringify({
        decision: 'approve',
        actionToken: alexAp.actionToken,
        inputHash: alexAp.inputHash,
      }),
    });
    assert.equal(alexApprove.status, 200, 'Admin Alex must be able to approve the admins_only channel action');
  } finally {
    await stopHttpServer(ctx.server, ctx.engine);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
