import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Server } from 'node:http';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

async function startHttpServer(dataDir: string): Promise<{ engine: WorkforceEngine; server: Server; origin: string; api: string }> {
  const staticDir = resolve(__dirname, '../../../../apps/web/dist');
  const engine = new WorkforceEngine({ dataDir });
  const server = createWorkforceServer({ engine, staticDir });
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

test('Full end-to-end user journey over HTTP including real restart, multi-approvals, MCP apps, automations, and Settings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-full-e2e-'));
  let ctx = await startHttpServer(dataDir);

  try {
    // 1. Clean start: built Web UI loads & zero pre-seeded demo users/bots exist
    const htmlRes = await fetch(ctx.origin);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /Grantbound Workforce/i);

    const initState = (await (await fetch(`${ctx.api}/state`)).json()) as { users: unknown[]; bots: unknown[] };
    assert.equal(initState.users.length, 0, 'Fresh workspace must start empty');
    assert.equal(initState.bots.length, 0, 'Fresh workspace must have no pre-seeded bots');

    // 2. Onboarding: create Admin user & launch Setup Architect
    const adminRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayName: 'Alex Admin',
        email: 'alex@acme.test',
        roles: ['admin', 'member'],
        groups: ['all-employees', 'approvers'],
      }),
    });
    assert.equal(adminRes.status, 201);
    const { user: admin } = (await adminRes.json()) as { user: { id: string; displayName: string } };

    const archRes = await fetch(`${ctx.api}/setup/architect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ownerUserId: admin.id }),
    });
    assert.equal(archRes.status, 201);
    const { channel: archChannel } = (await archRes.json()) as { channel: { id: string } };

    // 3. Queue 2 coworker approvals back-to-back and approve both sequentially
    const msg1Res = await fetch(`${ctx.api}/channels/${archChannel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: admin.id, content: 'Create coworker named Deal Desk Bot' }),
    });
    const msg1Text = await msg1Res.text();
    assert.equal(msg1Res.status, 201, `Expected 201 on msg1, got ${msg1Res.status}: ${msg1Text}`);
    const msg1 = JSON.parse(msg1Text) as { pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string }> };

    const msg2Res = await fetch(`${ctx.api}/channels/${archChannel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: admin.id, content: 'Create coworker named Finance Bot' }),
    });
    const msg2Text = await msg2Res.text();
    assert.equal(msg2Res.status, 201, `Expected 201 on msg2, got ${msg2Res.status}: ${msg2Text}`);
    const msg2 = JSON.parse(msg2Text) as { pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string }> };

    assert.equal(msg1.pendingApprovals.length, 1);
    assert.equal(msg2.pendingApprovals.length, 1);

    for (const ap of [msg1.pendingApprovals[0]!, msg2.pendingApprovals[0]!]) {
      const approveRes = await fetch(`${ctx.api}/approvals/${ap.requestId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          approverUserId: admin.id,
          decision: 'approve',
          actionToken: ap.actionToken,
          inputHash: ap.inputHash,
        }),
      });
      assert.equal(approveRes.status, 200, 'Sequential multi-approval must succeed');
    }

    // Queue a 3rd approval (#ops-war-room) and save an encrypted AI model before a REAL server restart
    const msg3Res = await fetch(`${ctx.api}/channels/${archChannel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: admin.id, content: 'Create channel #ops-war-room' }),
    });
    assert.equal(msg3Res.status, 201);
    const msg3 = (await msg3Res.json()) as { pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string }> };
    assert.equal(msg3.pendingApprovals.length, 1);
    const pendingBeforeRestart = msg3.pendingApprovals[0]!;

    const secretApiKey = 'sk-e2e-super-secret-provider-key-999';
    const modelRes = await fetch(`${ctx.api}/models`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'openai-e2e',
        label: 'OpenAI Primary',
        provider: 'openai-compat',
        model: 'gpt-4.1-mini',
        baseUrl: 'https://api.openai.com/v1',
        apiKey: secretApiKey,
        sovereignVpcOnly: false,
        makeDefault: true,
      }),
    });
    assert.equal(modelRes.status, 201);
    assert.equal(
      readFileSync(join(dataDir, 'workspace.db')).includes(Buffer.from(secretApiKey)),
      false,
      'Model API key must never be stored in plaintext',
    );

    // 4. REAL SERVER RESTART on the same dataDir
    await stopHttpServer(ctx.server, ctx.engine);
    ctx = await startHttpServer(dataDir);

    // Forged token must still fail closed after restart
    const forgedRes = await fetch(`${ctx.api}/approvals/${pendingBeforeRestart.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        approverUserId: admin.id,
        decision: 'approve',
        actionToken: 'forged-invalid-token',
        inputHash: pendingBeforeRestart.inputHash,
      }),
    });
    assert.equal(forgedRes.status, 403);

    // Real token minted before restart MUST succeed cleanly (zero INVALID_ACTION_TOKEN)
    const restartApproveRes = await fetch(`${ctx.api}/approvals/${pendingBeforeRestart.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        approverUserId: admin.id,
        decision: 'approve',
        actionToken: pendingBeforeRestart.actionToken,
        inputHash: pendingBeforeRestart.inputHash,
      }),
    });
    assert.equal(restartApproveRes.status, 200);

    const postRestartState = (await (await fetch(`${ctx.api}/state?userId=${admin.id}`)).json()) as {
      bots: Array<{ id: string; name: string; frozen: boolean }>;
      channels: Array<{ id: string; name: string; kind: string }>;
      modelEndpoints: Array<{ id: string; model: string }>;
      auditChain: { valid: boolean; checked: number };
    };
    assert.equal(postRestartState.bots.length, 3);
    assert.ok(postRestartState.bots.some((b) => b.name === 'Deal Desk Bot'));
    assert.ok(postRestartState.bots.some((b) => b.name === 'Finance Bot'));
    const opsChannel = postRestartState.channels.find((c) => c.name === '#ops-war-room');
    assert.ok(opsChannel, 'Team channel created via post-restart approval should exist');
    assert.equal(opsChannel.kind, 'group_multi_bot');
    assert.ok(postRestartState.modelEndpoints.some((m) => m.model === 'gpt-4.1-mini'));
    assert.equal(postRestartState.auditChain.valid, true);

    // Remove the fake OpenAI endpoint (also testing DELETE /models/:id) so offline routine runs cleanly
    assert.equal((await fetch(`${ctx.api}/models/openai-e2e`, { method: 'DELETE' })).status, 200);

    const dealDesk = postRestartState.bots.find((b) => b.name === 'Deal Desk Bot')!;

    // 5. Apps & MCP Servers: connect built-in app, toggle coworker grant, connect custom MCP with key
    assert.equal(
      (
        await fetch(`${ctx.api}/connectors/connect`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: admin.id, connectorId: 'slack', grantAllBots: true }),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${ctx.api}/connectors/grant`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ botId: dealDesk.id, connectorId: 'slack', granted: false }),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${ctx.api}/connectors/mcp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            id: 'notion',
            name: 'Notion MCP',
            url: 'https://mcp.notion.so/sse',
            apiKey: 'ntn_secret_e2e_key',
            grantAllBots: true,
          }),
        })
      ).status,
      201,
    );
    assert.equal(
      (
        await fetch(`${ctx.api}/connectors/disconnect`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId: admin.id, connectorId: 'slack' }),
        })
      ).status,
      200,
    );

    // 6. Automations: create, run now, pause
    const routineRes = await fetch(`${ctx.api}/routines`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Morning Digest',
        botId: dealDesk.id,
        channelId: opsChannel.id,
        ownerUserId: admin.id,
        intervalMs: 3600_000,
        prompt: 'write note daily digest',
        maxDailyUsd: 2,
      }),
    });
    assert.equal(routineRes.status, 201);
    const { routine } = (await routineRes.json()) as { routine: { id: string } };
    assert.equal((await fetch(`${ctx.api}/routines/${routine.id}/run`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).status, 200);
    assert.equal(
      (
        await fetch(`${ctx.api}/routines/${routine.id}/toggle`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: false }),
        })
      ).status,
      200,
    );

    // 7. Activity & Safety: Dry-Run Simulator + CSV/OCSF/CEF exports
    const simRes = await fetch(`${ctx.api}/policies/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        botId: dealDesk.id,
        actorUserId: admin.id,
        capability: 'workspace_write',
        initiatorKind: 'routine',
        externalInputGuardrail: true,
      }),
    });
    assert.equal(simRes.status, 200);
    const simData = (await simRes.json()) as { simulation: { unattendedHalted: boolean } };
    assert.equal(simData.simulation.unattendedHalted, true);

    assert.equal((await fetch(`${ctx.api}/audit/export.csv`)).status, 200);
    assert.equal((await fetch(`${ctx.api}/audit/export.ocsf`)).status, 200);
    assert.equal((await fetch(`${ctx.api}/audit/export.cef`)).status, 200);

    // 8. Settings: profile update, add/promote/deactivate teammate, pause-all & resume-all
    const profileRes = await fetch(`${ctx.api}/users/${admin.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ displayName: 'Alex Rivera' }),
    });
    assert.equal(profileRes.status, 200);

    const memberRes = await fetch(`${ctx.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        displayName: 'Jordan Lee',
        email: 'jordan@acme.test',
        roles: ['member'],
        groups: ['all-employees'],
      }),
    });
    assert.equal(memberRes.status, 201);
    const { user: member } = (await memberRes.json()) as { user: { id: string } };

    const promoteRes = await fetch(`${ctx.api}/users/${member.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roles: ['admin', 'member'], active: false }),
    });
    assert.equal(promoteRes.status, 200);
    const promoted = (await promoteRes.json()) as { user: { active: boolean; roles: string[] } };
    assert.equal(promoted.user.active, false);
    assert.ok(promoted.user.roles.includes('admin'));

    assert.equal(
      (
        await fetch(`${ctx.api}/kill-org`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actorUserId: admin.id }),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${ctx.api}/resume-all`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actorUserId: admin.id }),
        })
      ).status,
      200,
    );

    const finalState = (await (await fetch(`${ctx.api}/state?userId=${admin.id}`)).json()) as {
      activeUser: { displayName: string };
      bots: Array<{ frozen: boolean }>;
      auditChain: { valid: boolean };
    };
    assert.equal(finalState.activeUser.displayName, 'Alex Rivera');
    assert.ok(finalState.bots.every((b) => !b.frozen), 'All coworkers should be active after resume-all');
    assert.equal(finalState.auditChain.valid, true, 'Hash-chained audit log must remain intact');
  } finally {
    await stopHttpServer(ctx.server, ctx.engine);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
