import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Server } from 'node:http';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { executeTypedBotHandoff } from '../src/handoff.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_DIST_PATH = resolve(__dirname, '../src/cli.js');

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

test('Channel members/coworkers editing, channel permissions enforcement, coworker settings/sharing, SSO, backup, and MCP/CLI parity', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-chan-perms-'));
  let ctx = await startHttpServer(dataDir);

  try {
    const admin = ctx.engine.createUser({
      displayName: 'Alex Admin',
      email: 'alex@acme.test',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const member = ctx.engine.createUser({
      displayName: 'Bob Member',
      email: 'bob@acme.test',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const adminCookie = mintSessionCookie(ctx.engine, admin.id);
    const memberCookie = mintSessionCookie(ctx.engine, member.id);

    const botA = ctx.engine.createBot({
      name: 'Deal Desk Bot',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Help with deals.',
    });
    const botB = ctx.engine.createBot({
      name: 'SecOps Analyst',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Help with security.',
    });

    // 1. Share botA with org, then verify revoke works
    const shareRes = await fetch(`${ctx.api}/bots/${botA.id}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ targetType: 'org', targetId: 'default' }),
    });
    assert.equal(shareRes.status, 201);
    const { share } = (await shareRes.json()) as { share: { id: string } };
    assert.equal(ctx.engine.store.canUserAccessBot(member, botA), true);

    const revokeRes = await fetch(`${ctx.api}/bots/${botA.id}/shares/${share.id}`, {
      method: 'DELETE',
      headers: { Cookie: adminCookie },
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(ctx.engine.store.canUserAccessBot(member, botA), false);

    // Re-share botA & botB with org so Bob can participate
    ctx.engine.shareBot({ botId: botA.id, grantedByUserId: admin.id, targetType: 'org', targetId: 'default' });
    ctx.engine.shareBot({ botId: botB.id, grantedByUserId: admin.id, targetType: 'org', targetId: 'default' });

    // 2. Create channel with specific members, bots, description, and strict permissions
    const createChRes = await fetch(`${ctx.api}/channels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        name: '#deal-room',
        description: 'Strict deal approvals',
        kind: 'group_multi_bot',
        memberUserIds: [admin.id, member.id],
        botIds: [botA.id],
        permissions: {
          approvalPolicy: 'admins_only',
          allowBotHandoffs: false,
          memoryScope: 'none',
          requireApprovalForAllWrites: true,
        },
      }),
    });
    assert.equal(createChRes.status, 201);
    const { channel } = (await createChRes.json()) as {
      channel: {
        id: string;
        name: string;
        description?: string;
        memberUserIds: string[];
        botIds: string[];
        permissions?: {
          approvalPolicy: string;
          allowBotHandoffs: boolean;
          memoryScope: string;
          requireApprovalForAllWrites: boolean;
        };
      };
    };
    assert.equal(channel.name, '#deal-room');
    assert.equal(channel.description, 'Strict deal approvals');
    assert.deepEqual(channel.memberUserIds.sort(), [admin.id, member.id].sort());
    assert.deepEqual(channel.botIds, [botA.id]);
    assert.equal(channel.permissions?.approvalPolicy, 'admins_only');
    assert.equal(channel.permissions?.allowBotHandoffs, false);
    assert.equal(channel.permissions?.memoryScope, 'none');
    assert.equal(channel.permissions?.requireApprovalForAllWrites, true);

    // 2a. Enforce memoryScope === 'none'
    assert.throws(
      () =>
        ctx.engine.proposeMemory({
          scope: 'channel',
          botId: botA.id,
          channelId: channel.id,
          content: 'Should be blocked',
        }),
      /CHANNEL_MEMORY_DISABLED/,
    );

    // 2b. Enforce allowBotHandoffs === false
    const handoffRes = await executeTypedBotHandoff(ctx.engine, {
      channelId: channel.id,
      fromBotId: botA.id,
      targetBotId: botB.id,
      actorUserId: admin.id,
      objective: 'Review deal terms',
      constraints: [],
      expectedOutput: 'Approval summary',
    });
    assert.equal(handoffRes.allowed, false);
    assert.equal(handoffRes.reason, 'HANDOFF_DISABLED_IN_CHANNEL');

    // 2c. Enforce requireApprovalForAllWrites + admins_only approvalPolicy
    const writeMsgRes = await fetch(`${ctx.api}/channels/${channel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({ content: '@deal-desk-bot write note Q4 contract terms' }),
    });
    assert.equal(writeMsgRes.status, 201);
    const writeMsg = (await writeMsgRes.json()) as {
      pendingApprovals: Array<{ requestId: string; inputHash: string; actionToken: string }>;
    };
    assert.equal(
      writeMsg.pendingApprovals.length,
      1,
      'requireApprovalForAllWrites must escalate workspace_write to human approval',
    );
    const ap = writeMsg.pendingApprovals[0]!;

    // Bob (regular member) must NOT be able to approve in an admins_only channel
    const bobApproveRes = await fetch(`${ctx.api}/approvals/${ap.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({
        decision: 'approve',
        inputHash: ap.inputHash,
        actionToken: ap.actionToken,
      }),
    });
    assert.ok(bobApproveRes.status >= 400, 'Non-admin must be blocked from approving in admins_only channel');

    // Alex (admin) fetches Alex's subject-bound approval token from /state and approves
    const adminStateRes = await fetch(`${ctx.api}/state`, { headers: { Cookie: adminCookie } });
    assert.equal(adminStateRes.status, 200);
    const adminState = (await adminStateRes.json()) as {
      approvals: Array<{ requestId: string; inputHash: string; actionToken: string }>;
    };
    const adminAp = adminState.approvals.find((p) => p.requestId === ap.requestId);
    assert.ok(adminAp, 'Admin should see pending approval in /state');

    const adminApproveRes = await fetch(`${ctx.api}/approvals/${adminAp.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        decision: 'approve',
        inputHash: adminAp.inputHash,
        actionToken: adminAp.actionToken,
      }),
    });
    assert.equal(adminApproveRes.status, 200);

    // 3. Edit channel: rename, swap coworkers, restrict allowedCapabilities to workspace_read only
    // First confirm non-creator member CANNOT edit channel
    const memberEditRes = await fetch(`${ctx.api}/channels/${channel.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({ name: '#hijacked' }),
    });
    assert.ok(memberEditRes.status >= 400, 'Regular member must not edit admin channel');

    const editChRes = await fetch(`${ctx.api}/channels/${channel.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        name: '#read-only-triage',
        description: 'Read-only room',
        memberUserIds: [admin.id, member.id],
        botIds: [botA.id, botB.id],
        permissions: {
          approvalPolicy: 'any_member',
          allowedCapabilities: ['workspace_read'],
          allowBotHandoffs: true,
          memoryScope: 'channel',
          requireApprovalForAllWrites: false,
        },
      }),
    });
    assert.equal(editChRes.status, 200);
    const { channel: editedCh } = (await editChRes.json()) as {
      channel: { name: string; botIds: string[]; permissions?: { allowedCapabilities?: string[] } };
    };
    assert.equal(editedCh.name, '#read-only-triage');
    assert.equal(editedCh.botIds.length, 2);
    assert.deepEqual(editedCh.permissions?.allowedCapabilities, ['workspace_read']);

    // Verify channel allowedCapabilities ceiling blocks workspace_write
    const blockedWriteRes = await fetch(`${ctx.api}/channels/${channel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ content: '@deal-desk-bot write note blocked by ceiling' }),
    });
    assert.equal(blockedWriteRes.status, 201);
    const blockedWrite = (await blockedWriteRes.json()) as {
      botReplies: Array<{ content: string }>;
      pendingApprovals: unknown[];
    };
    assert.equal(blockedWrite.pendingApprovals.length, 0);
    const effectiveAfterCeiling = ctx.engine.resolveEffectiveTurnTools(botA, editedCh as never, 'person');
    assert.deepEqual(
      effectiveAfterCeiling.tools.map((t) => t.name),
      ['workspace_read'],
      'Channel capability ceiling must hide non-permitted tools from LLM schema projection',
    );
    assert.ok(
      !/workspace_write/i.test(blockedWrite.botReplies[0]?.content ?? ''),
      'Blocked capability must not be exposed or executed under channel ceiling',
    );

    // 4. Update Coworker Settings (PATCH /bots/:id) & verify Grantbound immediately revokes removed capability
    const updateBotRes = await fetch(`${ctx.api}/bots/${botA.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        name: 'Enterprise Deal Bot',
        dailyBudgetUsd: 25,
        egressPolicy: 'deny_all',
        allowedCapabilities: ['workspace_read'],
      }),
    });
    assert.equal(updateBotRes.status, 200);
    const { bot: updatedBot } = (await updateBotRes.json()) as {
      bot: { name: string; dailyBudgetUsd: number; egressPolicy: string; allowedCapabilities: string[] };
    };
    assert.equal(updatedBot.name, 'Enterprise Deal Bot');
    assert.equal(updatedBot.dailyBudgetUsd, 25);
    assert.equal(updatedBot.egressPolicy, 'deny_all');
    assert.deepEqual(updatedBot.allowedCapabilities, ['workspace_read']);

    // Verify Grantbound policy simulator immediately denies workspace_write for updatedBot
    const simRes = await fetch(`${ctx.api}/policies/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        botId: botA.id,
        capability: 'workspace_write',
        initiatorKind: 'person',
        externalInputGuardrail: false,
      }),
    });
    assert.equal(simRes.status, 200);
    const { simulation } = (await simRes.json()) as { simulation: { effect: string } };
    assert.equal(simulation.effect, 'deny', 'Revoked capability must be immediately denied by @grantbound/core');

    // 5. SSO IdP registration & Encrypted Backup Export
    const idpRes = await fetch(`${ctx.api}/idp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        name: 'Okta Workforce',
        protocol: 'oidc',
        emailDomains: ['acme.test'],
        issuerUrl: 'https://acme.okta.com/oauth2/default',
        clientId: 'okta-client-1',
        clientSecretOrCert: 'okta-super-secret',
      }),
    });
    assert.equal(idpRes.status, 201);

    const backupRes = await fetch(`${ctx.api}/backup/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ passphrase: 'strong-backup-passphrase-123' }),
    });
    assert.equal(backupRes.status, 200);
    const { backup } = (await backupRes.json()) as {
      backup: { algorithm: string; ciphertextBase64: string; ivBase64: string; authTagBase64: string };
    };
    assert.equal(backup.algorithm, 'aes-256-gcm');
    assert.ok(backup.ciphertextBase64 && backup.ivBase64 && backup.authTagBase64);

    // 6. Restart server & confirm updated channel permissions + coworker settings persisted
    await stopHttpServer(ctx.server, ctx.engine);
    ctx = await startHttpServer(dataDir);

    const persistedCh = ctx.engine.store.getChannel(channel.id);
    assert.equal(persistedCh?.name, '#read-only-triage');
    assert.equal(persistedCh?.description, 'Read-only room');
    assert.deepEqual(persistedCh?.permissions?.allowedCapabilities, ['workspace_read']);

    const persistedBot = ctx.engine.store.getBot(botA.id);
    assert.equal(persistedBot?.name, 'Enterprise Deal Bot');
    assert.deepEqual(persistedBot?.allowedCapabilities, ['workspace_read']);

    // 7. MCP + CLI parity (update & delete channel)
    const mcpUpdRes = await fetch(`${ctx.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'workforce_update_channel',
          arguments: {
            channelId: channel.id,
            name: '#mcp-renamed',
            botIds: [botB.id],
          },
        },
      }),
    });
    assert.equal(mcpUpdRes.status, 200);
    assert.equal(ctx.engine.store.getChannel(channel.id)?.name, '#mcp-renamed');

    await stopHttpServer(ctx.server, ctx.engine);
    const cliOut = execFileSync(
      process.execPath,
      [
        CLI_DIST_PATH,
        'channels',
        'update',
        channel.id,
        '--user',
        admin.id,
        '--name',
        '#cli-renamed',
        '--approval-policy',
        'actor_only',
      ],
      { env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir }, encoding: 'utf8' },
    );
    const cliParsed = JSON.parse(cliOut) as { channel: { name: string; permissions?: { approvalPolicy: string } } };
    assert.equal(cliParsed.channel.name, '#cli-renamed');
    assert.equal(cliParsed.channel.permissions?.approvalPolicy, 'actor_only');

    execFileSync(process.execPath, [CLI_DIST_PATH, 'channels', 'delete', channel.id, '--user', admin.id], {
      env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir },
    });
  } finally {
    try {
      await stopHttpServer(ctx.server, ctx.engine);
    } catch {
      // already stopped
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
});
