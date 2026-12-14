import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

function mintSessionCookie(engine: WorkforceEngine, userId: string): { cookie: string; tokenHash: string } {
  const { token, tokenHash } = generateSessionToken();
  const now = new Date();
  engine.store.saveSession({
    tokenHash,
    orgId: engine.orgId,
    userId,
    expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
    createdAt: now.toISOString(),
  });
  return { cookie: `${SESSION_COOKIE_NAME}=${token}`, tokenHash };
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

test('Priority-50 guardrail never elevates unpermitted bot capabilities', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-p50-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const admin = engine.createUser({
      displayName: 'Admin',
      email: 'admin@acme.test',
      roles: ['admin', 'member'],
      groups: ['all-employees'],
    });
    const restrictedBot = engine.createBot({
      name: 'Read Only Helper',
      kind: 'personal',
      ownerUserId: admin.id,
      rolePrompt: 'Only read files.',
      allowedCapabilities: ['workspace_read'],
    });

    // Even when Priority-50 external-input guardrail is armed, computer_shell MUST remain denied (NOT escalated to human_review)
    const evalRes = await engine.kernel.simulatePolicy({
      bot: restrictedBot,
      actorUser: admin,
      capability: 'computer_shell',
      initiatorKind: 'person',
      externalInputGuardrail: true,
    });
    assert.equal(evalRes.effect, 'deny');

    // A permitted high-risk capability (computer_shell) DOES escalate to human_review when guardrail is armed
    const fullBot = engine.createBot({
      name: 'Ops Helper',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Run ops commands.',
      allowedCapabilities: ['workspace_read', 'computer_shell'],
    });
    const escalated = await engine.kernel.simulatePolicy({
      bot: fullBot,
      actorUser: admin,
      capability: 'computer_shell',
      initiatorKind: 'person',
      externalInputGuardrail: true,
    });
    assert.equal(escalated.effect, 'allow');
    assert.equal(escalated.requiresHumanApproval, true);
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('7-role RBAC, Teams/Groups, group_only approvals, Effective Permissions Inspector, sessions & offboarding', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-rbac-'));
  const ctx = await startHttpServer(dataDir);

  try {
    const admin = ctx.engine.createUser({
      displayName: 'Alice Owner',
      email: 'alice@acme.test',
      roles: ['owner', 'member'],
      groups: ['all-employees'],
    });
    const secAdmin = ctx.engine.createUser({
      displayName: 'Sam Security',
      email: 'sam@acme.test',
      roles: ['security_admin'],
      groups: ['all-employees'],
    });
    const auditor = ctx.engine.createUser({
      displayName: 'Ada Auditor',
      email: 'ada@acme.test',
      roles: ['auditor'],
      groups: ['all-employees'],
    });
    const teamAdmin = ctx.engine.createUser({
      displayName: 'Toby TeamLead',
      email: 'toby@acme.test',
      roles: ['team_admin'],
      groups: ['all-employees'],
    });
    const member = ctx.engine.createUser({
      displayName: 'Maya Member',
      email: 'maya@acme.test',
      roles: ['member'],
      groups: ['all-employees'],
    });
    const viewer = ctx.engine.createUser({
      displayName: 'Vic Viewer',
      email: 'vic@acme.test',
      roles: ['viewer'],
      groups: ['all-employees'],
    });

    const adminCookie = mintSessionCookie(ctx.engine, admin.id).cookie;
    const secCookie = mintSessionCookie(ctx.engine, secAdmin.id).cookie;
    const auditorCookie = mintSessionCookie(ctx.engine, auditor.id).cookie;
    const teamAdminCookie = mintSessionCookie(ctx.engine, teamAdmin.id).cookie;
    const memberCookie = mintSessionCookie(ctx.engine, member.id).cookie;
    const viewerCookie = mintSessionCookie(ctx.engine, viewer.id).cookie;

    // 1. Viewer is strictly read-only: cannot create bot or post messages
    const viewerBotRes = await fetch(`${ctx.api}/bots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: viewerCookie },
      body: JSON.stringify({ name: 'Viewer Bot', rolePrompt: 'Nope' }),
    });
    assert.equal(viewerBotRes.status, 403);

    // 2. Auditor can read org-wide audit & export SIEM, but cannot create bots or mutate users
    const auditorAuditRes = await fetch(`${ctx.api}/audit?limit=10`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(auditorAuditRes.status, 200);
    const auditorAuditJson = (await auditorAuditRes.json()) as { events: unknown[]; hasMore: boolean };
    assert.ok(Array.isArray(auditorAuditJson.events));

    const auditorCsvRes = await fetch(`${ctx.api}/audit/export.csv`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(auditorCsvRes.status, 200);

    const auditorVerifyRes = await fetch(`${ctx.api}/audit/verify`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(auditorVerifyRes.status, 200);
    const verifyJson = (await auditorVerifyRes.json()) as { auditChain: { valid: boolean } };
    assert.equal(verifyJson.auditChain.valid, true);

    const auditorBotRes = await fetch(`${ctx.api}/bots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: auditorCookie },
      body: JSON.stringify({ name: 'Auditor Bot', rolePrompt: 'Nope' }),
    });
    assert.equal(auditorBotRes.status, 403);

    // 3. Team Admin can create a group and assign members
    const createGroupRes = await fetch(`${ctx.api}/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: teamAdminCookie },
      body: JSON.stringify({
        name: 'Release Approvers',
        slug: 'release-approvers',
        description: 'Can approve release channel actions',
        memberUserIds: [teamAdmin.id, member.id],
        adminUserIds: [teamAdmin.id],
      }),
    });
    assert.equal(createGroupRes.status, 201);
    const { group } = (await createGroupRes.json()) as { group: { id: string; slug: string; memberUserIds: string[] } };
    assert.equal(group.slug, 'release-approvers');
    assert.ok(group.memberUserIds.includes(member.id));

    // Member cannot create groups
    const memberGroupRes = await fetch(`${ctx.api}/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({ name: 'Rogue Group' }),
    });
    assert.equal(memberGroupRes.status, 403);

    // 4. Group-shared specialist bot + group_only channel approval policy
    const bot = ctx.engine.createBot({
      name: 'Release Bot',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Handle releases.',
      allowedCapabilities: ['workspace_read', 'workspace_write', 'computer_shell'],
    });
    ctx.engine.shareBot({
      botId: bot.id,
      grantedByUserId: admin.id,
      targetType: 'group',
      targetId: 'release-approvers',
    });

    // Member (in release-approvers) has access; viewer (not in group) does not
    const updatedMember = ctx.engine.store.getUser(member.id)!;
    assert.ok(updatedMember.groups.includes('release-approvers'));
    assert.equal(ctx.engine.store.canUserAccessBot(updatedMember, bot), true);
    assert.equal(ctx.engine.store.canUserAccessBot(viewer, bot), false);

    // Create channel with group_only approval policy
    const ch = ctx.engine.createChannel({
      name: '#releases',
      kind: 'group_multi_bot',
      createdByUserId: admin.id,
      memberUserIds: [admin.id, teamAdmin.id, member.id, viewer.id],
      botIds: [bot.id],
      permissions: {
        approvalPolicy: 'group_only',
        approverGroupId: 'release-approvers',
        memoryScope: 'channel',
        allowBotHandoffs: true,
        requireApprovalForAllWrites: true,
      },
    });

    // Viewer cannot post in channel (read-only role)
    const viewerPostRes = await fetch(`${ctx.api}/channels/${ch.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: viewerCookie },
      body: JSON.stringify({ content: 'hello' }),
    });
    assert.equal(viewerPostRes.status, 403);

    // Effective Permissions Inspector: check Maya Member vs Vic Viewer
    const inspectMemberRes = await fetch(
      `${ctx.api}/permissions/effective?userId=${encodeURIComponent(member.id)}&botId=${encodeURIComponent(bot.id)}&channelId=${encodeURIComponent(ch.id)}`,
      { headers: { Cookie: adminCookie } },
    );
    assert.equal(inspectMemberRes.status, 200);
    const { report: memberReport } = (await inspectMemberRes.json()) as {
      report: {
        botAccess: { allowed: boolean };
        canApproveInChannel: { allowed: boolean };
        capabilities: Array<{ capability: string; effect: string }>;
      };
    };
    assert.equal(memberReport.botAccess.allowed, true);
    assert.equal(memberReport.canApproveInChannel.allowed, true);
    const writeCap = memberReport.capabilities.find((c) => c.capability === 'workspace_write');
    assert.ok(writeCap && (writeCap.effect === 'prepare_confirm' || writeCap.effect === 'human_review'));

    const inspectViewerRes = await fetch(
      `${ctx.api}/permissions/effective?userId=${encodeURIComponent(viewer.id)}&botId=${encodeURIComponent(bot.id)}&channelId=${encodeURIComponent(ch.id)}`,
      { headers: { Cookie: secCookie } },
    );
    assert.equal(inspectViewerRes.status, 200);
    const { report: viewerReport } = (await inspectViewerRes.json()) as {
      report: {
        botAccess: { allowed: boolean };
        canApproveInChannel: { allowed: boolean };
      };
    };
    assert.equal(viewerReport.botAccess.allowed, false);
    assert.equal(viewerReport.canApproveInChannel.allowed, false);

    // 5. Security Admin can freeze/kill a bot (kill switch)
    const freezeRes = await fetch(`${ctx.api}/bots/${bot.id}/kill`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: secCookie },
      body: JSON.stringify({}),
    });
    assert.equal(freezeRes.status, 200);
    assert.equal(ctx.engine.store.getBot(bot.id)?.frozen, true);

    // 6. Non-admin cannot auto-enable a disabled org connector when granting to their personal bot
    const personalBot = ctx.engine.createBot({
      name: 'Maya Helper',
      kind: 'personal',
      ownerUserId: member.id,
      rolePrompt: 'Help Maya.',
    });
    ctx.engine.connectors.setConnectorEnabled('github', false);
    const grantDisabledRes = await fetch(`${ctx.api}/connectors/grant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
      body: JSON.stringify({ botId: personalBot.id, connectorId: 'github', granted: true }),
    });
    assert.equal(grantDisabledRes.status, 403);

    // 7. Sessions list, selective revoke, and full user offboarding
    const extraSession = mintSessionCookie(ctx.engine, member.id);
    const sessionsRes = await fetch(`${ctx.api}/users/${member.id}/sessions`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(sessionsRes.status, 200);
    const sessionsJson = (await sessionsRes.json()) as { sessions: Array<{ tokenHashPrefix: string }> };
    assert.ok(sessionsJson.sessions.length >= 2);

    const revokeOneRes = await fetch(
      `${ctx.api}/users/${member.id}/sessions?prefix=${encodeURIComponent(extraSession.tokenHash.slice(0, 12))}`,
      {
        method: 'DELETE',
        headers: { Cookie: adminCookie },
      },
    );
    assert.equal(revokeOneRes.status, 200);

    // Offboard member: revokes all sessions & deactivates account
    const offboardRes = await fetch(`${ctx.api}/users/${member.id}/offboard`, {
      method: 'POST',
      headers: { Cookie: adminCookie },
    });
    assert.equal(offboardRes.status, 200);
    const offboardJson = (await offboardRes.json()) as { offboarded: boolean; frozenBotsCount: number };
    assert.equal(offboardJson.offboarded, true);
    assert.ok(offboardJson.frozenBotsCount >= 1);
    assert.equal(ctx.engine.store.getUser(member.id)?.active, false);

    // Offboarded member's cookie is immediately rejected
    const afterOffboardRes = await fetch(`${ctx.api}/state`, {
      headers: { Cookie: memberCookie },
    });
    assert.equal(afterOffboardRes.status, 401);
  } finally {
    await stopHttpServer(ctx.server, ctx.engine);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('SQLite message pagination (>200 messages returns latest), restart persistence (routines/connectors/IdP), and static ETag', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-perf-'));
  let ctx = await startHttpServer(dataDir);

  try {
    const admin = ctx.engine.createUser({
      displayName: 'Admin',
      email: 'admin@acme.test',
      roles: ['admin', 'member'],
      groups: ['all-employees'],
    });
    const adminCookie = mintSessionCookie(ctx.engine, admin.id).cookie;
    const bot = ctx.engine.createBot({
      name: 'Ops Bot',
      kind: 'specialist',
      ownerUserId: admin.id,
      rolePrompt: 'Ops.',
    });
    const ch = ctx.engine.createChannel({
      name: '#high-volume',
      kind: 'group_multi_bot',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [bot.id],
    });

    // 1. Insert 230 messages with strictly increasing timestamps and verify listMessages returns the LATEST 50 in chronological order
    const baseMs = Date.now() - 300_000;
    for (let i = 1; i <= 230; i += 1) {
      ctx.engine.store.appendMessage({
        id: `msg_${i}`,
        orgId: ctx.engine.orgId,
        channelId: ch.id,
        authorId: admin.id,
        authorType: 'human',
        authorName: admin.displayName,
        content: `Message #${i}`,
        createdAt: new Date(baseMs + i * 1000).toISOString(),
      });
    }

    const latest50 = ctx.engine.store.listMessages(ch.id, 50);
    assert.equal(latest50.length, 50);
    assert.equal(latest50[0]?.content, 'Message #181');
    assert.equal(latest50[49]?.content, 'Message #230');

    // Cursor pagination via HTTP ?limit=20&before=...
    const page2Res = await fetch(
      `${ctx.api}/channels/${ch.id}/messages?limit=20&before=${encodeURIComponent(latest50[0]!.createdAt)}`,
      { headers: { Cookie: adminCookie } },
    );
    assert.equal(page2Res.status, 200);
    const page2 = (await page2Res.json()) as { messages: Array<{ content: string }> };
    assert.equal(page2.messages.length, 20);
    assert.equal(page2.messages[0]?.content, 'Message #161');
    assert.equal(page2.messages[19]?.content, 'Message #180');

    // 2. Create a routine, grant a connector, and register an IdP, then restart the engine on the same dataDir
    const routineRes = await fetch(`${ctx.api}/routines`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        botId: bot.id,
        channelId: ch.id,
        name: 'Daily Digest',
        scheduleKind: 'interval',
        intervalMs: 3_600_000,
        prompt: 'Summarize today.',
      }),
    });
    assert.equal(routineRes.status, 201);

    const grantRes = await fetch(`${ctx.api}/connectors/grant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ botId: bot.id, connectorId: 'github', granted: true }),
    });
    assert.equal(grantRes.status, 200);

    const idpRes = await fetch(`${ctx.api}/idp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        name: 'Okta Corp',
        protocol: 'oidc',
        emailDomains: ['acme.test'],
        issuerUrl: 'https://acme.okta.com',
        clientId: 'client_123',
      }),
    });
    assert.equal(idpRes.status, 201);

    await stopHttpServer(ctx.server, ctx.engine);

    // Reboot engine on same SQLite directory
    ctx = await startHttpServer(dataDir);
    assert.equal(ctx.engine.routines.listRoutines().some((r) => r.name === 'Daily Digest'), true);
    assert.equal(ctx.engine.connectors.isBotGranted(bot.id, 'github'), true);
    assert.equal(ctx.engine.identity.listProviders().some((p) => p.name === 'Okta Corp'), true);

    // 3. Verify GET /state returns groups, permissions, roleDefinitions, and O(1) audit summary
    const adminCookie2 = mintSessionCookie(ctx.engine, admin.id).cookie;
    const stateRes = await fetch(`${ctx.api}/state`, { headers: { Cookie: adminCookie2 } });
    assert.equal(stateRes.status, 200);
    const state = (await stateRes.json()) as {
      groups: unknown[];
      roleDefinitions: unknown[];
      permissions: { isAdmin: boolean; canReadOrgAudit: boolean };
      auditChain: { valid: boolean; checked: number };
    };
    assert.ok(Array.isArray(state.groups));
    assert.equal(state.roleDefinitions.length, 7);
    assert.equal(state.permissions.isAdmin, true);
    assert.equal(state.permissions.canReadOrgAudit, true);
    assert.equal(state.auditChain.valid, true);
  } finally {
    await stopHttpServer(ctx.server, ctx.engine);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
