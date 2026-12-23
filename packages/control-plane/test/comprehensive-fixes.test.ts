import assert from 'node:assert/strict';
import test from 'node:test';
import { createHmac, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ConnectorRegistry,
  discoverCustomMcpTools,
  invokeCustomMcpTool,
} from '@grantbound/workforce-connectors';
import { verifyJwtWithJwks } from '@grantbound/workforce-identity';
import { redactText } from '@grantbound/workforce-model-router';
import {
  HANDOFF_MAX_DEPTH,
  SESSION_COOKIE_NAME,
  WorkforceEngine,
  computeNextCronRun,
  createWorkforceServer,
  executeTypedBotHandoff,
  generateSessionToken,
  hashPassword,
} from '../src/index.js';

process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND = '1';

function mintCookie(engine: WorkforceEngine, userId: string): string {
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

interface TestCtx {
  engine: WorkforceEngine;
  server: Server;
  origin: string;
  api: string;
}

async function startTestServer(dataDir: string): Promise<TestCtx> {
  const engine = new WorkforceEngine({ dataDir });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const origin = `http://127.0.0.1:${port}`;
  return { engine, server, origin, api: `${origin}/api/v1/orgs/default` };
}

async function stopTestServer(ctx: TestCtx | null): Promise<void> {
  if (!ctx) return;
  await new Promise<void>((resolve) => {
    ctx.server.closeAllConnections?.();
    ctx.server.close(() => resolve());
  });
  ctx.engine.close();
}

function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'],
  kid = 'k1',
): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = cryptoSign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKey).toString('base64url');
  return `${signingInput}.${sig}`;
}

test('1. group_only approvalPolicy + approverGroupId persists across restart and enforces approver group membership', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-group-only-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const owner = ctx.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const approver = ctx.engine.createUser({
      email: 'approver@acme.test',
      displayName: 'Approver Alice',
      roles: ['member'],
    });
    const bystander = ctx.engine.createUser({
      email: 'bystander@acme.test',
      displayName: 'Bystander Bob',
      roles: ['member'],
    });
    const bot = ctx.engine.createBot({
      name: 'Release Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Handle releases safely.',
      allowedCapabilities: ['workspace_read', 'workspace_write', 'mail_send'],
    });
    ctx.engine.shareBot({
      botId: bot.id,
      targetType: 'org',
      targetId: ctx.engine.orgId,
      grantedByUserId: owner.id,
    });

    const ownerCookie = mintCookie(ctx.engine, owner.id);
    const grpRes = await fetch(`${ctx.api}/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({
        name: 'Release Approvers',
        slug: 'release-approvers',
        memberUserIds: [approver.id],
      }),
    });
    assert.equal(grpRes.status, 201);

    const chanRes = await fetch(`${ctx.api}/channels`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({
        name: '#releases',
        kind: 'group_multi_bot',
        memberUserIds: [owner.id, approver.id, bystander.id],
        botIds: [bot.id],
        permissions: {
          approvalPolicy: 'group_only',
          approverGroupId: 'release-approvers',
          requireApprovalForAllWrites: true,
        },
      }),
    });
    assert.equal(chanRes.status, 201);
    const { channel } = (await chanRes.json()) as { channel: { id: string; permissions?: { approverGroupId?: string } } };
    assert.equal(channel.permissions?.approverGroupId, 'release-approvers');

    // Restart engine on the same dataDir to verify SQLite persistence of approverGroupId
    await stopTestServer(ctx);
    ctx = await startTestServer(dataDir);
    const reloaded = ctx.engine.store.listAllChannels(ctx.engine.orgId).find((c) => c.id === channel.id);
    assert.equal(reloaded?.permissions?.approvalPolicy, 'group_only');
    assert.equal(reloaded?.permissions?.approverGroupId, 'release-approvers');

    // Trigger an approval inside #releases
    const bobCookie = mintCookie(ctx.engine, bystander.id);
    const aliceCookie = mintCookie(ctx.engine, approver.id);
    const msgRes = await fetch(`${ctx.api}/channels/${channel.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: bobCookie },
      body: JSON.stringify({ content: `@${bot.slug} send email to client@example.com with release notes` }),
    });
    assert.equal(msgRes.status, 201);
    const pending = ctx.engine.store.listPendingApprovals(ctx.engine.orgId, 'pending');
    assert.ok(pending.length >= 1, 'Expected a pending approval');
    const approval = pending[0]!;

    // Fetch subject-bound approval view for Alice (approver group member) and Bob (bystander)
    const aliceState = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: aliceCookie } })).json()) as {
      approvals: Array<{ requestId: string; actionToken?: string; inputHash: string }>;
    };
    const aliceAp = aliceState.approvals.find((a) => a.requestId === approval.requestId);
    assert.ok(aliceAp?.actionToken && aliceAp.actionToken.length > 0, 'Approver group member Alice must receive an actionToken');

    const bobState = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: bobCookie } })).json()) as {
      approvals: Array<{ requestId: string; actionToken?: string; inputHash: string }>;
    };
    const bobAp = bobState.approvals.find((a) => a.requestId === approval.requestId);
    assert.equal(bobAp?.actionToken ?? '', '', 'Non-group member Bob must not receive an actionToken');

    // Non-group member Bob must be blocked (403) even if attempting to replay Alice's token
    const bobApprove = await fetch(`${ctx.api}/approvals/${approval.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: bobCookie },
      body: JSON.stringify({ decision: 'approve', actionToken: aliceAp.actionToken, inputHash: aliceAp.inputHash }),
    });
    assert.equal(bobApprove.status, 403);

    // Group member Alice must succeed (200)
    const aliceApprove = await fetch(`${ctx.api}/approvals/${approval.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
      body: JSON.stringify({ decision: 'approve', actionToken: aliceAp.actionToken, inputHash: aliceAp.inputHash }),
    });
    assert.equal(aliceApprove.status, 200);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('2. Viewer & auditor blocked on all write endpoints; team_admin scoped; owner & last-admin protected', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-rbac-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const owner = ctx.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const admin2 = ctx.engine.createUser({
      email: 'admin2@acme.test',
      displayName: 'Admin Two',
      roles: ['admin', 'member'],
    });
    const teamAdmin = ctx.engine.createUser({
      email: 'lead@acme.test',
      displayName: 'Team Lead',
      roles: ['team_admin', 'member'],
    });
    const viewer = ctx.engine.createUser({
      email: 'viewer@acme.test',
      displayName: 'Viewer',
      roles: ['viewer'],
    });
    const auditor = ctx.engine.createUser({
      email: 'auditor@acme.test',
      displayName: 'Auditor',
      roles: ['auditor'],
    });
    const bot = ctx.engine.createBot({
      name: 'Ops Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Ops assistant.',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const ch = ctx.engine.createChannel({
      name: '#shared',
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      memberUserIds: [owner.id, viewer.id, auditor.id],
      botIds: [bot.id],
    });

    const ownerCookie = mintCookie(ctx.engine, owner.id);
    const admin2Cookie = mintCookie(ctx.engine, admin2.id);
    const leadCookie = mintCookie(ctx.engine, teamAdmin.id);
    const { api } = ctx;

    for (const roUser of [viewer, auditor]) {
      const c = mintCookie(ctx.engine, roUser.id);
      const r1 = await fetch(`${api}/routines`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ name: 'Bad', botId: bot.id, channelId: ch.id, prompt: 'test' }),
      });
      assert.equal(r1.status, 403, `${roUser.email} should be blocked from creating routines`);

      const r2 = await fetch(`${api}/handoff`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ fromBotId: bot.id, targetBotId: bot.id, channelId: ch.id, objective: 'x' }),
      });
      assert.equal(r2.status, 403, `${roUser.email} should be blocked from handoff`);

      const r3 = await fetch(`${api}/connectors/connect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ connectorId: 'github' }),
      });
      assert.equal(r3.status, 403, `${roUser.email} should be blocked from connecting apps`);

      const r4 = await fetch(`${api}/channels/${ch.id}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ content: 'hello' }),
      });
      assert.equal(r4.status, 403, `${roUser.email} should be blocked from posting messages`);

      const r5 = await fetch(`${api}/channels/${ch.id}/agui`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ content: 'hello' }),
      });
      assert.equal(r5.status, 403, `${roUser.email} should be blocked from AG-UI streaming`);

      const r6 = await fetch(`${api}/computers/${bot.id}/take-control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: c },
        body: JSON.stringify({ scopeKey: ch.id }),
      });
      assert.equal(r6.status, 403, `${roUser.email} should be blocked from taking screen control`);
    }

    // team_admin scoped group editing: can edit team they lead, 403 on other team
    const g1Res = await fetch(`${ctx.api}/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({ name: 'Platform', slug: 'platform', memberUserIds: [teamAdmin.id], adminUserIds: [teamAdmin.id] }),
    });
    const { group: g1 } = (await g1Res.json()) as { group: { id: string } };
    const g2Res = await fetch(`${ctx.api}/groups`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({ name: 'Finance', slug: 'finance', memberUserIds: [owner.id], adminUserIds: [owner.id] }),
    });
    const { group: g2 } = (await g2Res.json()) as { group: { id: string } };

    const editOwnTeam = await fetch(`${ctx.api}/groups/${g1.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: leadCookie },
      body: JSON.stringify({ description: 'Updated by team lead' }),
    });
    assert.equal(editOwnTeam.status, 200);

    const editOtherTeam = await fetch(`${ctx.api}/groups/${g2.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: leadCookie },
      body: JSON.stringify({ description: 'Unauthorized edit' }),
    });
    assert.equal(editOtherTeam.status, 403);

    // Non-owner admin cannot deactivate or demote an owner
    const demoteOwner = await fetch(`${ctx.api}/users/${owner.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: admin2Cookie },
      body: JSON.stringify({ roles: ['member'] }),
    });
    assert.equal(demoteOwner.status, 403);

    const deactivateOwner = await fetch(`${ctx.api}/users/${owner.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: admin2Cookie },
      body: JSON.stringify({ active: false }),
    });
    assert.equal(deactivateOwner.status, 403);

    // Owner deactivates admin2, then cannot self-demote/self-deactivate as sole admin
    const deactAdmin2 = await fetch(`${ctx.api}/users/${admin2.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({ active: false }),
    });
    assert.equal(deactAdmin2.status, 200);

    const selfDemote = await fetch(`${ctx.api}/users/${owner.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: ownerCookie },
      body: JSON.stringify({ roles: ['member'] }),
    });
    assert.ok(selfDemote.status === 400 || selfDemote.status === 403, `Expected 400/403 on sole admin self-demotion, got ${selfDemote.status}`);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('3. killOrg + POST /resume-all, frozen-bot approval block, and concurrent double-approval race lock', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-kill-race-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const owner = ctx.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const bot = ctx.engine.createBot({
      name: 'Mail Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Mail helper.',
      allowedCapabilities: ['workspace_read', 'workspace_write', 'mail_send'],
    });
    const ch = ctx.engine.createChannel({
      name: 'Mail Bot',
      kind: 'direct',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });
    const cookie = mintCookie(ctx.engine, owner.id);

    // Trigger an approval
    const m1 = await fetch(`${ctx.api}/channels/${ch.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ content: 'Send email to finance@example.com with Q4 numbers' }),
    });
    assert.equal(m1.status, 201);
    const approval = ctx.engine.store.listPendingApprovals(ctx.engine.orgId, 'pending')[0];
    assert.ok(approval);
    const ownerState = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: cookie } })).json()) as {
      approvals: Array<{ requestId: string; actionToken?: string; inputHash: string }>;
    };
    const apView = ownerState.approvals.find((a) => a.requestId === approval.requestId);
    assert.ok(apView?.actionToken);

    // Freeze org via kill-org
    const killRes = await fetch(`${ctx.api}/kill-org`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ reason: 'Incident response freeze' }),
    });
    assert.equal(killRes.status, 200);
    assert.equal(ctx.engine.killSwitch.isOrgFrozen(ctx.engine.orgId), true);

    // Resolving approval while frozen must be refused (403/409/423, NOT 404!)
    const frozenApprove = await fetch(`${ctx.api}/approvals/${approval.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ decision: 'approve', actionToken: apView.actionToken, inputHash: apView.inputHash }),
    });
    assert.notEqual(frozenApprove.status, 404, 'Approval route must exist');
    assert.ok(frozenApprove.status >= 400, `Approval must fail while org/bot is frozen (got ${frozenApprove.status})`);

    // Resume org
    const resumeRes = await fetch(`${ctx.api}/resume-all`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ reason: 'Incident cleared' }),
    });
    assert.equal(resumeRes.status, 200);
    assert.equal(ctx.engine.killSwitch.isOrgFrozen(ctx.engine.orgId), false);

    // Concurrent double-approval race lock: exactly 1 succeeds (200), 2nd fails (409/400)
    const [rA, rB] = await Promise.all([
      fetch(`${ctx.api}/approvals/${approval.requestId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ decision: 'approve', actionToken: apView.actionToken, inputHash: apView.inputHash }),
      }),
      fetch(`${ctx.api}/approvals/${approval.requestId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ decision: 'approve', actionToken: apView.actionToken, inputHash: apView.inputHash }),
      }),
    ]);
    const statuses = [rA.status, rB.status].sort((a, b) => a - b);
    assert.equal(statuses[0], 200, `Expected one concurrent approval to succeed (200), got ${JSON.stringify(statuses)}`);
    assert.ok(statuses[1] === 409 || statuses[1] === 400, `Expected second concurrent approval to be rejected (409/400), got ${JSON.stringify(statuses)}`);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('4. SCIM PATCH non-deactivating attribute update persists across restart', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-scim-'));
  const prevScim = process.env.GRANTBOUND_SCIM_TOKEN;
  process.env.GRANTBOUND_SCIM_TOKEN = 'scim-test-secret-token';
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const createRes = await fetch(`${ctx.origin}/scim/v2/Users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer scim-test-secret-token',
      },
      body: JSON.stringify({
        userName: 'scim.user@acme.test',
        displayName: 'SCIM Original',
        active: true,
        groups: ['engineering'],
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as { id: string; active: boolean };
    assert.equal(created.active, true);

    const patchRes = await fetch(`${ctx.origin}/scim/v2/Users/${encodeURIComponent(created.id)}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer scim-test-secret-token',
      },
      body: JSON.stringify({
        displayName: 'SCIM Renamed',
        active: true,
        groups: ['engineering', 'security'],
      }),
    });
    assert.equal(patchRes.status, 200);
    const patched = (await patchRes.json()) as { displayName: string; active: boolean };
    assert.equal(patched.displayName, 'SCIM Renamed');
    assert.equal(patched.active, true);

    // Restart and confirm persisted user remained active & renamed
    await stopTestServer(ctx);
    ctx = await startTestServer(dataDir);
    const persisted = ctx.engine.store.getUserByEmail(ctx.engine.orgId, 'scim.user@acme.test');
    assert.ok(persisted);
    assert.equal(persisted.active, true);
    assert.equal(persisted.displayName, 'SCIM Renamed');
  } finally {
    await stopTestServer(ctx);
    if (prevScim === undefined) delete process.env.GRANTBOUND_SCIM_TOKEN;
    else process.env.GRANTBOUND_SCIM_TOKEN = prevScim;
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('5. Teams RS256 OIDC JWT verification, SSRF serviceUrl block, external room isolation, Slack dedupe, and manifests', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-bridges-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const owner = ctx.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const bot = ctx.engine.createBot({
      name: 'Support Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Support desk helper.',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const ownerDirect = ctx.engine.createChannel({
      name: 'Support Bot',
      kind: 'direct',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });
    const cookie = mintCookie(ctx.engine, owner.id);

    // Generate RSA keypair for Teams Bot Framework JWT verification
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = { ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'teams-k1', use: 'sig', alg: 'RS256' };
    ctx.engine.bridges.teamsJwksOverride = { keys: [jwk] };

    // Create Teams bridge (NO shared secret — relies on RS256 OIDC JWT!)
    const teamsCreate = await fetch(`${ctx.api}/bridges`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        provider: 'teams',
        botId: bot.id,
        name: 'Teams Support',
        mode: 'bot_framework',
        appId: '11111111-2222-3333-4444-555555555555',
        botToken: 'azure-client-secret',
        externalSenderPolicy: 'guardrail_p50',
      }),
    });
    assert.equal(teamsCreate.status, 201);
    const { bridge: teamsBridge } = (await teamsCreate.json()) as { bridge: { id: string } };

    const validJwt = signRs256Jwt(
      {
        iss: 'https://api.botframework.com',
        aud: '11111111-2222-3333-4444-555555555555',
        exp: Math.floor(Date.now() / 1000) + 300,
        iat: Math.floor(Date.now() / 1000) - 5,
      },
      privateKey,
      'teams-k1',
    );

    // Spoofed attacker.trafficmanager.net serviceUrl MUST be blocked (SSRF protection)
    const ssrfRes = await fetch(`${ctx.api}/bridges/teams/${teamsBridge.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${validJwt}` },
      body: JSON.stringify({
        type: 'message',
        id: 'act_ssrf_1',
        text: 'Hello',
        serviceUrl: 'https://attacker.trafficmanager.net',
        from: { id: 'ext_1', name: 'External Guest', email: 'guest@external.org' },
        conversation: { id: 'conv_ssrf' },
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // Unsigned / invalid JWT must be rejected (401)
    const badJwtRes = await fetch(`${ctx.api}/bridges/teams/${teamsBridge.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer not-a-valid-jwt' },
      body: JSON.stringify({
        type: 'message',
        id: 'act_bad_1',
        text: 'Hello',
        serviceUrl: 'https://smba.trafficmanager.net/amer/',
        from: { id: 'ext_1', name: 'External Guest', email: 'guest@external.org' },
        conversation: { id: 'conv_1' },
      }),
    });
    assert.equal(badJwtRes.status, 401);

    // Valid RS256 JWT + valid smba.trafficmanager.net from EXTERNAL sender creates isolated memoryScope: 'none' room
    const okTeamsRes = await fetch(`${ctx.api}/bridges/teams/${teamsBridge.id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${validJwt}` },
      body: JSON.stringify({
        type: 'message',
        id: 'act_ok_1',
        text: 'Hello from an external customer',
        serviceUrl: 'https://smba.trafficmanager.net/amer/',
        from: { id: 'ext_cust_1', name: 'External Customer', email: 'customer@outside.org' },
        conversation: { id: 'conv_ext_1' },
      }),
    });
    assert.equal(okTeamsRes.status, 200);
    // Owner direct channel MUST remain untouched (zero cross-tenant leakage)
    assert.equal(ctx.engine.store.listMessages(ownerDirect.id).length, 0);
    const extRoom = ctx.engine.store.listAllChannels(ctx.engine.orgId).find((c) => c.permissions?.memoryScope === 'none');
    assert.ok(extRoom, 'Expected isolated memoryScope: none room for external bridge sender');

    // Slack event deduplication
    const signingSecret = 'slack-dedupe-secret';
    const slackCreate = await fetch(`${ctx.api}/bridges`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        provider: 'slack',
        botId: bot.id,
        name: 'Slack Support',
        mode: 'events_api',
        botToken: 'xoxb-test-token',
        signingSecret,
        externalSenderPolicy: 'guardrail_p50',
      }),
    });
    assert.equal(slackCreate.status, 201);
    const { bridge: slackBridge } = (await slackCreate.json()) as { bridge: { id: string } };

    const slackBody = JSON.stringify({
      type: 'event_callback',
      event_id: 'EvDUP12345',
      event: { type: 'app_mention', user: 'U_EXT', channel: 'C_HELP', text: '<@U_BOT> status check', ts: '1700000001.000100' },
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = `v0=${createHmac('sha256', signingSecret).update(`v0:${ts}:${slackBody}`).digest('hex')}`;
    const slackHeaders = {
      'Content-Type': 'application/json',
      'X-Slack-Request-Timestamp': ts,
      'X-Slack-Signature': sig,
    };

    const s1 = await fetch(`${ctx.api}/bridges/slack/${slackBridge.id}/events`, { method: 'POST', headers: slackHeaders, body: slackBody });
    assert.equal(s1.status, 200);
    const s2 = await fetch(`${ctx.api}/bridges/slack/${slackBridge.id}/events`, { method: 'POST', headers: slackHeaders, body: slackBody });
    assert.equal(s2.status, 200);
    const s2Json = (await s2.json()) as { ignored?: string };
    assert.equal(s2Json.ignored, 'duplicate_event');

    // One-click manifests
    const slackManifestRes = await fetch(`${ctx.api}/bridges/manifests/slack?botId=${encodeURIComponent(bot.id)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(slackManifestRes.status, 200);
    const slackEnvelope = (await slackManifestRes.json()) as { format: string; manifest: string };
    assert.equal(slackEnvelope.format, 'yaml');
    assert.match(slackEnvelope.manifest, /display_information:/);
    assert.match(slackEnvelope.manifest, /Support Bot/);

    const teamsManifestRes = await fetch(`${ctx.api}/bridges/manifests/teams?botId=${encodeURIComponent(bot.id)}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(teamsManifestRes.status, 200);
    const teamsEnvelope = (await teamsManifestRes.json()) as {
      format: string;
      manifest: string | { manifestVersion: string; name: { short: string } };
    };
    const teamsManifest =
      typeof teamsEnvelope.manifest === 'string'
        ? (JSON.parse(teamsEnvelope.manifest) as { manifestVersion: string; name: { short: string } })
        : teamsEnvelope.manifest;
    assert.ok(teamsManifest.manifestVersion);
    assert.match(teamsManifest.name.short, /Support Bot/);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('6. Cron + IANA timezone scheduler, signed webhook routine trigger, and routine update/delete', async () => {
  // Friday 2026-01-02 15:00 UTC (10:00 AM EST) -> next 0 9 * * 1-5 America/New_York is Monday 2026-01-05 09:00 EST (14:00 UTC)
  const nextRun = computeNextCronRun('0 9 * * 1-5', new Date('2026-01-02T15:00:00Z'), 'America/New_York');
  assert.equal(nextRun.toISOString(), '2026-01-05T14:00:00.000Z');

  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-routines-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const owner = ctx.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const bot = ctx.engine.createBot({
      name: 'Cron Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Scheduled ops helper.',
    });
    const ch = ctx.engine.createChannel({
      name: '#ops',
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });
    const cookie = mintCookie(ctx.engine, owner.id);

    // Create webhook routine
    const createRes = await fetch(`${ctx.api}/routines`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        name: 'PagerDuty Webhook',
        botId: bot.id,
        channelId: ch.id,
        triggerKind: 'webhook',
        prompt: 'Summarize incoming alert payload',
        maxDailyUsd: 3,
      }),
    });
    assert.equal(createRes.status, 201);
    const { routine, webhookPath } = (await createRes.json()) as {
      routine: { id: string; webhookSecret?: string };
      webhookPath?: string;
    };
    assert.ok(routine.webhookSecret, 'Webhook routine should return a generated webhookSecret');
    assert.equal(webhookPath, `/api/v1/orgs/default/webhooks/routines/${routine.id}`);

    const payloadBody = JSON.stringify({ alert: 'CPU > 95%', host: 'db-01' });

    // Unsigned webhook request rejected
    const unsigned = await fetch(`${ctx.api}/webhooks/routines/${routine.id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payloadBody,
    });
    assert.equal(unsigned.status, 401);

    // Properly HMAC-signed webhook request succeeds
    const sig = `sha256=${createHmac('sha256', routine.webhookSecret!).update(payloadBody, 'utf8').digest('hex')}`;
    const signed = await fetch(`${ctx.api}/webhooks/routines/${routine.id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-grantbound-signature': sig },
      body: payloadBody,
    });
    assert.equal(signed.status, 200);
    const updatedAfterRun = ctx.engine.routines.getRoutine(routine.id);
    assert.equal(updatedAfterRun?.runCount, 1);
    assert.equal(updatedAfterRun?.lastStatus, 'ok');

    // Update routine to cron schedule
    const patchRes = await fetch(`${ctx.api}/routines/${routine.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        name: 'Weekday Digest',
        triggerKind: 'cron',
        cronExpression: '0 9 * * 1-5',
        timezone: 'America/New_York',
      }),
    });
    assert.equal(patchRes.status, 200);
    const { routine: patched } = (await patchRes.json()) as { routine: { name: string; triggerKind: string; cronExpression?: string } };
    assert.equal(patched.name, 'Weekday Digest');
    assert.equal(patched.triggerKind, 'cron');
    assert.equal(patched.cronExpression, '0 9 * * 1-5');

    // Delete routine
    const delRes = await fetch(`${ctx.api}/routines/${routine.id}`, {
      method: 'DELETE',
      headers: { Cookie: cookie },
    });
    assert.equal(delRes.status, 200);
    assert.equal(ctx.engine.routines.getRoutine(routine.id), undefined);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('7. Bot-to-bot handoff enforces loop breaker without non-human turns resetting depth', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-handoff-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({ email: 'owner@acme.test', displayName: 'Owner', roles: ['owner', 'admin', 'member'] });
    const botA = engine.createBot({ name: 'Bot A', kind: 'specialist', ownerUserId: owner.id, rolePrompt: 'Agent A.' });
    const botB = engine.createBot({ name: 'Bot B', kind: 'specialist', ownerUserId: owner.id, rolePrompt: 'Agent B.' });
    const ch = engine.createChannel({
      name: '#bots',
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [botA.id, botB.id],
    });

    // Execute HANDOFF_MAX_DEPTH handoffs sequentially with no human message in between
    for (let i = 0; i < HANDOFF_MAX_DEPTH; i++) {
      const res = await executeTypedBotHandoff(engine, {
        fromBotId: i % 2 === 0 ? botA.id : botB.id,
        targetBotId: i % 2 === 0 ? botB.id : botA.id,
        channelId: ch.id,
        actorUserId: owner.id,
        objective: `Step ${i + 1}`,
        constraints: ['stay read-only'],
        expectedOutput: 'status note',
        currentDepth: i,
      });
      assert.equal(res.allowed, true, `Handoff depth ${i} should succeed (reason: ${res.reason})`);
    }

    // Next handoff at depth === HANDOFF_MAX_DEPTH must be blocked by loop breaker
    const blocked = await executeTypedBotHandoff(engine, {
      fromBotId: botA.id,
      targetBotId: botB.id,
      channelId: ch.id,
      actorUserId: owner.id,
      objective: 'Infinite loop step',
      constraints: [],
      expectedOutput: 'none',
      currentDepth: HANDOFF_MAX_DEPTH,
    });
    assert.equal(blocked.allowed, false);
    assert.match(blocked.reason ?? '', /HANDOFF_MAX_DEPTH/i);
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('8. Luhn credit-card DLP avoids false positives and multi-step LLM tool loop executes through Grantbound', async () => {
  // Non-Luhn 16-digit order number must NOT be redacted
  const nonLuhn = redactText('Order reference 1234-5678-9012-3456 confirmed.');
  assert.equal(nonLuhn.text, 'Order reference 1234-5678-9012-3456 confirmed.');

  // Valid Luhn PAN MUST be redacted
  const validPan = redactText('Card 4111-1111-1111-1111 on file.');
  assert.match(validPan.text, /\[REDACTED:CARD\]/);

  // Spin up local mock OpenAI-compatible server for multi-step tool loop
  let turnCount = 0;
  const mockLlm = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      turnCount += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (turnCount === 1) {
        res.end(
          JSON.stringify({
            id: 'chatcmpl-1',
            model: 'mock-gpt',
            choices: [
              {
                index: 0,
                finish_reason: 'tool_calls',
                message: {
                  role: 'assistant',
                  content: '',
                  tool_calls: [
                    {
                      id: 'call_read_1',
                      type: 'function',
                      function: { name: 'workspace_read', arguments: JSON.stringify({ path: '/workspace/README.md' }) },
                    },
                  ],
                },
              },
            ],
            usage: { prompt_tokens: 40, completion_tokens: 20 },
          }),
        );
      } else {
        const parsed = JSON.parse(body) as { messages: Array<{ role: string; content: string }> };
        const sawToolResult = parsed.messages.some((m) => m.role === 'tool' || (m.role === 'user' && m.content.includes('Tool')));
        res.end(
          JSON.stringify({
            id: 'chatcmpl-2',
            model: 'mock-gpt',
            choices: [
              {
                index: 0,
                finish_reason: 'stop',
                message: {
                  role: 'assistant',
                  content: `Multi-step synthesis complete (sawToolResult=${sawToolResult}).`,
                },
              },
            ],
            usage: { prompt_tokens: 60, completion_tokens: 25 },
          }),
        );
      }
    });
  });
  await new Promise<void>((resolve) => mockLlm.listen(0, '127.0.0.1', resolve));
  const llmPort = (mockLlm.address() as { port: number }).port;

  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-multistep-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({ email: 'owner@acme.test', displayName: 'Owner', roles: ['owner', 'admin', 'member'] });
    const bot = engine.createBot({
      name: 'Research Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Read files and synthesize answers.',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const ch = engine.createChannel({
      name: 'Research Bot',
      kind: 'direct',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });
    engine.configureModelEndpoint({
      id: 'ep_mock_loop',
      provider: 'vllm',
      label: 'Mock Multi-Step LLM',
      model: 'mock-gpt',
      baseUrl: `http://127.0.0.1:${llmPort}/v1`,
      apiKey: 'mock-key',
      sovereignVpcOnly: true,
      makeDefault: true,
    });

    const result = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: owner.id,
      content: 'Read README and summarize it',
    });
    assert.equal(turnCount, 2, 'Expected 2 LLM turns (tool call + final synthesis)');
    assert.ok(
      result.botReplies.some((m) => m.content.includes('Multi-step synthesis complete')),
      `Expected final synthesis reply, got: ${JSON.stringify(result.botReplies)}`,
    );
  } finally {
    engine.close();
    await new Promise<void>((resolve) => {
      mockLlm.closeAllConnections?.();
      mockLlm.close(() => resolve());
    });
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('9. Filtered streaming audit exports (CSV/OCSF/CEF/JSON) include Content-Disposition and self-audit audit.export', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-fix-audit-'));
  let ctx: TestCtx | null = null;
  try {
    ctx = await startTestServer(dataDir);
    const auditor = ctx.engine.createUser({
      email: 'auditor@acme.test',
      displayName: 'Chief Auditor',
      roles: ['auditor'],
    });
    const cookie = mintCookie(ctx.engine, auditor.id);

    ctx.engine.store.appendAuditEvent({
      orgId: ctx.engine.orgId,
      botId: 'bot_1',
      actorId: auditor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'workspace_read',
      decision: 'allowed',
      summary: 'Read spec.md',
    });
    ctx.engine.store.appendAuditEvent({
      orgId: ctx.engine.orgId,
      botId: 'bot_1',
      actorId: auditor.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'mail_send',
      decision: 'denied',
      summary: 'Blocked external email',
    });

    const { api } = ctx;
    for (const fmt of ['csv', 'ocsf', 'cef', 'json'] as const) {
      const res = await fetch(`${api}/audit/export.${fmt}?capability=mail_send`, {
        headers: { Cookie: cookie },
      });
      assert.equal(res.status, 200, `Audit export ${fmt} should return 200`);
      const cd = res.headers.get('content-disposition') ?? '';
      assert.match(cd, /attachment; filename="grantbound-audit-/);
      const body = await res.text();
      assert.ok(body.includes('mail_send'), `${fmt} export should include filtered capability mail_send`);
      assert.ok(!body.includes('workspace_read'), `${fmt} export should exclude non-matching capability workspace_read`);
    }

    // Verify self-audit entries were appended to the hash chain
    const exportsLogged = ctx.engine.store.listAuditEvents(ctx.engine.orgId, 100).filter((e) => e.capability === 'audit.export');
    assert.ok(exportsLogged.length >= 4, 'Each audit export must append an audit.export self-audit record');
    assert.equal(ctx.engine.store.verifyAuditChain(ctx.engine.orgId).valid, true);
  } finally {
    await stopTestServer(ctx);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('10. Full encrypted backup & restore preserves passwords, audit chain integrity, models, routines, and bridges', async () => {
  const dataDir1 = mkdtempSync(join(tmpdir(), 'gb-fix-bak-src-'));
  const dataDir2 = mkdtempSync(join(tmpdir(), 'gb-fix-bak-dst-'));
  let src: TestCtx | null = null;
  let dst: TestCtx | null = null;
  try {
    src = await startTestServer(dataDir1);
    const owner = src.engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    src.engine.store.setUserPasswordHash(owner.id, hashPassword('SuperSecretPassword!99'));
    const bot = src.engine.createBot({
      name: 'Archive Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Archive bot.',
    });
    const ch = src.engine.createChannel({
      name: '#archive',
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });
    src.engine.configureModelEndpoint({
      id: 'ep_saved',
      provider: 'ollama',
      label: 'Local Qwen',
      model: 'qwen2.5:14b',
      baseUrl: 'http://127.0.0.1:11434/v1',
      sovereignVpcOnly: true,
    });
    src.engine.routines.registerRoutine({
      name: 'Nightly Check',
      botId: bot.id,
      channelId: ch.id,
      ownerUserId: owner.id,
      triggerKind: 'cron',
      cronExpression: '0 2 * * *',
      timezone: 'UTC',
      prompt: 'Check status',
    });
    src.engine.bridges.configureBridge({
      provider: 'slack',
      botId: bot.id,
      name: 'Slack Archive',
      mode: 'events_api',
      signingSecret: 's-secret',
      botToken: 'xoxb-archive',
    });
    src.engine.store.appendAuditEvent({
      orgId: src.engine.orgId,
      botId: bot.id,
      actorId: owner.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      guardrailTriggered: false,
      capability: 'workspace_read',
      decision: 'allowed',
      summary: 'Pre-backup audit event',
    });

    const srcCookie = mintCookie(src.engine, owner.id);
    const expRes = await fetch(`${src.api}/backup/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: srcCookie },
      body: JSON.stringify({ passphrase: 'backup-passphrase-2026' }),
    });
    assert.equal(expRes.status, 200);
    const { backup } = (await expRes.json()) as { backup: unknown };
    await stopTestServer(src);
    src = null;

    // Restore into a completely fresh workspace directory
    dst = await startTestServer(dataDir2);
    const tempAdmin = dst.engine.createUser({
      email: 'bootstrap@acme.test',
      displayName: 'Bootstrap',
      roles: ['owner', 'admin', 'member'],
    });
    const dstCookie = mintCookie(dst.engine, tempAdmin.id);
    const resRes = await fetch(`${dst.api}/backup/restore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: dstCookie },
      body: JSON.stringify({ backup, passphrase: 'backup-passphrase-2026' }),
    });
    assert.equal(resRes.status, 200);

    // Verify password login works after restore
    const loginRes = await fetch(`${dst.api}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'owner@acme.test', password: 'SuperSecretPassword!99' }),
    });
    assert.equal(loginRes.status, 200);

    // Verify audit chain intact, model endpoint, routine, and bridge all restored
    assert.equal(dst.engine.store.verifyAuditChain(dst.engine.orgId).valid, true);
    assert.ok(dst.engine.store.listAuditEvents(dst.engine.orgId, 50).some((e) => e.summary === 'Pre-backup audit event'));
    assert.ok(dst.engine.modelRouter.listEndpoints().some((e) => e.id === 'ep_saved'));
    assert.ok(dst.engine.routines.listRoutines().some((r) => r.name === 'Nightly Check'));
    assert.ok(dst.engine.bridges.listSnapshots().some((b) => b.name === 'Slack Archive'));
  } finally {
    await stopTestServer(src);
    await stopTestServer(dst);
    rmSync(dataDir1, { recursive: true, force: true });
    rmSync(dataDir2, { recursive: true, force: true });
  }
});

test('11. OIDC RS256 JWKS verification (verifyJwtWithJwks) & Live Custom MCP JSON-RPC 2.0 server round-trip', async () => {
  // 11a. RS256 JWKS JWT verification
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'oidc-1', use: 'sig', alg: 'RS256' };
  const nowSec = Math.floor(Date.now() / 1000);

  const goodJwt = signRs256Jwt(
    {
      iss: 'https://idp.acme.test',
      aud: 'grantbound-client',
      sub: 'usr_oidc_42',
      email: 'oidc@acme.test',
      nonce: 'nonce-xyz',
      exp: nowSec + 300,
    },
    privateKey,
    'oidc-1',
  );
  const verified = verifyJwtWithJwks({
    token: goodJwt,
    jwks: { keys: [jwk] },
    expectedIssuer: 'https://idp.acme.test',
    expectedAudience: 'grantbound-client',
    expectedNonce: 'nonce-xyz',
    nowSec,
  });
  assert.equal(verified.email, 'oidc@acme.test');

  // Wrong nonce must throw
  assert.throws(
    () =>
      verifyJwtWithJwks({
        token: goodJwt,
        jwks: { keys: [jwk] },
        expectedIssuer: 'https://idp.acme.test',
        expectedAudience: 'grantbound-client',
        expectedNonce: 'wrong-nonce',
        nowSec,
      }),
    /JWT_NONCE_MISMATCH/,
  );

  // Tampered payload must throw
  const parts = goodJwt.split('.');
  const tamperedPayload = Buffer.from(
    JSON.stringify({ iss: 'https://idp.acme.test', aud: 'grantbound-client', email: 'evil@acme.test', exp: nowSec + 300 }),
  ).toString('base64url');
  assert.throws(
    () =>
      verifyJwtWithJwks({
        token: `${parts[0]}.${tamperedPayload}.${parts[2]}`,
        jwks: { keys: [jwk] },
        expectedIssuer: 'https://idp.acme.test',
        expectedAudience: 'grantbound-client',
        nowSec,
      }),
    /JWT_INVALID_SIGNATURE/,
  );

  // 11b. Live Custom MCP JSON-RPC 2.0 server discovery + tool execution
  const mcpServer = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      assert.equal(req.headers.authorization, 'Bearer mcp-secret-123');
      const rpc = JSON.parse(body) as { id: string | number; method: string; params?: { name?: string; arguments?: Record<string, unknown> } };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (rpc.method === 'tools/list') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              tools: [
                { name: 'ticket_search', description: 'Search support tickets', annotations: { readOnlyHint: true } },
                { name: 'ticket_close', description: 'Close a support ticket' },
              ],
            },
          }),
        );
      } else if (rpc.method === 'tools/call') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { ok: true, echoedTool: rpc.params?.name, query: rpc.params?.arguments?.query },
          }),
        );
      } else {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, error: { code: -32601, message: 'Method not found' } }));
      }
    });
  });
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as { port: number }).port;
  const mcpUrl = `http://127.0.0.1:${mcpPort}/mcp`;

  const prevLocalMcp = process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
  try {
    // H-10: Loopback HTTP MCP servers must be rejected by default
    delete process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
    await assert.rejects(() => discoverCustomMcpTools(mcpUrl, 'mcp-secret-123'), /MCP_HTTPS_REQUIRED|SSRF_/);

    // Explicit opt-in enables local loopback MCP development servers
    process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP = 'true';
    const discovered = await discoverCustomMcpTools(mcpUrl, 'mcp-secret-123');
    assert.equal(discovered.length, 2);
    assert.equal(discovered[0]?.name, 'ticket_search');
    assert.equal(discovered[0]?.effect, 'read');
    assert.equal(discovered[1]?.name, 'ticket_close');
    assert.equal(discovered[1]?.effect, 'write');

    const registry = new ConnectorRegistry();
    const reg = registry.registerCustomMcpServer({ id: 'live-helpdesk', name: 'Live Helpdesk', url: mcpUrl, tools: discovered });
    assert.equal(reg.id, 'mcp:live-helpdesk');

    const callRes = await invokeCustomMcpTool({
      url: mcpUrl,
      toolName: 'ticket_search',
      args: { query: 'SSO login' },
      bearerToken: 'mcp-secret-123',
    });
    assert.equal(callRes.ok, true);
    assert.equal(callRes.echoedTool, 'ticket_search');
    assert.equal(callRes.query, 'SSO login');
  } finally {
    if (prevLocalMcp === undefined) delete process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
    else process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP = prevLocalMcp;
    await new Promise<void>((resolve) => {
      mcpServer.closeAllConnections?.();
      mcpServer.close(() => resolve());
    });
  }
});
