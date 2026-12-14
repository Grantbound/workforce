import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Server } from 'node:http';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { verifySlackSignature } from '../src/bridges.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_DIST_PATH = resolve(__dirname, '../src/cli.js');

process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND = '1';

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

function signSlackRequest(signingSecret: string, rawBody: string, tsSec = Math.floor(Date.now() / 1000)): Record<string, string> {
  const ts = String(tsSec);
  const sig = `v0=${createHmac('sha256', signingSecret).update(`v0:${ts}:${rawBody}`).digest('hex')}`;
  return {
    'X-Slack-Request-Timestamp': ts,
    'X-Slack-Signature': sig,
  };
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

test('verifySlackSignature rejects stale timestamps and invalid HMAC signatures', () => {
  const secret = 'slack-secret-unit-123';
  const rawBody = JSON.stringify({ type: 'url_verification', challenge: 'abc' });
  const now = 1_750_000_000;
  const validHeaders = signSlackRequest(secret, rawBody, now);

  assert.equal(
    verifySlackSignature({
      signingSecret: secret,
      rawBody,
      timestampHeader: validHeaders['X-Slack-Request-Timestamp'],
      signatureHeader: validHeaders['X-Slack-Signature'],
      nowSec: now,
    }),
    true,
  );

  // Stale replay (>5 minutes)
  assert.equal(
    verifySlackSignature({
      signingSecret: secret,
      rawBody,
      timestampHeader: String(now - 301),
      signatureHeader: signSlackRequest(secret, rawBody, now - 301)['X-Slack-Signature'],
      nowSec: now,
    }),
    false,
  );

  // Tampered body
  assert.equal(
    verifySlackSignature({
      signingSecret: secret,
      rawBody: `${rawBody} `,
      timestampHeader: validHeaders['X-Slack-Request-Timestamp'],
      signatureHeader: validHeaders['X-Slack-Signature'],
      nowSec: now,
    }),
    false,
  );
});

test('Slack Events API + Interactivity, Microsoft Teams Adaptive Cards, Guardrails, Vault Persistence, and MCP/CLI Parity', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-bridges-'));
  let ctx = await startHttpServer(dataDir);

  try {
    // 1. Setup admin, deactivated user, and Setup Architect
    const admin = ctx.engine.createUser({
      displayName: 'Alex Admin',
      email: 'alex@acme.test',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const adminCookie = mintSessionCookie(ctx.engine, admin.id);
    const inactiveCreated = ctx.engine.createUser({
      displayName: 'Former Employee',
      email: 'former@acme.test',
      roles: ['member'],
      groups: ['all-employees'],
    });
    ctx.engine.store.upsertUser({ ...inactiveCreated, active: false });
    assert.equal(ctx.engine.store.getUser(inactiveCreated.id)?.active, false);

    const { bot: architect } = ctx.engine.provisionSetupArchitect(admin.id);

    // 2. Configure Slack Events API bridge via HTTP API
    const slackSigningSecret = 'slk_sign_super_secret_987654';
    const slackBotToken = 'xoxb-secret-token-never-plaintext-4321';
    const createSlackRes = await fetch(`${ctx.api}/bridges`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        provider: 'slack',
        botId: architect.id,
        name: 'Setup Architect in Slack',
        mode: 'events_api',
        botToken: slackBotToken,
        signingSecret: slackSigningSecret,
        externalSenderPolicy: 'deny',
        externalChannelAllowlist: ['C_OPS_ALLOWED'],
      }),
    });
    assert.equal(createSlackRes.status, 201);
    const { bridge: slackBridge } = (await createSlackRes.json()) as {
      bridge: { id: string; webhookPath: string; interactivePath: string; hasBotToken: boolean; hasSigningSecret: boolean };
    };
    assert.equal(slackBridge.hasBotToken, true);
    assert.equal(slackBridge.hasSigningSecret, true);

    // 2a. URL verification with forged signature -> 401
    const challengeBody = JSON.stringify({ type: 'url_verification', challenge: 'challenge-xyz-123' });
    const badSigRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Slack-Request-Timestamp': String(Math.floor(Date.now() / 1000)),
        'X-Slack-Signature': 'v0=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
      },
      body: challengeBody,
    });
    assert.equal(badSigRes.status, 401);

    // 2b. URL verification with valid HMAC signature -> 200
    const goodSigRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, challengeBody) },
      body: challengeBody,
    });
    assert.equal(goodSigRes.status, 200);
    const challengeJson = (await goodSigRes.json()) as { challenge: string };
    assert.equal(challengeJson.challenge, 'challenge-xyz-123');

    // 2c. Non-allowlisted channel is cleanly ignored
    const ignoredBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_RANDOM_OTHER',
        user: 'U_ALEX',
        user_email: 'alex@acme.test',
        text: '<@U_BOT> Create coworker named Ignored Bot',
      },
    });
    const ignoredRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, ignoredBody) },
      body: ignoredBody,
    });
    assert.equal(ignoredRes.status, 200);
    const ignoredJson = (await ignoredRes.json()) as { ignored?: string };
    assert.equal(ignoredJson.ignored, 'channel_not_allowlisted');

    // 2d. Deactivated user fails closed (403)
    const inactiveBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_OPS_ALLOWED',
        user: 'U_FORMER',
        user_email: 'former@acme.test',
        text: '<@U_BOT> Create coworker named Rogue Bot',
      },
    });
    const inactiveRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, inactiveBody) },
      body: inactiveBody,
    });
    assert.equal(inactiveRes.status, 403);

    // 2e. Unknown external sender fails closed under default 'deny' policy (403)
    const extDeniedBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_OPS_ALLOWED',
        user: 'U_EXTERNAL',
        user_email: 'stranger@external.example',
        text: '<@U_BOT> Create coworker named Stranger Bot',
      },
    });
    const extDeniedRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, extDeniedBody) },
      body: extDeniedBody,
    });
    assert.equal(extDeniedRes.status, 403);

    // 2f. Active admin @mention queues Grantbound approval & returns Slack Block Kit Approve/Deny buttons
    const mentionBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_OPS_ALLOWED',
        user: 'U_ALEX',
        user_email: 'alex@acme.test',
        text: '<@U_BOT> Create coworker named Slack Ops Bot',
        ts: '1750000001.000100',
      },
    });
    const mentionRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, mentionBody) },
      body: mentionBody,
    });
    assert.equal(mentionRes.status, 200);
    const mentionJson = (await mentionRes.json()) as {
      ok: boolean;
      blocks: Array<{ type: string; elements?: Array<{ action_id?: string; value?: string }> }>;
      pendingApprovals: Array<{ requestId: string; inputHash: string; actionToken: string }>;
    };
    assert.equal(mentionJson.ok, true);
    assert.equal(mentionJson.pendingApprovals.length, 1);
    const actionsBlock = mentionJson.blocks.find((b) => b.type === 'actions');
    assert.ok(actionsBlock, 'Expected Block Kit actions block with Approve/Deny buttons');
    const approveBtn = actionsBlock.elements?.find((el) => el.action_id === 'grantbound_approve');
    assert.ok(approveBtn?.value, 'Expected Approve button payload');

    // 2g. Slack Interactivity form-encoded payload approves through @grantbound/core and creates Slack Ops Bot
    const interactionPayload = JSON.stringify({
      type: 'block_actions',
      user: { id: 'U_ALEX', email: 'alex@acme.test', name: 'Alex Admin' },
      actions: [{ action_id: 'grantbound_approve', value: approveBtn.value }],
    });
    const formRaw = new URLSearchParams({ payload: interactionPayload }).toString();
    const interactRes = await fetch(`${ctx.origin}${slackBridge.interactivePath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...signSlackRequest(slackSigningSecret, formRaw),
      },
      body: formRaw,
    });
    assert.equal(interactRes.status, 200);
    const interactJson = (await interactRes.json()) as { ok: boolean; status: string; text: string };
    assert.equal(interactJson.ok, true);
    assert.equal(interactJson.status, 'approved');
    assert.match(interactJson.text, /Approved by Alex Admin/);

    const botsAfterSlack = ctx.engine.store.listBots('default');
    assert.ok(
      botsAfterSlack.some((b) => b.name === 'Slack Ops Bot'),
      'Expected Slack interactive approval to create Slack Ops Bot',
    );

    // 3. External sender with 'guardrail_p50' policy arms Priority-50 guardrail and cannot approve
    const patchPolicyRes = await fetch(`${ctx.api}/bridges/${slackBridge.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ externalSenderPolicy: 'guardrail_p50' }),
    });
    assert.equal(patchPolicyRes.status, 200);

    const extAllowedBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_OPS_ALLOWED',
        user: 'U_PARTNER',
        user_email: 'partner@vendor.example',
        text: '<@U_BOT> Create channel #partner-intake',
      },
    });
    const extAllowedRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, extAllowedBody) },
      body: extAllowedBody,
    });
    assert.equal(extAllowedRes.status, 200);
    const extAllowedJson = (await extAllowedRes.json()) as {
      channelId: string;
      replyText: string;
      pendingApprovals: Array<{ requestId: string; inputHash: string; actionToken: string; guardrailTriggered: boolean }>;
    };
    assert.equal(
      extAllowedJson.pendingApprovals.length,
      0,
      'Unattended external webhook high-risk mutation must be deterministically halted by Priority-50 guardrail',
    );
    assert.match(extAllowedJson.replyText, /Priority-50 External-Input Guardrail blocked/i);
    const guardrail = ctx.engine.store.getChannelGuardrail(extAllowedJson.channelId);
    assert.equal(guardrail?.armed, true, 'External sender under guardrail_p50 must arm Priority-50 channel guardrail');

    // Queue a real approval as admin, then verify an external sender CANNOT approve it (403)
    const adminQueueBody = JSON.stringify({
      type: 'event_callback',
      event: {
        type: 'app_mention',
        channel: 'C_OPS_ALLOWED',
        user: 'U_ALEX',
        user_email: 'alex@acme.test',
        text: '<@U_BOT> Create channel #partner-review',
      },
    });
    const adminQueueRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, adminQueueBody) },
      body: adminQueueBody,
    });
    assert.equal(adminQueueRes.status, 200);
    const adminQueueJson = (await adminQueueRes.json()) as {
      pendingApprovals: Array<{ requestId: string; inputHash: string; actionToken: string; guardrailTriggered: boolean }>;
    };
    assert.equal(adminQueueJson.pendingApprovals.length, 1);
    assert.equal(adminQueueJson.pendingApprovals[0]!.guardrailTriggered, true);

    const extApprovePayload = JSON.stringify({
      type: 'block_actions',
      user: { id: 'U_PARTNER', email: 'partner@vendor.example', name: 'External Partner' },
      actions: [
        {
          action_id: 'grantbound_approve',
          value: JSON.stringify({
            requestId: adminQueueJson.pendingApprovals[0]!.requestId,
            inputHash: adminQueueJson.pendingApprovals[0]!.inputHash,
            actionToken: adminQueueJson.pendingApprovals[0]!.actionToken,
          }),
        },
      ],
    });
    const extApproveRes = await fetch(`${ctx.origin}${slackBridge.interactivePath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, extApprovePayload) },
      body: extApprovePayload,
    });
    assert.equal(extApproveRes.status, 403);

    // 4. Configure Microsoft Teams Bot Framework bridge via HTTP API
    const teamsClientSecret = 'teams_azure_secret_never_plaintext_5555';
    const teamsWebhookSecret = 'teams_webhook_shared_secret_7777';
    const createTeamsRes = await fetch(`${ctx.api}/bridges`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        provider: 'teams',
        botId: architect.id,
        name: 'Setup Architect in Teams',
        appId: '11111111-2222-3333-4444-555555555555',
        tenantId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        botToken: teamsClientSecret,
        signingSecret: teamsWebhookSecret,
        externalSenderPolicy: 'deny',
      }),
    });
    assert.equal(createTeamsRes.status, 201);
    const { bridge: teamsBridge } = (await createTeamsRes.json()) as {
      bridge: { id: string; webhookPath: string };
    };

    // 4a. Missing Teams webhook auth -> 401
    const teamsUnauthRes = await fetch(`${ctx.origin}${teamsBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: 'message',
        text: '<at>Setup Architect</at> Create channel #teams-ops',
        from: { id: 'teams-alex', name: 'Alex Admin', userPrincipalName: 'alex@acme.test' },
        conversation: { id: '19:teams-conv-1' },
      }),
    });
    assert.equal(teamsUnauthRes.status, 401);

    // 4b. Valid Teams message -> Adaptive Card v1.4 approval
    const teamsMsgRes = await fetch(`${ctx.origin}${teamsBridge.webhookPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Teams-Bridge-Secret': teamsWebhookSecret,
      },
      body: JSON.stringify({
        type: 'message',
        text: '<at>Setup Architect</at> Create channel #teams-ops',
        from: { id: 'teams-alex', name: 'Alex Admin', userPrincipalName: 'alex@acme.test' },
        conversation: { id: '19:teams-conv-1' },
      }),
    });
    assert.equal(teamsMsgRes.status, 200);
    const teamsMsgJson = (await teamsMsgRes.json()) as {
      ok: boolean;
      activity: {
        attachments: Array<{
          contentType: string;
          content: {
            type: string;
            version: string;
            actions?: Array<{ type: string; data?: Record<string, unknown> }>;
          };
        }>;
      };
      pendingApprovals: Array<{ requestId: string; inputHash: string; actionToken: string }>;
    };
    assert.equal(teamsMsgJson.ok, true);
    assert.equal(teamsMsgJson.pendingApprovals.length, 1);
    const adaptiveCard = teamsMsgJson.activity.attachments[0]?.content;
    assert.equal(adaptiveCard?.type, 'AdaptiveCard');
    assert.equal(adaptiveCard?.version, '1.4');
    const approveCardAction = adaptiveCard?.actions?.find((a) => a.data?.grantboundAction === 'approve');
    assert.ok(approveCardAction?.data, 'Expected Adaptive Card Approve Action.Submit payload');

    // 4c. Teams Adaptive Card Approve Action.Submit resolves through @grantbound/core and creates #teams-ops
    const teamsApproveRes = await fetch(`${ctx.origin}${teamsBridge.webhookPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${teamsWebhookSecret}`,
      },
      body: JSON.stringify({
        type: 'message',
        from: { id: 'teams-alex', name: 'Alex Admin', userPrincipalName: 'alex@acme.test' },
        conversation: { id: '19:teams-conv-1' },
        value: approveCardAction.data,
      }),
    });
    assert.equal(teamsApproveRes.status, 200);
    const teamsApproveJson = (await teamsApproveRes.json()) as { status: string; text: string };
    assert.equal(teamsApproveJson.status, 'approved');
    assert.match(teamsApproveJson.text, /Approved by Alex Admin/);
    assert.ok(
      ctx.engine.store.listChannelsForUser('default', admin.id).some((c) => c.name === '#teams-ops'),
      'Expected Teams Adaptive Card approval to create #teams-ops channel',
    );

    // 5. Verify ZERO plaintext bridge tokens in workspace.db
    const dbRaw = readFileSync(join(dataDir, 'workspace.db')).toString('utf8');
    assert.equal(dbRaw.includes(slackBotToken), false, 'Slack bot token must NEVER be stored in plaintext');
    assert.equal(dbRaw.includes(slackSigningSecret), false, 'Slack signing secret must NEVER be stored in plaintext');
    assert.equal(dbRaw.includes(teamsClientSecret), false, 'Teams client secret must NEVER be stored in plaintext');
    assert.equal(dbRaw.includes(teamsWebhookSecret), false, 'Teams webhook secret must NEVER be stored in plaintext');

    // 6. Restart server and verify bridge configs & encrypted HMAC secrets survive restart
    await stopHttpServer(ctx.server, ctx.engine);
    ctx = await startHttpServer(dataDir);

    const stateAfterRestart = (await (await fetch(`${ctx.api}/state`, { headers: { Cookie: adminCookie } })).json()) as {
      bridges: Array<{ id: string; provider: string; hasBotToken: boolean; hasSigningSecret: boolean }>;
    };
    assert.equal(stateAfterRestart.bridges.length, 2);

    const postRestartChallenge = JSON.stringify({ type: 'url_verification', challenge: 'after-restart-ok' });
    const postRestartRes = await fetch(`${ctx.origin}${slackBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signSlackRequest(slackSigningSecret, postRestartChallenge) },
      body: postRestartChallenge,
    });
    assert.equal(postRestartRes.status, 200);
    assert.equal(((await postRestartRes.json()) as { challenge: string }).challenge, 'after-restart-ok');

    // 7. MCP tool parity over POST /mcp
    const mcpListRes = await fetch(`${ctx.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'workforce_list_bridges', arguments: {} },
      }),
    });
    assert.equal(mcpListRes.status, 200);
    const mcpListJson = (await mcpListRes.json()) as { result: { content: Array<{ text: string }> } };
    const mcpBridges = JSON.parse(mcpListJson.result.content[0]!.text) as { bridges: Array<{ id: string }> };
    assert.equal(mcpBridges.bridges.length, 2);

    const mcpCreateRes = await fetch(`${ctx.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'workforce_configure_bridge',
          arguments: {
            provider: 'slack',
            botId: architect.id,
            name: 'MCP Socket Bridge',
            mode: 'socket_mode',
            botToken: 'xoxb-mcp-test-token',
            appToken: 'xapp-mcp-test-token',
          },
        },
      }),
    });
    assert.equal(mcpCreateRes.status, 200);
    const mcpCreateJson = (await mcpCreateRes.json()) as { result: { content: Array<{ text: string }> } };
    const mcpCreated = JSON.parse(mcpCreateJson.result.content[0]!.text) as { bridge: { id: string; mode: string } };
    assert.equal(mcpCreated.bridge.mode, 'socket_mode');

    const mcpRemoveRes = await fetch(`${ctx.origin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'workforce_remove_bridge', arguments: { bridgeId: mcpCreated.bridge.id } },
      }),
    });
    assert.equal(mcpRemoveRes.status, 200);

    // 8. CLI parity (stop server first to avoid concurrent SQLite writes, then invoke compiled CLI)
    await stopHttpServer(ctx.server, ctx.engine);

    const cliAddOut = execFileSync(
      process.execPath,
      [
        CLI_DIST_PATH,
        'bridges',
        'add',
        'slack',
        '--bot',
        architect.id,
        '--name',
        'CLI Slack Bridge',
        '--mode',
        'events_api',
        '--bot-token',
        'xoxb-cli-test-token',
        '--signing-secret',
        'cli-signing-secret',
      ],
      { env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir, GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1' }, encoding: 'utf8' },
    );
    const cliAdded = JSON.parse(cliAddOut) as { bridge: { id: string; name: string } };
    assert.equal(cliAdded.bridge.name, 'CLI Slack Bridge');

    const cliListOut = execFileSync(process.execPath, [CLI_DIST_PATH, 'bridges', 'list'], {
      env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir, GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1' },
      encoding: 'utf8',
    });
    const cliListed = JSON.parse(cliListOut) as { bridges: Array<{ id: string }> };
    assert.equal(cliListed.bridges.length, 3);

    execFileSync(process.execPath, [CLI_DIST_PATH, 'bridges', 'disable', cliAdded.bridge.id], {
      env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir, GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1' },
    });
    execFileSync(process.execPath, [CLI_DIST_PATH, 'bridges', 'enable', cliAdded.bridge.id], {
      env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir, GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1' },
    });
    execFileSync(process.execPath, [CLI_DIST_PATH, 'bridges', 'remove', cliAdded.bridge.id], {
      env: { ...process.env, GRANTBOUND_DATA_DIR: dataDir, GRANTBOUND_DISABLE_BRIDGE_OUTBOUND: '1' },
    });
  } finally {
    try {
      await stopHttpServer(ctx.server, ctx.engine);
    } catch {
      // already closed
    }
    rmSync(dataDir, { recursive: true, force: true });
  }
});
