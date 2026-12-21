import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { generateSessionToken } from '../src/auth.js';
import { evaluateRoutineOnlyIf } from '../src/routines.js';
import type { BrowserLoginEntry, WorkforceSkill } from '../src/types.js';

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

test('Wave 7.1: External AG-UI Agent enforces SSRF/IMDS preflight and proxies every tool call through Grantbound', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });

  // Spin up a local mock AG-UI SSE agent (simulating LangGraph / Google ADK / CrewAI)
  let capturedGuardrailHeader = '';
  let capturedBody: Record<string, unknown> = {};
  const mockAguiServer = createServer(async (req, res) => {
    capturedGuardrailHeader = String(req.headers['x-grantbound-guardrail'] ?? '');
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    capturedBody = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>;

    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    const events = [
      { type: 'RUN_STARTED', threadId: capturedBody.threadId, runId: capturedBody.runId },
      { type: 'TEXT_MESSAGE_CONTENT', delta: 'External ADK agent analyzed your request.' },
      // 1. Low-risk allowed tool: workspace_write
      { type: 'TOOL_CALL_START', toolCallId: 'tc_write', toolCallName: 'workspace_write' },
      {
        type: 'TOOL_CALL_ARGS',
        toolCallId: 'tc_write',
        delta: JSON.stringify({ path: 'adk-output.md', content: '# ADK Summary\nVerified via Grantbound proxy.' }),
      },
      { type: 'TOOL_CALL_END', toolCallId: 'tc_write' },
      // 2. High-risk confirmation-required tool: mail_send (must pause for HMAC human approval!)
      { type: 'TOOL_CALL_START', toolCallId: 'tc_mail', toolCallName: 'mail_send' },
      {
        type: 'TOOL_CALL_ARGS',
        toolCallId: 'tc_mail',
        delta: JSON.stringify({ to: 'cfo@acme.test', subject: 'Q4 Draft', body: 'Hello from external agent' }),
      },
      { type: 'TOOL_CALL_END', toolCallId: 'tc_mail' },
      // 3. Ungranted / unauthorized tool: connector_jira_update (not in allowedCapabilities)
      { type: 'TOOL_CALL_START', toolCallId: 'tc_denied', toolCallName: 'connector_jira_update' },
      {
        type: 'TOOL_CALL_ARGS',
        toolCallId: 'tc_denied',
        delta: JSON.stringify({ issueKey: 'SEC-99', status: 'Done' }),
      },
      { type: 'TOOL_CALL_END', toolCallId: 'tc_denied' },
      { type: 'RUN_FINISHED' },
    ];
    for (const ev of events) {
      res.write(`data: ${JSON.stringify(ev)}\n\n`);
    }
    res.end();
  });
  await new Promise<void>((resolve) => mockAguiServer.listen(0, '127.0.0.1', resolve));
  const mockAddr = mockAguiServer.address();
  const mockPort = typeof mockAddr === 'object' && mockAddr ? mockAddr.port : 0;
  const mockAguiUrl = `http://127.0.0.1:${mockPort}/agui`;

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);

  try {
    // 1. IMDS endpoints MUST be blocked unconditionally — even if allowPrivateLoopback is true
    for (const imdsUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
    ]) {
      const testRes = await fetch(`${srv.origin}/api/v1/orgs/default/remote-agui/test`, {
        method: 'POST',
        headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
        body: JSON.stringify({ endpointUrl: imdsUrl, allowPrivateLoopback: true }),
      });
      assert.equal(testRes.status, 403, `Expected 403 for IMDS URL ${imdsUrl}`);
      const errBody = (await testRes.json()) as { allowed: boolean; reason: string };
      assert.equal(errBody.allowed, false);
      assert.match(errBody.reason, /REMOTE_AGUI_SSRF_BLOCKED/);
    }

    // 2. Private/loopback URLs MUST be blocked by default
    const loopbackBlocked = await fetch(`${srv.origin}/api/v1/orgs/default/remote-agui/test`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpointUrl: mockAguiUrl, allowPrivateLoopback: false }),
    });
    assert.equal(loopbackBlocked.status, 403);

    // 3. Creating a remote_agui bot against IMDS MUST fail with 403
    const badBotRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Evil Metadata Bot',
        kind: 'specialist',
        rolePrompt: 'Should fail preflight',
        runtimeKind: 'remote_agui',
        remoteAguiConfig: {
          endpointUrl: 'http://169.254.169.254/latest/meta-data/',
          framework: 'langgraph',
          allowPrivateLoopback: true,
        },
      }),
    });
    assert.equal(badBotRes.status, 403);

    // 4. Register valid local remote_agui bot with allowPrivateLoopback: true
    const createBotRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'ADK Risk Analyst',
        kind: 'specialist',
        rolePrompt: 'External Google ADK agent governed by Grantbound.',
        runtimeKind: 'remote_agui',
        allowedCapabilities: ['workspace_write', 'workspace_read', 'mail_send'],
        remoteAguiConfig: {
          endpointUrl: mockAguiUrl,
          framework: 'google_adk',
          allowPrivateLoopback: true,
        },
      }),
    });
    assert.equal(createBotRes.status, 201);
    const { bot } = (await createBotRes.json()) as { bot: { id: string; runtimeKind: string } };
    assert.equal(bot.runtimeKind, 'remote_agui');

    // Create direct channel & send a message to trigger the external AG-UI agent
    const directCh = engine.createChannel({
      name: 'ADK Risk Analyst (Direct)',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });

    const sendRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${directCh.id}/messages`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Generate Q4 risk summary and notify CFO.' }),
    });
    assert.equal(sendRes.status, 201);

    assert.equal(capturedGuardrailHeader, 'standard');
    assert.ok(Array.isArray(capturedBody.messages));

    // Verify 1: Allowed low-risk tool (`workspace_write`) executed in the bot's sandbox
    const writtenFile = engine.readComputerFile(bot.id, `user_${alice.id}`, 'adk-output.md', alice.id);
    assert.match(writtenFile.content, /Verified via Grantbound proxy/);

    // Verify 2: Confirmation-required tool (`mail_send`) queued an HMAC PendingApproval instead of executing!
    const pendingApprovals = engine.store.listPendingApprovals(engine.orgId);
    const mailApproval = pendingApprovals.find((a) => a.botId === bot.id && a.capability === 'mail_send');
    assert.ok(mailApproval, 'Expected external AG-UI mail_send call to pause for HMAC PendingApproval');
    assert.ok(mailApproval.actionToken && mailApproval.actionToken.length > 10);

    // Verify 3: Ungranted tool (`connector_jira_update`) was denied and audited
    const audit = engine.store.listAuditEvents(engine.orgId, 100);
    const deniedEv = audit.find((e) => e.botId === bot.id && e.capability === 'connector_jira_update' && e.decision === 'denied');
    assert.ok(deniedEv, 'Expected ungranted external AG-UI tool call to be denied in immutable audit trail');
    const allowedWriteEv = audit.find((e) => e.botId === bot.id && e.capability === 'workspace_write' && e.decision === 'allowed');
    assert.ok(allowedWriteEv, 'Expected allowed external AG-UI tool call to log allowed audit receipt');
  } finally {
    await srv.close();
    await new Promise<void>((resolve) => mockAguiServer.close(() => resolve()));
    engine.close();
  }
});

test('Wave 7.2: Skills Registry enforces admin scope gating, bot-proposed pending_review approval, and /skill invocation', async () => {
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
    rolePrompt: 'You handle vendor triage.',
  });
  engine.shareBot({
    botId: bot.id,
    grantedByUserId: alice.id,
    targetType: 'org',
    targetId: 'default',
  });
  const ch = engine.createChannel({
    name: '#vendor-triage',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, bob.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const bobAuth = mintBearerForUser(engine, bob.id);

  try {
    // 1. Non-admin CANNOT publish an org-wide active skill
    const orgDenied = await fetch(`${srv.origin}/api/v1/orgs/default/skills`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slug: 'org-policy',
        name: 'Org Policy',
        scope: 'org',
        instructions: '# Org Policy\nAlways check SOC2.',
      }),
    });
    assert.equal(orgDenied.status, 403);
    const orgErr = (await orgDenied.json()) as { detail: string };
    assert.match(orgErr.detail, /SKILL_ORG_ADMIN_ONLY/);

    // 2. Non-admin CAN create a personal skill
    const personalRes = await fetch(`${srv.origin}/api/v1/orgs/default/skills`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slug: 'my-brief',
        name: 'My Daily Brief',
        scope: 'personal',
        instructions: '# Brief\n3 bullet summary.',
      }),
    });
    assert.equal(personalRes.status, 201);
    const { skill: personalSkill } = (await personalRes.json()) as { skill: WorkforceSkill };
    assert.equal(personalSkill.status, 'active');

    // 3. Bot-proposed org skill starts in `pending_review` and MUST NOT inject until admin approves
    const proposedRes = await fetch(`${srv.origin}/api/v1/orgs/default/skills`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slug: 'vendor-triage',
        name: 'Vendor Security Triage',
        description: 'Score vendor SOC2 questionnaires',
        scope: 'org',
        proposedByBot: true,
        instructions: '# Vendor Triage\nCheck SOC2 Type II, DPA, and encryption at rest.',
      }),
    });
    assert.equal(proposedRes.status, 201);
    const { skill: proposed } = (await proposedRes.json()) as { skill: WorkforceSkill };
    assert.equal(proposed.status, 'pending_review');

    // Must NOT resolve before approval
    assert.equal(engine.resolveActiveSkillForMessage('/vendor-triage Review Acme Corp', bob.id, bot.id), undefined);

    // Non-admin cannot approve an org-scoped skill
    const bobApprove = await fetch(`${srv.origin}/api/v1/orgs/default/skills/${proposed.id}/approve`, {
      method: 'POST',
      headers: { Authorization: bobAuth },
    });
    assert.equal(bobApprove.status, 403);

    // Admin approves -> becomes active and resolves on `/vendor-triage`
    const aliceApprove = await fetch(`${srv.origin}/api/v1/orgs/default/skills/${proposed.id}/approve`, {
      method: 'POST',
      headers: { Authorization: aliceAuth },
    });
    assert.equal(aliceApprove.status, 200);
    const { skill: approved } = (await aliceApprove.json()) as { skill: WorkforceSkill };
    assert.equal(approved.status, 'active');

    const resolved = engine.resolveActiveSkillForMessage('/vendor-triage Review Acme Corp', bob.id, bot.id);
    assert.ok(resolved);
    assert.equal(resolved.slug, 'vendor-triage');

    // Invoking `/vendor-triage` in chat logs a `skill.invoke` audit event
    const chatRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${ch.id}/messages`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: '/vendor-triage Review Northstar Bio questionnaire' }),
    });
    assert.equal(chatRes.status, 201);
    const audit = engine.store.listAuditEvents(engine.orgId, 100);
    const invokeEv = audit.find((e) => e.capability === 'skill.invoke' && e.summary.includes('/vendor-triage'));
    assert.ok(invokeEv, 'Expected skill.invoke audit event when /vendor-triage was used');
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 7.3: Conditional Only-If routine gate skips non-matching webhooks with zero model runs and fails closed on timeout', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bot = engine.createBot({
    name: 'Pager Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You summarize critical production alerts.',
  });
  const ch = engine.createChannel({
    name: '#prod-alerts',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);

  try {
    // 1. Register webhook routine with Only-If gate + notify_only mode + untilCriteria
    const createRes = await fetch(`${srv.origin}/api/v1/orgs/default/routines`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Critical Pager Watch',
        botId: bot.id,
        channelId: ch.id,
        triggerKind: 'webhook',
        prompt: 'Summarize the incoming alert.',
        mode: 'notify_only',
        threadRouting: 'same_thread',
        untilCriteria: 'Incident resolved',
        onlyIf: { field: 'severity', operator: 'equals', value: 'critical' },
      }),
    });
    assert.equal(createRes.status, 201);
    const { routine, webhookPath } = (await createRes.json()) as {
      routine: {
        id: string;
        mode: string;
        untilCriteria: string;
        webhookSecret: string;
        onlyIf: { field: string; operator: string; value: string };
      };
      webhookPath: string;
    };
    const webhookSecret = routine.webhookSecret;
    assert.ok(webhookSecret && webhookSecret.length > 8);
    assert.equal(routine.mode, 'notify_only');
    assert.equal(routine.untilCriteria, 'Incident resolved');
    assert.equal(routine.onlyIf.field, 'severity');

    // 2. Non-matching webhook (`severity: "low"`) MUST skip with zero bot messages
    const beforeMsgs = engine.store.listMessages(ch.id).length;
    const skipRes = await fetch(`${srv.origin}${webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': webhookSecret },
      body: JSON.stringify({ severity: 'low', service: 'checkout' }),
    });
    assert.equal(skipRes.status, 200);
    const skipBody = (await skipRes.json()) as { fired: boolean; skipped?: boolean; reason?: string };
    assert.equal(skipBody.fired, false);
    assert.equal(skipBody.skipped, true);
    assert.equal(engine.store.listMessages(ch.id).length, beforeMsgs, 'Skipped routine must incur zero model runs');

    const storedAfterSkip = engine.store.listRoutines(engine.orgId).find((r) => r.id === routine.id);
    assert.equal(storedAfterSkip?.lastStatus, 'skipped');
    const skipAudit = engine.store
      .listAuditEvents(engine.orgId, 50)
      .find((e) => e.capability === 'routine.only_if_gate' && e.decision === 'denied');
    assert.ok(skipAudit, 'Expected denied routine.only_if_gate audit event on skip');

    // 3. Matching webhook (`severity: "critical"`) passes the gate and fires
    const fireRes = await fetch(`${srv.origin}${webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': webhookSecret },
      body: JSON.stringify({ severity: 'critical', service: 'checkout' }),
    });
    assert.equal(fireRes.status, 200);
    const fireBody = (await fireRes.json()) as { fired: boolean; skipped?: boolean };
    assert.equal(fireBody.fired, true);
    assert.ok(engine.store.listMessages(ch.id).length > beforeMsgs);

    // 4. Deterministic operators & fail-closed timeout guard
    const gtOk = await evaluateRoutineOnlyIf({ field: 'amount', operator: 'gt', value: '100' }, { amount: 250 });
    assert.equal(gtOk.matched, true);
    const gtFail = await evaluateRoutineOnlyIf({ field: 'amount', operator: 'gt', value: '100' }, { amount: 'not-a-number' });
    assert.equal(gtFail.matched, false);
    assert.match(gtFail.reason, /FAIL_CLOSED/);

    const timedOut = await evaluateRoutineOnlyIf(
      { field: '*', operator: 'contains', value: 'x', failClosedTimeoutMs: 60 },
      {},
      {
        asyncEvaluator: () => new Promise((resolve) => setTimeout(() => resolve(true), 250)),
      },
    );
    assert.equal(timedOut.matched, false);
    assert.equal(timedOut.reason, 'ONLY_IF_TIMEOUT_FAIL_CLOSED');
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 7.4: Zero-Exposure Browser Login Vault binds strictly to active hostname and never leaks plaintext passwords', async () => {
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
    rolePrompt: 'You check billing portals.',
    egressPolicy: 'allowlist_only',
    egressAllowlist: ['billing.acme.internal', 'evil.example'],
  });
  const scopeKey = `user_${alice.id}`;

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const SECRET_PWD = 'Sup3rS3cr3t-ZeroExp0sure-9981!';

  try {
    // 1. Store website login in KMS-backed Browser Login Vault
    const createRes = await fetch(`${srv.origin}/api/v1/orgs/default/browser-logins`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        label: 'Acme Billing Portal',
        hostname: 'billing.acme.internal',
        username: 'finance@acme.test',
        password: SECRET_PWD,
        botId: bot.id,
      }),
    });
    assert.equal(createRes.status, 201);
    const createRaw = await createRes.text();
    assert.equal(createRaw.includes(SECRET_PWD), false, 'POST response MUST NOT echo plaintext password');
    const { login } = JSON.parse(createRaw) as { login: BrowserLoginEntry };
    assert.equal(login.hostname, 'billing.acme.internal');

    // 2. GET /browser-logins returns metadata ONLY — zero plaintext password
    const listRes = await fetch(`${srv.origin}/api/v1/orgs/default/browser-logins`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(listRes.status, 200);
    const listRaw = await listRes.text();
    assert.equal(listRaw.includes(SECRET_PWD), false, 'GET /browser-logins MUST NEVER contain plaintext password');

    // Provision computer and navigate to a MISMATCHED host (`evil.example`)
    engine.supervisor.ensure({
      orgId: engine.orgId,
      botId: bot.id,
      scopeKey,
      sandboxDir: engine.sandbox.sandboxRoot(bot.id, scopeKey),
      egressPolicy: { mode: 'allowlist_only', allowlistHosts: ['billing.acme.internal', 'evil.example'] },
    });
    const rt = engine.supervisor.getRuntime(engine.orgId, bot.id, scopeKey)!;
    const tok = engine.supervisor.tokenFor(engine.orgId, bot.id, scopeKey);
    await rt.runtime.navigateAsync(tok, 'https://evil.example/login');

    // 3. Without Takeover Lock -> 403 COMPUTER_TAKEOVER_REQUIRED
    const noTakeoverRes = await fetch(`${srv.origin}/api/v1/orgs/default/browser-logins/${login.id}/fill`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ botId: bot.id, scopeKey }),
    });
    assert.equal(noTakeoverRes.status, 403);
    assert.match(((await noTakeoverRes.json()) as { detail: string }).detail, /COMPUTER_TAKEOVER_REQUIRED/);

    // Take control of the computer
    const takeRes = await fetch(`${srv.origin}/api/v1/orgs/default/computers/${bot.id}/take-control`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey }),
    });
    assert.equal(takeRes.status, 200);

    // 4. On mismatched host (`evil.example`) -> MUST reject with 403 BROWSER_LOGIN_HOST_MISMATCH_DENIED BEFORE decryption!
    const mismatchRes = await fetch(`${srv.origin}/api/v1/orgs/default/browser-logins/${login.id}/fill`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ botId: bot.id, scopeKey }),
    });
    assert.equal(mismatchRes.status, 403);
    assert.match(((await mismatchRes.json()) as { detail: string }).detail, /BROWSER_LOGIN_HOST_MISMATCH_DENIED/);

    // 5. Navigate to exact matching host (`billing.acme.internal`) -> succeeds with zero exposure
    await rt.runtime.navigateAsync(tok, 'https://billing.acme.internal/login');
    const fillRes = await fetch(`${srv.origin}/api/v1/orgs/default/browser-logins/${login.id}/fill`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ botId: bot.id, scopeKey }),
    });
    assert.equal(fillRes.status, 200);
    const fillRaw = await fillRes.text();
    assert.equal(fillRaw.includes(SECRET_PWD), false, 'Fill response MUST NEVER include plaintext password');
    const fillData = JSON.parse(fillRaw) as { ok: boolean; hostname: string; zeroExposure: boolean };
    assert.equal(fillData.ok, true);
    assert.equal(fillData.hostname, 'billing.acme.internal');
    assert.equal(fillData.zeroExposure, true);

    // 6. Verify lastUsedAt updated & zero plaintext leakage in computer snapshots OR audit trail
    const updatedLogin = engine.store.getBrowserLogin(login.id, engine.orgId);
    assert.ok(updatedLogin?.lastUsedAt, 'Expected lastUsedAt timestamp to be recorded');

    const snapJson = JSON.stringify(engine.supervisor.listSnapshots(engine.orgId));
    assert.equal(snapJson.includes(SECRET_PWD), false, 'Computer snapshot/activity log MUST NEVER contain plaintext password');

    const auditJson = JSON.stringify(engine.store.listAuditEvents(engine.orgId, 200));
    assert.equal(auditJson.includes(SECRET_PWD), false, 'Audit trail MUST NEVER contain plaintext password');
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 7.5: Legacy pre-v0.5.0 grantbound.db upgrades cleanly in place with zero saveResource errors or receipt loss', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-legacy-db-'));
  const gbDbPath = join(dataDir, 'grantbound.db');
  const origConsoleError = console.error;
  const capturedErrors: string[] = [];

  try {
    // Seed a legacy 0.2.0/0.3.0 Grantbound SQLite database missing v0.5.0 columns
    const seed = new DatabaseSync(gbDbPath);
    seed.exec(`
      create table gb_resources (
        id text primary key,
        resource_type text not null,
        version text not null,
        sensitivity text not null,
        schema_json text not null,
        owner_subject_id text,
        metadata text not null default '{}',
        active integer not null default 1,
        updated_at text not null default (datetime('now'))
      );
      create table gb_delegation_grants (
        id text primary key,
        from_subject_id text not null,
        to_subject_id text not null,
        capability_id text not null,
        operations text not null,
        scope text,
        purpose text,
        expires_at text not null,
        revoked_at text
      );
      create table gb_policies (
        id text primary key,
        policy_key text not null unique,
        effect text not null,
        principal text not null,
        operation text not null,
        resource_id text not null,
        scope text,
        conditions text not null default '[]',
        obligations text not null default '[]',
        priority integer not null,
        expires_at text,
        active integer not null default 1,
        updated_at text not null default (datetime('now'))
      );
      create table gb_receipts (
        id text primary key,
        request_id text not null,
        status text not null,
        actor_id text not null,
        actor_type text not null,
        capability_id text not null,
        input_hash text not null,
        decision text not null,
        result_summary text,
        created_at text not null
      );
      insert into gb_receipts (
        id, request_id, status, actor_id, actor_type, capability_id, input_hash, decision, result_summary, created_at
      ) values (
        'rcpt_legacy_1', 'req_legacy_1', 'executed', 'usr_alice', 'user', 'workspace_read', 'sha256:abc', '{"effect":"allow"}', '{}', '2025-01-01T00:00:00.000Z'
      );
    `);
    seed.close();

    console.error = (...args: unknown[]) => {
      capturedErrors.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(' '));
    };

    const engine = new WorkforceEngine({ dataDir, orgId: 'default' });
    // Flush async saveResource persistence promises triggered by registerCoreCapabilities()
    await new Promise((resolve) => setTimeout(resolve, 100));
    engine.close();

    // Second startup must be idempotent with zero errors
    const engine2 = new WorkforceEngine({ dataDir, orgId: 'default' });
    await new Promise((resolve) => setTimeout(resolve, 100));
    engine2.close();

    assert.deepEqual(capturedErrors, [], `Expected zero persistence errors during legacy DB upgrade, got: ${capturedErrors.join('; ')}`);

    // Verify upgraded columns and preserved historical receipt
    const verify = new DatabaseSync(gbDbPath);
    try {
      const resCols = (verify.prepare('pragma table_info(gb_resources)').all() as Array<{ name: string }>).map((r) => r.name);
      assert.ok(resCols.includes('description'), 'Expected gb_resources.description column after migration');
      assert.ok(resCols.includes('provenance_tags'), 'Expected gb_resources.provenance_tags column after migration');

      const delCols = (verify.prepare('pragma table_info(gb_delegation_grants)').all() as Array<{ name: string }>).map((r) => r.name);
      assert.ok(delCols.includes('parent_grant_id'));
      assert.ok(delCols.includes('max_depth'));

      const polCols = (verify.prepare('pragma table_info(gb_policies)').all() as Array<{ name: string }>).map((r) => r.name);
      assert.ok(polCols.includes('system'));
      assert.ok(polCols.includes('valid_during_starts_at'));

      const preserved = verify
        .prepare("select id, actor_id, capability_id from gb_receipts where id = 'rcpt_legacy_1'")
        .get() as { id: string; actor_id: string; capability_id: string } | undefined;
      assert.equal(preserved?.id, 'rcpt_legacy_1');
      assert.equal(preserved?.actor_id, 'usr_alice');
      assert.equal(preserved?.capability_id, 'workspace_read');

      const savedResources = verify.prepare('select count(*) as n from gb_resources').get() as { n: number };
      assert.ok(savedResources.n > 0, 'Expected core capabilities to persist into upgraded gb_resources table');
    } finally {
      verify.close();
    }
  } finally {
    console.error = origConsoleError;
    rmSync(dataDir, { recursive: true, force: true });
  }
});

