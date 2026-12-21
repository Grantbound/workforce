import test from 'node:test';
import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { generateSessionToken } from '../src/auth.js';
import { computeAttenuatedSubagentCapabilities } from '../src/subagents.js';
import type { VisibilityReport, WatchtowerSnapshot } from '../src/types.js';

async function startTestServer(engine: WorkforceEngine): Promise<{ server: Server; origin: string; close: () => Promise<void> }> {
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

test('Wave 5.1: 4-level Watchtower visibility (none, metadata, read, read_reply) enforces strict server-side privacy & named-people reports', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
    groups: ['all-employees', 'revenue'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.test',
    displayName: 'Bob Patel',
    roles: ['member'],
    groups: ['all-employees', 'revenue'],
  });

  const bot = engine.createBot({
    name: 'Deal Desk Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You help with deal desk reviews.',
  });
  engine.shareBot({
    botId: bot.id,
    grantedByUserId: alice.id,
    targetType: 'org',
    targetId: 'default',
  });

  const bobDirect = engine.createChannel({
    name: 'Deal Desk Bot (Bob Private)',
    kind: 'direct',
    createdByUserId: bob.id,
    memberUserIds: [bob.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const bobAuth = mintBearerForUser(engine, bob.id);

  try {
    // Bob sends a private message containing sensitive content
    const bobMsgRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      method: 'POST',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Top secret M&A term sheet for Northstar Bio' }),
    });
    assert.equal(bobMsgRes.status, 201);

    // 1. Default visibility is 'none' -> completely hidden from Alice (even as owner/admin!)
    const wtNoneRes = await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(wtNoneRes.status, 200);
    const wtNone = (await wtNoneRes.json()) as { watchtower: WatchtowerSnapshot };
    assert.equal(wtNone.watchtower.workingForOthers.some((w) => w.channelId === bobDirect.id), false);

    const aliceReadNone = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(aliceReadNone.status, 403);

    // 2. Named-people visibility report lists Alice Chen explicitly (never generic "Leads") + live preview
    const visRepRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/visibility`, {
      headers: { Authorization: bobAuth },
    });
    assert.equal(visRepRes.status, 200);
    const visRep = (await visRepRes.json()) as { report: VisibilityReport };
    assert.equal(visRep.report.level, 'none');
    assert.ok(visRep.report.examplePreview.includes('Hidden from Watchtower'));
    assert.ok(visRep.report.people.some((p) => p.displayName === 'Alice Chen' && p.email === 'alice@acme.test'));
    assert.ok(visRep.report.people.some((p) => p.displayName === 'Bob Patel' && p.access === 'owner'));

    // 3. Bob sets visibility to 'metadata' (Status only) -> Alice sees metadata ONLY, zero message leak, GET messages still 403
    const patchMeta = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/visibility`, {
      method: 'PATCH',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ level: 'metadata' }),
    });
    assert.equal(patchMeta.status, 200);

    const wtMetaRes = await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, {
      headers: { Authorization: aliceAuth },
    });
    const wtMeta = (await wtMetaRes.json()) as { watchtower: WatchtowerSnapshot };
    const metaEntry = wtMeta.watchtower.workingForOthers.find((w) => w.channelId === bobDirect.id);
    assert.ok(metaEntry, 'Expected Bob channel to appear in Alice Watchtower at metadata level');
    assert.equal(metaEntry.visibility, 'metadata');
    assert.equal(metaEntry.canOpenThread, false);
    assert.equal(metaEntry.canReply, false);
    assert.equal(metaEntry.summary, undefined);
    assert.equal(JSON.stringify(metaEntry).includes('Northstar'), false, 'Metadata must never leak message text');

    const aliceReadMeta = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(aliceReadMeta.status, 403);

    // 4. Bob sets visibility to 'read' (Read only, cannot reply) -> Alice can GET messages (canReply: false), POST returns 403
    const patchRead = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/visibility`, {
      method: 'PATCH',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ level: 'read' }),
    });
    assert.equal(patchRead.status, 200);

    const aliceReadOk = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(aliceReadOk.status, 200);
    const readData = (await aliceReadOk.json()) as { messages: Array<{ content: string }>; canReply: boolean; visibilityAccess: string };
    assert.equal(readData.canReply, false);
    assert.equal(readData.visibilityAccess, 'read');
    assert.ok(readData.messages.some((m) => m.content.includes('Northstar Bio')));

    const alicePostReadOnly = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Attempting to reply in read-only thread' }),
    });
    assert.equal(alicePostReadOnly.status, 403);
    const readOnlyErr = (await alicePostReadOnly.json()) as { error?: string };
    assert.equal(readOnlyErr.error, 'read_only_visibility');

    // 5. Bob sets visibility to 'read_reply' -> Alice can read AND reply
    const patchReply = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/visibility`, {
      method: 'PATCH',
      headers: { Authorization: bobAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ level: 'read_reply' }),
    });
    assert.equal(patchReply.status, 200);

    const alicePostOk = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${bobDirect.id}/messages`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'Looks good Bob, approved on my end.' }),
    });
    assert.equal(alicePostOk.status, 201);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 5.2: Tasks, inline Plan Approval, attenuated parallel Subagents (maxDepth=0), grant revocation & Reviewer loop', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bot = engine.createBot({
    name: 'Engineering Lead Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You coordinate engineering tasks.',
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);

  try {
    // 1. Create Task awaiting plan approval
    const createRes = await fetch(`${srv.origin}/api/v1/orgs/default/tasks`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'API Rate Limiter Audit',
        objective: 'Audit middleware and verify test coverage',
        leadBotId: bot.id,
        requirePlanApproval: true,
        steps: [
          { title: 'Scope audit boundaries', assigneeType: 'lead', assigneeLabel: 'Engineering Lead Bot' },
          { title: 'Inspect middleware handlers', assigneeType: 'subagent', assigneeLabel: 'Middleware Helper' },
          { title: 'Check test coverage', assigneeType: 'subagent', assigneeLabel: 'Test Helper' },
          { title: 'Verify all findings', assigneeType: 'subagent', assigneeLabel: 'Reviewer' },
        ],
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as {
      task: { id: string; status: string; channelId: string; steps: Array<{ id: string }> };
      channel: { id: string; taskId?: string; parentBotId?: string };
    };
    assert.equal(created.task.status, 'awaiting_plan_approval');
    assert.equal(created.channel.taskId, created.task.id);
    assert.equal(created.channel.parentBotId, bot.id);

    // 2. Verify task surfaces in Watchtower -> Needs You as plan_approval
    const wtRes = await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, {
      headers: { Authorization: aliceAuth },
    });
    const wt = (await wtRes.json()) as { watchtower: WatchtowerSnapshot };
    assert.ok(wt.watchtower.needsYou.some((n) => n.kind === 'plan_approval' && n.id === created.task.id));

    // 3. Approve plan & execute parallel subagents + read-only Reviewer
    const approveRes = await fetch(`${srv.origin}/api/v1/orgs/default/tasks/${created.task.id}/approve-plan`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ runNow: true, includeReviewer: true }),
    });
    assert.equal(approveRes.status, 200);
    const approved = (await approveRes.json()) as {
      task: { status: string; planApprovedByUserId?: string; steps: Array<{ status: string; subagentRunId?: string }> };
      subagentRuns: Array<{
        id: string;
        name: string;
        role: string;
        status: string;
        allowedCapabilities: string[];
        blockedCapabilities: string[];
        grantsRevoked: boolean;
        workspacePath: string;
      }>;
    };

    assert.equal(approved.task.planApprovedByUserId, alice.id);
    assert.equal(approved.task.status, 'completed');
    assert.ok(approved.subagentRuns.length >= 3, 'Expected 2 worker subagents + 1 reviewer subagent');

    for (const sa of approved.subagentRuns) {
      assert.equal(sa.grantsRevoked, true, `Grants for subagent ${sa.name} must be revoked in finally`);
      assert.equal(sa.allowedCapabilities.includes('subagent_run'), false, 'Subagents must never spawn nested subagents');
      assert.equal(sa.allowedCapabilities.includes('bot_handoff'), false, 'Subagents must never hand off');
      assert.ok(sa.blockedCapabilities.includes('subagent_run'));
      assert.ok(sa.blockedCapabilities.includes('bot_handoff'));
      assert.ok(sa.workspacePath.startsWith('.subagents/'));
    }

    const reviewer = approved.subagentRuns.find((s) => s.role === 'reviewer');
    assert.ok(reviewer, 'Expected read-only Reviewer subagent to run');
    assert.equal(reviewer.allowedCapabilities.includes('workspace_write'), false, 'Reviewer must be strictly read-only');
    assert.ok(reviewer.blockedCapabilities.includes('workspace_write'));

    // 4. Verify capability attenuation ceiling & subagent limits update
    const attenuated = computeAttenuatedSubagentCapabilities({
      parentBot: { ...bot, subagentLimits: { enabled: true, maxParallel: 2, maxDepth: 0, maxTurnsPerSubagent: 4, allowReviewerLoop: true, maxReviewerRevisions: 1, allowedCapabilities: ['workspace_read', 'workspace_grep'] } },
      channel: engine.store.getChannel(created.channel.id, 'default')!,
      role: 'worker',
      requestedCapabilities: ['workspace_read', 'workspace_write', 'subagent_run'],
      expandedParentCaps: engine.kernel.expandBotCapabilityIds(bot),
    });
    assert.deepEqual(attenuated.allowed, ['workspace_read']);
    assert.ok(attenuated.blocked.includes('workspace_write'));
    assert.ok(attenuated.blocked.includes('subagent_run'));

    // 5. Disabling subagents via PATCH /bots/:id/subagent-limits blocks subagent spawning
    const disableRes = await fetch(`${srv.origin}/api/v1/orgs/default/bots/${bot.id}/subagent-limits`, {
      method: 'PATCH',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: false, maxParallel: 2 }),
    });
    assert.equal(disableRes.status, 200);
    await assert.rejects(
      () =>
        engine.runSubagentsForChannel({
          parentRunId: 'run_test_disabled',
          channelId: created.channel.id,
          botId: bot.id,
          actorUserId: alice.id,
          initiatorKind: 'person',
          credentialKind: 'local_session',
          externalInputGuardrail: false,
          subagents: [{ name: 'Blocked Helper', objective: 'Should fail' }],
        }),
      /SUBAGENTS_DISABLED/,
    );
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 5.3: Single-run Stop keeps coworker active, individual subagent Stop revokes grants, and Priority-50 propagates', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const bot = engine.createBot({
    name: 'Ops Bot',
    kind: 'personal',
    ownerUserId: alice.id,
    rolePrompt: 'Ops assistant',
  });
  const ch = engine.createChannel({
    name: 'Ops Direct',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);

  try {
    // Register a simulated active run to test single-run Stop without freezing the bot
    const controller = new AbortController();
    engine.killSwitch.registerRun({
      runId: 'run_single_stop_test',
      orgId: 'default',
      botId: bot.id,
      channelId: ch.id,
      controller,
      grantIds: [],
      startedAt: new Date().toISOString(),
    });
    const stopRes = await fetch(`${srv.origin}/api/v1/orgs/default/runs/run_single_stop_test/stop`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(stopRes.status, 200);
    const stopBody = (await stopRes.json()) as { scope: string; abortedRunIds: string[] };
    assert.equal(stopBody.scope, 'run');
    assert.deepEqual(stopBody.abortedRunIds, ['run_single_stop_test']);
    assert.equal(controller.signal.aborted, true);
    // Coworker MUST remain unfrozen!
    assert.equal(engine.killSwitch.isFrozen('default', bot.id), false);
    assert.equal(engine.store.getBot(bot.id, 'default')?.frozen, false);

    // Arm Priority-50 external-input guardrail on the channel and verify subagents inherit it
    engine.armChannelGuardrail(ch.id, 'external://gmail/msg_123');
    const subRes = await engine.runSubagentsForChannel({
      parentRunId: 'run_p50_parent',
      channelId: ch.id,
      botId: bot.id,
      actorUserId: alice.id,
      initiatorKind: 'person',
      credentialKind: 'local_session',
      externalInputGuardrail: false, // Even if caller passes false, live channel guardrail arms it!
      subagents: [{ name: 'P50 Worker', objective: 'Analyze email' }],
    });
    assert.equal(subRes.guardrailTriggered, true);
    assert.equal(subRes.runs[0]?.guardrailTriggered, true);

    // Verify individual subagent stop endpoint updates record and keeps sibling intact
    const targetSub = subRes.runs[0]!;
    const subStopRes = await fetch(`${srv.origin}/api/v1/orgs/default/subagents/${targetSub.id}/stop`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(subStopRes.status, 200);
    const stoppedSub = engine.store.getSubagentRun(targetSub.id, 'default');
    assert.equal(stoppedSub?.status, 'stopped');
    assert.equal(stoppedSub?.grantsRevoked, true);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 5.4: Structured Decision Cards resolve cleanly and read-only Viewer role is denied Wave 5 mutations', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.test',
    displayName: 'Alice Chen',
    roles: ['owner', 'admin', 'member'],
  });
  const viewer = engine.createUser({
    id: 'usr_viewer',
    email: 'viewer@acme.test',
    displayName: 'Victor Viewer',
    roles: ['viewer'],
  });
  const bot = engine.createBot({
    name: 'Deal Desk Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'Deal desk coworker',
  });
  const ch = engine.createChannel({
    name: '#deal-desk',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, viewer.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const viewerAuth = mintBearerForUser(engine, viewer.id);

  try {
    const { decision } = engine.createHumanDecision({
      channelId: ch.id,
      botId: bot.id,
      actorUserId: alice.id,
      title: 'Northstar Bio 12% Multi-Year Discount',
      question: 'Which discount structure should I propose in the order form?',
      reason: 'Discount exceeds standard 10% self-serve band.',
      options: [
        { id: 'opt_10', label: 'Counter at 10% (within band)', description: 'No VP Finance sign-off needed' },
        { id: 'opt_12', label: 'Approve 12% for 24-month commit', description: '$148,000 ARR locked in', recommended: true },
      ],
      allowFreeform: true,
    });

    // Appears in Watchtower -> Needs You
    const wtRes = await fetch(`${srv.origin}/api/v1/orgs/default/watchtower`, {
      headers: { Authorization: aliceAuth },
    });
    const wt = (await wtRes.json()) as { watchtower: WatchtowerSnapshot };
    assert.ok(wt.watchtower.needsYou.some((n) => n.kind === 'decision' && n.id === decision.id));

    // Read-only Viewer is denied creating tasks, updating visibility, and resolving decisions
    const viewerTaskRes = await fetch(`${srv.origin}/api/v1/orgs/default/tasks`, {
      method: 'POST',
      headers: { Authorization: viewerAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Unauthorized', objective: 'Nope', leadBotId: bot.id }),
    });
    assert.equal(viewerTaskRes.status, 403);

    const viewerVisRes = await fetch(`${srv.origin}/api/v1/orgs/default/visibility`, {
      method: 'PATCH',
      headers: { Authorization: viewerAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ level: 'read' }),
    });
    assert.equal(viewerVisRes.status, 403);

    const viewerDecRes = await fetch(`${srv.origin}/api/v1/orgs/default/decisions/${decision.id}/resolve`, {
      method: 'POST',
      headers: { Authorization: viewerAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ selectedOptionId: 'opt_12', resumeTurn: false }),
    });
    assert.equal(viewerDecRes.status, 403);

    // Alice resolves the Decision Card cleanly
    const resolveRes = await fetch(`${srv.origin}/api/v1/orgs/default/decisions/${decision.id}/resolve`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ selectedOptionId: 'opt_12', resumeTurn: false }),
    });
    assert.equal(resolveRes.status, 200);
    const resolved = (await resolveRes.json()) as { decision: { status: string; selectedOptionId?: string } };
    assert.equal(resolved.decision.status, 'resolved');
    assert.equal(resolved.decision.selectedOptionId, 'opt_12');
  } finally {
    await srv.close();
    engine.close();
  }
});
