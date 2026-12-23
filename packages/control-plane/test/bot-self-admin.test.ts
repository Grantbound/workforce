import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  WORKFORCE_MANAGE_BUNDLE_ID,
  WorkforceEngine,
} from '../src/index.js';

interface ScriptedToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

async function startMockToolLlm(queue: ScriptedToolCall[][]): Promise<{
  server: Server;
  baseUrl: string;
  close: () => Promise<void>;
}> {
  let callIndex = 0;
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      const nextCalls = queue[callIndex] ?? [];
      callIndex += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (nextCalls.length > 0) {
        res.end(
          JSON.stringify({
            id: `cmpl_${callIndex}`,
            model: 'mock-admin-llm',
            choices: [
              {
                index: 0,
                finish_reason: 'tool_calls',
                message: {
                  role: 'assistant',
                  content: '',
                  tool_calls: nextCalls.map((tc, i) => ({
                    id: `tc_${callIndex}_${i}`,
                    type: 'function',
                    function: { name: tc.name, arguments: JSON.stringify(tc.arguments) },
                  })),
                },
              },
            ],
            usage: { prompt_tokens: 30, completion_tokens: 20 },
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            id: `cmpl_${callIndex}`,
            model: 'mock-admin-llm',
            choices: [
              {
                index: 0,
                finish_reason: 'stop',
                message: { role: 'assistant', content: 'Done.' },
              },
            ],
            usage: { prompt_tokens: 30, completion_tokens: 10 },
          }),
        );
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  return {
    server,
    baseUrl: `http://127.0.0.1:${port}/v1`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

test('Opt-in workforce_manage is admin-only to grant, denied on bots without it, and hard-denied in routines/handoffs', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-bot-admin-optin-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Regular Member',
      roles: ['member'],
    });

    // Non-admin member cannot mint a bot with workforce_manage
    assert.throws(
      () =>
        engine.createBot({
          name: 'Sneaky Bot',
          kind: 'personal',
          ownerUserId: member.id,
          rolePrompt: 'Try to self-grant admin.',
          allowedCapabilities: ['workspace_read', WORKFORCE_MANAGE_BUNDLE_ID],
        }),
      /PRIVILEGED_CAPABILITY_DENIED/,
    );

    // Regular bot WITHOUT workforce_manage is denied by Grantbound policy
    const plainBot = engine.createBot({
      name: 'Plain Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Regular helper.',
      allowedCapabilities: ['workspace_read'],
    });
    const deniedSim = await engine.kernel.simulatePolicy({
      bot: plainBot,
      actorUser: owner,
      capability: 'workforce_admin_routine',
      initiatorKind: 'person',
      externalInputGuardrail: false,
    });
    assert.equal(deniedSim.effect, 'deny');

    // Opt-in bot WITH workforce_manage is allowed for interactive person turns,
    // escalates under Priority-50, and is HARD-DENIED in unattended routines, webhooks, and handoffs
    const adminBot = engine.createBot({
      name: 'Ops Admin Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Manage Grantbound Workforce safely.',
      allowedCapabilities: ['workspace_read', WORKFORCE_MANAGE_BUNDLE_ID],
    });

    const interactiveRoutine = await engine.kernel.simulatePolicy({
      bot: adminBot,
      actorUser: owner,
      capability: 'workforce_admin_routine',
      initiatorKind: 'person',
      externalInputGuardrail: false,
    });
    assert.equal(interactiveRoutine.effect, 'allow');
    assert.equal(interactiveRoutine.requiresHumanApproval, false);

    const interactiveP50 = await engine.kernel.simulatePolicy({
      bot: adminBot,
      actorUser: owner,
      capability: 'workforce_admin_routine',
      initiatorKind: 'person',
      externalInputGuardrail: true,
    });
    assert.equal(interactiveP50.effect, 'allow');
    assert.equal(interactiveP50.requiresHumanApproval, true);

    const interactiveHighRisk = await engine.kernel.simulatePolicy({
      bot: adminBot,
      actorUser: owner,
      capability: 'workforce_admin_high_risk',
      initiatorKind: 'person',
      externalInputGuardrail: false,
    });
    assert.equal(interactiveHighRisk.effect, 'allow');
    assert.equal(interactiveHighRisk.requiresHumanApproval, true);

    for (const unattended of ['routine', 'webhook', 'handoff'] as const) {
      const rSim = await engine.kernel.simulatePolicy({
        bot: adminBot,
        actorUser: owner,
        capability: 'workforce_admin_routine',
        initiatorKind: unattended,
        externalInputGuardrail: false,
      });
      assert.equal(rSim.effect, 'deny', `workforce_admin_routine must be hard-denied for ${unattended}`);

      const hSim = await engine.kernel.simulatePolicy({
        bot: adminBot,
        actorUser: owner,
        capability: 'workforce_admin_high_risk',
        initiatorKind: unattended,
        externalInputGuardrail: false,
      });
      assert.equal(hSim.effect, 'deny', `workforce_admin_high_risk must be hard-denied for ${unattended}`);
    }
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('End-to-end bot self-administration: tiered auto-execute vs 1-click approval, user-role intersection, and Priority-50 escalation', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-bot-admin-e2e-'));
  const mockLlm = await startMockToolLlm([
    // Turn 1 (Owner): list_users (read) + add_member (routine auto-execute)
    [
      { name: 'workforce_admin_read', arguments: { action: 'list_users' } },
      {
        name: 'workforce_admin_routine',
        arguments: {
          action: 'add_member',
          params: { displayName: 'New Hire Mia', email: 'mia@acme.test', role: 'member' },
        },
      },
    ],
    [], // Turn 1 synthesis
    // Turn 2 (Owner): update_user_roles (high-risk -> requires 1-click approval)
    [
      {
        name: 'workforce_admin_high_risk',
        arguments: {
          action: 'update_user_roles',
          params: { email: 'mia@acme.test', roles: ['team_admin'] },
        },
      },
    ],
    // Turn 3 (Regular member): attempts to add_member -> MUST be denied before queuing any approval
    [
      {
        name: 'workforce_admin_routine',
        arguments: {
          action: 'add_member',
          params: { displayName: 'Unauthorized User', email: 'unauth@acme.test', role: 'member' },
        },
      },
    ],
    // Turn 4 (Non-owner Admin): attempts to promote Mia to owner -> MUST be denied (OWNER_ROLE_REQUIRED)
    [
      {
        name: 'workforce_admin_high_risk',
        arguments: {
          action: 'update_user_roles',
          params: { email: 'mia@acme.test', roles: ['owner'] },
        },
      },
    ],
    // Turn 5 (Owner on Priority-50 armed channel): routine create_team -> MUST escalate to human approval
    [
      {
        name: 'workforce_admin_routine',
        arguments: {
          action: 'create_team',
          params: { name: 'Security Ops', slug: 'secops' },
        },
      },
    ],
  ]);

  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const admin2 = engine.createUser({
      email: 'admin2@acme.test',
      displayName: 'Admin Two',
      roles: ['admin', 'member'],
    });
    const member = engine.createUser({
      email: 'member@acme.test',
      displayName: 'Regular Member',
      roles: ['member'],
    });

    const adminBot = engine.createBot({
      name: 'Workforce Admin Bot',
      kind: 'specialist',
      ownerUserId: owner.id,
      rolePrompt: 'Help authorized users manage Grantbound Workforce.',
      allowedCapabilities: ['workspace_read', WORKFORCE_MANAGE_BUNDLE_ID],
    });
    // H-9: Coworkers with workforce_manage bundle cannot be shared org-wide; only individual org-admin shares are permitted
    assert.throws(
      () =>
        engine.shareBot({
          botId: adminBot.id,
          targetType: 'org',
          targetId: engine.orgId,
          grantedByUserId: owner.id,
        }),
      /SHARE_ADMIN_BOT_DENIED/,
    );
    engine.shareBot({
      botId: adminBot.id,
      targetType: 'user',
      targetId: admin2.id,
      grantedByUserId: owner.id,
    });

    const ch = engine.createChannel({
      name: '#admin-desk',
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      memberUserIds: [owner.id, admin2.id, member.id],
      botIds: [adminBot.id],
    });

    engine.configureModelEndpoint({
      id: 'ep_mock_admin',
      provider: 'vllm',
      label: 'Mock Admin LLM',
      model: 'mock-admin-llm',
      baseUrl: mockLlm.baseUrl,
      apiKey: 'mock',
      sovereignVpcOnly: true,
      makeDefault: true,
    });

    // 1. Owner adds Mia as member -> auto-executes with 0 pending approvals!
    const t1 = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: owner.id,
      content: 'List users and add New Hire Mia (mia@acme.test) as a member.',
    });
    assert.equal(t1.pendingApprovals.length, 0, 'Routine add_member should auto-execute in clean interactive chat');
    const mia = engine.store.getUserByEmail(engine.orgId, 'mia@acme.test');
    assert.ok(mia, 'Mia should have been created automatically');
    assert.deepEqual(mia.roles, ['member']);

    // 2. Owner promotes Mia to team_admin -> high-risk, requires 1-click approval!
    const t2 = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: owner.id,
      content: 'Promote mia@acme.test to team_admin.',
    });
    assert.equal(t2.pendingApprovals.length, 1, 'High-risk role change must require human approval');
    const roleAp = engine.presentApprovalForUser(owner, t2.pendingApprovals[0]!);
    assert.ok(roleAp.actionToken, 'Owner must receive valid actionToken');
    // Mia is still just a member before approval
    assert.deepEqual(engine.store.getUserByEmail(engine.orgId, 'mia@acme.test')?.roles, ['member']);

    await engine.resolveApproval({
      requestId: roleAp.requestId,
      approverUserId: owner.id,
      decision: 'approve',
      actionToken: roleAp.actionToken,
      inputHash: roleAp.inputHash,
    });
    const miaAfter = engine.store.getUserByEmail(engine.orgId, 'mia@acme.test');
    assert.ok(miaAfter?.roles.includes('team_admin'), 'Mia should be promoted to team_admin after approval');

    // 3. Regular member tries to add a user via the same admin bot -> cannot invoke admin bot AND denied by admin handlers!
    const t3 = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: member.id,
      content: 'Add unauth@acme.test as a member.',
    });
    assert.equal(t3.pendingApprovals.length, 0);
    assert.equal(engine.store.getUserByEmail(engine.orgId, 'unauth@acme.test'), undefined);
    assert.equal(t3.botReplies.length, 0, 'Member should not be able to invoke unshared admin bot');
    const memberCheck = engine.kernel.adminHandlers?.canActorPerform({
      actorUserId: member.id,
      tier: 'routine',
      action: 'add_member',
      params: { email: 'unauth@acme.test' },
    });
    assert.equal(memberCheck?.allowed, false);

    // 4. Non-owner Admin tries to promote Mia to owner -> denied immediately (OWNER_ROLE_REQUIRED)!
    const t4 = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: admin2.id,
      content: 'Promote mia@acme.test to owner.',
    });
    assert.equal(t4.pendingApprovals.length, 0);
    assert.ok(!engine.store.getUserByEmail(engine.orgId, 'mia@acme.test')?.roles.includes('owner'));
    assert.ok(t4.botReplies.some((m) => m.content.includes('OWNER_ROLE_REQUIRED')));

    // 5. Arm Priority-50 guardrail on the channel -> routine create_team MUST escalate to human approval!
    engine.store.setChannelGuardrail({
      orgId: engine.orgId,
      channelId: ch.id,
      armed: true,
      triggerUri: 'https://untrusted.example/page',
      armedAt: new Date().toISOString(),
    });
    const t5 = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: owner.id,
      content: 'Create team Security Ops.',
    });
    assert.equal(t5.pendingApprovals.length, 1, 'Routine create_team must escalate to approval when Priority-50 is armed');
    assert.equal(engine.store.getGroup('secops', engine.orgId), undefined, 'Team must not be created until approved');
  } finally {
    engine.close();
    await mockLlm.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('team_admin can manage only their own team via bot self-admin tools and is denied on other teams', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-bot-admin-team-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const lead = engine.createUser({
      email: 'lead@acme.test',
      displayName: 'Team Lead',
      roles: ['team_admin', 'member'],
    });

    const ownTeam = engine.createGroup({
      actorUserId: owner.id,
      name: 'Platform',
      slug: 'platform',
      memberUserIds: [lead.id],
      adminUserIds: [lead.id],
    });
    const otherTeam = engine.createGroup({
      actorUserId: owner.id,
      name: 'Finance',
      slug: 'finance',
      memberUserIds: [owner.id],
      adminUserIds: [owner.id],
    });

    const handlers = engine.kernel.adminHandlers!;
    // Allowed on own team
    const resOwn = handlers.executeRoutine({
      actorUserId: lead.id,
      action: 'update_team',
      params: { groupId: ownTeam.id, description: 'Managed by Platform Lead' },
    });
    assert.equal(resOwn.ok, true);

    // Denied on Finance team
    assert.throws(
      () =>
        handlers.executeRoutine({
          actorUserId: lead.id,
          action: 'update_team',
          params: { groupId: otherTeam.id, description: 'Unauthorized' },
        }),
      /WORKFORCE_ADMIN_FORBIDDEN/,
    );
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('runtime permissions prompt and effective turn tools reflect exact bot grants, channel ceiling, and user role', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-bot-perms-prompt-'));
  const engine = new WorkforceEngine({ dataDir });
  try {
    const owner = engine.createUser({
      email: 'owner@acme.test',
      displayName: 'Alex Owner',
      roles: ['owner', 'admin', 'member'],
    });
    const bot = engine.createBot({
      ownerUserId: owner.id,
      name: 'Ops Admin Bot',
      rolePrompt: 'You help manage workspace operations.',
      egressPolicy: 'allowlist_only',
      egressAllowlist: ['api.github.com', 'salesforce.com'],
      dailyBudgetUsd: 12.5,
      allowedCapabilities: ['workspace_read', 'workforce_manage'],
    });
    const directChannel = engine.createChannel({
      kind: 'direct',
      createdByUserId: owner.id,
      name: 'Ops Admin Bot (Direct)',
      memberUserIds: [owner.id],
      botIds: [bot.id],
    });

    // 1. Direct interactive turn: expands workforce_manage into all 3 admin tools
    const interactive = engine.resolveEffectiveTurnTools(bot, directChannel, 'person');
    assert.ok(interactive.effectiveCapIds.includes('workspace_read'));
    assert.ok(interactive.effectiveCapIds.includes('workforce_admin_read'));
    assert.ok(interactive.effectiveCapIds.includes('workforce_admin_routine'));
    assert.ok(interactive.effectiveCapIds.includes('workforce_admin_high_risk'));

    const prompt = engine.buildRuntimePermissionsContext({
      bot,
      actor: owner,
      channel: directChannel,
      initiatorKind: 'person',
      guardrailArmed: false,
      effectiveCapIds: interactive.effectiveCapIds,
      tools: interactive.tools,
    });
    assert.ok(prompt.includes('Grantbound Admin Mode (`workforce_manage`): ENABLED'));
    assert.ok(prompt.includes('`workforce_admin_read`'));
    assert.ok(prompt.includes('`workforce_admin_high_risk`'));
    assert.ok(prompt.includes('api.github.com, salesforce.com'));
    assert.ok(prompt.includes('$12.50/day'));
    assert.ok(prompt.includes('Alex Owner'));
    assert.ok(prompt.includes('owner, admin, member'));
    assert.ok(prompt.includes('Standard Capabilities NOT Granted:'));
    assert.ok(prompt.includes('computer_shell'));

    // 2. Unattended routine turn: hides ALL admin tools including workforce_admin_read (H-6)
    const unattended = engine.resolveEffectiveTurnTools(bot, directChannel, 'routine');
    assert.ok(!unattended.effectiveCapIds.includes('workforce_admin_read'));
    assert.ok(!unattended.effectiveCapIds.includes('workforce_admin_routine'));
    assert.ok(!unattended.effectiveCapIds.includes('workforce_admin_high_risk'));

    // 3. Channel capability ceiling restricts effective turn tools
    const restrictedChannel = engine.createChannel({
      kind: 'group_multi_bot',
      createdByUserId: owner.id,
      name: '#read-only-room',
      memberUserIds: [owner.id],
      botIds: [bot.id],
      permissions: {
        allowedCapabilities: ['workspace_read'],
      },
    });
    const ceilingResult = engine.resolveEffectiveTurnTools(bot, restrictedChannel, 'person');
    assert.deepEqual(ceilingResult.effectiveCapIds, ['workspace_read']);
  } finally {
    engine.close();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

