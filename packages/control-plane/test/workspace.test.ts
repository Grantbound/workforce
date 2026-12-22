import assert from 'node:assert/strict';
import test from 'node:test';
import { ModelRouter, redactText } from '@grantbound/workforce-model-router';
import { WorkforceEngine } from '../src/runtime.js';

function createTestEngine() {
  const engine = new WorkforceEngine({
    dataDir: ':memory:',
    orgId: 'acme',
    confirmationKey: 'test-hmac-confirmation-key-32-bytes-minimum',
    assertionSigningKey: 'test-assertion-signing-key-32-bytes-minimum',
  });
  const alice = engine.createUser({
    id: 'usr_alice',
    email: 'alice@acme.local',
    displayName: 'Alice',
    roles: ['admin', 'member'],
    groups: ['all-employees', 'approvers'],
  });
  const bob = engine.createUser({
    id: 'usr_bob',
    email: 'bob@acme.local',
    displayName: 'Bob',
    roles: ['member'],
    groups: ['all-employees', 'sales'],
  });
  const bot = engine.createBot({
    id: 'bot_deal',
    name: 'Deal Desk Bot',
    slug: 'deal-desk',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'Enterprise deal desk assistant.',
  });
  return { engine, alice, bob, bot };
}

test('HMAC-bound approval flow rejects forged hash/token and executes on valid confirmation', async () => {
  const { engine, alice, bot } = createTestEngine();
  try {
    const ch = engine.createChannel({
      name: 'Direct',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });

    const res = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'Please send email to finance with the Q4 summary',
    });

    assert.equal(res.pendingApprovals.length, 1);
    const ap = res.pendingApprovals[0]!;
    assert.equal(ap.capability, 'mail_send');

    // Forged inputHash must fail closed
    await assert.rejects(
      () =>
        engine.resolveApproval({
          requestId: ap.requestId,
          approverUserId: alice.id,
          decision: 'approve',
          actionToken: ap.actionToken,
          inputHash: 'forged-hash',
        }),
      /HMAC_INPUT_HASH_MISMATCH/,
    );

    // Forged actionToken must fail closed
    await assert.rejects(
      () =>
        engine.resolveApproval({
          requestId: ap.requestId,
          approverUserId: alice.id,
          decision: 'approve',
          actionToken: 'forged-token',
          inputHash: ap.inputHash,
        }),
      /INVALID_ACTION_TOKEN/,
    );

    // Valid confirmation succeeds and emits durable Grantbound receipt
    const resolved = await engine.resolveApproval({
      requestId: ap.requestId,
      approverUserId: alice.id,
      decision: 'approve',
      actionToken: ap.actionToken,
      inputHash: ap.inputHash,
    });
    assert.equal(resolved.status, 'approved');
    assert.ok(resolved.receiptId);

    const chain = engine.store.verifyAuditChain('acme');
    assert.equal(chain.valid, true);
    assert.ok(chain.checked >= 2);
  } finally {
    engine.close();
  }
});

test('Priority-50 External-Input Guardrail escalates interactive writes and halts unattended routines', async () => {
  const { engine, alice, bot } = createTestEngine();
  try {
    const ch = engine.createChannel({
      name: 'Guardrail Test',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });

    // Before reading external content, workspace_write runs directly under Priority 20
    const cleanWrite = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'write note initial clean draft',
    });
    assert.equal(cleanWrite.pendingApprovals.length, 0);
    assert.equal(cleanWrite.guardrailArmed, false);

    // Reading untrusted external email arms Priority-50 External-Input Guardrail
    const extRead = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'read external vendor email now',
    });
    assert.equal(extRead.guardrailArmed, true);

    // Interactive write is now escalated to mandatory human review
    const guardedWrite = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'write note after reading external email',
    });
    assert.equal(guardedWrite.pendingApprovals.length, 1);
    assert.equal(guardedWrite.pendingApprovals[0]!.guardrailTriggered, true);

    // Unattended routine is halted & denied outright
    const routineRes = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'write note from overnight routine',
      initiatorKind: 'routine',
    });
    assert.equal(routineRes.pendingApprovals.length, 0);
    assert.match(routineRes.botReplies[0]!.content, /Halted unattended routine/);
  } finally {
    engine.close();
  }
});

test('Soft-delete .grantbound-trash and checkpoint revert protect against irreversible deletion', () => {
  const { engine, bot } = createTestEngine();
  try {
    const scope = 'user_usr_alice';
    engine.sandbox.writeFile(bot.id, scope, 'docs/plan.md', 'Original important content');
    const del = engine.sandbox.softDeleteFile(bot.id, scope, 'docs/plan.md');
    assert.match(del.trashedPath, /^\.grantbound-trash\//);
    assert.throws(() => engine.sandbox.readFile(bot.id, scope, 'docs/plan.md'), /FILE_NOT_FOUND/);

    // Revert restores exact file contents
    engine.sandbox.revertCheckpoint(bot.id, scope, del.checkpointId);
    assert.equal(engine.sandbox.readFile(bot.id, scope, 'docs/plan.md'), 'Original important content');
  } finally {
    engine.close();
  }
});

test('Hard Out-of-Band Kill Switch freezes bot immediately and blocks subsequent runs', async () => {
  const { engine, alice, bot } = createTestEngine();
  try {
    const ch = engine.createChannel({
      name: 'Kill Switch Room',
      kind: 'direct',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [bot.id],
    });

    await engine.killBot(bot.id, alice.id);
    const res = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'hello are you running?',
    });
    assert.match(res.botReplies[0]!.content, /frozen by the Kill Switch/);

    engine.unfreezeBot(bot.id, alice.id);
    const resumed = await engine.sendMessage({
      channelId: ch.id,
      actorUserId: alice.id,
      content: 'hello again',
    });
    assert.match(resumed.botReplies[0]!.content, /Acknowledged inside Grantbound Workforce/);
  } finally {
    engine.close();
  }
});

test('Multiplayer sharing, personal memory isolation, TTL expiration, and group @mention routing', async () => {
  const { engine, alice, bob, bot } = createTestEngine();
  try {
    // Bob cannot create a channel with Alice's unshared bot
    assert.throws(
      () =>
        engine.createChannel({
          name: 'Unauthorized',
          kind: 'direct',
          createdByUserId: bob.id,
          memberUserIds: [bob.id],
          botIds: [bot.id],
        }),
      /BOT_ACCESS_DENIED/,
    );

    // Alice shares bot with Bob
    engine.shareBot({ botId: bot.id, grantedByUserId: alice.id, targetType: 'user', targetId: bob.id });

    const bobDirect = engine.createChannel({
      name: 'Bob Private',
      kind: 'direct',
      createdByUserId: bob.id,
      memberUserIds: [bob.id],
      botIds: [bot.id],
    });

    const secBot = engine.createBot({
      id: 'bot_sec',
      name: 'SecOps Analyst',
      slug: 'secops',
      kind: 'specialist',
      ownerUserId: alice.id,
      rolePrompt: 'Security triage bot.',
    });
    engine.shareBot({ botId: secBot.id, grantedByUserId: alice.id, targetType: 'org', targetId: 'acme' });

    const groupRoom = engine.createChannel({
      name: '#incident-402',
      kind: 'group_multi_bot',
      createdByUserId: alice.id,
      memberUserIds: [alice.id, bob.id],
      botIds: [bot.id, secBot.id],
    });

    // Propose & approve Alice's personal memory, a channel memory, and an expired memory
    const aliceMem = engine.proposeMemory({
      scope: 'personal',
      ownerUserId: alice.id,
      botId: bot.id,
      content: 'Alice private salary note',
    });
    engine.reviewMemory(aliceMem.id, 'approved');

    const groupMem = engine.proposeMemory({
      scope: 'channel',
      channelId: groupRoom.id,
      botId: bot.id,
      content: 'Shared incident runbook',
    });
    engine.reviewMemory(groupMem.id, 'approved');

    const expiredMem = engine.proposeMemory({
      scope: 'channel',
      channelId: groupRoom.id,
      botId: bot.id,
      content: 'Stale expired assumption',
      ttlHours: -1,
    });
    engine.reviewMemory(expiredMem.id, 'approved');

    // Bob's private chat must NOT see Alice's personal memory
    assert.equal(engine.store.recallMemoriesForChannel(bobDirect, bob.id, bot.id).length, 0);

    // Multiplayer group room must see ONLY approved non-expired channel memory (never Alice's personal memory!)
    const recalledGroup = engine.store.recallMemoriesForChannel(groupRoom, alice.id, bot.id);
    assert.equal(recalledGroup.length, 1);
    assert.equal(recalledGroup[0]!.content, 'Shared incident runbook');

    // Group @mention routes specifically to @secops
    const mentionRes = await engine.sendMessage({
      channelId: groupRoom.id,
      actorUserId: bob.id,
      content: '@secops please triage this alert',
    });
    assert.equal(mentionRes.botReplies.length, 1);
    assert.equal(mentionRes.botReplies[0]!.authorId, secBot.id);
  } finally {
    engine.close();
  }
});

test('BYOM Router enforces inline DLP, data-classification sovereignty, and budget caps', async () => {
  const red = redactText('Contact 123-45-6789 with key sk-abcdef1234567890abcdef123456', [
    { name: 'DB_PASS', value: 'SuperSecret99!' },
  ]);
  assert.match(red.text, /\[REDACTED:SSN\]/);
  assert.match(red.text, /\[REDACTED:API_SECRET\]/);

  const router = new ModelRouter([
    {
      id: 'public-api',
      label: 'Public Cloud API',
      provider: 'openai-compat',
      model: 'external-model',
      sovereignVpcOnly: false,
      costPer1kInputUsd: 10,
      costPer1kOutputUsd: 10,
    },
    {
      id: 'local-sim',
      label: 'Local Sovereign',
      provider: 'local-sim',
      model: 'local-sim-v1',
      sovereignVpcOnly: true,
      costPer1kInputUsd: 1,
      costPer1kOutputUsd: 1,
    },
  ]);

  // Restricted data cannot use non-sovereign endpoint
  assert.throws(() => router.selectEndpoint('restricted', 'public-api'), /DATA_CLASSIFICATION_BLOCKED/);

  // Budget circuit breaker blocks after cap is reached
  router.circuitBreaker.recordUsage('acme:bot_1', 1000, 1000, 5.0);
  await assert.rejects(
    () =>
      router.complete({
        scopeKey: 'acme:bot_1',
        messages: [{ role: 'user', content: 'hi' }],
        budgetPolicy: { maxDailyUsd: 5.0 },
      }),
    /BUDGET_USD_EXCEEDED/,
  );
});

test('Encrypted AES-256-GCM backup/restore and portable .gb-bot.yaml round-trip', () => {
  const { engine, alice, bot } = createTestEngine();
  const engine2 = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    engine2.createUser({
      id: alice.id,
      email: alice.email,
      displayName: alice.displayName,
      roles: alice.roles,
      groups: alice.groups,
    });
    const yaml = engine.exportBotYaml(bot.id);
    assert.match(yaml, /apiVersion: grantbound\.workforce\/v1/);
    const imported = engine2.importBotYaml(yaml, alice.id);
    assert.equal(imported.name, bot.name);
    assert.deepEqual(imported.allowedCapabilities, bot.allowedCapabilities);

    const backup = engine.createEncryptedBackup('my-mac-mini-master-passphrase');
    assert.equal(backup.algorithm, 'aes-256-gcm');

    const restored = engine2.restoreEncryptedBackup(backup, 'my-mac-mini-master-passphrase');
    assert.equal(restored.restoredBots, 1);
    assert.ok(engine2.store.getBot(bot.id));
  } finally {
    engine.close();
    engine2.close();
  }
});
