import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { WorkforceEngine } from '../src/runtime.js';

test('Encrypted BYOM model endpoints persist across restarts without storing plaintext keys', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-byom-'));
  try {
    const engine1 = new WorkforceEngine({ dataDir });
    const fakeKey = 'sk-secret-super-sensitive-test-key-98765';
    const ep = engine1.configureModelEndpoint({
      id: 'openai-primary',
      label: 'OpenAI Primary',
      provider: 'openai-compat',
      model: 'gpt-4.1-mini',
      baseUrl: 'https://api.openai.com/v1',
      apiKey: fakeKey,
      makeDefault: true,
    });
    assert.equal(ep.id, 'openai-primary');
    assert.equal(ep.hasApiKey, true);
    assert.equal(ep.isDefault, true);
    engine1.close();

    // Ensure raw API key does not appear in plaintext inside workspace.db
    const rawDbBytes = readFileSync(join(dataDir, 'workspace.db'));
    assert.equal(rawDbBytes.includes(Buffer.from(fakeKey)), false, 'API key must be encrypted at rest');

    // Reopen engine on same dataDir and verify endpoint + encrypted key reloaded
    const engine2 = new WorkforceEngine({ dataDir });
    const reloaded = engine2.modelRouter.listEndpoints();
    const match = reloaded.find((e) => e.id === 'openai-primary');
    assert.ok(match, 'Model endpoint should persist across restarts');
    assert.equal(match.hasApiKey, true);
    assert.equal(match.isDefault, true);
    assert.equal(match.model, 'gpt-4.1-mini');

    // Verify encrypted vault secret resolves strictly for its bound target and fails closed for others
    const secretMeta = engine2.vault.listMetadata(engine2.orgId).find((s) => s.allowTargets.includes('model:openai-primary'));
    assert.ok(secretMeta);
    assert.equal(engine2.vault.resolveSecretForTarget(engine2.orgId, secretMeta.name, 'model:openai-primary'), fakeKey);
    assert.throws(() => engine2.vault.resolveSecretForTarget(engine2.orgId, secretMeta.name, 'mcp:salesforce'), /SECRET_NOT_AUTHORIZED/);
    engine2.close();
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('Setup Architect proposes coworker creation via Grantbound HMAC approval card before executing', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Rivera',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const { bot, channel } = engine.provisionSetupArchitect(admin.id);
    assert.equal(bot.slug, 'setup-architect');
    assert.equal(engine.store.listBots(engine.orgId).length, 1);

    // Ask Setup Architect to create a new coworker
    const res = await engine.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Create coworker named Deal Desk Bot',
    });

    // Must require explicit HMAC approval — bot must NOT exist yet
    assert.equal(res.pendingApprovals.length, 1);
    const ap = res.pendingApprovals[0]!;
    assert.equal(ap.capability, 'workforce_create_bot');
    assert.equal(engine.store.listBots(engine.orgId).length, 1);

    // Approve with verified HMAC inputHash + subject-bound actionToken
    const resolved = await engine.resolveApproval({
      requestId: ap.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: ap.actionToken,
      inputHash: ap.inputHash,
    });
    assert.equal(resolved.status, 'approved');

    // Coworker + its Direct channel now exist
    const bots = engine.store.listBots(engine.orgId);
    assert.equal(bots.length, 2);
    assert.ok(bots.some((b) => b.name === 'Deal Desk Bot'));
    assert.ok(engine.store.listChannelsForUser(engine.orgId, admin.id).some((c) => c.name === 'Deal Desk Bot (Direct)'));
  } finally {
    engine.close();
  }
});
