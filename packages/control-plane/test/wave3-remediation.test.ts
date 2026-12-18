import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { PostgresWorkforceStore } from '../src/postgres-adapter.js';
import { WorkforceEngine } from '../src/runtime.js';
import { S3WormArchiver } from '../src/s3-archiver.js';
import { createWorkforceServer } from '../src/server.js';
import { SiemPushForwarder } from '../src/siem.js';
import type { AuditEvent } from '../src/types.js';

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

async function startServer(engine: WorkforceEngine): Promise<{
  server: Server;
  origin: string;
  api: string;
  close: () => Promise<void>;
}> {
  const server = createWorkforceServer({ engine });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const { port } = server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  return {
    server,
    origin,
    api: `${origin}/api/v1/orgs/${engine.orgId}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

test('Wave 3.1: Workforce executeBotTurn runs through @grantbound/harness-engine and resumes checkpointed approvals', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const admin = engine.createUser({
    displayName: 'Alice Admin',
    email: 'alice@acme.test',
    roles: ['owner', 'admin', 'member'],
    groups: ['all-employees', 'approvers'],
  });
  const bot = engine.createBot({
    name: 'Ops Coworker',
    kind: 'personal',
    ownerUserId: admin.id,
    rolePrompt: 'You are an operations coworker.',
    allowedCapabilities: ['workspace_read', 'workspace_write'],
  });
  const channel = engine.createChannel({
    name: 'Ops Direct',
    kind: 'direct',
    createdByUserId: admin.id,
    memberUserIds: [admin.id],
    botIds: [bot.id],
    permissions: { requireApprovalForAllWrites: true },
  });

  // Trigger a write tool call via local-sim which pauses on deferred approval checkpoint
  const sent = await engine.sendMessage({
    channelId: channel.id,
    actorUserId: admin.id,
    content: 'Please write note hello-checkpoint',
  });

  assert.ok(sent.pendingApprovals.length >= 1, 'Expected pending approval from harness-engine deferred confirmation');
  const approval = sent.pendingApprovals[0]!;
  assert.equal(approval.capability, 'workspace_write');

  // Checkpoint must be persisted in SQLite for multi-turn resumption
  const checkpoint = engine.store.getRunCheckpointByRequestId(approval.requestId, engine.orgId);
  assert.ok(checkpoint, 'Expected persisted run checkpoint for deferred approval');
  assert.ok(checkpoint.messages.length >= 2);

  // Persisted AG-UI run events should also be queryable
  const events = engine.store.listRunEvents(engine.orgId, { channelId: channel.id });
  assert.ok(events.length > 0, 'Expected persisted AG-UI run events');

  // Approve WITH resumeRun: true and verify resumedReply completes the harness turn
  const presented = engine.presentApprovalForUser(admin, approval);
  const resolved = await engine.resolveApproval({
    requestId: approval.requestId,
    approverUserId: admin.id,
    decision: 'approve',
    actionToken: presented.actionToken,
    inputHash: presented.inputHash,
    resumeRun: true,
  });

  assert.equal(resolved.status, 'approved');
  assert.ok(resolved.resumedReply, 'Expected resumedReply after continuing harness-engine checkpoint');
  assert.equal(engine.store.getRunCheckpointByRequestId(approval.requestId, engine.orgId), undefined, 'Checkpoint should be consumed after resume');
});

test('Wave 3.2: Channel capability ceiling hides unauthorized tools and approved computer_navigate re-arms Priority-50', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const admin = engine.createUser({
    displayName: 'Alice Owner',
    email: 'owner@acme.test',
    roles: ['owner', 'admin', 'member'],
    groups: ['all-employees', 'approvers'],
  });
  const bot = engine.createBot({
    name: 'Browser & Admin Bot',
    kind: 'personal',
    ownerUserId: admin.id,
    rolePrompt: 'You browse and manage.',
    egressPolicy: 'allowlist_only',
    egressAllowlist: ['example.com'],
    allowedCapabilities: ['workspace_read', 'workspace_write', 'computer_navigate', 'workforce_manage'],
  });

  // Channel with capability ceiling allowing ONLY workspace_read
  const restrictedChannel = engine.createChannel({
    name: 'Read Only Room',
    kind: 'shared_bot',
    createdByUserId: admin.id,
    memberUserIds: [admin.id],
    botIds: [bot.id],
    permissions: { allowedCapabilities: ['workspace_read'] },
  });
  const effective = engine.resolveEffectiveTurnTools(bot, restrictedChannel, 'person');
  const toolNames = effective.tools.map((t) => t.name);
  assert.ok(toolNames.includes('workspace_read'));
  assert.ok(!toolNames.includes('workspace_write'), 'Channel capability ceiling must hide workspace_write');
  assert.ok(!toolNames.includes('computer_navigate'), 'Channel capability ceiling must hide computer_navigate');

  // Trigger computer_navigate under requireApprovalForAllWrites -> approve -> verify Priority-50 guardrail is armed!
  const navChannel = engine.createChannel({
    name: 'Browse Room',
    kind: 'direct',
    createdByUserId: admin.id,
    memberUserIds: [admin.id],
    botIds: [bot.id],
    permissions: { requireApprovalForAllWrites: true },
  });
  assert.equal(engine.store.getChannelGuardrail(navChannel.id, engine.orgId)?.armed ?? false, false);

  const navSent = await engine.sendMessage({
    channelId: navChannel.id,
    actorUserId: admin.id,
    content: 'Please browse https://example.com/docs',
  });
  // If computer_navigate executed directly (read-only), it already arms P50; if it paused for approval, approving arms P50.
  if (navSent.pendingApprovals.length > 0) {
    const pendingNav = navSent.pendingApprovals[0]!;
    const presentedNav = engine.presentApprovalForUser(admin, pendingNav);
    const resolvedNav = await engine.resolveApproval({
      requestId: pendingNav.requestId,
      approverUserId: admin.id,
      decision: 'approve',
      actionToken: presentedNav.actionToken,
      inputHash: presentedNav.inputHash,
    });
    assert.equal(resolvedNav.status, 'approved');
  }
  assert.equal(
    engine.store.getChannelGuardrail(navChannel.id, engine.orgId)?.armed,
    true,
    'Navigating to external URL must arm Priority-50 external-input guardrail on the channel',
  );
});

test('Wave 3.3: propose_memory capability, DELETE /memories/:id, and POST /receipts/:id/reverse (gb.reverse)', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      displayName: 'Alice Owner',
      email: 'alice@acme.test',
      roles: ['owner', 'admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const cookie = mintSessionCookie(engine, admin.id);
    const bot = engine.createBot({
      name: 'Memory & Undo Bot',
      kind: 'personal',
      ownerUserId: admin.id,
      rolePrompt: 'You manage notes.',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const channel = engine.createChannel({
      name: 'Direct',
      kind: 'direct',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [bot.id],
    });

    // Propose memory and delete via HTTP DELETE /memories/:id
    const mem = engine.proposeMemory({
      botId: bot.id,
      scope: 'personal',
      ownerUserId: admin.id,
      content: 'Always use ISO-8601 dates in reports.',
      provenanceSource: 'user_instruction',
    });
    assert.ok(engine.store.getMemory(mem.id, engine.orgId));

    const delRes = await fetch(`${srv.api}/memories/${encodeURIComponent(mem.id)}`, {
      method: 'DELETE',
      headers: { Cookie: cookie },
    });
    assert.equal(delRes.status, 200);
    assert.equal(engine.store.getMemory(mem.id, engine.orgId), undefined);

    // Execute a workspace_write through Grantbound to produce a reversible receipt, then reverse via POST /receipts/:id/reverse
    await engine.sendMessage({
      channelId: channel.id,
      actorUserId: admin.id,
      content: 'Please write note reversible-receipt-test',
    });
    const audits = engine.store.listAuditEvents(engine.orgId, 100);
    const writeEvent = audits.find((ev) => ev.capability === 'workspace_write' && ev.receiptId);
    assert.ok(writeEvent?.receiptId, 'Expected workspace_write audit event with Grantbound receiptId');

    const revRes = await fetch(`${srv.api}/receipts/${encodeURIComponent(writeEvent.receiptId!)}/reverse`, {
      method: 'POST',
      headers: { Cookie: cookie },
    });
    assert.equal(revRes.status, 200);
    const revBody = (await revRes.json()) as { reversed: boolean };
    assert.equal(revBody.reversed, true);
  } finally {
    await srv.close();
  }
});

test('Wave 3.4: Anti-spoofing initiatorKind, GRANTBOUND_SETUP_TOKEN bootstrap guard, and Slack webhook actionToken stripping', async () => {
  const prevSetupToken = process.env.GRANTBOUND_SETUP_TOKEN;
  process.env.GRANTBOUND_SETUP_TOKEN = 'secret-bootstrap-token-2026';
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    // 1. Bootstrap without setup token must be rejected 403
    const badBoot = await fetch(`${srv.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ displayName: 'Attacker', email: 'att@acme.test', password: 'password123' }),
    });
    assert.equal(badBoot.status, 403);

    // 2. Bootstrap with valid X-Setup-Token succeeds 201
    const goodBoot = await fetch(`${srv.api}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Setup-Token': 'secret-bootstrap-token-2026' },
      body: JSON.stringify({ displayName: 'Alice Owner', email: 'alice@acme.test', password: 'password123' }),
    });
    assert.equal(goodBoot.status, 201);
    const { user: admin } = (await goodBoot.json()) as { user: { id: string } };
    const cookie = mintSessionCookie(engine, admin.id);

    // 3. Client-spoofed initiatorKind: 'routine' on POST /messages is ignored (always 'person')
    const bot = engine.createBot({
      name: 'Echo Bot',
      kind: 'personal',
      ownerUserId: admin.id,
      rolePrompt: 'Echo helper.',
      allowedCapabilities: ['workspace_read', 'workspace_write'],
    });
    const channel = engine.createChannel({
      name: 'Spoof Test',
      kind: 'direct',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [bot.id],
    });
    const msgRes = await fetch(`${srv.api}/channels/${encodeURIComponent(channel.id)}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ content: 'Please write note spoof-check', initiatorKind: 'routine' }),
    });
    assert.equal(msgRes.status, 201);
    const runAudits = engine.store.listAuditEvents(engine.orgId, 100).filter((ev) => ev.channelId === channel.id);
    assert.ok(runAudits.length > 0);
    assert.ok(runAudits.every((ev) => ev.initiatorKind !== 'routine'), 'Client must not be able to spoof initiatorKind=routine');

    // 4. Slack Events webhook strips actionToken from HTTP 200 JSON body
    const signingSecret = 'slack-signing-secret-xyz';
    const bridge = engine.bridges.configureBridge({
      provider: 'slack',
      name: 'Ops Slack',
      botId: bot.id,
      targetChannelId: channel.id,
      mode: 'events_api',
      signingSecret,
      externalSenderPolicy: 'guardrail_p50',
      externalChannelAllowlist: ['C12345'],
    });
    const slackPayload = JSON.stringify({
      type: 'event_callback',
      event: { type: 'app_mention', user: 'U_EXT', channel: 'C12345', text: 'Please write note slack-test', ts: '1700000000.0001' },
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = `v0=${createHmac('sha256', signingSecret).update(`v0:${ts}:${slackPayload}`).digest('hex')}`;
    const slackRes = await fetch(`${srv.api}/bridges/slack/${encodeURIComponent(bridge.id)}/events`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Slack-Request-Timestamp': ts,
        'X-Slack-Signature': sig,
      },
      body: slackPayload,
    });
    assert.equal(slackRes.status, 200);
    const slackBodyText = await slackRes.text();
    assert.ok(!slackBodyText.includes('actionToken'), 'Slack webhook response must never leak actionToken');
  } finally {
    await srv.close();
    if (prevSetupToken === undefined) delete process.env.GRANTBOUND_SETUP_TOKEN;
    else process.env.GRANTBOUND_SETUP_TOKEN = prevSetupToken;
  }
});

test('Wave 3.5: GET /metrics, GET /channels/:id/events, PATCH/DELETE /idp/:id, and full RFC 7643/7644 SCIM 2.0', async () => {
  const scimToken = 'scim-wave3-bearer-token';
  const engine = new WorkforceEngine({ dataDir: ':memory:', scimBearerToken: scimToken, allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const admin = engine.createUser({
      displayName: 'Alice Owner',
      email: 'alice@acme.test',
      roles: ['owner', 'admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const cookie = mintSessionCookie(engine, admin.id);

    // 1. Prometheus /metrics endpoint
    const metricsRes = await fetch(`${srv.origin}/metrics`);
    assert.equal(metricsRes.status, 200);
    assert.ok((metricsRes.headers.get('content-type') ?? '').includes('text/plain'));
    const metricsText = await metricsRes.text();
    assert.ok(metricsText.includes('grantbound_workforce_http_requests_total'));
    assert.ok(metricsText.includes('grantbound_workforce_users_total 1'));

    // 2. IdP POST -> PATCH -> DELETE
    const createIdp = await fetch(`${srv.api}/idp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        id: 'idp_okta',
        name: 'Okta Corp',
        protocol: 'oidc',
        issuerUrl: 'https://corp.okta.com',
        emailDomains: ['acme.test'],
        clientId: 'client_1',
      }),
    });
    assert.equal(createIdp.status, 201);

    const patchIdp = await fetch(`${srv.api}/idp/idp_okta`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ name: 'Okta Enterprise', emailDomains: ['acme.test', 'subsidiary.test'] }),
    });
    assert.equal(patchIdp.status, 200);
    const patchedIdp = (await patchIdp.json()) as { provider: { name: string; emailDomains: string[] } };
    assert.equal(patchedIdp.provider.name, 'Okta Enterprise');
    assert.deepEqual(patchedIdp.provider.emailDomains, ['acme.test', 'subsidiary.test']);

    const delIdp = await fetch(`${srv.api}/idp/idp_okta`, {
      method: 'DELETE',
      headers: { Cookie: cookie },
    });
    assert.equal(delIdp.status, 200);
    assert.equal(engine.identity.getProvider('idp_okta'), undefined);

    // 3. Full RFC 7643/7644 SCIM 2.0 Discovery + Users + Groups
    const scimHeaders = { 'Content-Type': 'application/scim+json', Authorization: `Bearer ${scimToken}` };
    const spc = await fetch(`${srv.origin}/scim/v2/ServiceProviderConfig`, { headers: scimHeaders });
    assert.equal(spc.status, 200);
    const spcBody = (await spc.json()) as { patch: { supported: boolean } };
    assert.equal(spcBody.patch.supported, true);

    const schemas = await fetch(`${srv.origin}/scim/v2/Schemas`, { headers: scimHeaders });
    assert.equal(schemas.status, 200);
    const schemasBody = (await schemas.json()) as { totalResults: number };
    assert.equal(schemasBody.totalResults, 2);

    const rtypes = await fetch(`${srv.origin}/scim/v2/ResourceTypes`, { headers: scimHeaders });
    assert.equal(rtypes.status, 200);

    const postUser = await fetch(`${srv.origin}/scim/v2/Users`, {
      method: 'POST',
      headers: scimHeaders,
      body: JSON.stringify({ id: 'usr_scim_1', userName: 'bob@acme.test', displayName: 'Bob SCIM', active: true }),
    });
    assert.equal(postUser.status, 201);

    const getUser = await fetch(`${srv.origin}/scim/v2/Users/usr_scim_1`, { headers: scimHeaders });
    assert.equal(getUser.status, 200);

    const putUser = await fetch(`${srv.origin}/scim/v2/Users/usr_scim_1`, {
      method: 'PUT',
      headers: scimHeaders,
      body: JSON.stringify({ userName: 'bob@acme.test', displayName: 'Bob Updated', active: true }),
    });
    assert.equal(putUser.status, 200);
    const putUserBody = (await putUser.json()) as { displayName: string };
    assert.equal(putUserBody.displayName, 'Bob Updated');

    const postGroup = await fetch(`${srv.origin}/scim/v2/Groups`, {
      method: 'POST',
      headers: scimHeaders,
      body: JSON.stringify({
        id: 'grp_secops',
        displayName: 'SecOps',
        members: [{ value: 'usr_scim_1', display: 'Bob Updated' }],
      }),
    });
    assert.equal(postGroup.status, 201);

    const listGroups = await fetch(`${srv.origin}/scim/v2/Groups`, { headers: scimHeaders });
    assert.equal(listGroups.status, 200);
    const listGroupsBody = (await listGroups.json()) as { totalResults: number };
    assert.equal(listGroupsBody.totalResults, 1);

    const delGroup = await fetch(`${srv.origin}/scim/v2/Groups/grp_secops`, {
      method: 'DELETE',
      headers: scimHeaders,
    });
    assert.equal(delGroup.status, 204);

    // 4. GET /channels/:id/events replay endpoint
    const bot = engine.createBot({
      name: 'Replay Bot',
      kind: 'personal',
      ownerUserId: admin.id,
      rolePrompt: 'Helper',
      allowedCapabilities: ['workspace_read'],
    });
    const ch = engine.createChannel({
      name: 'Replay Room',
      kind: 'direct',
      createdByUserId: admin.id,
      memberUserIds: [admin.id],
      botIds: [bot.id],
    });
    await engine.sendMessage({ channelId: ch.id, actorUserId: admin.id, content: 'Hi replay' });
    const evRes = await fetch(`${srv.api}/channels/${encodeURIComponent(ch.id)}/events`, {
      headers: { Cookie: cookie },
    });
    assert.equal(evRes.status, 200);
    const evBody = (await evRes.json()) as { events: Array<{ event: { type: string } }> };
    assert.ok(evBody.events.length > 0);
  } finally {
    await srv.close();
  }
});

test('Wave 3.6: S3WormArchiver signs SigV4 PUT with Object Lock headers and fails closed on invalid config', async () => {
  assert.throws(
    () =>
      new S3WormArchiver({
        endpoint: '',
        bucket: 'audit',
        region: 'us-east-1',
        accessKeyId: 'AKIA',
        secretAccessKey: 'SECRET',
      }),
    /S3_CONFIG_INVALID/,
  );

  let capturedMethod = '';
  let capturedHeaders: Record<string, string> = {};
  const archiver = new S3WormArchiver({
    endpoint: 'http://127.0.0.1:9000',
    bucket: 'grantbound-worm-audit',
    region: 'us-east-1',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    objectLockMode: 'COMPLIANCE',
    retentionDays: 365,
    fetchImpl: (async (_url, init) => {
      capturedMethod = init?.method ?? '';
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      return new Response('', { status: 200 });
    }) as typeof fetch,
  });

  const sampleEvent: AuditEvent = {
    seq: 1,
    id: 'aud_1',
    orgId: 'default',
    actorId: 'usr_1',
    initiatorKind: 'person',
    credentialKind: 'local_session',
    guardrailTriggered: false,
    capability: 'workspace_read',
    decision: 'allowed',
    summary: 'Read report.md',
    prevHash: 'genesis',
    eventHash: 'abc123',
    createdAt: new Date().toISOString(),
  };

  const result = await archiver.archiveAuditEvents('default', [sampleEvent]);
  assert.equal(capturedMethod, 'PUT');
  assert.equal(capturedHeaders['x-amz-object-lock-mode'], 'COMPLIANCE');
  assert.ok(capturedHeaders['x-amz-object-lock-retain-until-date']);
  assert.ok(capturedHeaders['content-md5']);
  assert.ok((capturedHeaders['authorization'] ?? '').startsWith('AWS4-HMAC-SHA256 Credential='));
  assert.equal(result.eventCount, 1);
  assert.equal(result.objectLockMode, 'COMPLIANCE');
});

test('Wave 3.7: SiemPushForwarder enqueues failed batches to persistent DLQ and replays cleanly on recovery', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  let shouldFail = true;
  let receivedBatches = 0;

  const forwarder = new SiemPushForwarder({
    url: 'http://127.0.0.1:18088/services/collector',
    orgId: engine.orgId,
    format: 'ocsf',
    batchSize: 1,
    maxRetries: 1,
    dlqStore: engine.store,
    fetchImpl: (async () => {
      if (shouldFail) {
        return new Response('upstream error', { status: 500 });
      }
      receivedBatches += 1;
      return new Response('ok', { status: 200 });
    }) as typeof fetch,
  });

  const ev: AuditEvent = {
    seq: 1,
    id: 'aud_dlq_1',
    orgId: engine.orgId,
    actorId: 'usr_1',
    initiatorKind: 'person',
    credentialKind: 'local_session',
    guardrailTriggered: false,
    capability: 'workspace_write',
    decision: 'allowed',
    summary: 'Wrote file',
    prevHash: 'genesis',
    eventHash: 'h1',
    createdAt: new Date().toISOString(),
  };

  forwarder.enqueue(ev);
  await forwarder.flush();
  assert.equal(forwarder.getStats().dlqSize, 1, 'Failed batch must be persisted in SIEM DLQ');

  // Force nextRetryAt into the past and recover upstream
  const rows = engine.store.listSiemDlq(engine.orgId);
  assert.equal(rows.length, 1);
  engine.store.enqueueSiemDlq({
    id: rows[0]!.id,
    orgId: engine.orgId,
    payload: rows[0]!.payload,
    attempts: rows[0]!.attempts,
    lastError: rows[0]!.lastError,
    nextRetryAt: new Date(Date.now() - 1000).toISOString(),
  });
  shouldFail = false;

  const replayed = await forwarder.replayDlq();
  assert.equal(replayed.replayed, 1);
  assert.equal(receivedBatches, 1);
  assert.equal(forwarder.getStats().dlqSize, 0, 'Delivered DLQ entry must be cleared');
});

test('Wave 3.8: Portable encrypted backup re-wraps vault secrets across clusters with DIFFERENT master keys', async () => {
  const sourceEngine = new WorkforceEngine({
    dataDir: ':memory:',
    masterKey: 'cluster-alpha-master-key-111111111111',
    allowSimulated: true,
  });
  const admin = sourceEngine.createUser({
    displayName: 'Alice',
    email: 'alice@acme.test',
    roles: ['owner', 'admin', 'member'],
  });
  sourceEngine.createBot({
    name: 'Migrated Bot',
    kind: 'personal',
    ownerUserId: admin.id,
    rolePrompt: 'Helper',
    allowedCapabilities: ['workspace_read'],
  });
  sourceEngine.setVaultSecret('STRIPE_API_KEY', 'sk_live_portable_secret_value_999', ['stripe', 'github']);

  const envelope = await sourceEngine.createEncryptedBackupAsync('portable-backup-passphrase-2026');

  // Restore into a brand-new cluster with a completely DIFFERENT masterKey!
  const targetEngine = new WorkforceEngine({
    dataDir: ':memory:',
    masterKey: 'cluster-beta-completely-different-key-222222',
    allowSimulated: true,
  });
  const restored = await targetEngine.restoreEncryptedBackupAsync(envelope, 'portable-backup-passphrase-2026');
  assert.equal(restored.restoredBots, 1);
  assert.equal(restored.rewrappedSecrets, 1);

  const decrypted = targetEngine.vault.resolveSecretForTarget(targetEngine.orgId, 'STRIPE_API_KEY', 'stripe');
  assert.equal(decrypted, 'sk_live_portable_secret_value_999');
});

test('Wave 3.9: PostgresWorkforceStore.connect fails closed with POSTGRES_CONNECTION_FAILED when unreachable', async () => {
  await assert.rejects(
    () => PostgresWorkforceStore.connect('postgres://127.0.0.1:1/nonexistent', { connectionTimeoutMillis: 1500 }),
    /POSTGRES_CONNECTION_FAILED/,
  );
  await assert.rejects(
    () => PostgresWorkforceStore.connect('sqlite:///tmp/invalid.db'),
    /POSTGRES_CONFIG_INVALID/,
  );
});
