import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateEgressUrl, scrubSandboxEnv } from '@grantbound/workforce-computer-agent';
import { ComputerSupervisor, deriveComputerToken } from '@grantbound/workforce-computer-supervisor';
import { ConnectorRegistry, KmsSecretBroker } from '@grantbound/workforce-connectors';
import { EnterpriseIdentityManager } from '@grantbound/workforce-identity';
import {
  HANDOFF_MAX_DEPTH,
  RoutineScheduler,
  WorkforceEngine,
  askHumanEscalation,
  executeTypedBotHandoff,
  exportAuditCsv,
  sanitizeCsvCell,
  toCefLine,
  toOcsfEvent,
} from '../src/index.js';

// --- Computer Plane & SSRF / IMDS Security Tests ---

test('Egress proxy unconditionally blocks AWS/GCP/Azure IMDS endpoints under every mode', () => {
  for (const mode of ['deny_all', 'allowlist_only', 'internal_only'] as const) {
    assert.equal(
      evaluateEgressUrl('http://169.254.169.254/latest/meta-data/', { mode, allowlistHosts: ['*'] }).reason,
      'CLOUD_IMDS_BLOCKED',
    );
    assert.equal(
      evaluateEgressUrl('http://metadata.google.internal/computeMetadata/v1/', { mode, allowlistHosts: ['*'] }).reason,
      'CLOUD_IMDS_BLOCKED',
    );
  }
});

test('Egress proxy blocks RFC1918 private SSRF under allowlist_only and permits allowlisted SaaS', () => {
  const policy = { mode: 'allowlist_only' as const, allowlistHosts: ['*.salesforce.com', 'api.github.com'] };
  assert.equal(evaluateEgressUrl('http://10.0.0.15:5432/', policy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');
  assert.equal(evaluateEgressUrl('http://192.168.1.1/admin', policy).reason, 'PRIVATE_RFC1918_SSRF_BLOCKED');
  assert.equal(evaluateEgressUrl('https://evil.example/exfil', policy).reason, 'HOST_NOT_IN_ALLOWLIST');
  assert.equal(evaluateEgressUrl('https://na142.salesforce.com/opportunity/1', policy).allowed, true);
});

test('Sandbox env scrubbing strips all ambient secrets and cloud credentials', () => {
  const clean = scrubSandboxEnv({
    PATH: '/usr/bin',
    AWS_SECRET_ACCESS_KEY: 'super-secret',
    DATABASE_URL: 'postgres://secret',
    GRANTBOUND_MASTER_KEY: 'master',
    LANG: 'en_US.UTF-8',
  });
  assert.deepEqual(Object.keys(clean).sort(), ['LANG', 'PATH']);
});

test('ComputerSupervisor derives unique per-bot HMAC tokens and isolates bot computers', () => {
  const hwSup = new ComputerSupervisor({ masterKey: 'cluster-master-key', driver: 'apple-virt-arm64' });
  if (process.platform !== 'darwin' || process.arch !== 'arm64') {
    assert.throws(
      () => hwSup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'user_1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } }),
      /SANDBOX_DRIVER_UNAVAILABLE/,
    );
  }
  const sup = new ComputerSupervisor({ masterKey: 'cluster-master-key', driver: 'in-process-sim', allowSimulated: true });
  const t1 = deriveComputerToken('cluster-master-key', 'acme', 'bot_a', 'user_1');
  const t2 = deriveComputerToken('cluster-master-key', 'acme', 'bot_b', 'user_1');
  assert.notEqual(t1, t2);

  sup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'user_1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });
  const entry = sup.getRuntime('acme', 'bot_a', 'user_1')!;
  // Bot B's token must be rejected by Bot A's computer
  assert.throws(() => entry.runtime.navigate(t2, 'https://example.com'), /COMPUTER_AUTH_DENIED/);
});

test('ComputerSupervisor enforces single-holder Take Control lock and idle auto-suspend', () => {
  const sup = new ComputerSupervisor({ masterKey: 'k', driver: 'in-process-sim', allowSimulated: true });
  sup.ensure({ orgId: 'acme', botId: 'bot_a', scopeKey: 'ch_1', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });

  sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_alice');
  // Bot cannot act while Alice holds control
  assert.throws(() => sup.assertBotMayAct('acme', 'bot_a', 'ch_1'), /HUMAN_IN_CONTROL:usr_alice/);
  // Bob cannot steal control lock from Alice
  assert.throws(() => sup.takeControl('acme', 'bot_a', 'ch_1', 'usr_bob'), /CONTROL_LOCKED_BY:usr_alice/);

  sup.releaseControl('acme', 'bot_a', 'ch_1', 'usr_alice');
  sup.assertBotMayAct('acme', 'bot_a', 'ch_1');

  // Auto-suspend after 10 min idle (crucial for 16GB Mac mini M4)
  const future = new Date(Date.now() + 15 * 60_000);
  const suspended = sup.cullIdle(10 * 60_000, future);
  assert.equal(suspended.length, 1);
  assert.equal(sup.list('acme')[0]!.status, 'suspended');
});

// --- Enterprise Identity (OIDC/SAML + SCIM 2.0) Security Tests ---

test('Identity manager enforces admin-only IdP registration, encrypts secrets, and routes by domain', () => {
  const idm = new EnterpriseIdentityManager({ masterKey: 'idp-master', scimBearerToken: 'scim-tok-123' });

  assert.throws(
    () =>
      idm.registerProvider({
        id: 'okta',
        orgId: 'acme',
        name: 'Okta',
        protocol: 'oidc',
        emailDomains: ['acme.com'],
        issuerUrl: 'https://acme.okta.com',
        clientSecretOrCert: 'top-secret-client',
        actorIsAdmin: false,
      }),
    /IDP_ADMIN_ONLY/,
  );

  const rec = idm.registerProvider({
    id: 'okta',
    orgId: 'acme',
    name: 'Okta',
    protocol: 'oidc',
    emailDomains: ['acme.com'],
    issuerUrl: 'https://acme.okta.com',
    clientSecretOrCert: 'top-secret-client',
    actorIsAdmin: true,
  });
  assert.ok(rec.encryptedSecret);
  assert.notEqual(rec.encryptedSecret!.ciphertext, 'top-secret-client');
  assert.equal(idm.decryptProviderSecret('okta'), 'top-secret-client');
  assert.equal(idm.resolveProviderForEmail('alice@acme.com')?.id, 'okta');
});

test('SCIM 2.0 instant offboarding denies email, revokes OAuth tokens, and stops bot computers', async () => {
  const idm = new EnterpriseIdentityManager({ masterKey: 'idp-master', scimBearerToken: 'scim-tok-123' });
  const sup = new ComputerSupervisor({ masterKey: 'k' });
  const reg = new ConnectorRegistry();

  idm.provisionScimUser('scim-tok-123', {
    id: 'usr_leaver',
    userName: 'leaver@acme.com',
    displayName: 'Leaver',
    active: true,
    groups: ['sales'],
  });
  reg.connectUserOAuth('usr_leaver', 'salesforce');
  sup.ensure({ orgId: 'acme', botId: 'bot_leaver', scopeKey: 'usr_leaver', egressPolicy: { mode: 'deny_all', allowlistHosts: [] } });

  let sessionsRevoked = false;
  await idm.deactivateScimUser('scim-tok-123', 'usr_leaver', {
    onRevokeSessions: () => { sessionsRevoked = true; },
    onRevokeConnectorTokens: (uid) => { reg.revokeAllUserConnections(uid); },
    onStopUserBotComputers: () => { sup.stopAllForBot('acme', 'bot_leaver'); },
  });

  assert.equal(sessionsRevoked, true);
  assert.throws(() => idm.resolveProviderForEmail('leaver@acme.com'), /USER_DEPROVISIONED/);
  assert.equal(sup.list('acme')[0]!.status, 'stopped');
});

test('Fail-closed startup refuses single-user unauthenticated mode on public URLs but allows Tailnet/loopback', () => {
  const idm = new EnterpriseIdentityManager({ masterKey: 'm' });
  assert.throws(
    () => idm.assertSafeAuthBoot({ publicUrl: 'https://bots.acme.com', singleUserMode: true }),
    /SINGLE_USER_PUBLIC_URL_FORBIDDEN/,
  );
  // Allowed on localhost and private Tailnet (.ts.net) for Mac mini M4 home/team server
  idm.assertSafeAuthBoot({ publicUrl: 'http://127.0.0.1:4110', singleUserMode: true });
  idm.assertSafeAuthBoot({ publicUrl: 'https://mac-mini-m4.tailnet.ts.net', singleUserMode: true });
});

// --- KMS Secret Broker, Connectors & MCP Gateway Security Tests ---

test('KMS Secret Broker fails closed on unauthorized targets and never leaks plaintext in metadata', () => {
  assert.throws(
    () => new KmsSecretBroker({ provider: 'aws-kms', keyId: 'arn:aws:kms:us-east-1:123:key/abc', masterKey: 'kms-key' }),
    /KMS_CONFIG_INVALID/,
  );
  const vault = new KmsSecretBroker({ provider: 'local-aes256', keyId: 'local-cmek-v1', masterKey: 'kms-key' });
  vault.setSecret('acme', 'SALESFORCE_TOKEN', 'sf-live-secret-999', ['mcp:salesforce']);

  const meta = vault.listMetadata('acme');
  assert.equal(meta.length, 1);
  assert.equal('ciphertext' in meta[0]!, false);

  assert.equal(vault.resolveSecretForTarget('acme', 'SALESFORCE_TOKEN', 'mcp:salesforce'), 'sf-live-secret-999');
  assert.throws(
    () => vault.resolveSecretForTarget('acme', 'SALESFORCE_TOKEN', 'workspace.bash'),
    /SECRET_NOT_AUTHORIZED/,
  );
});

test('ConnectorRegistry enforces SSRF on custom MCP servers, AccessRequest workflow, and searchTools narrowing', () => {
  const reg = new ConnectorRegistry();
  assert.throws(
    () => reg.registerCustomMcpServer({ id: 'bad', name: 'Bad', url: 'http://169.254.169.254/mcp', tools: [] }),
    /MCP_HTTPS_REQUIRED|MCP_SSRF_IMDS_BLOCKED/,
  );

  // Snowflake starts disabled & ungranted -> AccessRequest -> Approve -> not_connected until credential configured -> Ready
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'disabled');
  const req = reg.fileAccessRequest('acme', 'usr_alice', 'bot_1', 'snowflake', 'Need Q4 revenue read');
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'pending_admin_approval');
  reg.approveAccessRequest(req.id);
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'not_connected');
  reg.storeSharedCredential('snowflake', { accessToken: 'sf-service-token' });
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'ready');

  // searchTools returns ONLY tools granted to bot_1 (never ungranted Salesforce tools)
  const hits = reg.searchTools('bot_1', 'sql');
  assert.equal(hits.length, 1);
  assert.equal(hits[0]!.name, 'snowflake.sql.query');
  assert.equal(reg.searchTools('bot_1', 'salesforce').length, 0);
});

// --- Routines, Typed Handoffs & SIEM OCSF/CEF/CSV Tests ---

test('RoutineScheduler fires unattended interval runs and respects Kill Switch', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const alice = engine.createUser({ id: 'usr_a', email: 'a@acme.local', displayName: 'Alice', roles: ['admin'] });
    const bot = engine.createBot({ id: 'bot_r', name: 'Ops Bot', ownerUserId: alice.id, rolePrompt: 'Ops' });
    const ch = engine.createChannel({ name: 'Ops', kind: 'direct', createdByUserId: alice.id, memberUserIds: [alice.id], botIds: [bot.id] });

    const scheduler = new RoutineScheduler(engine);
    const rt = scheduler.registerRoutine({
      name: 'Hourly Health',
      botId: bot.id,
      channelId: ch.id,
      ownerUserId: alice.id,
      triggerKind: 'interval',
      intervalMs: 1000,
      prompt: 'Check status',
    });

    const fired = await scheduler.sweepDue(new Date(Date.now() + 5000));
    assert.deepEqual(fired, [rt.id]);

    // Kill Switch must block subsequent routine execution
    await engine.killBot(bot.id, alice.id);
    const blocked = await scheduler.fireRoutine(rt.id);
    assert.equal(blocked.fired, false);
    assert.equal(blocked.reason, 'BOT_FROZEN_BY_KILL_SWITCH');
  } finally {
    engine.close();
  }
});

test('Typed bot.handoff enforces max depth, visibility, transitive guardrail, and human.ask safe exit', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const alice = engine.createUser({ id: 'usr_a', email: 'a@acme.local', displayName: 'Alice', roles: ['admin'] });
    const b1 = engine.createBot({ id: 'bot_1', name: 'SecOps', slug: 'secops', ownerUserId: alice.id, rolePrompt: 'Sec' });
    const b2 = engine.createBot({ id: 'bot_2', name: 'Jira Bot', slug: 'jira', ownerUserId: alice.id, rolePrompt: 'Jira' });
    const ch = engine.createChannel({
      name: '#sec-room',
      kind: 'group_multi_bot',
      createdByUserId: alice.id,
      memberUserIds: [alice.id],
      botIds: [b1.id, b2.id],
    });

    // Depth ceiling refuses runaway chain
    const refused = await executeTypedBotHandoff(engine, {
      channelId: ch.id,
      fromBotId: b1.id,
      targetBotId: b2.id,
      actorUserId: alice.id,
      objective: 'Loop',
      constraints: [],
      expectedOutput: 'none',
      currentDepth: HANDOFF_MAX_DEPTH,
      externalInputGuardrail: true,
    });
    assert.equal(refused.allowed, false);
    assert.equal(refused.reason, 'HANDOFF_MAX_DEPTH_EXCEEDED');

    // Valid handoff propagates externalInputGuardrail transitively
    const ok = await executeTypedBotHandoff(engine, {
      channelId: ch.id,
      fromBotId: b1.id,
      targetBotId: b2.id,
      actorUserId: alice.id,
      objective: 'Open ticket for CVE',
      constraints: ['Read-only context'],
      expectedOutput: 'Ticket summary',
      currentDepth: 0,
      externalInputGuardrail: true,
    });
    assert.equal(ok.allowed, true);
    assert.equal(ok.inheritedGuardrail, true);

    // human.ask safe exit
    const askMsg = askHumanEscalation(engine, {
      channelId: ch.id,
      botId: b1.id,
      actorUserId: alice.id,
      question: 'Should we rotate the prod key now?',
      reason: 'Ambiguous impact window',
    });
    assert.match(askMsg.content, /\[Human Input Needed\]/);
  } finally {
    engine.close();
  }
});

test('SIEM OCSF/CEF exporters and CSV formula-injection sanitizer protect audit exports', () => {
  assert.equal(sanitizeCsvCell('=CMD|"/C calc"!A0'), `"'=CMD|""/C calc""!A0"`);
  assert.equal(sanitizeCsvCell('+1+1'), "'+1+1");
  assert.equal(sanitizeCsvCell('@SUM(A1)'), "'@SUM(A1)");

  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'acme' });
  try {
    const ev = engine.store.appendAuditEvent({
      orgId: 'acme',
      botId: 'bot_1',
      actorId: 'usr_a',
      initiatorKind: 'routine',
      credentialKind: 'system',
      guardrailTriggered: true,
      capability: 'mail_send',
      decision: 'denied',
      summary: '=HYPERLINK("http://evil")',
    });
    const ocsf = toOcsfEvent(ev);
    assert.equal(ocsf.class_uid, 6003);
    assert.equal(ocsf.severity_id, 3);

    const cef = toCefLine(ev);
    assert.match(cef, /^CEF:0\|Grantbound\|Workforce\|1\.0\|mail_send\|denied\|6\|/);

    const csv = exportAuditCsv([ev]);
    assert.match(csv, /'=HYPERLINK/);
  } finally {
    engine.close();
  }
});
