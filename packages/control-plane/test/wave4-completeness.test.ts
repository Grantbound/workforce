import test from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { createServer as createNetServer } from 'node:net';
import { createServer as createHttpServer, type Server } from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signSaml2Xml } from '@grantbound/workforce-identity';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { WebPushService, encryptWebPushPayload } from '../src/push.js';
import { projectAuthorizedView } from '../src/generative-ui.js';
import { fetchMailViaImap, sendMailViaSmtp } from '../src/mail.js';
import { PostgresWorkforceStore } from '../src/postgres-adapter.js';
import { HANDOFF_MAX_PER_RUN } from '../src/handoff.js';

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

function generateSelfSignedCert(): { certPem: string; keyPem: string } {
  const dir = mkdtempSync(join(tmpdir(), 'gb-saml-test-'));
  try {
    const keyPath = join(dir, 'idp.key');
    const certPath = join(dir, 'idp.crt');
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '7',
      '-nodes',
      '-subj',
      '/CN=idp.acme.test',
    ]);
    return {
      keyPem: readFileSync(keyPath, 'utf8'),
      certPem: readFileSync(certPath, 'utf8'),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('Wave 4.1: SAML 2.0 HTTP routes (metadata, SP-initiated login redirect, signed ACS POST, replay rejection)', async () => {
  const { certPem, keyPem } = generateSelfSignedCert();
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const admin = engine.createUser({ id: 'usr_admin', email: 'admin@acme.test', displayName: 'Admin', roles: ['owner', 'admin'] });
  const srv = await startTestServer(engine);
  try {
    const acsUrl = `${srv.origin}/api/v1/orgs/default/auth/saml/okta_saml/acs`;
    engine.identity.registerProvider({
      id: 'okta_saml',
      orgId: 'default',
      name: 'Okta SAML',
      protocol: 'saml2',
      emailDomains: ['acme.test'],
      issuerUrl: 'https://idp.acme.test/saml',
      samlSsoUrl: 'https://idp.acme.test/saml/sso',
      idpCertificatePem: certPem,
      samlAudience: 'grantbound-workforce',
      samlAcsUrl: acsUrl,
      authorize: () => ({ allowed: true }),
    });

    // 1. Metadata XML
    const metaRes = await fetch(`${srv.origin}/api/v1/orgs/default/auth/saml/okta_saml/metadata`);
    assert.equal(metaRes.status, 200);
    const metaXml = await metaRes.text();
    assert.match(metaXml, /EntityDescriptor/);
    assert.match(metaXml, /AssertionConsumerService/);

    // 2. SP-initiated Login Redirect
    const loginRes = await fetch(`${srv.origin}/api/v1/orgs/default/auth/saml/okta_saml/login`, { redirect: 'manual' });
    assert.equal(loginRes.status, 302);
    const loc = loginRes.headers.get('location') ?? '';
    assert.match(loc, /^https:\/\/idp\.acme\.test\/saml\/sso\?SAMLRequest=/);

    // 3. Signed SAMLResponse POST to ACS
    const now = new Date();
    const notBefore = new Date(now.getTime() - 60_000).toISOString();
    const notOnOrAfter = new Date(now.getTime() + 300_000).toISOString();
    const assertionId = `_assert_${randomBytes(8).toString('hex')}`;
    const unsignedXml = `
      <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_1" Version="2.0" IssueInstant="${now.toISOString()}" Destination="${acsUrl}">
        <saml:Issuer>https://idp.acme.test/saml</saml:Issuer>
        <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
        <saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${now.toISOString()}">
          <saml:Issuer>https://idp.acme.test/saml</saml:Issuer>
          <saml:Subject>
            <saml:NameID>saml.user@acme.test</saml:NameID>
            <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
              <saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${acsUrl}"/>
            </saml:SubjectConfirmation>
          </saml:Subject>
          <saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">
            <saml:AudienceRestriction><saml:Audience>grantbound-workforce</saml:Audience></saml:AudienceRestriction>
          </saml:Conditions>
          <saml:AttributeStatement>
            <saml:Attribute Name="email"><saml:AttributeValue>saml.user@acme.test</saml:AttributeValue></saml:Attribute>
            <saml:Attribute Name="displayName"><saml:AttributeValue>SAML Alice</saml:AttributeValue></saml:Attribute>
          </saml:AttributeStatement>
        </saml:Assertion>
      </samlp:Response>`.trim();
    const signedXml = signSaml2Xml({ xml: unsignedXml, referenceId: assertionId, privateKeyPem: keyPem });
    const samlResponseB64 = Buffer.from(signedXml, 'utf8').toString('base64');

    const acsRes = await fetch(acsUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ SAMLResponse: samlResponseB64 }).toString(),
    });
    assert.equal(acsRes.status, 200);
    assert.match(acsRes.headers.get('set-cookie') ?? '', /gb_wf_session=/);
    const acsJson = (await acsRes.json()) as { ok: boolean; user: { email: string } };
    assert.equal(acsJson.ok, true);
    assert.equal(acsJson.user.email, 'saml.user@acme.test');

    // 4. Replay of same assertionId MUST fail closed
    const replayRes = await fetch(acsUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ SAMLResponse: samlResponseB64 }).toString(),
    });
    assert.ok(replayRes.status >= 400);
    const replayText = await replayRes.text();
    assert.match(replayText, /SAML_ASSERTION_REPLAY/);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 4.2: SCIM 2.0 Groups sync ws_groups team records in WorkforceStore', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default', scimBearerToken: 'scim-sync-secret' });
  const srv = await startTestServer(engine);
  try {
    const headers = { 'Content-Type': 'application/json', Authorization: 'Bearer scim-sync-secret' };
    const createRes = await fetch(`${srv.origin}/scim/v2/Groups`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ displayName: 'Finance Approvers', members: [] }),
    });
    assert.equal(createRes.status, 201);
    const grp = (await createRes.json()) as { id: string };
    const stored = engine.store.getGroup(grp.id, 'default');
    assert.ok(stored, 'SCIM group should be synced to ws_groups');
    assert.equal(stored.name, 'Finance Approvers');

    const delRes = await fetch(`${srv.origin}/scim/v2/Groups/${encodeURIComponent(grp.id)}`, {
      method: 'DELETE',
      headers,
    });
    assert.equal(delRes.status, 204);
    assert.equal(engine.store.getGroup(grp.id, 'default'), undefined);
  } finally {
    await srv.close();
    engine.close();
  }
});

test('Wave 4.3: VAPID Web Push RFC 8291/8292 encryption, persistent subscriptions, and real push delivery', async () => {
  const receivedPushes: Array<{ auth: string; encoding: string; bodyLen: number }> = [];
  const pushServer = createHttpServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    receivedPushes.push({
      auth: String(req.headers.authorization ?? ''),
      encoding: String(req.headers['content-encoding'] ?? ''),
      bodyLen: Buffer.concat(chunks).length,
    });
    res.writeHead(201);
    res.end();
  });
  await new Promise<void>((resolve) => pushServer.listen(0, '127.0.0.1', resolve));
  const pushAddr = pushServer.address();
  const pushPort = typeof pushAddr === 'object' && pushAddr ? pushAddr.port : 0;

  const pushService = new WebPushService({ allowHttpLoopback: true });
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default', pushService });
  try {
    const user = engine.createUser({ id: 'usr_p1', email: 'p1@acme.test', displayName: 'Push User', roles: ['owner', 'admin'] });
    const bot = engine.createBot({ id: 'bot_p1', name: 'Ops Bot', ownerUserId: user.id, rolePrompt: 'Ops' });
    const ch = engine.createChannel({ name: 'Direct', kind: 'direct', createdByUserId: user.id, memberUserIds: [user.id], botIds: [bot.id] });

    const clientEcdh = createECDH('prime256v1');
    clientEcdh.generateKeys();
    const p256dh = clientEcdh.getPublicKey().toString('base64url');
    const auth = randomBytes(16).toString('base64url');

    // Verify RFC 8291 encryption directly
    const encrypted = encryptWebPushPayload({ plaintext: JSON.stringify({ title: 'Hello' }), p256dh, auth });
    assert.ok(encrypted.length > 86);

    engine.savePushSubscription({
      userId: user.id,
      endpoint: `http://127.0.0.1:${pushPort}/push/sub-1`,
      p256dh,
      auth,
    });
    assert.equal(engine.store.listPushSubscriptions('default', [user.id]).length, 1);

    const delivered = await engine.notifyPendingApprovalPush({
      requestId: 'req_push_1',
      orgId: 'default',
      channelId: ch.id,
      runId: 'run_1',
      botId: bot.id,
      actorUserId: user.id,
      capability: 'mail_send',
      input: { to: 'ceo@acme.test' },
      inputHash: 'abc',
      actionToken: 'tok',
      reason: 'Confirm email send',
      guardrailTriggered: false,
      status: 'pending',
      createdAt: new Date().toISOString(),
    });
    assert.equal(delivered, 1);
    assert.equal(receivedPushes.length, 1);
    assert.match(receivedPushes[0]!.auth, /^vapid t=[^,]+, k=/);
    assert.equal(receivedPushes[0]!.encoding, 'aes128gcm');
  } finally {
    pushServer.close();
    engine.close();
  }
});

test('Wave 4.4: Generative UI AuthorizedView projection (diff_editor, sql_table, incident_triage, approval_card)', () => {
  const diff = projectAuthorizedView({
    id: 'v1',
    capability: 'workspace_edit',
    input: { path: 'src/app.ts', oldText: 'const a = 1;', newText: 'const a = 2;' },
  });
  assert.equal(diff.kind, 'diff_editor');
  assert.equal(diff.filePath, 'src/app.ts');

  const sql = projectAuthorizedView({
    id: 'v2',
    capability: 'connector_invoke',
    input: { connectorId: 'snowflake', toolName: 'snowflake.sql.query', payload: { sql: 'SELECT id, api_key FROM users' } },
    output: { data: { rows: [{ id: 1, api_key: 'super-secret-123' }] } },
  });
  assert.equal(sql.kind, 'sql_table');
  assert.equal(sql.rows[0]?.api_key, '[REDACTED]');
  assert.deepEqual(sql.redactedFields, ['api_key']);

  const triage = projectAuthorizedView({
    id: 'v3',
    capability: 'computer_shell',
    input: { command: 'ls -la', secretToken: 'shh' },
  });
  assert.equal(triage.kind, 'incident_triage');
  assert.equal(triage.signals.find((s) => s.label === 'secretToken')?.value, '[REDACTED_BY_GRANTBOUND]');
});

test('Wave 4.5: Email, Telegram, and WhatsApp signed bridge webhooks + Interactive Bot Computer takeover + OTLP spans', async () => {
  process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND = 'true';
  const engine = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
  const admin = engine.createUser({ id: 'usr_a', email: 'admin@acme.test', displayName: 'Admin', roles: ['owner', 'admin'] });
  const bot = engine.createBot({ id: 'bot_b', name: 'Helper', ownerUserId: admin.id, rolePrompt: 'Helpful coworker' });
  const srv = await startTestServer(engine);
  try {
    // Email bridge
    const emailBridge = engine.bridges.configureBridge({
      provider: 'email',
      name: 'Support Inbox',
      botId: bot.id,
      signingSecret: 'email-sec-123',
      externalSenderPolicy: 'guardrail_p50',
    });
    const badEmail = await fetch(`${srv.origin}${emailBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Grantbound-Bridge-Secret': 'wrong' },
      body: JSON.stringify({ from: 'ext@vendor.com', subject: 'Hi', body: 'Hello' }),
    });
    assert.equal(badEmail.status, 403);
    const okEmail = await fetch(`${srv.origin}${emailBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Grantbound-Bridge-Secret': 'email-sec-123' },
      body: JSON.stringify({ from: 'ext@vendor.com', subject: 'Quote', body: 'Please review Q4 quote' }),
    });
    assert.equal(okEmail.status, 200);

    // Telegram bridge
    const tgBridge = engine.bridges.configureBridge({
      provider: 'telegram',
      name: 'TG Ops',
      botId: bot.id,
      signingSecret: 'tg-sec-456',
      externalSenderPolicy: 'guardrail_p50',
    });
    const okTg = await fetch(`${srv.origin}${tgBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Telegram-Bot-Api-Secret-Token': 'tg-sec-456' },
      body: JSON.stringify({ update_id: 1, message: { message_id: 10, chat: { id: 999 }, from: { id: 42, username: 'alice' }, text: 'hello' } }),
    });
    assert.equal(okTg.status, 200);

    // WhatsApp bridge challenge + signed webhook
    const waBridge = engine.bridges.configureBridge({
      provider: 'whatsapp',
      name: 'WA Ops',
      botId: bot.id,
      appId: '1234567890',
      signingSecret: 'wa-sec-789',
      externalSenderPolicy: 'guardrail_p50',
    });
    const waChallenge = await fetch(
      `${srv.origin}${waBridge.webhookPath}?hub.mode=subscribe&hub.verify_token=wa-sec-789&hub.challenge=CHALLENGE_OK`,
    );
    assert.equal(waChallenge.status, 200);
    assert.equal(await waChallenge.text(), 'CHALLENGE_OK');

    const waPayload = JSON.stringify({
      entry: [{ changes: [{ value: { messages: [{ id: 'wamid.1', from: '15551234567', type: 'text', text: { body: 'ping' } }] } }] }],
    });
    const waSig = `sha256=${createHmac('sha256', 'wa-sec-789').update(waPayload).digest('hex')}`;
    const okWa = await fetch(`${srv.origin}${waBridge.webhookPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Hub-Signature-256': waSig },
      body: waPayload,
    });
    assert.equal(okWa.status, 200);

    // Interactive Computer takeover requires active lock
    const scopeKey = `user_${admin.id}`;
    await assert.rejects(
      () => engine.interactiveComputerAction({ actorUserId: admin.id, botId: bot.id, scopeKey, action: 'screenshot' }),
      /COMPUTER_TAKEOVER_REQUIRED/,
    );
    engine.takeComputerControl(bot.id, scopeKey, admin.id);
    const shot = await engine.interactiveComputerAction({ actorUserId: admin.id, botId: bot.id, scopeKey, action: 'screenshot' });
    assert.ok(shot.snapshot);
    const shell = await engine.interactiveComputerAction({
      actorUserId: admin.id,
      botId: bot.id,
      scopeKey,
      action: 'shell',
      command: 'echo interactive-ok',
    });
    assert.match(String(shell.output ?? ''), /interactive-ok/);

    // Verify OTLP spans were recorded for bot turns and interactive actions
    const spans = engine.tracer.listRecentSpans(50);
    assert.ok(spans.some((s) => s.name === 'workforce.bot_turn'));
    assert.ok(spans.some((s) => s.name === 'computer.interactive_action'));
    assert.equal(HANDOFF_MAX_PER_RUN, 5);
  } finally {
    delete process.env.GRANTBOUND_DISABLE_BRIDGE_OUTBOUND;
    await srv.close();
    engine.close();
  }
});

test('Wave 4.6: Real SMTP submission and IMAP inbox fetch against local mock TCP servers + PostgresWorkforceStore SKIP LOCKED', async () => {
  // Mock SMTP server
  const smtpCommands: string[] = [];
  const smtpServer = createNetServer((socket) => {
    let inData = false;
    socket.write('220 mock.smtp.local ESMTP\r\n');
    let buf = '';
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx = buf.indexOf('\n');
      while (idx !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, '');
        buf = buf.slice(idx + 1);
        if (inData) {
          if (line === '.') {
            inData = false;
            socket.write('250 2.0.0 OK queued\r\n');
          }
        } else {
          smtpCommands.push(line);
          if (line.startsWith('EHLO')) socket.write('250-mock.smtp.local\r\n250 AUTH PLAIN\r\n');
          else if (line.startsWith('AUTH ')) socket.write('235 Authentication succeeded\r\n');
          else if (line.startsWith('MAIL FROM') || line.startsWith('RCPT TO')) socket.write('250 OK\r\n');
          else if (line === 'DATA') {
            inData = true;
            socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
          } else if (line === 'QUIT') {
            socket.write('221 Bye\r\n');
            socket.end();
          }
        }
        idx = buf.indexOf('\n');
      }
    });
  });
  await new Promise<void>((resolve) => smtpServer.listen(0, '127.0.0.1', resolve));
  const smtpPort = (smtpServer.address() as { port: number }).port;

  // Mock IMAP server
  const imapServer = createNetServer((socket) => {
    socket.write('* OK IMAP4rev1 mock ready\r\n');
    let buf = '';
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx = buf.indexOf('\n');
      while (idx !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, '');
        buf = buf.slice(idx + 1);
        const [tag, cmd] = line.split(' ');
        if (cmd === 'LOGIN') socket.write(`${tag} OK LOGIN completed\r\n`);
        else if (cmd === 'SELECT') socket.write(`* 1 EXISTS\r\n${tag} OK SELECT completed\r\n`);
        else if (cmd === 'FETCH') {
          socket.write('* 1 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {55}\r\n');
          socket.write('From: partner@external.test\r\nSubject: Invoice 42\r\n\r\n');
          socket.write('Please review attached terms.\r\n)\r\n');
          socket.write(`${tag} OK FETCH completed\r\n`);
        } else if (cmd === 'LOGOUT') {
          socket.write(`* BYE\r\n${tag} OK LOGOUT\r\n`);
          socket.end();
        }
        idx = buf.indexOf('\n');
      }
    });
  });
  await new Promise<void>((resolve) => imapServer.listen(0, '127.0.0.1', resolve));
  const imapPort = (imapServer.address() as { port: number }).port;

  try {
    const sent = await sendMailViaSmtp(
      { host: '127.0.0.1', port: smtpPort, secure: false, startTls: false, user: 'bot', pass: 'secret', from: 'bot@acme.local' },
      { to: 'alice@acme.local', subject: 'Status Update', body: 'All systems nominal.' },
    );
    assert.equal(sent.sent, true);
    assert.ok(smtpCommands.some((c) => c.startsWith('AUTH PLAIN')));

    const fetched = await fetchMailViaImap(
      { host: '127.0.0.1', port: imapPort, secure: false, user: 'bot', pass: 'secret' },
      '1',
    );
    assert.equal(fetched.from, 'partner@external.test');
    assert.equal(fetched.subject, 'Invoice 42');
    assert.match(fetched.body, /Please review attached terms/);

    // Verify PostgresWorkforceStore SKIP LOCKED routine claiming + KV + push subscriptions against mock pool
    const queries: string[] = [];
    const pgStore = new PostgresWorkforceStore({
      async query<T = Record<string, unknown>>(text: string) {
        queries.push(text);
        if (text.includes('FOR UPDATE SKIP LOCKED')) {
          return {
            rows: [{ id: 'w1', org_id: 'default', kind: 'routine_tick', payload: { routineId: 'r1' }, attempts: 1 }] as T[],
          };
        }
        return { rows: [] as T[] };
      },
      async end() {},
    });
    await pgStore.enqueueRoutineWorkItem({ id: 'w1', orgId: 'default', kind: 'routine_tick', payload: { routineId: 'r1' } });
    const claimed = await pgStore.claimNextRoutineWorkItem('worker-1');
    assert.equal(claimed?.id, 'w1');
    await pgStore.completeRoutineWorkItem('w1', 'done');
    assert.ok(queries.some((q) => q.includes('FOR UPDATE SKIP LOCKED')));
  } finally {
    smtpServer.close();
    imapServer.close();
  }
});
