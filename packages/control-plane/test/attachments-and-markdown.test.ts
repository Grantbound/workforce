import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ModelRouter } from '@grantbound/workforce-model-router';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';
import { generateSessionToken } from '../src/auth.js';
import { renderArtifactHtml } from '../src/artifacts.js';
import { WORKFORCE_POSTGRES_MIGRATIONS, WORKFORCE_POSTGRES_SCHEMA_VERSION } from '../src/postgres-adapter.js';
import type { MessageAttachment, WorkforceArtifact } from '../src/types.js';

// Minimal valid 1x1 PNG (67 bytes)
const TINY_PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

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

test('Workforce channel attachments enforce RBAC, anti-IDOR, safe headers, sandbox staging, multimodal forwarding, and snapshot backup', async () => {
  const receivedOpenAiBodies: unknown[] = [];
  const mockLlmServer = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c as Buffer));
    req.on('end', () => {
      receivedOpenAiBodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          choices: [{ message: { content: 'Reviewed your image and markdown notes!' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 120, completion_tokens: 18 },
        }),
      );
    });
  });
  await new Promise<void>((resolve) => mockLlmServer.listen(0, '127.0.0.1', resolve));
  const llmPort = (mockLlmServer.address() as { port: number }).port;

  const modelRouter = new ModelRouter([
    {
      id: 'mock-openai',
      label: 'Mock OpenAI Vision',
      provider: 'openai-compat',
      baseUrl: `http://127.0.0.1:${llmPort}/v1`,
      apiKey: 'test-key',
      model: 'gpt-vision-test',
      sovereignVpcOnly: true,
    },
  ]);

  const engine = new WorkforceEngine({
    dataDir: ':memory:',
    orgId: 'default',
    modelRouter,
  });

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
  const outsider = engine.createUser({
    id: 'usr_outsider',
    email: 'outsider@acme.test',
    displayName: 'Oscar Outsider',
    roles: ['member'],
  });

  const bot = engine.createBot({
    name: 'Analyst Bot',
    kind: 'specialist',
    ownerUserId: alice.id,
    rolePrompt: 'You analyze uploaded screenshots and documents.',
    modelEndpointId: 'mock-openai',
  });
  const chA = engine.createChannel({
    name: 'Direct Analyst',
    kind: 'direct',
    createdByUserId: alice.id,
    memberUserIds: [alice.id],
    botIds: [bot.id],
  });
  const chB = engine.createChannel({
    name: '#other-room',
    kind: 'group_multi_bot',
    createdByUserId: alice.id,
    memberUserIds: [alice.id, viewer.id],
    botIds: [bot.id],
  });

  const srv = await startTestServer(engine);
  const aliceAuth = mintBearerForUser(engine, alice.id);
  const viewerAuth = mintBearerForUser(engine, viewer.id);
  const outsiderAuth = mintBearerForUser(engine, outsider.id);

  try {
    // 1. Viewer (read-only role) and outsider (non-member) cannot upload attachments
    const viewerUpload = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chB.id}/attachments`, {
      method: 'POST',
      headers: { Authorization: viewerAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'hack.txt', mimeType: 'text/plain', dataBase64: Buffer.from('hi').toString('base64') }),
    });
    assert.equal(viewerUpload.status, 403);

    const outsiderUpload = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments`, {
      method: 'POST',
      headers: { Authorization: outsiderAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'hack.txt', mimeType: 'text/plain', dataBase64: Buffer.from('hi').toString('base64') }),
    });
    assert.equal(outsiderUpload.status, 403);

    // 2. Alice uploads PNG image, Markdown doc, and SVG (SVG must NEVER classify as raster image or serve inline!)
    const pngRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'dashboard.png', mimeType: 'image/png', dataBase64: TINY_PNG_BASE64 }),
    });
    assert.equal(pngRes.status, 201);
    const { attachment: pngAtt } = (await pngRes.json()) as { attachment: MessageAttachment };
    assert.equal(pngAtt.kind, 'image');
    assert.equal(pngAtt.mimeType, 'image/png');
    assert.ok(pngAtt.sandboxPath?.startsWith('uploads/'));

    // Verify file was staged inside the coworker's isolated sandbox
    const stagedPath = join(engine.sandbox.sandboxRoot(bot.id, `user_${alice.id}`), pngAtt.sandboxPath!);
    assert.equal(existsSync(stagedPath), true);
    assert.equal(readFileSync(stagedPath).toString('base64'), TINY_PNG_BASE64);

    const mdRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'brief.md',
        mimeType: 'text/markdown',
        dataBase64: Buffer.from('# Q4 Launch\n\n- Target date: **Friday**\n').toString('base64'),
      }),
    });
    assert.equal(mdRes.status, 201);
    const { attachment: mdAtt } = (await mdRes.json()) as { attachment: MessageAttachment };
    assert.equal(mdAtt.kind, 'text');
    assert.match(mdAtt.textPreview ?? '', /Target date: \*\*Friday\*\*/);

    const svgRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'evil.svg',
        mimeType: 'image/svg+xml',
        dataBase64: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').toString('base64'),
      }),
    });
    assert.equal(svgRes.status, 201);
    const { attachment: svgAtt } = (await svgRes.json()) as { attachment: MessageAttachment };
    assert.notEqual(svgAtt.kind, 'image');

    // 3. Safe response headers + anti-IDOR cross-channel rejection
    const pngGet = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments/${pngAtt.id}`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(pngGet.status, 200);
    assert.equal(pngGet.headers.get('x-content-type-options'), 'nosniff');
    assert.match(pngGet.headers.get('content-security-policy') ?? '', /sandbox/);
    assert.match(pngGet.headers.get('content-disposition') ?? '', /^inline;/);

    const svgGet = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments/${svgAtt.id}`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(svgGet.status, 200);
    assert.match(svgGet.headers.get('content-disposition') ?? '', /^attachment;/);

    // Cross-channel GET and cross-channel message send with chA's attachment MUST fail closed
    const crossGet = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chB.id}/attachments/${pngAtt.id}`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(crossGet.status, 404);

    const outsiderGet = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/attachments/${pngAtt.id}`, {
      headers: { Authorization: outsiderAuth },
    });
    assert.equal(outsiderGet.status, 403);

    const crossSend = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chB.id}/messages`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: 'steal', attachmentIds: [pngAtt.id] }),
    });
    assert.ok(crossSend.status >= 400);

    // 4. Send attachment-only message via /agui SSE endpoint -> forwards multimodal image + <attached_file> text!
    const aguiRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/agui`, {
      method: 'POST',
      headers: { Authorization: aliceAuth, 'Content-Type': 'application/json', Accept: 'text/event-stream' },
      body: JSON.stringify({ content: '', attachmentIds: [pngAtt.id, mdAtt.id] }),
    });
    assert.equal(aguiRes.status, 200);
    const sseBody = await aguiRes.text();
    assert.match(sseBody, /RUN_FINISHED/);

    assert.equal(receivedOpenAiBodies.length, 1);
    const sentPayload = receivedOpenAiBodies[0] as { messages: Array<{ role: string; content: unknown }> };
    const userWireMsg = sentPayload.messages.find((m) => m.role === 'user');
    assert.ok(userWireMsg);
    assert.ok(Array.isArray(userWireMsg.content));
    const parts = userWireMsg.content as Array<{ type: string; text?: string; image_url?: { url: string } }>;
    assert.ok(
      parts.some((p) => p.type === 'text' && p.text?.includes('<attached_file name="brief.md"') && p.text?.includes('Target date: **Friday**')),
    );
    assert.ok(
      parts.some((p) => p.type === 'image_url' && p.image_url?.url === `data:image/png;base64,${TINY_PNG_BASE64}`),
    );

    // 5. Persisted message & snapshot round-trip preserve attachments
    const msgsRes = await fetch(`${srv.origin}/api/v1/orgs/default/channels/${chA.id}/messages`, {
      headers: { Authorization: aliceAuth },
    });
    assert.equal(msgsRes.status, 200);
    const { messages } = (await msgsRes.json()) as { messages: Array<{ authorType: string; attachments?: MessageAttachment[] }> };
    const humanMsg = messages.find((m) => m.authorType === 'human');
    assert.equal(humanMsg?.attachments?.length, 2);

    const snap = engine.store.exportSnapshot('default');
    assert.equal(snap.attachments?.length, 3);
    const engine2 = new WorkforceEngine({ dataDir: ':memory:', orgId: 'default' });
    try {
      engine2.store.importSnapshot(snap);
      const restoredMsgs = engine2.store.listMessages(chA.id);
      assert.equal(restoredMsgs.find((m) => m.authorType === 'human')?.attachments?.length, 2);
      assert.ok(engine2.store.getAttachment(pngAtt.id, 'default'));
    } finally {
      engine2.close();
    }
  } finally {
    await srv.close();
    engine.close();
    await new Promise<void>((resolve) => mockLlmServer.close(() => resolve()));
  }
});

test('Workforce Markdown artifact renderer outputs rich HTML (headings, bold, italic, code, tables, lists, blockquotes, safe links, zero-exfil CSP) and Postgres migration 009 is registered', () => {
  const artifact: WorkforceArtifact = {
    id: 'art_md_1',
    orgId: 'default',
    channelId: 'ch_1',
    botId: 'bot_1',
    createdByUserId: 'usr_1',
    title: 'Diarized Transcript',
    kind: 'document',
    mimeType: 'text/markdown; charset=utf-8',
    currentVersion: 1,
    content: [
      '# Call Summary',
      '',
      'Reviewed **key findings**, *speaker turns*, ~~old notes~~, and `transcribe_diarize.py`.',
      '',
      '> Verified sequential timestamps.',
      '',
      '| File | Notes |',
      '| --- | --- |',
      '| `transcript.md` | 204 merged turns |',
      '',
      '1. First step',
      '2. Second step',
      '',
      '```python',
      'print("<script>alert(1)</script>")',
      '```',
      '',
      'See [Grantbound](https://grantbound.com) and ![remote](https://evil.example/tracker.png).',
    ].join('\n'),
    guardrailTriggered: false,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  const html = renderArtifactHtml(artifact);
  assert.match(html, /<h1>Call Summary<\/h1>/);
  assert.match(html, /<strong>key findings<\/strong>/);
  assert.match(html, /<em>speaker turns<\/em>/);
  assert.match(html, /<del>old notes<\/del>/);
  assert.match(html, /<code class="inline-code">transcribe_diarize\.py<\/code>/);
  assert.match(html, /<blockquote>Verified sequential timestamps\.<\/blockquote>/);
  assert.match(html, /<table><thead><tr><th>File<\/th><th>Notes<\/th><\/tr><\/thead>/);
  assert.match(html, /<ol><li>First step<\/li><li>Second step<\/li><\/ol>/);
  assert.match(html, /<div class="code-lang">python<\/div>/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /href="https:\/\/grantbound\.com"/);
  assert.match(html, /External image blocked/);
  assert.match(html, /connect-src &#39;none&#39;/);

  // Verify Postgres migration 009_message_attachments is registered cleanly
  assert.equal(WORKFORCE_POSTGRES_SCHEMA_VERSION, 9);
  assert.ok(WORKFORCE_POSTGRES_MIGRATIONS.some((m) => m.version === 9 && m.name === '009_message_attachments'));
});
