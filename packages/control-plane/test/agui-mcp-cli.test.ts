import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(__dirname, '../src/cli.js');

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

test('AG-UI SSE endpoint streams RUN_STARTED, STEP_*, TOOL_CALL_*, Grantbound CUSTOM, TEXT_MESSAGE_*, and RUN_FINISHED events behind Grantbound', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const base = `http://127.0.0.1:${port}/api/v1/orgs/default`;

  try {
    const admin = engine.createUser({
      email: 'admin@acme.test',
      displayName: 'Alex Admin',
      roles: ['admin', 'member'],
      groups: ['all-employees', 'approvers'],
    });
    const adminCookie = mintSessionCookie(engine, admin.id);
    const { channel } = engine.provisionSetupArchitect(admin.id);

    const res = await fetch(`${base}/channels/${channel.id}/agui`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream', Cookie: adminCookie },
      body: JSON.stringify({
        content: 'Create coworker named AG-UI Bot',
      }),
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/event-stream/);

    const raw = await res.text();
    const events = raw
      .split('\n\n')
      .map((frame) => frame.split('\n').find((l) => l.startsWith('data: ')))
      .filter((l): l is string => Boolean(l))
      .map((l) => JSON.parse(l.slice(6)) as { type: string; name?: string; delta?: string });

    const types = events.map((e) => e.type);
    assert.ok(types.includes('RUN_STARTED'), 'AG-UI must emit RUN_STARTED');
    assert.ok(types.includes('STEP_STARTED'), 'AG-UI must emit STEP_STARTED');
    assert.ok(types.includes('TOOL_CALL_START'), 'AG-UI must emit TOOL_CALL_START');
    assert.ok(types.includes('TEXT_MESSAGE_START'), 'AG-UI must emit TEXT_MESSAGE_START');
    assert.ok(types.includes('TEXT_MESSAGE_CONTENT'), 'AG-UI must emit TEXT_MESSAGE_CONTENT');
    assert.ok(types.includes('TEXT_MESSAGE_END'), 'AG-UI must emit TEXT_MESSAGE_END');
    assert.ok(types.includes('RUN_FINISHED'), 'AG-UI must emit RUN_FINISHED');
    assert.ok(
      events.some((e) => e.type === 'CUSTOM' && e.name === 'grantbound.policy_check'),
      'AG-UI must emit Grantbound policy_check custom event',
    );
    assert.ok(
      events.some((e) => e.type === 'CUSTOM' && e.name === 'grantbound.approval_required'),
      'AG-UI must emit Grantbound approval_required custom event',
    );
    const streamedText = events
      .filter((e) => e.type === 'TEXT_MESSAGE_CONTENT')
      .map((e) => e.delta ?? '')
      .join('');
    assert.ok(streamedText.length > 0, 'AG-UI must stream non-empty response text');
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    engine.close();
  }
});

test('HTTP /mcp JSON-RPC 2.0 server exposes full Workforce tools and enforces Grantbound', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:' });
  const server = createWorkforceServer({ engine });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const mcpUrl = `http://127.0.0.1:${port}/mcp`;

  const bootstrapAdmin = engine.createUser({
    email: 'root-admin@acme.test',
    displayName: 'Root Admin',
    roles: ['admin', 'member'],
    groups: ['all-employees', 'approvers'],
  });
  const adminCookie = mintSessionCookie(engine, bootstrapAdmin.id);

  async function rpc(method: string, params?: Record<string, unknown>) {
    const res = await fetch(mcpUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    assert.equal(res.status, 200);
    return (await res.json()) as { result?: Record<string, unknown>; error?: { message: string } };
  }

  try {
    const init = await rpc('initialize');
    assert.ok(init.result?.serverInfo);

    const list = await rpc('tools/list');
    const tools = list.result?.tools as Array<{ name: string }>;
    assert.ok(tools.length >= 35, `Expected 35+ MCP tools, got ${tools.length}`);
    assert.ok(tools.some((t) => t.name === 'workforce_send_message'));
    assert.ok(tools.some((t) => t.name === 'workforce_resolve_approval'));
    assert.ok(tools.some((t) => t.name === 'workforce_register_mcp_server'));

    // Add second admin user via MCP
    const addUser = await rpc('tools/call', {
      name: 'workforce_add_user',
      arguments: { displayName: 'MCP Admin', email: 'mcp@acme.test', role: 'admin' },
    });
    assert.ok(!addUser.error);

    // Provision Setup Architect & send message via MCP (actor derived from session cookie)
    const arch = await rpc('tools/call', {
      name: 'workforce_provision_setup_architect',
      arguments: { ownerUserId: bootstrapAdmin.id },
    });
    const archChannelId = (arch.result?.structuredContent as { channel: { id: string } }).channel.id;

    const sendRes = await rpc('tools/call', {
      name: 'workforce_send_message',
      arguments: { channelId: archChannelId, content: 'Create coworker named MCP Helper' },
    });
    const pending = (
      sendRes.result?.structuredContent as {
        pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string }>;
      }
    ).pendingApprovals;
    assert.equal(pending.length, 1);

    // Approve via MCP with explicit HMAC-bound actionToken and inputHash
    const resolveRes = await rpc('tools/call', {
      name: 'workforce_resolve_approval',
      arguments: {
        requestId: pending[0]!.requestId,
        decision: 'approve',
        actionToken: pending[0]!.actionToken,
        inputHash: pending[0]!.inputHash,
      },
    });
    assert.equal((resolveRes.result?.structuredContent as { status: string }).status, 'approved');

    // Verify coworker exists via MCP
    const botsRes = await rpc('tools/call', { name: 'workforce_list_bots', arguments: {} });
    const bots = (botsRes.result?.structuredContent as { bots: Array<{ name: string }> }).bots;
    assert.ok(bots.some((b) => b.name === 'MCP Helper'));
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    engine.close();
  }
});

test('CLI exposes end-to-end Workforce commands (users, bots, channels, chat, approvals, connectors, status)', () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'gb-wf-cli-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GRANTBOUND_DATA_DIR: dataDir,
    GRANTBOUND_ALLOW_SIMULATED: 'true',
  };
  delete env.GEMINI_API_KEY;
  delete env.OPENAI_API_KEY;
  delete env.ANTHROPIC_API_KEY;
  delete env.GOOGLE_API_KEY;
  delete env.AWS_ACCESS_KEY_ID;
  delete env.AWS_SECRET_ACCESS_KEY;
  const runCli = (...cliArgs: string[]) => {
    const out = execFileSync(process.execPath, [CLI_PATH, ...cliArgs], { env, encoding: 'utf8' });
    return JSON.parse(out) as Record<string, unknown>;
  };

  try {
    const added = runCli('users', 'add', '--name', 'CLI Admin', '--email', 'cli@acme.test', '--role', 'admin');
    const uid = (added.user as { id: string }).id;
    assert.ok(uid);

    const arch = runCli('bots', 'architect', '--owner', uid);
    const chId = (arch.channel as { id: string }).id;

    const chatOut = runCli('chat', 'send', chId, 'Create coworker named CLI Bot', '--user', uid);
    const reqId = (chatOut.pendingApprovals as Array<{ requestId: string }>)[0]!.requestId;
    assert.ok(reqId);

    const approved = runCli('approvals', 'approve', reqId, '--user', uid);
    assert.equal(approved.status, 'approved');

    const status = runCli('status');
    assert.equal(status.usersCount, 1);
    assert.equal(status.botsCount, 2);
    assert.equal((status.auditChain as { valid: boolean }).valid, true);
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
});
