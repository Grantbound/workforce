import assert from 'node:assert/strict';
import { utimesSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import test from 'node:test';
import { generateSessionToken, SESSION_COOKIE_NAME } from '../src/auth.js';
import { WORKFORCE_MCP_TOOLS } from '../src/mcp.js';
import { WorkforceEngine } from '../src/runtime.js';
import { createWorkforceServer } from '../src/server.js';

function mintSessionCookie(engine: WorkforceEngine, userId: string): { cookie: string; token: string; tokenHash: string } {
  const { token, tokenHash } = generateSessionToken();
  const now = new Date();
  engine.store.saveSession({
    tokenHash,
    orgId: engine.orgId,
    userId,
    expiresAt: new Date(now.getTime() + 3600_000).toISOString(),
    createdAt: now.toISOString(),
  });
  return { cookie: `${SESSION_COOKIE_NAME}=${token}`, token, tokenHash };
}

async function startServer(engine: WorkforceEngine): Promise<{
  server: Server;
  origin: string;
  close: () => Promise<void>;
}> {
  const server = createWorkforceServer({ engine });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const { port } = server.address() as AddressInfo;
  return {
    server,
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

async function mcpRpc(
  origin: string,
  cookie: string | undefined,
  method: string,
  params?: Record<string, unknown>,
  id = 1,
): Promise<{ status: number; json: { result?: unknown; error?: { code: number; message: string } } }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (cookie) headers.Cookie = cookie;
  const res = await fetch(`${origin}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  const json = (await res.json()) as { result?: unknown; error?: { code: number; message: string } };
  return { status: res.status, json };
}

async function mcpCall<T = Record<string, unknown>>(
  origin: string,
  cookie: string,
  name: string,
  args: Record<string, unknown> = {},
): Promise<{ ok: boolean; data?: T; error?: string }> {
  const res = await mcpRpc(origin, cookie, 'tools/call', { name, arguments: args });
  if (res.status !== 200) return { ok: false, error: `HTTP_${res.status}` };
  if (res.json.error) return { ok: false, error: res.json.error.message };
  const result = res.json.result as { structuredContent?: T; content?: Array<{ text: string }> };
  return { ok: true, data: (result.structuredContent ?? JSON.parse(result.content?.[0]?.text ?? '{}')) as T };
}

test('MCP E2E 1: 7-role RBAC enforcement across tools/list and direct tools/call bypass attempts', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees', 'approvers'] });
    const admin = engine.createUser({ displayName: 'Adam Admin', email: 'adam@acme.test', roles: ['admin', 'member'], groups: ['all-employees', 'approvers'] });
    const secAdmin = engine.createUser({ displayName: 'Sam SecAdmin', email: 'sam@acme.test', roles: ['security_admin', 'member'], groups: ['all-employees'] });
    const auditor = engine.createUser({ displayName: 'Audrey Auditor', email: 'audrey@acme.test', roles: ['auditor'], groups: ['all-employees'] });
    const teamAdmin = engine.createUser({ displayName: 'Tara TeamAdmin', email: 'tara@acme.test', roles: ['team_admin', 'member'], groups: ['all-employees'] });
    const member = engine.createUser({ displayName: 'Bob Member', email: 'bob@acme.test', roles: ['member'], groups: ['all-employees'] });
    const viewer = engine.createUser({ displayName: 'Vic Viewer', email: 'vic@acme.test', roles: ['viewer'], groups: ['all-employees'] });

    const cookies = {
      owner: mintSessionCookie(engine, owner.id).cookie,
      admin: mintSessionCookie(engine, admin.id).cookie,
      secAdmin: mintSessionCookie(engine, secAdmin.id).cookie,
      auditor: mintSessionCookie(engine, auditor.id).cookie,
      teamAdmin: mintSessionCookie(engine, teamAdmin.id).cookie,
      member: mintSessionCookie(engine, member.id).cookie,
      viewer: mintSessionCookie(engine, viewer.id).cookie,
    };

    // Unauthenticated call must fail 401
    const unauth = await mcpRpc(srv.origin, undefined, 'tools/list');
    assert.equal(unauth.status, 401);

    // Owner sees all tools
    const ownerList = await mcpRpc(srv.origin, cookies.owner, 'tools/list');
    const ownerToolNames = ((ownerList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
    assert.equal(ownerToolNames.length, WORKFORCE_MCP_TOOLS.length);

    // Security Admin sees security + audit + workspace tools, NOT user/model admin tools
    const secList = await mcpRpc(srv.origin, cookies.secAdmin, 'tools/list');
    const secTools = new Set(((secList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name));
    assert.ok(secTools.has('workforce_pause_all_bots'));
    assert.ok(secTools.has('workforce_list_vault_secrets'));
    assert.ok(secTools.has('workforce_verify_audit_chain'));
    assert.ok(!secTools.has('workforce_add_user'));
    assert.ok(!secTools.has('workforce_add_model'));

    // Auditor sees audit read/export tools, NOT write tools
    const audList = await mcpRpc(srv.origin, cookies.auditor, 'tools/list');
    const audTools = new Set(((audList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name));
    assert.ok(audTools.has('workforce_verify_audit_chain'));
    assert.ok(audTools.has('workforce_export_audit'));
    assert.ok(!audTools.has('workforce_send_message'));
    assert.ok(!audTools.has('workforce_create_bot'));

    // Team Admin sees group create/update, NOT delete_group or add_user
    const taList = await mcpRpc(srv.origin, cookies.teamAdmin, 'tools/list');
    const taTools = new Set(((taList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name));
    assert.ok(taTools.has('workforce_create_group'));
    assert.ok(taTools.has('workforce_update_group'));
    assert.ok(!taTools.has('workforce_delete_group'));
    assert.ok(!taTools.has('workforce_add_user'));

    // Member sees write tools, NOT admin/security/audit/group-manage tools
    const memList = await mcpRpc(srv.origin, cookies.member, 'tools/list');
    const memTools = new Set(((memList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name));
    assert.ok(memTools.has('workforce_create_bot'));
    assert.ok(memTools.has('workforce_send_message'));
    assert.ok(!memTools.has('workforce_add_user'));
    assert.ok(!memTools.has('workforce_export_backup'));
    assert.ok(!memTools.has('workforce_list_vault_secrets'));
    assert.ok(!memTools.has('workforce_create_group'));

    // Viewer sees ONLY read-only tools — zero write/admin/audit tools
    const vicList = await mcpRpc(srv.origin, cookies.viewer, 'tools/list');
    const vicTools = new Set(((vicList.json.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name));
    assert.ok(vicTools.has('workforce_status'));
    assert.ok(vicTools.has('workforce_get_state'));
    assert.ok(!vicTools.has('workforce_create_bot'));
    assert.ok(!vicTools.has('workforce_create_channel'));
    assert.ok(!vicTools.has('workforce_send_message'));
    assert.ok(!vicTools.has('workforce_verify_audit_chain'));

    // Direct bypass attempts via tools/call must ALL fail closed
    assert.equal((await mcpCall(srv.origin, cookies.viewer, 'workforce_create_bot', { name: 'Illegal Bot' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.viewer, 'workforce_create_channel', { name: 'Illegal Room' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.auditor, 'workforce_create_bot', { name: 'Auditor Bot' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.member, 'workforce_add_user', { displayName: 'X', email: 'x@a.test' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.member, 'workforce_export_backup', { passphrase: 'longpassword123' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.member, 'workforce_set_vault_secret', { name: 'S', value: 'v', allowTargets: ['*'] })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.member, 'workforce_create_group', { name: 'Rogue Team' })).ok, false);
    assert.equal((await mcpCall(srv.origin, cookies.member, 'workforce_inspect_effective_permissions', { userId: owner.id })).ok, false);

    // Admin (non-owner) cannot escalate a member to owner or deactivate the owner
    const escalateToOwner = await mcpCall(srv.origin, cookies.admin, 'workforce_update_user', { userId: member.id, role: 'owner' });
    assert.equal(escalateToOwner.ok, false, 'Non-owner Admin must not be able to promote a user to owner');
    const deactivateOwner = await mcpCall(srv.origin, cookies.admin, 'workforce_update_user', { userId: owner.id, active: false });
    assert.equal(deactivateOwner.ok, false, 'Non-owner Admin must not be able to deactivate an owner');

    // Member CAN update their own displayName, but NOT their own role or email
    const selfRename = await mcpCall<{ user: { displayName: string } }>(srv.origin, cookies.member, 'workforce_update_user', {
      userId: member.id,
      displayName: 'Bob Builder',
    });
    assert.equal(selfRename.ok, true);
    assert.equal(selfRename.data?.user.displayName, 'Bob Builder');

    const selfEscalate = await mcpCall(srv.origin, cookies.member, 'workforce_update_user', {
      userId: member.id,
      role: 'admin',
    });
    assert.equal(selfEscalate.ok, false, 'Member must not be able to escalate own role via workforce_update_user');
  } finally {
    await srv.close();
  }
});

test('MCP E2E 2: Writing, reviewing, running, inspecting, and reverting real code through MCP across multiple users', async () => {
  // Spin up a local mock OpenAI-compatible LLM server that scripts a realistic multi-step coding workflow:
  // Turn 1: emits workspace_write for src/math.mjs
  // Turn 2 (after approval resume): emits workspace_write for test/math.test.mjs
  // Turn 3 (after approval resume): emits computer_shell to run node --test
  // Turn 4 (after tool result): returns final summary
  let llmCallCount = 0;
  const mockLlmServer = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      messages: Array<{ role: string; content: string; tool_calls?: unknown[]; name?: string }>;
    };
    llmCallCount += 1;
    const toolResults = body.messages.filter((m) => m.role === 'tool');
    const lastUser = [...body.messages].reverse().find((m) => m.role === 'user')?.content ?? '';

    let choiceMessage: Record<string, unknown>;
    if (lastUser.includes('build math module') && toolResults.length === 0) {
      choiceMessage = {
        role: 'assistant',
        content: 'Writing src/math.mjs now.',
        tool_calls: [
          {
            id: 'call_write_math',
            type: 'function',
            function: {
              name: 'workspace_write',
              arguments: JSON.stringify({
                path: 'src/math.mjs',
                content: 'export function add(a, b) { return a + b; }\nexport function multiply(a, b) { return a * b; }\n',
              }),
            },
          },
        ],
      };
    } else if (lastUser.includes('build math module') && toolResults.length === 1) {
      choiceMessage = {
        role: 'assistant',
        content: 'Math library written cleanly. Ready for tests!',
      };
    } else if (lastUser.includes('write tests and run') && toolResults.length === 0) {
      choiceMessage = {
        role: 'assistant',
        content: 'Writing test/math.test.mjs.',
        tool_calls: [
          {
            id: 'call_write_test',
            type: 'function',
            function: {
              name: 'workspace_write',
              arguments: JSON.stringify({
                path: 'test/math.test.mjs',
                content:
                  "import assert from 'node:assert/strict';\nimport test from 'node:test';\nimport { add, multiply } from '../src/math.mjs';\ntest('math works', () => { assert.equal(add(2, 3), 5); assert.equal(multiply(4, 5), 20); });\n",
              }),
            },
          },
        ],
      };
    } else if (lastUser.includes('write tests and run') && toolResults.length === 1) {
      choiceMessage = {
        role: 'assistant',
        content: 'Now running unit tests via computer_shell.',
        tool_calls: [
          {
            id: 'call_run_tests',
            type: 'function',
            function: {
              name: 'computer_shell',
              arguments: JSON.stringify({ command: 'node --test test/math.test.mjs' }),
            },
          },
        ],
      };
    } else if (lastUser.includes('multi-file batch') && toolResults.length === 0) {
      // Deliberately emit TWO workspace_write calls in ONE turn to test multi-approval batch behavior!
      choiceMessage = {
        role: 'assistant',
        content: 'Writing two files in parallel.',
        tool_calls: [
          {
            id: 'call_batch_1',
            type: 'function',
            function: { name: 'workspace_write', arguments: JSON.stringify({ path: 'batch/a.js', content: 'export const a = 1;\n' }) },
          },
          {
            id: 'call_batch_2',
            type: 'function',
            function: { name: 'workspace_write', arguments: JSON.stringify({ path: 'batch/b.js', content: 'export const b = 2;\n' }) },
          },
        ],
      };
    } else {
      choiceMessage = {
        role: 'assistant',
        content: `Completed step (${toolResults.length} tool outputs observed).`,
      };
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        id: `chatcmpl_${llmCallCount}`,
        object: 'chat.completion',
        choices: [{ index: 0, message: choiceMessage, finish_reason: choiceMessage.tool_calls ? 'tool_calls' : 'stop' }],
        usage: { prompt_tokens: 50, completion_tokens: 25, total_tokens: 75 },
      }),
    );
  });
  await new Promise<void>((r) => mockLlmServer.listen(0, '127.0.0.1', () => r()));
  const llmPort = (mockLlmServer.address() as AddressInfo).port;

  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees', 'approvers'] });
    const bob = engine.createUser({ displayName: 'Bob Dev', email: 'bob@acme.test', roles: ['member'], groups: ['all-employees'] });
    const carol = engine.createUser({ displayName: 'Carol Outsider', email: 'carol@acme.test', roles: ['member'], groups: ['all-employees'] });
    const viewer = engine.createUser({ displayName: 'Vic Viewer', email: 'vic@acme.test', roles: ['viewer'], groups: ['all-employees'] });

    const ownerCookie = mintSessionCookie(engine, owner.id).cookie;
    const bobCookie = mintSessionCookie(engine, bob.id).cookie;
    const carolCookie = mintSessionCookie(engine, carol.id).cookie;
    const viewerCookie = mintSessionCookie(engine, viewer.id).cookie;

    // 1. Admin configures the mock coding LLM endpoint via MCP
    const addModel = await mcpCall(srv.origin, ownerCookie, 'workforce_add_model', {
      id: 'coding-llm',
      label: 'Local Coding LLM',
      provider: 'vllm',
      model: 'coder-v1',
      baseUrl: `http://127.0.0.1:${llmPort}/v1`,
      apiKey: 'local-test-key',
      sovereignVpcOnly: true,
      makeDefault: true,
    });
    assert.equal(addModel.ok, true, `Failed to add model: ${addModel.error}`);

    // 2. Owner creates a Coding Coworker via MCP and shares it with Bob
    const botRes = await mcpCall<{ bot: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_bot', {
      name: 'CodeSmith',
      kind: 'specialist',
      rolePrompt: 'You write clean, tested TypeScript/JavaScript code.',
      allowedCapabilities: ['workspace_read', 'workspace_write', 'workspace_delete', 'computer_shell', 'computer_navigate'],
      dailyBudgetUsd: 20,
      createDirectChannel: false,
    });
    assert.equal(botRes.ok, true, `Failed to create bot: ${botRes.error}`);
    const botId = botRes.data!.bot.id;

    const shareRes = await mcpCall(srv.origin, ownerCookie, 'workforce_share_bot', {
      botId,
      targetType: 'user',
      targetId: bob.id,
    });
    assert.equal(shareRes.ok, true);

    // 3. Owner creates a shared coding channel (#code-review) where ALL writes require Admin approval
    const chRes = await mcpCall<{ channel: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_channel', {
      name: '#code-review',
      kind: 'shared_bot',
      memberUserIds: [owner.id, bob.id, viewer.id],
      botIds: [botId],
      permissions: {
        requireApprovalForAllWrites: true,
        approvalPolicy: 'admins_only',
      },
    });
    assert.equal(chRes.ok, true, `Failed to create channel: ${chRes.error}`);
    const channelId = chRes.data!.channel.id;

    // 4. Bob (Member) asks CodeSmith via MCP to write src/math.mjs
    const msg1 = await mcpCall<{ pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string; capability: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_send_message',
      { channelId, content: 'Please build math module in src/math.mjs' },
    );
    assert.equal(msg1.ok, true, `Bob send_message failed: ${msg1.error}`);
    assert.equal(msg1.data!.pendingApprovals.length, 1);
    const ap1 = msg1.data!.pendingApprovals[0]!;
    assert.equal(ap1.capability, 'workspace_write');
    // Bob is NOT an admin, so his presented actionToken MUST be empty!
    assert.equal(ap1.actionToken, '', 'Non-admin Bob must receive empty actionToken on admins_only channel');

    // Bob sees the approval in workforce_list_approvals (matching UI), still with empty actionToken
    const bobApprovals = await mcpCall<{ approvals: Array<{ requestId: string; actionToken: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_list_approvals',
      { status: 'pending' },
    );
    assert.equal(bobApprovals.ok, true);
    assert.ok(bobApprovals.data!.approvals.some((a) => a.requestId === ap1.requestId && a.actionToken === ''));

    // Carol (outsider) sees ZERO approvals and cannot read channel messages or files
    const carolApprovals = await mcpCall<{ approvals: unknown[] }>(srv.origin, carolCookie, 'workforce_list_approvals', { status: 'pending' });
    assert.equal(carolApprovals.data!.approvals.length, 0);
    assert.equal((await mcpCall(srv.origin, carolCookie, 'workforce_list_messages', { channelId })).ok, false);
    assert.equal((await mcpCall(srv.origin, carolCookie, 'workforce_list_workspace_files', { botId, channelId })).ok, false);

    // Viewer CAN read channel messages, CANNOT send messages
    assert.equal((await mcpCall(srv.origin, viewerCookie, 'workforce_list_messages', { channelId })).ok, true);
    assert.equal((await mcpCall(srv.origin, viewerCookie, 'workforce_send_message', { channelId, content: 'hi' })).ok, false);

    // 5. Alice (Owner) lists pending approvals via MCP, gets a valid actionToken, and approves WITH resumeRun: true!
    const aliceApprovals = await mcpCall<{ approvals: Array<{ requestId: string; actionToken: string; inputHash: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_list_approvals',
      { status: 'pending' },
    );
    const aliceAp1 = aliceApprovals.data!.approvals.find((a) => a.requestId === ap1.requestId)!;
    assert.ok(aliceAp1.actionToken.length > 10, 'Admin Alice must receive a valid HMAC actionToken');

    const resolve1 = await mcpCall<{ status: string; receiptId?: string; resumedReply?: { content: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_resolve_approval',
      {
        requestId: aliceAp1.requestId,
        decision: 'approve',
        actionToken: aliceAp1.actionToken,
        inputHash: aliceAp1.inputHash,
        resumeRun: true,
      },
    );
    assert.equal(resolve1.ok, true, `Approval resolution failed: ${resolve1.error}`);
    assert.equal(resolve1.data!.status, 'approved');
    assert.ok(resolve1.data!.resumedReply?.content.includes('Math library written'), 'Run must resume cleanly after approval');

    // 6. Bob lists and reads the written code via MCP workspace tools!
    const filesRes = await mcpCall<{ files: Array<{ path: string }>; scopeKey: string }>(
      srv.origin,
      bobCookie,
      'workforce_list_workspace_files',
      { botId, channelId },
    );
    assert.equal(filesRes.ok, true, `list_workspace_files failed: ${filesRes.error}`);
    assert.deepEqual(filesRes.data!.files.map((f) => f.path), ['src/math.mjs']);

    const readRes = await mcpCall<{ content: string }>(srv.origin, bobCookie, 'workforce_read_workspace_file', {
      botId,
      channelId,
      path: 'src/math.mjs',
    });
    assert.equal(readRes.ok, true);
    assert.ok(readRes.data!.content.includes('export function add(a, b)'));

    // Path traversal attack through MCP workspace reader MUST fail closed
    const traversal = await mcpCall(srv.origin, bobCookie, 'workforce_read_workspace_file', {
      botId,
      channelId,
      path: '../../etc/passwd',
    });
    assert.equal(traversal.ok, false);

    // 7. Bob asks CodeSmith to write tests AND run `node --test` via computer_shell
    const msg2 = await mcpCall<{ pendingApprovals: Array<{ requestId: string; inputHash: string; capability: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_send_message',
      { channelId, content: 'Please write tests and run them now' },
    );
    assert.equal(msg2.ok, true);
    assert.equal(msg2.data!.pendingApprovals.length, 1);
    assert.equal(msg2.data!.pendingApprovals[0]!.capability, 'workspace_write');

    // Alice approves test file write AND resumes -> harness loop then emits computer_shell (which ALSO requires approval!)
    const ap2List = await mcpCall<{ approvals: Array<{ requestId: string; actionToken: string; inputHash: string; capability: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_list_approvals',
      { status: 'pending' },
    );
    const ap2 = ap2List.data!.approvals[0]!;
    const res2 = await mcpCall<{ status: string }>(srv.origin, ownerCookie, 'workforce_resolve_approval', {
      requestId: ap2.requestId,
      decision: 'approve',
      actionToken: ap2.actionToken,
      inputHash: ap2.inputHash,
      resumeRun: true,
    });
    assert.equal(res2.ok, true);

    // Verify computer_shell approval was queued on the resumed turn!
    const ap3List = await mcpCall<{ approvals: Array<{ requestId: string; actionToken: string; inputHash: string; capability: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_list_approvals',
      { status: 'pending' },
    );
    const shellAp = ap3List.data!.approvals.find((a) => a.capability === 'computer_shell');
    assert.ok(shellAp, 'Expected resumed coding turn to pause for computer_shell approval');

    // Approve computer_shell and check computer terminal output via workforce_list_computers!
    const resShell = await mcpCall<{ status: string; resumedReply?: { content: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_resolve_approval',
      {
        requestId: shellAp!.requestId,
        decision: 'approve',
        actionToken: shellAp!.actionToken,
        inputHash: shellAp!.inputHash,
        resumeRun: true,
      },
    );
    assert.equal(resShell.ok, true);
    assert.equal(resShell.data!.status, 'approved');

    const computers = await mcpCall<{ computers: Array<{ botId: string; terminal: Array<{ command: string; exitCode: number }> }> }>(
      srv.origin,
      bobCookie,
      'workforce_list_computers',
    );
    assert.equal(computers.ok, true);
    assert.ok(computers.data!.computers.some((c) => c.botId === botId && c.terminal.some((t) => t.command.includes('node --test'))));

    // 8. Multi-file batch: 2 workspace_write calls in ONE turn! Check how Workforce handles multiple deferred approvals in one turn!
    const batchMsg = await mcpCall<{ pendingApprovals: Array<{ requestId: string; capability: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_send_message',
      { channelId, content: 'Run multi-file batch write' },
    );
    assert.equal(batchMsg.ok, true);
    assert.equal(
      batchMsg.data!.pendingApprovals.length,
      2,
      `Expected BOTH workspace_write approvals in a multi-tool turn, got ${batchMsg.data!.pendingApprovals.length}`,
    );

    // 9. List checkpoints & revert src/math.mjs via MCP!
    const cps = await mcpCall<{ checkpoints: Array<{ id: string; relPath: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_list_checkpoints',
    );
    assert.equal(cps.ok, true);
    const mathCp = cps.data!.checkpoints.find((c) => c.relPath === 'src/math.mjs');
    assert.ok(mathCp, 'Expected checkpoint for src/math.mjs');

    const reverted = await mcpCall<{ restored: boolean; relPath: string }>(
      srv.origin,
      bobCookie,
      'workforce_revert_checkpoint',
      { checkpointId: mathCp!.id },
    );
    assert.equal(reverted.ok, true);
    assert.equal(reverted.data!.restored, true);

    // File should be gone after reverting its initial creation checkpoint
    const readAfterRevert = await mcpCall(srv.origin, bobCookie, 'workforce_read_workspace_file', {
      botId,
      channelId,
      path: 'src/math.mjs',
    });
    assert.equal(readAfterRevert.ok, false);

    // 10. Channel events replay via MCP
    const chEvents = await mcpCall<{ events: unknown[] }>(srv.origin, bobCookie, 'workforce_list_channel_events', {
      channelId,
    });
    assert.equal(chEvents.ok, true);
    assert.ok(chEvents.data!.events.length > 0);
  } finally {
    await srv.close();
    await new Promise<void>((r) => mockLlmServer.close(() => r()));
  }
});

test('MCP E2E 3: Full UI-parity sweep — Teams, Sessions, Passwords, Offboarding, Connectors, Routines, Memory, IdP, Vault, Backup, Bridges, Audit & State', async () => {
  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees', 'approvers'] });
    const teamAdmin = engine.createUser({ displayName: 'Tara Lead', email: 'tara@acme.test', roles: ['team_admin', 'member'], groups: ['all-employees'] });
    const member = engine.createUser({ displayName: 'Bob Dev', email: 'bob@acme.test', roles: ['member'], groups: ['all-employees'] });

    const ownerSess = mintSessionCookie(engine, owner.id);
    const leadSess = mintSessionCookie(engine, teamAdmin.id);
    const bobSess = mintSessionCookie(engine, member.id);

    // Overview, State, Roles, Spend, Guardrails
    const stateRes = await mcpCall<{ orgId: string; roleDefinitions: unknown[] }>(srv.origin, ownerSess.cookie, 'workforce_get_state');
    assert.equal(stateRes.ok, true);
    assert.equal(stateRes.data!.orgId, engine.orgId);

    const rolesRes = await mcpCall<{ roleDefinitions: unknown[]; callerPermissions: { isOwner: boolean } }>(srv.origin, ownerSess.cookie, 'workforce_list_roles');
    assert.equal(rolesRes.ok, true);
    assert.equal(rolesRes.data!.callerPermissions.isOwner, true);
    assert.equal(rolesRes.data!.roleDefinitions.length, 7);

    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_get_spend_summary')).ok, true);
    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_list_channel_guardrails')).ok, true);

    // Teams & Groups (Team Admin creates & updates; cannot delete; Owner deletes)
    const grpCreate = await mcpCall<{ group: { id: string; slug: string } }>(srv.origin, leadSess.cookie, 'workforce_create_group', {
      name: 'Platform Eng',
      memberUserIds: [teamAdmin.id, member.id],
      adminUserIds: [teamAdmin.id],
    });
    assert.equal(grpCreate.ok, true, `create_group failed: ${grpCreate.error}`);
    const groupId = grpCreate.data!.group.id;

    const grpUpdate = await mcpCall<{ group: { name: string } }>(srv.origin, leadSess.cookie, 'workforce_update_group', {
      groupId,
      name: 'Platform Engineering',
    });
    assert.equal(grpUpdate.ok, true);
    assert.equal(grpUpdate.data!.group.name, 'Platform Engineering');

    // Team Admin cannot delete group; Owner can
    assert.equal((await mcpCall(srv.origin, leadSess.cookie, 'workforce_delete_group', { groupId })).ok, false);
    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_delete_group', { groupId })).ok, true);

    // Password & Sessions
    const setPass = await mcpCall(srv.origin, bobSess.cookie, 'workforce_set_password', { newPassword: 'bob-initial-password-2026' });
    assert.equal(setPass.ok, true);
    // Changing password with wrong currentPassword fails
    assert.equal(
      (await mcpCall(srv.origin, bobSess.cookie, 'workforce_set_password', { currentPassword: 'wrong', newPassword: 'new-password-9999' })).ok,
      false,
    );
    // Changing password with correct currentPassword succeeds and keeps current session!
    assert.equal(
      (await mcpCall(srv.origin, bobSess.cookie, 'workforce_set_password', { currentPassword: 'bob-initial-password-2026', newPassword: 'bob-updated-password-2026' })).ok,
      true,
    );
    const sessions = await mcpCall<{ sessions: unknown[] }>(srv.origin, bobSess.cookie, 'workforce_list_user_sessions');
    assert.equal(sessions.ok, true);
    assert.equal(sessions.data!.sessions.length, 1);

    // Member creates a personal bot and channel WITHOUT passing botIds (regression test for old create_channel bug!)
    const bobBot = await mcpCall<{ bot: { id: string } }>(srv.origin, bobSess.cookie, 'workforce_create_bot', {
      name: 'Bob Helper',
      kind: 'personal',
    });
    assert.equal(bobBot.ok, true);
    const ownerPrivateBot = await mcpCall<{ bot: { id: string } }>(srv.origin, ownerSess.cookie, 'workforce_create_bot', {
      name: 'Alice Secret Bot',
      kind: 'personal',
    });
    assert.equal(ownerPrivateBot.ok, true);

    // Bob creating a channel without botIds MUST succeed even though Alice has a private personal bot!
    const bobRoom = await mcpCall<{ channel: { id: string; botIds: string[] } }>(srv.origin, bobSess.cookie, 'workforce_create_channel', {
      name: 'Bob Scratchpad',
    });
    assert.equal(bobRoom.ok, true, `Member create_channel without botIds failed: ${bobRoom.error}`);
    assert.deepEqual(bobRoom.data!.channel.botIds, []);

    // YAML export & import
    const yamlExport = await mcpCall<{ yaml: string }>(srv.origin, bobSess.cookie, 'workforce_export_bot_yaml', {
      botId: bobBot.data!.bot.id,
    });
    assert.equal(yamlExport.ok, true);
    assert.ok(yamlExport.data!.yaml.includes('Bob Helper'));
    const yamlImport = await mcpCall<{ bot: { id: string } }>(srv.origin, bobSess.cookie, 'workforce_import_bot_yaml', {
      yaml: yamlExport.data!.yaml.replace('Bob Helper', 'Bob Helper Clone').replace('bob-helper', 'bob-helper-clone'),
    });
    assert.equal(yamlImport.ok, true);

    // Effective Permissions Inspector
    const effPerm = await mcpCall<{ report: { userId: string } }>(
      srv.origin,
      ownerSess.cookie,
      'workforce_inspect_effective_permissions',
      { userId: member.id, botId: bobBot.data!.bot.id, channelId: bobRoom.data!.channel.id },
    );
    assert.equal(effPerm.ok, true);
    assert.equal(effPerm.data!.report.userId, member.id);

    // Connector Access Request workflow (Bob requests -> Alice approves)
    const accReq = await mcpCall<{ request: { id: string } }>(srv.origin, bobSess.cookie, 'workforce_request_connector_access', {
      botId: bobBot.data!.bot.id,
      connectorId: 'github',
      reason: 'Need GitHub PR checks',
    });
    assert.equal(accReq.ok, true);
    const accList = await mcpCall<{ requests: Array<{ id: string }> }>(srv.origin, ownerSess.cookie, 'workforce_list_connector_access_requests');
    assert.ok(accList.data!.requests.some((r) => r.id === accReq.data!.request.id));
    const accApprove = await mcpCall<{ request: { status: string } }>(
      srv.origin,
      ownerSess.cookie,
      'workforce_approve_connector_access_request',
      { requestId: accReq.data!.request.id },
    );
    assert.equal(accApprove.ok, true);
    assert.equal(accApprove.data!.request.status, 'approved');

    // Memory propose -> list -> review -> delete
    const memPropose = await mcpCall<{ memory: { id: string } }>(srv.origin, bobSess.cookie, 'workforce_propose_memory', {
      botId: bobBot.data!.bot.id,
      scope: 'personal',
      content: 'Prefer strict TypeScript checks.',
    });
    assert.equal(memPropose.ok, true);
    const memReview = await mcpCall<{ memory: { status: string } }>(srv.origin, bobSess.cookie, 'workforce_review_memory', {
      memoryId: memPropose.data!.memory.id,
      status: 'approved',
    });
    assert.equal(memReview.ok, true);
    assert.equal(memReview.data!.memory.status, 'approved');
    const memDelete = await mcpCall<{ deleted: boolean }>(srv.origin, bobSess.cookie, 'workforce_delete_memory', {
      memoryId: memPropose.data!.memory.id,
    });
    assert.equal(memDelete.ok, true);

    // Bridges: configure -> manifest -> update -> remove
    const brCfg = await mcpCall<{ bridge: { id: string } }>(srv.origin, ownerSess.cookie, 'workforce_configure_bridge', {
      provider: 'slack',
      name: 'Eng Slack',
      botId: ownerPrivateBot.data!.bot.id,
      mode: 'socket_mode',
      signingSecret: 'slack-secret-123',
    });
    assert.equal(brCfg.ok, true);
    const brManifest = await mcpCall<{ format: string; manifest: string }>(srv.origin, ownerSess.cookie, 'workforce_get_bridge_manifest', {
      provider: 'slack',
      bridgeId: brCfg.data!.bridge.id,
    });
    assert.equal(brManifest.ok, true);
    assert.equal(brManifest.data!.format, 'yaml');
    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_remove_bridge', { bridgeId: brCfg.data!.bridge.id })).ok, true);

    // IdP: register -> list -> update -> delete
    const idpReg = await mcpCall<{ provider: { id: string } }>(srv.origin, ownerSess.cookie, 'workforce_register_idp_provider', {
      id: 'idp_entra',
      name: 'Entra ID',
      protocol: 'oidc',
      issuerUrl: 'https://login.microsoftonline.com/tenant/v2.0',
      emailDomains: ['acme.test'],
      clientId: 'entra-client',
    });
    assert.equal(idpReg.ok, true);
    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_update_idp_provider', { providerId: 'idp_entra', name: 'Microsoft Entra ID' })).ok, true);
    assert.equal((await mcpCall(srv.origin, ownerSess.cookie, 'workforce_delete_idp_provider', { providerId: 'idp_entra' })).ok, true);

    // Vault secrets (write-only, metadata list never leaks plaintext) & Backup export/restore
    assert.equal(
      (await mcpCall(srv.origin, ownerSess.cookie, 'workforce_set_vault_secret', {
        name: 'GH_TOKEN',
        value: 'ghp_super_secret_token_999',
        allowTargets: ['github'],
      })).ok,
      true,
    );
    const vaultList = await mcpCall<{ secrets: Array<{ name: string }> }>(srv.origin, ownerSess.cookie, 'workforce_list_vault_secrets');
    assert.equal(vaultList.ok, true);
    assert.ok(!JSON.stringify(vaultList.data).includes('ghp_super_secret_token_999'), 'Vault listing must NEVER leak plaintext');

    const backupExp = await mcpCall<{ backup: Record<string, unknown> }>(srv.origin, ownerSess.cookie, 'workforce_export_backup', {
      passphrase: 'strong-mcp-backup-passphrase',
    });
    assert.equal(backupExp.ok, true);
    const backupRes = await mcpCall<{ restored: boolean }>(srv.origin, ownerSess.cookie, 'workforce_restore_backup', {
      backup: backupExp.data!.backup,
      passphrase: 'strong-mcp-backup-passphrase',
    });
    assert.equal(backupRes.ok, true);

    // Query audit + verify audit chain + export audit
    const qAudit = await mcpCall<{ events: unknown[] }>(srv.origin, ownerSess.cookie, 'workforce_query_audit', { limit: 20 });
    assert.equal(qAudit.ok, true);
    assert.ok(qAudit.data!.events.length > 0);
    const verifyChain = await mcpCall<{ valid: boolean }>(srv.origin, ownerSess.cookie, 'workforce_verify_audit_chain');
    assert.equal(verifyChain.ok, true);
    assert.equal(verifyChain.data!.valid, true);

    // Offboard Bob via MCP -> Bob's existing MCP session MUST immediately be rejected with HTTP 401!
    const offboard = await mcpCall<{ offboarded: boolean }>(srv.origin, ownerSess.cookie, 'workforce_offboard_user', {
      userId: member.id,
    });
    assert.equal(offboard.ok, true);
    assert.equal(offboard.data!.offboarded, true);

    const bobAfterOffboard = await mcpRpc(srv.origin, bobSess.cookie, 'tools/list');
    assert.equal(bobAfterOffboard.status, 401, 'Offboarded user MCP session must immediately return 401');
  } finally {
    await srv.close();
  }
});

test('MCP E2E 4: Sibling multi-approval propagation, .harness block, Take Control, Priority-50 coding escalation, receipt reversal, handoffs & routines', async () => {
  const observedResumedToolMessages: Array<{ role: string; content: string }> = [];
  const mockLlm = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      messages: Array<{ role: string; content: string }>;
    };
    const toolMsgs = body.messages.filter((m) => m.role === 'tool');
    const lastUser = [...body.messages].reverse().find((m) => m.role === 'user')?.content ?? '';
    let choiceMessage: Record<string, unknown>;
    if (lastUser.includes('two-file-sibling-test') && toolMsgs.length === 0) {
      choiceMessage = {
        role: 'assistant',
        content: 'Writing sibling files.',
        tool_calls: [
          { id: 'tc_sib_1', type: 'function', function: { name: 'workspace_write', arguments: JSON.stringify({ path: 'sib/one.js', content: 'export const one = 1;\n' }) } },
          { id: 'tc_sib_2', type: 'function', function: { name: 'workspace_write', arguments: JSON.stringify({ path: 'sib/two.js', content: 'export const two = 2;\n' }) } },
        ],
      };
    } else if (lastUser.includes('two-file-sibling-test') && toolMsgs.length >= 2) {
      observedResumedToolMessages.push(...toolMsgs);
      choiceMessage = { role: 'assistant', content: 'Both sibling files observed cleanly!' };
    } else if (lastUser.includes('fast-write') && toolMsgs.length === 0) {
      choiceMessage = {
        role: 'assistant',
        content: 'Writing fast file.',
        tool_calls: [
          { id: 'tc_fast_1', type: 'function', function: { name: 'workspace_write', arguments: JSON.stringify({ path: 'fast/app.js', content: 'console.log("hi");\n' }) } },
        ],
      };
    } else if (lastUser.includes('browse-external') && toolMsgs.length === 0) {
      choiceMessage = {
        role: 'assistant',
        content: 'Browsing external docs.',
        tool_calls: [
          { id: 'tc_nav_1', type: 'function', function: { name: 'computer_navigate', arguments: JSON.stringify({ url: 'https://docs.grantbound.com/guide' }) } },
        ],
      };
    } else {
      choiceMessage = { role: 'assistant', content: 'Done.' };
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        id: 'cmpl_e2e4',
        object: 'chat.completion',
        choices: [{ index: 0, message: choiceMessage, finish_reason: choiceMessage.tool_calls ? 'tool_calls' : 'stop' }],
        usage: { prompt_tokens: 40, completion_tokens: 20, total_tokens: 60 },
      }),
    );
  });
  await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', () => r()));
  const llmPort = (mockLlm.address() as AddressInfo).port;

  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees', 'approvers'] });
    const secAdmin = engine.createUser({ displayName: 'Sam SecAdmin', email: 'sam@acme.test', roles: ['security_admin', 'member'], groups: ['all-employees'] });
    const ownerCookie = mintSessionCookie(engine, owner.id).cookie;
    const secCookie = mintSessionCookie(engine, secAdmin.id).cookie;

    assert.equal(
      (await mcpCall(srv.origin, ownerCookie, 'workforce_add_model', {
        id: 'e2e4-llm',
        provider: 'vllm',
        model: 'coder-v2',
        baseUrl: `http://127.0.0.1:${llmPort}/v1`,
        sovereignVpcOnly: true,
        makeDefault: true,
      })).ok,
      true,
    );

    const bot1 = (await mcpCall<{ bot: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_bot', {
      name: 'Coder Alpha',
      kind: 'specialist',
      egressAllowlist: ['docs.grantbound.com'],
      allowedCapabilities: ['workspace_read', 'workspace_write', 'workspace_delete', 'computer_navigate', 'computer_shell', 'bot_handoff'],
      createDirectChannel: false,
    })).data!.bot;

    const bot2 = (await mcpCall<{ bot: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_bot', {
      name: 'Reviewer Beta',
      kind: 'specialist',
      allowedCapabilities: ['workspace_read'],
      createDirectChannel: false,
    })).data!.bot;

    // 1. Multi-approval sibling propagation test
    const strictCh = (await mcpCall<{ channel: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_channel', {
      name: '#strict-sib',
      kind: 'shared_bot',
      memberUserIds: [owner.id],
      botIds: [bot1.id, bot2.id],
      permissions: { requireApprovalForAllWrites: true, allowBotHandoffs: false },
    })).data!.channel;

    const sibMsg = await mcpCall<{ pendingApprovals: Array<{ requestId: string; actionToken: string; inputHash: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_send_message',
      { channelId: strictCh.id, content: 'Run two-file-sibling-test' },
    );
    assert.equal(sibMsg.ok, true);
    assert.equal(sibMsg.data!.pendingApprovals.length, 2);

    // Approve sibling #1 (no resume yet since sibling #2 is still pending)
    const [apA, apB] = sibMsg.data!.pendingApprovals;
    const resA = await mcpCall<{ status: string; resumedReply?: unknown }>(srv.origin, ownerCookie, 'workforce_resolve_approval', {
      requestId: apA!.requestId,
      decision: 'approve',
      actionToken: apA!.actionToken,
      inputHash: apA!.inputHash,
      resumeRun: true,
    });
    assert.equal(resA.ok, true);
    assert.equal(resA.data!.resumedReply, undefined, 'Must wait for sibling #2 before resuming');

    // Approve sibling #2 -> NOW resumes, and resumed LLM must see BOTH real tool results (zero pending placeholders!)
    const resB = await mcpCall<{ status: string; resumedReply?: { content: string } }>(srv.origin, ownerCookie, 'workforce_resolve_approval', {
      requestId: apB!.requestId,
      decision: 'approve',
      actionToken: apB!.actionToken,
      inputHash: apB!.inputHash,
      resumeRun: true,
    });
    assert.equal(resB.ok, true);
    assert.ok(resB.data!.resumedReply?.content.includes('Both sibling files observed cleanly'));
    assert.equal(observedResumedToolMessages.length, 2);
    for (const tm of observedResumedToolMessages) {
      assert.ok(!tm.content.includes('awaiting_approval'), `Sibling checkpoint still had stale pending placeholder: ${tm.content}`);
    }

    // 2. Direct access to internal .harness/ via MCP workspace reader MUST fail closed!
    const harnessRead = await mcpCall(srv.origin, ownerCookie, 'workforce_read_workspace_file', {
      botId: bot1.id,
      channelId: strictCh.id,
      path: '.harness/sessions/any.jsonl',
    });
    assert.equal(harnessRead.ok, false);
    assert.ok(harnessRead.error?.includes('SANDBOX_HARNESS_DENIED'));

    // 3. Channel with allowBotHandoffs: false blocks workforce_handoff!
    const blockedHandoff = await mcpCall<{ allowed: boolean; reason?: string }>(srv.origin, ownerCookie, 'workforce_handoff', {
      channelId: strictCh.id,
      fromBotId: bot1.id,
      targetBotId: bot2.id,
      objective: 'Review sib/one.js',
    });
    assert.equal(blockedHandoff.ok, true);
    assert.equal(blockedHandoff.data?.allowed, false, 'Handoff must be denied when allowBotHandoffs is false');
    assert.equal(blockedHandoff.data?.reason, 'HANDOFF_DISABLED_IN_CHANNEL');

    // 4. Fast channel (no write approval) -> fast write -> reverse receipt natively -> browse external -> P50 arms -> subsequent write escalates!
    const fastCh = (await mcpCall<{ channel: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_channel', {
      name: '#fast-dev',
      kind: 'shared_bot',
      memberUserIds: [owner.id],
      botIds: [bot1.id, bot2.id],
      permissions: { requireApprovalForAllWrites: false, allowBotHandoffs: true },
    })).data!.channel;

    const fastWrite = await mcpCall<{ pendingApprovals: unknown[] }>(srv.origin, ownerCookie, 'workforce_send_message', {
      channelId: fastCh.id,
      content: 'Please do fast-write now',
    });
    assert.equal(fastWrite.ok, true);
    assert.equal(fastWrite.data!.pendingApprovals.length, 0, 'Fast channel should allow direct write before P50');

    // Reverse the workspace_write receipt via MCP workforce_reverse_receipt!
    const writeAudits = await mcpCall<{ events: Array<{ capability: string; receiptId?: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_query_audit',
      { channelId: fastCh.id, capability: 'workspace_write' },
    );
    const receiptId = writeAudits.data!.events.find((e) => e.receiptId)?.receiptId;
    assert.ok(receiptId, 'Expected Grantbound receiptId for workspace_write');
    const rev = await mcpCall<{ reversed: boolean }>(srv.origin, ownerCookie, 'workforce_reverse_receipt', { receiptId });
    assert.equal(rev.ok, true);
    assert.equal(rev.data!.reversed, true);

    // Browse external URL -> arms Priority-50 external-input guardrail -> visible via workforce_list_channel_guardrails!
    await mcpCall(srv.origin, ownerCookie, 'workforce_send_message', {
      channelId: fastCh.id,
      content: 'Please browse-external docs',
    });
    const guardrails = await mcpCall<{ guardrails: Array<{ channelId: string; armed: boolean }> }>(
      srv.origin,
      ownerCookie,
      'workforce_list_channel_guardrails',
    );
    assert.ok(guardrails.data!.guardrails.some((g) => g.channelId === fastCh.id && g.armed));

    // Now the SAME fast-write prompt MUST escalate to human approval under Priority-50!
    const escalatedWrite = await mcpCall<{ pendingApprovals: Array<{ capability: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_send_message',
      { channelId: fastCh.id, content: 'Please do fast-write again after external browse' },
    );
    assert.equal(escalatedWrite.ok, true);
    assert.equal(escalatedWrite.data!.pendingApprovals.length, 1, 'Priority-50 must escalate write after external browse');

    // 5. Take Control lock & release via MCP
    const scopeKey = `channel_${fastCh.id}`;
    const take = await mcpCall<{ computer: { controlledByUserId: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_take_computer_control',
      { botId: bot1.id, scopeKey },
    );
    assert.equal(take.ok, true);
    assert.equal(take.data!.computer.controlledByUserId, owner.id);
    const rel = await mcpCall<{ computer: { controlledByUserId?: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_release_computer_control',
      { botId: bot1.id, scopeKey },
    );
    assert.equal(rel.ok, true);
    assert.equal(rel.data!.computer.controlledByUserId, undefined);

    // 6. Routines CRUD & Security Admin org-wide Kill Switch / Resume via MCP
    const rt = (await mcpCall<{ routine: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_routine', {
      name: 'Nightly Code Audit',
      botId: bot2.id,
      channelId: fastCh.id,
      triggerKind: 'cron',
      cronExpression: '0 2 * * *',
      timezone: 'UTC',
      prompt: 'Summarize recent commits.',
    })).data!.routine;
    assert.equal((await mcpCall(srv.origin, ownerCookie, 'workforce_toggle_routine', { routineId: rt.id, enabled: false })).ok, true);
    assert.equal((await mcpCall(srv.origin, ownerCookie, 'workforce_update_routine', { routineId: rt.id, enabled: true, name: 'Nightly Code Review' })).ok, true);
    assert.equal((await mcpCall(srv.origin, ownerCookie, 'workforce_run_routine', { routineId: rt.id })).ok, true);
    assert.equal((await mcpCall(srv.origin, ownerCookie, 'workforce_delete_routine', { routineId: rt.id })).ok, true);

    assert.equal((await mcpCall(srv.origin, secCookie, 'workforce_pause_all_bots')).ok, true);
    assert.equal((await mcpCall(srv.origin, secCookie, 'workforce_resume_all_bots')).ok, true);
  } finally {
    await srv.close();
    await new Promise<void>((r) => mockLlm.close(() => r()));
  }
});

test('MCP E2E 5: Full coding toolset (workspace_list/grep/edit, upload, Priority-50 edit escalation), sovereign openai-compat loopback & real subprocess-jail node --test', async () => {
  const observedToolOutputs: Array<{ content: string }> = [];
  let llmCalls = 0;

  const mockLlm = createServer(async (req, res) => {
    llmCalls += 1;
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      messages: Array<{ role: string; content: string; tool_call_id?: string }>;
    };
    const lastUser = [...body.messages].reverse().find((m) => m.role === 'user')?.content ?? '';
    const lastUserIdx = body.messages.map((m) => m.role).lastIndexOf('user');
    const toolMsgs = body.messages.slice(lastUserIdx + 1).filter((m) => m.role === 'tool');
    for (const tm of toolMsgs) observedToolOutputs.push({ content: tm.content });

    let msg: Record<string, unknown>;
    if (lastUser.includes('inspect-patch-test')) {
      if (toolMsgs.length === 0) {
        msg = {
          role: 'assistant',
          content: 'Listing and grepping the workspace first.',
          tool_calls: [
            { id: 'c_list', type: 'function', function: { name: 'workspace_list', arguments: JSON.stringify({}) } },
            { id: 'c_grep', type: 'function', function: { name: 'workspace_grep', arguments: JSON.stringify({ query: 'BUGGY_MULTIPLIER' }) } },
          ],
        };
      } else if (toolMsgs.length === 2) {
        msg = {
          role: 'assistant',
          content: 'Applying targeted patch via workspace_edit.',
          tool_calls: [
            {
              id: 'c_edit',
              type: 'function',
              function: {
                name: 'workspace_edit',
                arguments: JSON.stringify({
                  path: 'src/calc.mjs',
                  oldText: 'return a + b; // BUGGY_MULTIPLIER',
                  newText: 'return a * b;',
                }),
              },
            },
          ],
        };
      } else if (toolMsgs.length === 3) {
        msg = {
          role: 'assistant',
          content: 'Running real node --test inside subprocess-jail.',
          tool_calls: [
            {
              id: 'c_shell',
              type: 'function',
              function: { name: 'computer_shell', arguments: JSON.stringify({ command: 'node --test test/calc.test.mjs' }) },
            },
          ],
        };
      } else {
        msg = {
          role: 'assistant',
          content: `Patched and verified calc tests (${toolMsgs.length} tool outputs).`,
        };
      }
    } else if (lastUser.includes('browse-external-then-edit') && toolMsgs.length === 0) {
      msg = {
        role: 'assistant',
        content: 'Browsing external reference.',
        tool_calls: [
          {
            id: 'c_nav_ext',
            type: 'function',
            function: { name: 'computer_navigate', arguments: JSON.stringify({ url: 'https://external.example.org/spec' }) },
          },
        ],
      };
    } else if (lastUser.includes('edit-after-p50') && toolMsgs.length === 0) {
      msg = {
        role: 'assistant',
        content: 'Attempting targeted edit after external input.',
        tool_calls: [
          {
            id: 'c_edit_p50',
            type: 'function',
            function: {
              name: 'workspace_edit',
              arguments: JSON.stringify({
                path: 'src/calc.mjs',
                oldText: 'return a * b;',
                newText: 'return a * b * 1;',
              }),
            },
          },
        ],
      };
    } else {
      msg = { role: 'assistant', content: `Done (${toolMsgs.length} tool outputs).` };
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        id: `cmpl_e2e5_${llmCalls}`,
        object: 'chat.completion',
        choices: [{ index: 0, message: msg, finish_reason: msg.tool_calls ? 'tool_calls' : 'stop' }],
        usage: { prompt_tokens: 40, completion_tokens: 20, total_tokens: 60 },
      }),
    );
  });
  await new Promise<void>((r) => mockLlm.listen(0, '127.0.0.1', () => r()));
  const llmPort = (mockLlm.address() as AddressInfo).port;

  // Use real subprocess-jail driver (NOT simulated!) to verify actual `node --test` execution
  const engine = new WorkforceEngine({
    dataDir: ':memory:',
    sandboxDriver: 'subprocess-jail',
    allowUnsandboxedSubprocess: true,
  });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees'] });
    const ownerCookie = mintSessionCookie(engine, owner.id).cookie;

    // 1. Register openai-compat endpoint on HTTP loopback with sovereignVpcOnly: true (verifies loopback fix!)
    const modelRes = await mcpCall<{ endpoint: { id: string } }>(srv.origin, ownerCookie, 'workforce_add_model', {
      label: 'Sovereign Local OpenAI-Compat',
      provider: 'openai-compat',
      baseUrl: `http://127.0.0.1:${llmPort}/v1`,
      model: 'qwen-local-coder',
      sovereignVpcOnly: true,
      setAsDefault: true,
    });
    assert.equal(modelRes.ok, true, `sovereign openai-compat loopback failed: ${modelRes.error}`);

    const bot = (await mcpCall<{ bot: { id: string; allowedCapabilities: string[] } }>(srv.origin, ownerCookie, 'workforce_create_bot', {
      name: 'PatchBot',
      kind: 'specialist',
      modelEndpointId: modelRes.data!.endpoint.id,
      egressPolicy: 'allowlist_only',
      egressAllowlist: ['external.example.org'],
      allowedCapabilities: [
        'workspace_list',
        'workspace_grep',
        'workspace_read',
        'workspace_write',
        'workspace_edit',
        'computer_shell',
        'computer_navigate',
      ],
      createDirectChannel: false,
    })).data!.bot;

    const ch = (await mcpCall<{ channel: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_channel', {
      name: '#patch-lab',
      kind: 'shared_bot',
      memberUserIds: [owner.id],
      botIds: [bot.id],
      permissions: { requireApprovalForAllWrites: false },
    })).data!.channel;

    // 2. Seed files directly into the coworker workspace via governed MCP workforce_upload_workspace_file
    const up1 = await mcpCall<{ path: string; checkpointId: string }>(srv.origin, ownerCookie, 'workforce_upload_workspace_file', {
      botId: bot.id,
      channelId: ch.id,
      path: 'src/calc.mjs',
      content: 'export function multiply(a, b) {\n  return a + b; // BUGGY_MULTIPLIER\n}\n',
    });
    assert.equal(up1.ok, true, `upload calc.mjs failed: ${up1.error}`);
    assert.ok(up1.data!.checkpointId);

    const up2 = await mcpCall<{ path: string }>(srv.origin, ownerCookie, 'workforce_upload_workspace_file', {
      botId: bot.id,
      channelId: ch.id,
      path: 'test/calc.test.mjs',
      content: [
        "import assert from 'node:assert/strict';",
        "import test from 'node:test';",
        "import { multiply } from '../src/calc.mjs';",
        "test('multiply works', () => { assert.equal(multiply(6, 7), 42); });",
        '',
      ].join('\n'),
    });
    assert.equal(up2.ok, true, `upload calc.test.mjs failed: ${up2.error}`);

    // 3. Direct unit safety checks on sandbox grepFiles (ReDoS rejection) & editFile (non-unique rejection)
    const scopeKey = `channel_${ch.id}`;
    assert.throws(
      () => engine.sandbox.grepFiles(bot.id, scopeKey, '(a+)+b', { isRegex: true }),
      /GREP_UNSAFE_REGEX/,
    );
    assert.throws(
      () => engine.sandbox.editFile(bot.id, scopeKey, 'src/calc.mjs', 'a', 'x'),
      /EDIT_NOT_UNIQUE/,
    );

    // 4. Ask PatchBot to list -> grep -> edit -> run real `node --test test/calc.test.mjs`
    const runRes = await mcpCall<{ pendingApprovals: Array<{ requestId: string; capability: string; actionToken: string; inputHash: string }> }>(
      srv.origin,
      ownerCookie,
      'workforce_send_message',
      { channelId: ch.id, content: 'Please inspect-patch-test the calculator now' },
    );
    assert.equal(runRes.ok, true, `send_message failed: ${runRes.error}`);
    // workspace_list, workspace_grep, workspace_edit ran automatically; computer_shell pauses for human approval!
    assert.equal(runRes.data!.pendingApprovals.length, 1);
    assert.equal(runRes.data!.pendingApprovals[0]!.capability, 'computer_shell');

    // Verify workspace_list and workspace_grep returned real structured data
    assert.ok(observedToolOutputs.some((t) => t.content.includes('src/calc.mjs')));
    assert.ok(observedToolOutputs.some((t) => t.content.includes('BUGGY_MULTIPLIER')));

    // Verify src/calc.mjs was patched by workspace_edit
    const patchedFile = await mcpCall<{ content: string }>(srv.origin, ownerCookie, 'workforce_read_workspace_file', {
      botId: bot.id,
      channelId: ch.id,
      path: 'src/calc.mjs',
    });
    assert.equal(patchedFile.ok, true);
    assert.ok(patchedFile.data!.content.includes('return a * b;'));
    assert.ok(!patchedFile.data!.content.includes('BUGGY_MULTIPLIER'));

    // Approve computer_shell -> real `node --test test/calc.test.mjs` executes in subprocess-jail!
    const shellAp = runRes.data!.pendingApprovals[0]!;
    const shellApproved = await mcpCall<{ status: string; resumedReply?: { content: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_resolve_approval',
      {
        requestId: shellAp.requestId,
        decision: 'approve',
        actionToken: shellAp.actionToken,
        inputHash: shellAp.inputHash,
        resumeRun: true,
      },
    );
    assert.equal(shellApproved.ok, true);
    assert.equal(shellApproved.data!.status, 'approved');

    // Inspect real terminal stdout & exitCode === 0 from subprocess-jail!
    const comps = await mcpCall<{ computers: Array<{ botId: string; driver: string; terminal: Array<{ command: string; output: string; exitCode: number }> }> }>(
      srv.origin,
      ownerCookie,
      'workforce_list_computers',
    );
    assert.equal(comps.ok, true);
    const botComp = comps.data!.computers.find((c) => c.botId === bot.id);
    assert.ok(botComp, 'Expected subprocess-jail computer snapshot');
    assert.equal(botComp!.driver, 'subprocess-jail');
    const testRun = botComp!.terminal.find((t) => t.command.includes('node --test test/calc.test.mjs'));
    assert.ok(testRun, 'Expected node --test command in terminal history');
    assert.equal(testRun!.exitCode, 0, `Expected node --test exitCode 0, got ${testRun!.exitCode}: ${testRun!.output}`);
    assert.ok(testRun!.output.includes('pass 1') || testRun!.output.includes('ok 1'), `Expected real TAP test pass output, got: ${testRun!.output}`);

    // 5. Verify Priority-50 arms on external browse AND escalates workspace_edit to human approval!
    await mcpCall(srv.origin, ownerCookie, 'workforce_send_message', {
      channelId: ch.id,
      content: 'Please browse-external-then-edit',
    });
    const p50Edit = await mcpCall<{ pendingApprovals: Array<{ capability: string; guardrailTriggered: boolean }> }>(
      srv.origin,
      ownerCookie,
      'workforce_send_message',
      { channelId: ch.id, content: 'Please edit-after-p50' },
    );
    assert.equal(p50Edit.ok, true);
    assert.equal(p50Edit.data!.pendingApprovals.length, 1, 'Priority-50 must escalate workspace_edit to human review');
    assert.equal(p50Edit.data!.pendingApprovals[0]!.capability, 'workspace_edit');
    assert.equal(p50Edit.data!.pendingApprovals[0]!.guardrailTriggered, true);

    // 6. Verify workspace_edit created a reversible checkpoint and reverting restores the pre-edit file
    const cps = await mcpCall<{ checkpoints: Array<{ id: string; relPath: string }> }>(srv.origin, ownerCookie, 'workforce_list_checkpoints');
    const editCp = cps.data!.checkpoints.find((c) => c.relPath === 'src/calc.mjs');
    assert.ok(editCp);
    const rev = await mcpCall<{ restored: boolean }>(srv.origin, ownerCookie, 'workforce_revert_checkpoint', {
      checkpointId: editCp!.id,
    });
    assert.equal(rev.ok, true);
    assert.equal(rev.data!.restored, true);
    const afterRevert = await mcpCall<{ content: string }>(srv.origin, ownerCookie, 'workforce_read_workspace_file', {
      botId: bot.id,
      channelId: ch.id,
      path: 'src/calc.mjs',
    });
    assert.ok(afterRevert.data!.content.includes('BUGGY_MULTIPLIER'));
  } finally {
    await srv.close();
    await new Promise<void>((r) => mockLlm.close(() => r()));
  }
});

test('MCP E2E 6: Workspace Lifecycle Cleanup (30-day default), Compressed Searchable Archives, Inspection, Recovery & Multi-User Scoping', async () => {
  assert.equal(WORKFORCE_MCP_TOOLS.length, 108, `Expected 108 MCP tools, got ${WORKFORCE_MCP_TOOLS.length}`);

  const engine = new WorkforceEngine({ dataDir: ':memory:', allowSimulated: true });
  const srv = await startServer(engine);
  try {
    const owner = engine.createUser({ displayName: 'Alice Owner', email: 'alice@acme.test', roles: ['owner', 'admin', 'member'], groups: ['all-employees'] });
    const secAdmin = engine.createUser({ displayName: 'Sam SecAdmin', email: 'sam@acme.test', roles: ['security_admin', 'member'], groups: ['all-employees'] });
    const bob = engine.createUser({ displayName: 'Bob Dev', email: 'bob@acme.test', roles: ['member'], groups: ['all-employees'] });
    const carol = engine.createUser({ displayName: 'Carol Other', email: 'carol@acme.test', roles: ['member'], groups: ['all-employees'] });
    const viewer = engine.createUser({ displayName: 'Vic Viewer', email: 'vic@acme.test', roles: ['viewer'], groups: ['all-employees'] });

    const ownerCookie = mintSessionCookie(engine, owner.id).cookie;
    const secCookie = mintSessionCookie(engine, secAdmin.id).cookie;
    const bobCookie = mintSessionCookie(engine, bob.id).cookie;
    const carolCookie = mintSessionCookie(engine, carol.id).cookie;
    const viewerCookie = mintSessionCookie(engine, viewer.id).cookie;

    // 1. Default retention policy must be 30 days, enabled=true, cleanupIntervalHours=24 (via MCP + REST)
    const defaultPol = await mcpCall<{ policy: { enabled: boolean; inactiveDaysBeforeArchive: number; cleanupIntervalHours: number } }>(
      srv.origin,
      ownerCookie,
      'workforce_get_workspace_retention',
    );
    assert.equal(defaultPol.ok, true);
    assert.equal(defaultPol.data!.policy.enabled, true);
    assert.equal(defaultPol.data!.policy.inactiveDaysBeforeArchive, 30);
    assert.equal(defaultPol.data!.policy.cleanupIntervalHours, 24);

    const restPolRes = await fetch(`${srv.origin}/api/v1/orgs/default/workspaces/retention`, {
      headers: { Cookie: ownerCookie },
    });
    assert.equal(restPolRes.status, 200);
    const restPol = (await restPolRes.json()) as { policy: { inactiveDaysBeforeArchive: number } };
    assert.equal(restPol.policy.inactiveDaysBeforeArchive, 30);

    // 2. Non-admin Member cannot update retention, trigger org cleanup, or delete archives; Viewer cannot upload
    assert.equal(
      (await mcpCall(srv.origin, bobCookie, 'workforce_update_workspace_retention', { inactiveDaysBeforeArchive: 7 })).ok,
      false,
    );
    assert.equal((await mcpCall(srv.origin, bobCookie, 'workforce_run_workspace_cleanup')).ok, false);
    assert.equal(
      (await mcpCall(srv.origin, bobCookie, 'workforce_delete_workspace_archive', { archiveId: 'arch_fake' })).ok,
      false,
    );

    // 3. Create shared coder bot and seed two workspaces: Bob's (aged 35 days) and Alice's (fresh today)
    const bot = (await mcpCall<{ bot: { id: string } }>(srv.origin, ownerCookie, 'workforce_create_bot', {
      name: 'ArchiveBot',
      kind: 'specialist',
      createDirectChannel: false,
    })).data!.bot;
    await mcpCall(srv.origin, ownerCookie, 'workforce_share_bot', { botId: bot.id, targetType: 'org', targetId: 'default' });

    assert.equal(
      (await mcpCall(srv.origin, viewerCookie, 'workforce_upload_workspace_file', {
        botId: bot.id,
        path: 'blocked.txt',
        content: 'nope',
      })).ok,
      false,
    );

    const bobUpload = await mcpCall(srv.origin, bobCookie, 'workforce_upload_workspace_file', {
      botId: bot.id,
      path: 'src/legacy-billing.ts',
      content: 'export const BILLING_CODE = "UNIQUE_BILLING_TOKEN_2026";\n',
    });
    assert.equal(bobUpload.ok, true);

    const aliceUpload = await mcpCall(srv.origin, ownerCookie, 'workforce_upload_workspace_file', {
      botId: bot.id,
      path: 'src/fresh-work.ts',
      content: 'export const FRESH = true;\n',
    });
    assert.equal(aliceUpload.ok, true);

    // Backdate Bob's workspace file to 35 days ago (past the 30-day default retention window)
    const bobScope = `user_${bob.id}`;
    const bobRoot = engine.sandbox.sandboxRoot(bot.id, bobScope);
    const oldDate = new Date(Date.now() - 35 * 86_400_000);
    utimesSync(join(bobRoot, 'src', 'legacy-billing.ts'), oldDate, oldDate);
    utimesSync(join(bobRoot, 'src'), oldDate, oldDate);
    utimesSync(bobRoot, oldDate, oldDate);

    // Verify both workspaces are currently active
    const activeBefore = await mcpCall<{ workspaces: Array<{ botId: string; scopeKey: string }> }>(
      srv.origin,
      secCookie,
      'workforce_list_active_workspaces',
    );
    assert.equal(activeBefore.ok, true);
    assert.equal(activeBefore.data!.workspaces.length, 2);

    // 4. Security Admin runs cleanup sweep -> Bob's 35-day-old workspace is archived; Alice's fresh workspace stays active!
    const sweep = await mcpCall<{
      checked: number;
      archived: Array<{ id: string; scopeKey: string; fileCount: number }>;
      skippedActive: number;
    }>(srv.origin, secCookie, 'workforce_run_workspace_cleanup');
    assert.equal(sweep.ok, true, `cleanup failed: ${sweep.error}`);
    assert.equal(sweep.data!.checked, 2);
    assert.equal(sweep.data!.archived.length, 1);
    assert.equal(sweep.data!.archived[0]!.scopeKey, bobScope);
    assert.equal(sweep.data!.skippedActive, 1);
    const bobArchiveId = sweep.data!.archived[0]!.id;

    // Active workspaces now contain ONLY Alice's fresh workspace (Bob's was removed from active storage)
    const activeAfter = await mcpCall<{ workspaces: Array<{ scopeKey: string }> }>(
      srv.origin,
      secCookie,
      'workforce_list_active_workspaces',
    );
    assert.equal(activeAfter.data!.workspaces.length, 1);
    assert.equal(activeAfter.data!.workspaces[0]!.scopeKey, `user_${owner.id}`);

    // Bob reading his active workspace file now fails because it was moved to archive
    assert.equal(
      (await mcpCall(srv.origin, bobCookie, 'workforce_read_workspace_file', {
        botId: bot.id,
        path: 'src/legacy-billing.ts',
      })).ok,
      false,
    );

    // 5. Search archives by content token -> Bob & SecAdmin find it; unrelated Carol gets 0 results!
    const bobSearch = await mcpCall<{ archives: Array<{ id: string; scopeKey: string }> }>(
      srv.origin,
      bobCookie,
      'workforce_search_workspace_archives',
      { q: 'UNIQUE_BILLING_TOKEN_2026' },
    );
    assert.equal(bobSearch.ok, true);
    assert.equal(bobSearch.data!.archives.length, 1);
    assert.equal(bobSearch.data!.archives[0]!.id, bobArchiveId);

    const carolSearch = await mcpCall<{ archives: unknown[] }>(
      srv.origin,
      carolCookie,
      'workforce_search_workspace_archives',
      { q: 'UNIQUE_BILLING_TOKEN_2026' },
    );
    assert.equal(carolSearch.ok, true);
    assert.equal(carolSearch.data!.archives.length, 0, 'Unrelated user Carol must never see Bob archived workspace');

    // Carol also cannot read Bob's archived file directly
    assert.equal(
      (await mcpCall(srv.origin, carolCookie, 'workforce_read_archived_workspace_file', {
        archiveId: bobArchiveId,
        path: 'src/legacy-billing.ts',
      })).ok,
      false,
    );

    // 6. Inspect archived file directly without restoring
    const inspected = await mcpCall<{ content: string; path: string }>(
      srv.origin,
      bobCookie,
      'workforce_read_archived_workspace_file',
      { archiveId: bobArchiveId, path: 'src/legacy-billing.ts' },
    );
    assert.equal(inspected.ok, true);
    assert.ok(inspected.data!.content.includes('UNIQUE_BILLING_TOKEN_2026'));

    // 7. Restore Bob's workspace from archive -> verify file returns to active workspace & restoredAt is recorded
    const restored = await mcpCall<{ archive: { restoredAt?: string }; restoredFiles: number }>(
      srv.origin,
      bobCookie,
      'workforce_restore_workspace_archive',
      { archiveId: bobArchiveId },
    );
    assert.equal(restored.ok, true, `restore failed: ${restored.error}`);
    assert.equal(restored.data!.restoredFiles, 1);
    assert.ok(restored.data!.archive.restoredAt);

    const readRecovered = await mcpCall<{ content: string }>(srv.origin, bobCookie, 'workforce_read_workspace_file', {
      botId: bot.id,
      path: 'src/legacy-billing.ts',
    });
    assert.equal(readRecovered.ok, true);
    assert.ok(readRecovered.data!.content.includes('UNIQUE_BILLING_TOKEN_2026'));

    // 8. Update retention policy (14 days, 6 hours) + verify persisted + manual archive + admin delete
    const updatedPol = await mcpCall<{ policy: { inactiveDaysBeforeArchive: number; cleanupIntervalHours: number } }>(
      srv.origin,
      secCookie,
      'workforce_update_workspace_retention',
      { enabled: true, inactiveDaysBeforeArchive: 14, cleanupIntervalHours: 6 },
    );
    assert.equal(updatedPol.ok, true);
    assert.equal(updatedPol.data!.policy.inactiveDaysBeforeArchive, 14);
    assert.equal(updatedPol.data!.policy.cleanupIntervalHours, 6);

    const manualArch = await mcpCall<{ archive: { id: string; reason: string } }>(
      srv.origin,
      ownerCookie,
      'workforce_archive_workspace',
      { botId: bot.id },
    );
    assert.equal(manualArch.ok, true);
    assert.equal(manualArch.data!.archive.reason, 'manual');

    const delRes = await mcpCall<{ deleted: boolean }>(srv.origin, secCookie, 'workforce_delete_workspace_archive', {
      archiveId: manualArch.data!.archive.id,
    });
    assert.equal(delRes.ok, true);
    assert.equal(delRes.data!.deleted, true);

    // State endpoint reflects updated retention policy and remaining archive
    const state = await mcpCall<{
      workspaceRetention: { inactiveDaysBeforeArchive: number; cleanupIntervalHours: number };
      workspaceArchives: Array<{ id: string }>;
    }>(srv.origin, ownerCookie, 'workforce_get_state');
    assert.equal(state.ok, true);
    assert.equal(state.data!.workspaceRetention.inactiveDaysBeforeArchive, 14);
    assert.equal(state.data!.workspaceRetention.cleanupIntervalHours, 6);
    assert.ok(state.data!.workspaceArchives.some((a) => a.id === bobArchiveId));
    assert.ok(!state.data!.workspaceArchives.some((a) => a.id === manualArch.data!.archive.id));
  } finally {
    await srv.close();
  }
});


