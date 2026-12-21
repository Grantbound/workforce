import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { defineCapability, denyByDefault, type Capability, type Subject } from '@grantbound/core';
import { ModelRouter, type ModelTurnRequest, type ModelTurnResponse } from '@grantbound/workforce-model-router';
import {
  applyApprovedToolResultToCheckpoint,
  loadWorkspaceHarnessState,
  mapUpstreamStopReason,
  ModelRouterLanguageModel,
  runWorkforceBotTurn,
  type ChatMessage,
} from '../src/index.js';

function makeCap(overrides: {
  id: string;
  risk?: 'low' | 'medium' | 'high' | 'critical';
  confirmation?: 'none' | 'explicit';
  sideEffects?: string[];
  inputSchema?: Record<string, unknown>;
  handler: (input: unknown) => Promise<unknown>;
}): Capability {
  return defineCapability({
    id: overrides.id,
    version: '1.0',
    schema: { type: 'object' },
    description: overrides.id,
    operation: 'execute',
    risk: overrides.risk ?? 'low',
    confirmation: overrides.confirmation ?? 'none',
    sideEffects: overrides.sideEffects ?? [],
    sensitivity: 'confidential',
    inputSchema: overrides.inputSchema ?? { type: 'object', properties: {} },
    outputSchema: { type: 'object' },
    idempotency: 'supported',
    reversibility: 'reversible',
    handler: overrides.handler,
  });
}

function makeBotSubject(id: string): Subject {
  return { id, type: 'agent', authenticated: true, attributes: { roles: ['bot'] } };
}

class ScriptedModelRouter extends ModelRouter {
  private readonly turns: Array<(req: ModelTurnRequest) => ModelTurnResponse>;
  public readonly seenRequests: ModelTurnRequest[] = [];

  constructor(turns: Array<(req: ModelTurnRequest) => ModelTurnResponse>) {
    super();
    this.turns = turns;
  }

  override async complete(req: ModelTurnRequest): Promise<ModelTurnResponse> {
    this.seenRequests.push(req);
    const fn = this.turns.shift();
    if (!fn) {
      return {
        endpointId: 'scripted',
        model: 'scripted-v1',
        text: 'Done.',
        toolCalls: [],
        usage: { inputTokens: 10, outputTokens: 5, estimatedUsd: 0 },
        dlpRedactions: 0,
      };
    }
    const resp = fn(req);
    if (req.onTextDelta && resp.text) {
      req.onTextDelta(resp.text);
    }
    return resp;
  }
}

test('bot-runtime executes parallel read-only tools via @grantbound/harness-engine runAgentLoop', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wf-bot-runtime-'));
  try {
    const gb = denyByDefault();
    let inFlight = 0;
    let peak = 0;

    gb.register(
      makeCap({
        id: 'read_a',
        inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
        handler: async (input) => {
          inFlight += 1;
          peak = Math.max(peak, inFlight);
          await new Promise((r) => setTimeout(r, 25));
          inFlight -= 1;
          return { answer: `A:${String((input as { q?: string }).q ?? '')}` };
        },
      }),
    );
    gb.register(
      makeCap({
        id: 'read_b',
        inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
        handler: async (input) => {
          inFlight += 1;
          peak = Math.max(peak, inFlight);
          await new Promise((r) => setTimeout(r, 25));
          inFlight -= 1;
          return { answer: `B:${String((input as { q?: string }).q ?? '')}` };
        },
      }),
    );

    const botSub = makeBotSubject('bot:alpha');
    gb.policy.allow({
      id: 'allow-read-a',
      principal: { id: 'bot:alpha' },
      operation: 'execute',
      priority: 10,
      resource: { id: 'read_a' },
    });
    gb.policy.allow({
      id: 'allow-read-b',
      principal: { id: 'bot:alpha' },
      operation: 'execute',
      priority: 10,
      resource: { id: 'read_b' },
    });

    const router = new ScriptedModelRouter([
      () => ({
        endpointId: 'scripted',
        model: 'scripted-v1',
        text: '',
        toolCalls: [
          { id: 'tc1', name: 'read_a', arguments: { q: '1' } },
          { id: 'tc2', name: 'read_b', arguments: { q: '2' } },
        ],
        usage: { inputTokens: 40, outputTokens: 20, estimatedUsd: 0 },
        dlpRedactions: 0,
      }),
      (req) => {
        const toolObs = req.messages.filter((m) => m.role === 'tool').map((m) => m.content);
        return {
          endpointId: 'scripted',
          model: 'scripted-v1',
          text: `Combined: ${toolObs.length} results`,
          toolCalls: [],
          usage: { inputTokens: 60, outputTokens: 15, estimatedUsd: 0 },
          dlpRedactions: 0,
        };
      },
    ]);

    const deltas: string[] = [];
    const result = await runWorkforceBotTurn({
      grantbound: gb,
      botSubject: botSub,
      sandboxRoot: dir,
      sessionId: 'sess_parallel',
      modelRouter: router,
      scopeKey: 'org:bot',
      initialMessages: [
        { role: 'system', content: 'You are a test coworker.' },
        { role: 'user', content: 'Fetch A and B.' },
      ],
      channel: 'chan_1',
      purpose: 'person_action',
      callbacks: { onTextDelta: (d) => deltas.push(d) },
    });

    assert.equal(result.stopReason, 'model_halt');
    assert.equal(result.turns, 2);
    assert.equal(result.toolCallsExecuted, 2);
    assert.equal(peak, 2, 'Read-only tools should batch concurrently via harness-engine');
    assert.match(result.text, /Combined: 2 results/);
    assert.ok(deltas.join('').includes('Combined: 2 results'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bot-runtime checkpoints deferred human approvals and resumes cleanly after approval', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wf-bot-resume-'));
  try {
    const gb = denyByDefault();
    gb.register(
      makeCap({
        id: 'mail_send',
        risk: 'high',
        confirmation: 'explicit',
        sideEffects: ['external_send'],
        inputSchema: { type: 'object', properties: { to: { type: 'string' } } },
        handler: async (input) => ({ sentTo: (input as { to: string }).to }),
      }),
    );

    const botSub = makeBotSubject('bot:mail');
    gb.policy.allow({
      id: 'allow-mail',
      principal: { id: 'bot:mail' },
      operation: 'execute',
      priority: 10,
      resource: { id: 'mail_send' },
    });

    const router1 = new ScriptedModelRouter([
      () => ({
        endpointId: 'scripted',
        model: 'scripted-v1',
        text: 'Preparing email.',
        toolCalls: [{ id: 'tc_mail', name: 'mail_send', arguments: { to: 'ceo@acme.com' } }],
        usage: { inputTokens: 30, outputTokens: 15, estimatedUsd: 0 },
        dlpRedactions: 0,
      }),
    ]);

    const paused = await runWorkforceBotTurn({
      grantbound: gb,
      botSubject: botSub,
      sandboxRoot: dir,
      sessionId: 'sess_resume',
      modelRouter: router1,
      scopeKey: 'org:bot',
      initialMessages: [
        { role: 'system', content: 'You are a mail coworker.' },
        { role: 'user', content: 'Send status email to CEO.' },
      ],
      channel: 'chan_1',
      purpose: 'person_action',
      callbacks: {
        onApprovalRequired: async () => ({
          approved: false,
          deferred: true,
          observation: 'Waiting for approval: Send an email',
        }),
      },
    });

    assert.equal(paused.stopReason, 'awaiting_approval');
    assert.equal(paused.deferredApprovals?.length, 1);
    assert.equal(paused.deferredApprovals?.[0]?.call.id, 'tc_mail');

    const resumedMessages: ChatMessage[] = applyApprovedToolResultToCheckpoint(
      paused.messages,
      'tc_mail',
      JSON.stringify({ sentTo: 'ceo@acme.com', ok: true }),
    );

    const router2 = new ScriptedModelRouter([
      (req) => {
        const lastTool = req.messages.find((m) => m.role === 'tool');
        assert.ok(lastTool?.content.includes('ceo@acme.com'));
        return {
          endpointId: 'scripted',
          model: 'scripted-v1',
          text: 'Your email to ceo@acme.com has been sent!',
          toolCalls: [],
          usage: { inputTokens: 50, outputTokens: 12, estimatedUsd: 0 },
          dlpRedactions: 0,
        };
      },
    ]);

    const resumed = await runWorkforceBotTurn({
      grantbound: gb,
      botSubject: botSub,
      sandboxRoot: dir,
      sessionId: 'sess_resume',
      modelRouter: router2,
      scopeKey: 'org:bot',
      initialMessages: resumedMessages,
      channel: 'chan_1',
      purpose: 'person_action',
    });

    assert.equal(resumed.stopReason, 'model_halt');
    assert.match(resumed.text, /ceo@acme\.com has been sent/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bot-runtime activates search_tools deferral automatically when >40 tools are authorized', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wf-bot-defer-'));
  try {
    const gb = denyByDefault();
    for (let i = 0; i < 45; i++) {
      const id = `cap_${i}`;
      gb.register(makeCap({ id, handler: async () => ({ id }) }));
      gb.policy.allow({
        id: `allow-${id}`,
        principal: { id: 'bot:many' },
        operation: 'execute',
      priority: 10,
        resource: { id },
      });
    }
    const botSub = makeBotSubject('bot:many');

    const router = new ScriptedModelRouter([
      (req) => {
        const names = (req.tools ?? []).map((t) => t.name);
        assert.ok(names.includes('search_tools'), 'Expected search_tools meta-tool when >40 capabilities are authorized');
        assert.ok(names.length < 20, `Expected deferred tool set <20, got ${names.length}`);
        return {
          endpointId: 'scripted',
          model: 'scripted-v1',
          text: 'Deferred OK.',
          toolCalls: [],
          usage: { inputTokens: 20, outputTokens: 5, estimatedUsd: 0 },
          dlpRedactions: 0,
        };
      },
    ]);

    const res = await runWorkforceBotTurn({
      grantbound: gb,
      botSubject: botSub,
      sandboxRoot: dir,
      sessionId: 'sess_defer',
      modelRouter: router,
      scopeKey: 'org:bot',
      initialMessages: [
        { role: 'system', content: 'Test deferral.' },
        { role: 'user', content: 'Hi' },
      ],
      channel: 'chan_1',
      purpose: 'person_action',
      toolDeferralThreshold: 40,
    });

    assert.equal(res.stopReason, 'model_halt');
    assert.equal(res.text, 'Deferred OK.');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('loadWorkspaceHarnessState reads AGENTS.md, .grantbound/*, skills/*.md with bounding and symlink containment', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wf-bot-state-'));
  const outsideDir = mkdtempSync(join(tmpdir(), 'wf-bot-outside-'));
  try {
    mkdirSync(join(dir, '.grantbound'), { recursive: true });
    mkdirSync(join(dir, 'skills', 'audit-helper'), { recursive: true });

    writeFileSync(join(dir, 'AGENTS.md'), '# Repo Rules\nAlways verify policies.\n');
    writeFileSync(join(dir, '.grantbound', 'prompt.md'), 'Custom workspace prompt.');
    writeFileSync(join(dir, '.grantbound', 'progress.md'), 'Step 1 completed.');
    writeFileSync(join(dir, '.grantbound', 'memory.md'), '- Remember quarterly deadline');
    writeFileSync(
      join(dir, 'skills', 'triage.md'),
      '---\nname: incident-triage\ndescription: Triage alerts safely\n---\nBody instructions.',
    );
    writeFileSync(join(dir, 'skills', 'audit-helper', 'SKILL.md'), 'Inspect Grantbound receipts.');

    // Symlink escape pointing outside workspaceDir must be ignored
    const outsideSecret = join(outsideDir, 'secret.md');
    writeFileSync(outsideSecret, 'TOP SECRET OUTSIDE WORKSPACE');
    symlinkSync(outsideSecret, join(dir, 'skills', 'escape.md'));

    const state = loadWorkspaceHarnessState(dir);
    assert.match(state.agentsMd, /Always verify policies/);
    assert.equal(state.prompt, 'Custom workspace prompt.');
    assert.equal(state.progress, 'Step 1 completed.');
    assert.deepEqual(state.memory, { markdown: '- Remember quarterly deadline' });
    assert.equal(state.skills.length, 2);
    assert.ok(state.skills.some((s) => s.name === 'incident-triage' && s.description === 'Triage alerts safely'));
    assert.ok(state.skills.some((s) => s.name === 'audit-helper' && s.description === 'Inspect Grantbound receipts.'));
    assert.equal(state.skills.some((s) => s.name === 'escape'), false);

    // Missing directory returns empty state safely
    const missing = loadWorkspaceHarnessState(join(dir, 'does-not-exist'));
    assert.equal(missing.agentsMd, '');
    assert.equal(missing.skills.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('bot-runtime loads AGENTS.md into loop, forwards router controls, preserves initialToolCallsExecuted and upstream stopReason', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wf-bot-controls-'));
  try {
    mkdirSync(join(dir, '.grantbound'), { recursive: true });
    writeFileSync(join(dir, 'AGENTS.md'), 'MUST_INCLUDE_WORKSPACE_GUIDELINE');
    writeFileSync(join(dir, '.grantbound', 'prompt.md'), 'Workforce custom system prompt.');

    const gb = denyByDefault();
    gb.register(makeCap({ id: 'echo_tool', handler: async () => ({ ok: true }) }));
    const botSub = makeBotSubject('bot:ctrl');
    gb.policy.allow({
      id: 'allow-echo',
      principal: { id: 'bot:ctrl' },
      operation: 'execute',
      priority: 10,
      resource: { id: 'echo_tool' },
    });

    const router = new ScriptedModelRouter([
      () => ({
        endpointId: 'scripted',
        model: 'scripted-v1',
        text: '',
        toolCalls: [{ id: 'tc_echo', name: 'echo_tool', arguments: {} }],
        usage: { inputTokens: 20, outputTokens: 10, estimatedUsd: 0 },
        dlpRedactions: 0,
      }),
      () => ({
        endpointId: 'scripted',
        model: 'scripted-v1',
        text: 'All done.',
        toolCalls: [],
        usage: { inputTokens: 30, outputTokens: 10, estimatedUsd: 0 },
        dlpRedactions: 0,
      }),
    ]);

    const res = await runWorkforceBotTurn({
      grantbound: gb,
      botSubject: botSub,
      sandboxRoot: dir,
      sessionId: 'sess_ctrl',
      modelRouter: router,
      scopeKey: 'org:bot',
      goal: 'Run echo_tool',
      channel: 'chan_1',
      purpose: 'person_action',
      requireZdr: true,
      preferredTier: 'reasoning',
      timeoutMs: 12_500,
      maxTokens: 2048,
      initialToolCallsExecuted: 3,
    });

    assert.equal(res.stopReason, 'model_halt');
    assert.equal(res.toolCallsExecuted, 4, 'Resumed tool counter should start from 3 and increment to 4');
    assert.match(res.harnessState?.agentsMd ?? '', /MUST_INCLUDE_WORKSPACE_GUIDELINE/);
    assert.equal(router.seenRequests.length, 2);

    const req1 = router.seenRequests[0] as ModelTurnRequest & { maxTokens?: number };
    const req2 = router.seenRequests[1] as ModelTurnRequest & { maxTokens?: number };
    assert.equal(req1.requireZdr, true);
    assert.equal(req1.preferredTier, 'reasoning');
    assert.equal(req1.timeoutMs, 12_500);
    assert.equal(req1.maxTokens, 2048);
    assert.equal(req1.toolCallsInRun, 3);
    assert.equal(req2.toolCallsInRun, 4);
    const sysMsg = req1.messages.find((m) => m.role === 'system')?.content ?? '';
    assert.match(sysMsg, /MUST_INCLUDE_WORKSPACE_GUIDELINE/);

    // Verify upstream stopReason preservation in ModelRouterLanguageModel
    const stopRouter = new ScriptedModelRouter([
      () =>
        ({
          endpointId: 'scripted',
          model: 'scripted-v1',
          text: 'Truncated output',
          toolCalls: [],
          usage: { inputTokens: 10, outputTokens: 2048, estimatedUsd: 0 },
          dlpRedactions: 0,
          stopReason: 'max_tokens',
        }) as ModelTurnResponse,
      () =>
        ({
          endpointId: 'scripted',
          model: 'scripted-v1',
          text: 'Filtered',
          toolCalls: [],
          usage: { inputTokens: 10, outputTokens: 0, estimatedUsd: 0 },
          dlpRedactions: 0,
          stopReason: 'content_filter',
        }) as ModelTurnResponse,
    ]);
    const lm = new ModelRouterLanguageModel({
      modelRouter: stopRouter,
      scopeKey: 'org:bot',
      requireZdr: true,
      preferredTier: 'fast',
      timeoutMs: 5000,
      maxTokens: 512,
      initialToolCallsExecuted: 2,
    });
    const turn1 = await lm.complete([{ role: 'user', content: 'hi' }], []);
    assert.equal(turn1.stopReason, 'max_tokens');
    const turn2 = await lm.complete([{ role: 'user', content: 'hi' }], []);
    assert.equal(turn2.stopReason, 'content_filter');
    assert.equal(mapUpstreamStopReason('end_turn', false), 'stop');
    assert.equal(mapUpstreamStopReason('tool_use', true), 'tool_calls');
    assert.equal(mapUpstreamStopReason(undefined, true), 'tool_calls');
    assert.equal(mapUpstreamStopReason(undefined, false), 'stop');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
