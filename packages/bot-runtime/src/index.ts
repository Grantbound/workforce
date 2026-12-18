/**
 * Grantbound Workforce Bot Runtime — backed natively by `@grantbound/harness-engine`.
 *
 * Bridges Workforce's Sovereign BYOM `ModelRouter` (budget circuit breakers, DLP redaction,
 * data-classification routing, multi-provider streaming) into `@grantbound/harness-engine`'s
 * `runAgentLoop` (context compaction, parallel read-only tool batching, >40-tool `search_tools`
 * deferral, Grantbound `AuthorizedView` projection, provenance propagation, and checkpointed
 * async approval pause/resume).
 */

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { ActorType, AuthorizedCapability, Grantbound, Subject } from '@grantbound/core';
import {
  SessionLog,
  Workspace,
  runAgentLoop,
  type ApprovalRequest,
  type ApprovalResponse,
  type AssistantTurn,
  type ChatMessage,
  type DeferredApprovalCall,
  type HarnessState,
  type LanguageModel,
  type LifecycleHooks,
  type LoopCallbacks,
  type LoopResult,
  type StreamOptions,
  type ToolCall,
  type ToolSpec,
} from '@grantbound/harness-engine';
import type {
  BudgetPolicy,
  DataSensitivity,
  ModelRouter,
  ModelTurnResponse,
  RouterMessage,
  RouterToolSpec,
} from '@grantbound/workforce-model-router';

export type {
  ApprovalRequest,
  ApprovalResponse,
  ChatMessage,
  DeferredApprovalCall,
  LifecycleHooks,
  LoopCallbacks,
  LoopResult,
  ToolCall,
  ToolSpec,
};

export interface ModelRouterBridgeOptions {
  modelRouter: ModelRouter;
  scopeKey: string;
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  getToolCallsInRun?: () => number;
  onTurnCompleted?: (turn: ModelTurnResponse) => void;
}

function parseToolArgsSafe(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : { value: parsed };
  } catch {
    return { _raw: raw };
  }
}

export function chatMessagesToRouterMessages(messages: ChatMessage[]): RouterMessage[] {
  const toolNameByCallId = new Map<string, string>();
  return messages.map((m): RouterMessage => {
    if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
      for (const tc of m.toolCalls) {
        if (tc.id && tc.name) toolNameByCallId.set(tc.id, tc.name);
      }
      return {
        role: 'assistant',
        content: m.content,
        toolCalls: m.toolCalls.map((tc) => ({
          id: tc.id,
          name: tc.name,
          arguments: parseToolArgsSafe(tc.arguments),
        })),
      };
    }
    if (m.role === 'tool') {
      return {
        role: 'tool',
        content: m.content,
        toolCallId: m.toolCallId,
        toolName: m.toolCallId ? toolNameByCallId.get(m.toolCallId) : undefined,
      };
    }
    return {
      role: m.role,
      content: m.content,
    };
  });
}

export function routerMessagesToChatMessages(messages: RouterMessage[]): ChatMessage[] {
  return messages.map((m): ChatMessage => {
    if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
      return {
        role: 'assistant',
        content: m.content,
        toolCalls: m.toolCalls.map((tc) => ({
          id: tc.id,
          name: tc.name,
          arguments: JSON.stringify(tc.arguments ?? {}),
        })),
      };
    }
    if (m.role === 'tool') {
      return {
        role: 'tool',
        content: m.content,
        toolCallId: m.toolCallId,
      };
    }
    return {
      role: m.role,
      content: m.content,
    };
  });
}

/**
 * Adapts Workforce's `ModelRouter` to `@grantbound/harness-engine`'s `LanguageModel` interface.
 */
export class ModelRouterLanguageModel implements LanguageModel {
  readonly id: string;
  private readonly opts: ModelRouterBridgeOptions;

  constructor(opts: ModelRouterBridgeOptions) {
    this.opts = opts;
    this.id = opts.preferredEndpointId ?? opts.modelRouter.getDefaultEndpointId() ?? 'workforce-router';
  }

  private async invoke(
    messages: ChatMessage[],
    tools: ToolSpec[],
    signal?: AbortSignal,
    onTextDelta?: (delta: string) => void,
  ): Promise<AssistantTurn> {
    const routerTools: RouterToolSpec[] | undefined =
      tools.length > 0
        ? tools.map((t) => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
          }))
        : undefined;

    const turn = await this.opts.modelRouter.complete({
      scopeKey: this.opts.scopeKey,
      messages: chatMessagesToRouterMessages(messages),
      tools: routerTools,
      sensitivity: this.opts.sensitivity ?? 'confidential',
      preferredEndpointId: this.opts.preferredEndpointId,
      budgetPolicy: this.opts.budgetPolicy,
      enableDlp: this.opts.enableDlp ?? true,
      extraSecrets: this.opts.extraSecrets,
      toolCallsInRun: this.opts.getToolCallsInRun?.() ?? 0,
      signal,
      onTextDelta,
    });

    this.opts.onTurnCompleted?.(turn);

    const toolCalls: ToolCall[] = turn.toolCalls.map((tc, idx) => ({
      id: tc.id || `tc_${Date.now()}_${idx}`,
      name: tc.name,
      arguments: JSON.stringify(tc.arguments ?? {}),
    }));

    return {
      text: turn.text ?? '',
      toolCalls,
      usage: {
        inputTokens: turn.usage.inputTokens,
        outputTokens: turn.usage.outputTokens,
      },
      stopReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
    };
  }

  async complete(messages: ChatMessage[], tools: ToolSpec[], signal?: AbortSignal): Promise<AssistantTurn> {
    return this.invoke(messages, tools, signal);
  }

  async stream(messages: ChatMessage[], tools: ToolSpec[], options?: StreamOptions): Promise<AssistantTurn> {
    return this.invoke(messages, tools, options?.signal, options?.onTextDelta);
  }
}

export interface RunWorkforceBotTurnOptions {
  grantbound: Grantbound;
  botSubject: Subject;
  sandboxRoot: string;
  sessionId: string;
  modelRouter: ModelRouter;
  scopeKey: string;
  initialMessages: ChatMessage[];
  goal?: string;
  channel: string;
  purpose: string;
  onBehalfOf?: { id: string; type: ActorType };
  maxTurns?: number;
  maxToolCallsPerTurn?: number;
  toolDeferralThreshold?: number;
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  extraContext?: Record<string, unknown> | (() => Record<string, unknown>);
  filterCapabilities?: (cap: AuthorizedCapability) => boolean;
  forceConfirmation?: (call: ToolCall, cap: AuthorizedCapability) => boolean;
  initialProvenance?: string[];
  signal?: AbortSignal;
  callbacks?: LoopCallbacks;
  hooks?: LifecycleHooks;
  onModelTurnCompleted?: (turn: ModelTurnResponse) => void;
}

export interface WorkforceBotTurnResult extends LoopResult {
  messages: ChatMessage[];
  toolCallsExecuted: number;
  dlpRedactions: number;
}

function emptyHarnessState(): HarnessState {
  return {
    prompt: '',
    progress: '',
    memory: {},
    featureList: { features: [] },
    skills: [],
    subagents: [],
    agentsMd: '',
  };
}

/**
 * Executes a single Workforce bot turn (or resumes a checkpointed turn after human approval)
 * directly through `@grantbound/harness-engine`'s `runAgentLoop`.
 */
export async function runWorkforceBotTurn(options: RunWorkforceBotTurnOptions): Promise<WorkforceBotTurnResult> {
  mkdirSync(options.sandboxRoot, { recursive: true });
  const workspace = new Workspace(options.sandboxRoot);
  mkdirSync(join(options.sandboxRoot, '.harness', 'sessions'), { recursive: true });
  const session = new SessionLog(workspace, options.sessionId);

  let toolCallsExecuted = 0;
  let dlpRedactions = 0;

  const model = new ModelRouterLanguageModel({
    modelRouter: options.modelRouter,
    scopeKey: options.scopeKey,
    sensitivity: options.sensitivity,
    preferredEndpointId: options.preferredEndpointId,
    budgetPolicy: options.budgetPolicy,
    enableDlp: options.enableDlp ?? true,
    extraSecrets: options.extraSecrets,
    getToolCallsInRun: () => toolCallsExecuted,
    onTurnCompleted: (turn) => {
      dlpRedactions += turn.dlpRedactions;
      options.onModelTurnCompleted?.(turn);
    },
  });

  const wrappedCallbacks: LoopCallbacks = {
    ...options.callbacks,
    onToolStart: (call) => {
      toolCallsExecuted += 1;
      options.callbacks?.onToolStart?.(call);
    },
  };

  const result = await runAgentLoop({
    grantbound: options.grantbound,
    coder: options.botSubject,
    workspace,
    state: emptyHarnessState(),
    model,
    goal: options.goal ?? '',
    maxTurns: options.maxTurns ?? 6,
    maxToolCallsPerTurn: options.maxToolCallsPerTurn ?? 5,
    toolDeferralThreshold: options.toolDeferralThreshold ?? 40,
    session,
    channel: options.channel,
    purpose: options.purpose,
    onBehalfOf: options.onBehalfOf,
    initialMessages: options.initialMessages,
    initialProvenance: options.initialProvenance,
    extraContext: options.extraContext,
    filterCapabilities: options.filterCapabilities,
    forceConfirmation: options.forceConfirmation,
    signal: options.signal,
    callbacks: wrappedCallbacks,
    hooks: options.hooks,
  });

  return {
    ...result,
    messages: result.messages ?? options.initialMessages,
    toolCallsExecuted,
    dlpRedactions,
  };
}

/**
 * Replaces the pending approval placeholder observation for `toolCallId` in a checkpointed
 * `ChatMessage[]` transcript with the real approved execution result so `runWorkforceBotTurn`
 * can seamlessly continue multi-turn reasoning after human approval.
 */
export function applyApprovedToolResultToCheckpoint(
  checkpointMessages: ChatMessage[],
  toolCallId: string,
  resultContent: string,
): ChatMessage[] {
  let replaced = false;
  const updated = checkpointMessages.map((msg) => {
    if (msg.role === 'tool' && msg.toolCallId === toolCallId) {
      replaced = true;
      return { ...msg, content: resultContent };
    }
    return { ...msg };
  });
  if (!replaced) {
    updated.push({
      role: 'tool',
      toolCallId,
      content: resultContent,
    });
  }
  return updated;
}
