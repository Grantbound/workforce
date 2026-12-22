/**
 * Grantbound Workforce Bot Runtime — backed natively by `@grantbound/harness-engine`.
 *
 * Bridges Workforce's Sovereign BYOM `ModelRouter` (budget circuit breakers, DLP redaction,
 * data-classification routing, multi-provider streaming) into `@grantbound/harness-engine`'s
 * `runAgentLoop` (context compaction, parallel read-only tool batching, >40-tool `search_tools`
 * deferral, Grantbound `AuthorizedView` projection, provenance propagation, and checkpointed
 * async approval pause/resume).
 */

import { closeSync, mkdirSync, openSync, readdirSync, readSync, realpathSync } from 'node:fs';
import { join, sep } from 'node:path';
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
  type SkillIndexEntry,
  type StreamOptions,
  type ToolCall,
  type ToolSpec,
} from '@grantbound/harness-engine';
import type {
  BudgetPolicy,
  DataSensitivity,
  ModelRouter,
  ModelTier,
  ModelTurnRequest,
  ModelTurnResponse,
  RouterMessage,
  RouterMessageImage,
  RouterToolSpec,
} from '@grantbound/workforce-model-router';

export type {
  ApprovalRequest,
  ApprovalResponse,
  ChatMessage,
  DeferredApprovalCall,
  HarnessState,
  LifecycleHooks,
  LoopCallbacks,
  LoopResult,
  ModelTier,
  RouterMessageImage,
  SkillIndexEntry,
  ToolCall,
  ToolSpec,
};

export interface ModelRouterBridgeOptions {
  modelRouter: ModelRouter;
  scopeKey: string;
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  requireZdr?: boolean;
  preferredTier?: ModelTier;
  timeoutMs?: number;
  maxTokens?: number;
  reasoningEffort?: string;
  initialToolCallsExecuted?: number;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  latestUserImages?: RouterMessageImage[];
  getToolCallsInRun?: () => number;
  onTurnCompleted?: (turn: ModelTurnResponse) => void;
}

const MAX_HARNESS_FILE_BYTES = 64 * 1024;
const MAX_SKILL_FILES = 64;
const SKILL_DESCRIPTION_CAP = 240;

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

export function mapUpstreamStopReason(upstream: string | undefined, hasToolCalls: boolean): string {
  const raw = typeof upstream === 'string' ? upstream.trim() : '';
  if (!raw) {
    return hasToolCalls ? 'tool_calls' : 'stop';
  }
  switch (raw) {
    case 'end_turn':
    case 'stop':
    case 'STOP':
      return 'stop';
    case 'tool_use':
    case 'tool_calls':
    case 'TOOL_CALLS':
      return 'tool_calls';
    case 'max_tokens':
    case 'MAX_TOKENS':
      return 'max_tokens';
    case 'length':
      return 'length';
    case 'content_filter':
    case 'SAFETY':
      return 'content_filter';
    case 'stop_sequence':
      return 'stop_sequence';
    case 'refusal':
      return 'refusal';
    default:
      return raw;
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

  withReasoningEffort(effort: string): LanguageModel {
    return new ModelRouterLanguageModel({ ...this.opts, reasoningEffort: effort });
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

    const toolCallsInRun = this.opts.getToolCallsInRun
      ? this.opts.getToolCallsInRun()
      : Math.max(0, Math.floor(this.opts.initialToolCallsExecuted ?? 0));

    const routerMessages = chatMessagesToRouterMessages(messages);
    if (this.opts.latestUserImages && this.opts.latestUserImages.length > 0) {
      for (let i = routerMessages.length - 1; i >= 0; i--) {
        if (routerMessages[i]!.role === 'user') {
          routerMessages[i] = { ...routerMessages[i]!, images: this.opts.latestUserImages };
          break;
        }
      }
    }

    const routerRequest: ModelTurnRequest & { maxTokens?: number } = {
      scopeKey: this.opts.scopeKey,
      messages: routerMessages,
      tools: routerTools,
      sensitivity: this.opts.sensitivity ?? 'confidential',
      preferredEndpointId: this.opts.preferredEndpointId,
      requireZdr: this.opts.requireZdr,
      preferredTier: this.opts.preferredTier,
      budgetPolicy: this.opts.budgetPolicy,
      enableDlp: this.opts.enableDlp ?? true,
      extraSecrets: this.opts.extraSecrets,
      toolCallsInRun,
      timeoutMs: this.opts.timeoutMs,
      ...(this.opts.maxTokens !== undefined ? { maxTokens: this.opts.maxTokens } : {}),
      ...(this.opts.reasoningEffort ? { reasoningEffort: this.opts.reasoningEffort } : {}),
      signal,
      onTextDelta,
    };

    const turn = await this.opts.modelRouter.complete(routerRequest);

    this.opts.onTurnCompleted?.(turn);

    const toolCalls: ToolCall[] = turn.toolCalls.map((tc, idx) => ({
      id: tc.id || `tc_${Date.now()}_${idx}`,
      name: tc.name,
      arguments: JSON.stringify(tc.arguments ?? {}),
    }));

    const upstreamStopReason = (turn as ModelTurnResponse & { stopReason?: string }).stopReason;

    return {
      text: turn.text ?? '',
      toolCalls,
      usage: {
        inputTokens: turn.usage.inputTokens,
        outputTokens: turn.usage.outputTokens,
      },
      stopReason: mapUpstreamStopReason(upstreamStopReason, toolCalls.length > 0),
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
  initialMessages?: ChatMessage[];
  goal?: string;
  channel: string;
  purpose: string;
  onBehalfOf?: { id: string; type: ActorType };
  maxTurns?: number;
  maxToolCallsPerTurn?: number;
  toolDeferralThreshold?: number;
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  requireZdr?: boolean;
  preferredTier?: ModelTier;
  timeoutMs?: number;
  maxTokens?: number;
  initialToolCallsExecuted?: number;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  latestUserImages?: RouterMessageImage[];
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
  harnessState?: HarnessState;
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

function isWithinRoot(rootReal: string, candidateReal: string): boolean {
  return candidateReal === rootReal || candidateReal.startsWith(`${rootReal}${sep}`);
}

function readBoundedFileWithinRoot(
  rootReal: string,
  targetPath: string,
  maxBytes = MAX_HARNESS_FILE_BYTES,
): { text: string; realPath: string } | undefined {
  let fileReal: string;
  try {
    fileReal = realpathSync(targetPath);
  } catch {
    return undefined;
  }
  if (!isWithinRoot(rootReal, fileReal)) {
    return undefined;
  }
  let fd: number | undefined;
  try {
    fd = openSync(fileReal, 'r');
    const buf = Buffer.allocUnsafe(maxBytes);
    const bytesRead = readSync(fd, buf, 0, maxBytes, 0);
    return { text: buf.subarray(0, bytesRead).toString('utf8'), realPath: fileReal };
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

function stripMarkdownFrontmatter(raw: string): { meta: Record<string, string>; body: string } {
  if (!raw.startsWith('---')) {
    return { meta: {}, body: raw };
  }
  const end = raw.indexOf('\n---', 3);
  if (end < 0) {
    return { meta: {}, body: raw };
  }
  const block = raw.slice(4, end).trim();
  const body = raw.slice(end + 4).replace(/^\s+/, '');
  const meta: Record<string, string> = {};
  for (const line of block.split('\n')) {
    const idx = line.indexOf(':');
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
    if (key) meta[key] = value;
  }
  return { meta, body };
}

function readMarkdownCatalog(
  rootReal: string,
  candidateDirs: readonly string[],
  maxEntries = MAX_SKILL_FILES,
): SkillIndexEntry[] {
  const entries: SkillIndexEntry[] = [];
  const seenPaths = new Set<string>();

  for (const dir of candidateDirs) {
    if (entries.length >= maxEntries) break;
    let dirReal: string;
    try {
      dirReal = realpathSync(dir);
    } catch {
      continue;
    }
    if (!isWithinRoot(rootReal, dirReal)) continue;

    let names: string[];
    try {
      names = readdirSync(dirReal).sort();
    } catch {
      continue;
    }

    for (const name of names) {
      if (entries.length >= maxEntries) break;
      const target = name.endsWith('.md') ? join(dirReal, name) : join(dirReal, name, 'SKILL.md');
      const loaded = readBoundedFileWithinRoot(rootReal, target, MAX_HARNESS_FILE_BYTES);
      if (!loaded || !loaded.text.trim() || seenPaths.has(loaded.realPath)) continue;
      seenPaths.add(loaded.realPath);

      const { meta, body } = stripMarkdownFrontmatter(loaded.text);
      const firstLine = body
        .split('\n')
        .map((line) => line.trim())
        .find((line) => line.length > 0) ?? '';
      entries.push({
        name: meta.name || name.replace(/\.md$/i, ''),
        description: (meta.description || firstLine).slice(0, SKILL_DESCRIPTION_CAP),
        path: loaded.realPath,
      });
    }
  }

  return entries;
}

function parseJsonObjectSafe(raw: string | undefined): Record<string, unknown> | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Loads real workspace harness state (`AGENTS.md`, `.grantbound/prompt.md`, `.grantbound/progress.md`,
 * `.grantbound/memory.md`, `skills/*.md`, etc.) from `workspaceDir` with bounded reads and symlink
 * containment checks. Missing or unreadable files are safely ignored.
 */
export function loadWorkspaceHarnessState(workspaceDir: string): HarnessState {
  let rootReal: string;
  try {
    rootReal = realpathSync(workspaceDir);
  } catch {
    return emptyHarnessState();
  }

  const readFirst = (relPaths: readonly string[]): string => {
    for (const rel of relPaths) {
      const loaded = readBoundedFileWithinRoot(rootReal, join(rootReal, rel));
      if (loaded && loaded.text.trim().length > 0) {
        return loaded.text;
      }
    }
    return '';
  };

  const agentsMd = readFirst(['AGENTS.md']);
  const prompt = readFirst(['.grantbound/prompt.md', '.harness/prompt.md']);
  const progress = readFirst(['.grantbound/progress.md', '.harness/progress.md']);

  const memoryJsonRaw = readFirst(['.grantbound/memory.json', '.harness/memory.json']);
  const memoryMd = readFirst(['.grantbound/memory.md']);
  const parsedMemoryJson = parseJsonObjectSafe(memoryJsonRaw);
  const memory: Record<string, unknown> = {
    ...(parsedMemoryJson ?? {}),
    ...(memoryMd ? { markdown: memoryMd } : {}),
  };

  let featureList: unknown = { features: [] };
  const featureListRaw = readFirst(['.grantbound/feature-list.json', '.harness/feature_list.json']);
  if (featureListRaw) {
    try {
      featureList = JSON.parse(featureListRaw) as unknown;
    } catch {
      featureList = { features: [] };
    }
  }

  const skills = readMarkdownCatalog(rootReal, [
    join(rootReal, 'skills'),
    join(rootReal, '.grantbound', 'skills'),
    join(rootReal, '.harness', 'skills'),
  ]);

  const subagents = readMarkdownCatalog(rootReal, [
    join(rootReal, '.grantbound', 'agents'),
    join(rootReal, '.harness', 'agents'),
  ]);

  return {
    prompt,
    progress,
    memory,
    featureList,
    skills,
    subagents,
    agentsMd,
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
  const state = loadWorkspaceHarnessState(options.sandboxRoot);

  let toolCallsExecuted = Math.max(0, Math.floor(options.initialToolCallsExecuted ?? 0));
  let dlpRedactions = 0;

  const model = new ModelRouterLanguageModel({
    modelRouter: options.modelRouter,
    scopeKey: options.scopeKey,
    sensitivity: options.sensitivity,
    preferredEndpointId: options.preferredEndpointId,
    requireZdr: options.requireZdr,
    preferredTier: options.preferredTier,
    timeoutMs: options.timeoutMs,
    maxTokens: options.maxTokens,
    initialToolCallsExecuted: toolCallsExecuted,
    budgetPolicy: options.budgetPolicy,
    enableDlp: options.enableDlp ?? true,
    extraSecrets: options.extraSecrets,
    latestUserImages: options.latestUserImages,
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

  const hasInitialMessages = Boolean(options.initialMessages && options.initialMessages.length > 0);

  const result = await runAgentLoop({
    grantbound: options.grantbound,
    coder: options.botSubject,
    workspace,
    state,
    model,
    goal: options.goal ?? '',
    maxTurns: options.maxTurns ?? 6,
    maxToolCallsPerTurn: options.maxToolCallsPerTurn ?? 5,
    toolDeferralThreshold: options.toolDeferralThreshold ?? 40,
    session,
    channel: options.channel,
    purpose: options.purpose,
    onBehalfOf: options.onBehalfOf,
    initialMessages: hasInitialMessages ? options.initialMessages : undefined,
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
    messages: result.messages ?? options.initialMessages ?? [],
    toolCallsExecuted,
    dlpRedactions,
    harnessState: state,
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
