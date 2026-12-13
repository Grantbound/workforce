/**
 * Native AG-UI (Agent-User Interaction Protocol) event types for Grantbound Workforce.
 * Every event emitted here represents activity governed strictly behind `@grantbound/core`
 * (deny-by-default authorization, Priority-50 external-input guardrails, and HMAC approvals).
 */
export type AgUiEventType =
  | 'RUN_STARTED'
  | 'RUN_FINISHED'
  | 'RUN_ERROR'
  | 'STEP_STARTED'
  | 'STEP_FINISHED'
  | 'TEXT_MESSAGE_START'
  | 'TEXT_MESSAGE_CONTENT'
  | 'TEXT_MESSAGE_END'
  | 'TOOL_CALL_START'
  | 'TOOL_CALL_ARGS'
  | 'TOOL_CALL_END'
  | 'TOOL_CALL_RESULT'
  | 'CUSTOM';

export interface AgUiBaseEvent {
  type: AgUiEventType;
  threadId: string;
  runId: string;
  timestamp: number;
  botId?: string;
  botName?: string;
  botSlug?: string;
}

export interface AgUiRunStartedEvent extends AgUiBaseEvent {
  type: 'RUN_STARTED';
}

export interface AgUiRunFinishedEvent extends AgUiBaseEvent {
  type: 'RUN_FINISHED';
  result?: Record<string, unknown>;
}

export interface AgUiRunErrorEvent extends AgUiBaseEvent {
  type: 'RUN_ERROR';
  message: string;
  code?: string;
}

export interface AgUiStepStartedEvent extends AgUiBaseEvent {
  type: 'STEP_STARTED';
  stepName: string;
}

export interface AgUiStepFinishedEvent extends AgUiBaseEvent {
  type: 'STEP_FINISHED';
  stepName: string;
}

export interface AgUiTextMessageStartEvent extends AgUiBaseEvent {
  type: 'TEXT_MESSAGE_START';
  messageId: string;
  role: 'assistant';
}

export interface AgUiTextMessageContentEvent extends AgUiBaseEvent {
  type: 'TEXT_MESSAGE_CONTENT';
  messageId: string;
  delta: string;
}

export interface AgUiTextMessageEndEvent extends AgUiBaseEvent {
  type: 'TEXT_MESSAGE_END';
  messageId: string;
}

export interface AgUiToolCallStartEvent extends AgUiBaseEvent {
  type: 'TOOL_CALL_START';
  toolCallId: string;
  toolCallName: string;
  parentMessageId?: string;
}

export interface AgUiToolCallArgsEvent extends AgUiBaseEvent {
  type: 'TOOL_CALL_ARGS';
  toolCallId: string;
  delta: string;
}

export interface AgUiToolCallEndEvent extends AgUiBaseEvent {
  type: 'TOOL_CALL_END';
  toolCallId: string;
}

export interface AgUiToolCallResultEvent extends AgUiBaseEvent {
  type: 'TOOL_CALL_RESULT';
  toolCallId: string;
  role: 'tool';
  content: string;
}

export interface AgUiCustomEvent extends AgUiBaseEvent {
  type: 'CUSTOM';
  name: string;
  value: Record<string, unknown>;
}

export type AgUiEvent =
  | AgUiRunStartedEvent
  | AgUiRunFinishedEvent
  | AgUiRunErrorEvent
  | AgUiStepStartedEvent
  | AgUiStepFinishedEvent
  | AgUiTextMessageStartEvent
  | AgUiTextMessageContentEvent
  | AgUiTextMessageEndEvent
  | AgUiToolCallStartEvent
  | AgUiToolCallArgsEvent
  | AgUiToolCallEndEvent
  | AgUiToolCallResultEvent
  | AgUiCustomEvent;

export interface ActiveRunState {
  runId: string;
  channelId: string;
  botId: string;
  botName: string;
  botSlug: string;
  actorUserId: string;
  currentStep: string;
  startedAt: string;
}

/**
 * Splits a completed text reply into natural progressive chunks for AG-UI TEXT_MESSAGE_CONTENT
 * streaming when the underlying provider returns a non-streamed completion.
 */
export function chunkTextForAgUi(text: string, maxChunkSize = 48): string[] {
  if (!text) return [];
  const chunks: string[] = [];
  let i = 0;
  while (i < text.length) {
    let end = Math.min(text.length, i + maxChunkSize);
    if (end < text.length) {
      const spaceIdx = text.lastIndexOf(' ', end);
      if (spaceIdx > i + Math.floor(maxChunkSize / 3)) {
        end = spaceIdx + 1;
      }
    }
    chunks.push(text.slice(i, end));
    i = end;
  }
  return chunks;
}
