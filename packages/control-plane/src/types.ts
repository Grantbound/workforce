/**
 * Core domain types for Grantbound Workforce Control Plane.
 * Supports Single-Node (16GB Mac mini M4 / node:sqlite) and Enterprise VPC (PostgreSQL) profiles.
 */

export type InitiatorKind = 'person' | 'routine' | 'handoff' | 'webhook' | 'directory_scim' | 'deployment';
export type CredentialKind = 'sso_session' | 'local_session' | 'api_key' | 'scim' | 'system';
export type BotKind = 'personal' | 'specialist';
export type ShareScope = 'private' | 'users' | 'group' | 'org';
export type ChannelKind = 'direct' | 'shared_bot' | 'group_multi_bot';
export type MemoryScope = 'personal' | 'channel' | 'org';
export type MemoryStatus = 'pending_review' | 'approved' | 'paused' | 'expired';

export interface WorkforceUser {
  id: string;
  orgId: string;
  email: string;
  displayName: string;
  roles: string[];
  groups: string[];
  active: boolean;
  createdAt: string;
}

export interface BotProfile {
  id: string;
  orgId: string;
  name: string;
  slug: string;
  kind: BotKind;
  ownerUserId: string;
  rolePrompt: string;
  modelEndpointId?: string;
  egressPolicy: 'deny_all' | 'allowlist_only' | 'internal_only';
  egressAllowlist?: string[];
  allowedCapabilities: string[];
  dailyBudgetUsd: number;
  dailyBudgetTokens: number;
  frozen: boolean;
  createdAt: string;
}

export interface BotShare {
  id: string;
  orgId: string;
  botId: string;
  grantedByUserId: string;
  targetType: 'user' | 'group' | 'org';
  targetId: string;
  grantId: string;
  createdAt: string;
}

export type ChannelApprovalPolicy = 'any_member' | 'admins_only' | 'actor_only';
export type ChannelMemoryPolicy = 'channel' | 'none';

export interface ChannelPermissions {
  /** Who is authorized to approve coworker actions in this channel */
  approvalPolicy: ChannelApprovalPolicy;
  /** Optional channel-scoped capability ceiling; empty/omitted inherits each coworker's allowed capabilities */
  allowedCapabilities?: string[];
  /** Whether coworkers may hand off work to other coworkers (@mentions / bot.handoff) in this channel */
  allowBotHandoffs: boolean;
  /** Memory isolation policy for this channel (zero personal-memory bleed) */
  memoryScope: ChannelMemoryPolicy;
  /** Require human approval for every mutating/write action inside this channel */
  requireApprovalForAllWrites: boolean;
}

export interface Channel {
  id: string;
  orgId: string;
  name: string;
  description?: string;
  kind: ChannelKind;
  createdByUserId: string;
  memberUserIds: string[];
  botIds: string[];
  permissions?: ChannelPermissions;
  createdAt: string;
}

export interface ChannelGuardrailState {
  channelId: string;
  orgId: string;
  armed: boolean;
  triggerUri?: string;
  armedAt: string;
}

export interface ChannelMessage {
  id: string;
  orgId: string;
  channelId: string;
  authorId: string;
  authorType: 'human' | 'bot' | 'system';
  authorName: string;
  content: string;
  runId?: string;
  createdAt: string;
}

export interface SignedRunAssertion {
  runId: string;
  orgId: string;
  channelId: string;
  botId: string;
  actorUserId: string;
  initiatorKind: InitiatorKind;
  credentialKind: CredentialKind;
  handoffDepth: number;
  originBotId?: string;
  externalInputGuardrail: boolean;
  guardrailTriggerUri?: string;
  issuedAt: string;
  signature: string;
}

export interface PendingApproval {
  requestId: string;
  orgId: string;
  channelId: string;
  runId: string;
  botId: string;
  actorUserId: string;
  approverGroup?: string;
  capability: string;
  input: Record<string, unknown>;
  inputHash: string;
  actionToken: string;
  reason: string;
  guardrailTriggered: boolean;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  resolvedByUserId?: string;
  resolvedAt?: string;
  createdAt: string;
}

export interface MemoryItem {
  id: string;
  orgId: string;
  scope: MemoryScope;
  ownerUserId?: string;
  channelId?: string;
  botId: string;
  content: string;
  provenanceRunId?: string;
  provenanceSource?: string;
  status: MemoryStatus;
  expiresAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AuditEvent {
  seq: number;
  id: string;
  orgId: string;
  channelId?: string;
  botId?: string;
  actorId: string;
  initiatorKind: InitiatorKind;
  credentialKind: CredentialKind;
  guardrailTriggered: boolean;
  capability: string;
  decision: 'allowed' | 'denied' | 'pending_approval' | 'approved' | 'killed' | 'reversed';
  receiptId?: string;
  checkpointId?: string;
  summary: string;
  prevHash: string;
  eventHash: string;
  createdAt: string;
}

export interface PersistedCheckpoint {
  id: string;
  orgId: string;
  botId: string;
  scopeKey: string;
  relPath: string;
  existedBefore: boolean;
  previousContent?: string;
  trashedPath?: string;
  revertedAt?: string;
  createdAt: string;
}

export interface WorkforceEvent {
  seq: number;
  channelId: string;
  type:
    | 'message_created'
    | 'run_started'
    | 'run_completed'
    | 'run_killed'
    | 'approval_required'
    | 'approval_resolved'
    | 'guardrail_armed'
    | 'memory_proposed'
    | 'computer_updated'
    | 'checkpoint_reverted'
    | 'audit_logged'
    | 'agui_event';
  payload: Record<string, unknown>;
  at: string;
}

export type MessagingBridgeProvider = 'slack' | 'teams';
export type MessagingBridgeMode = 'socket_mode' | 'events_api' | 'bot_framework';
export type ExternalSenderPolicy = 'deny' | 'guardrail_p50';

export interface MessagingBridgeConfig {
  id: string;
  orgId: string;
  provider: MessagingBridgeProvider;
  name: string;
  botId: string;
  targetChannelId?: string;
  mode: MessagingBridgeMode;
  enabled: boolean;
  externalSenderPolicy: ExternalSenderPolicy;
  externalChannelAllowlist?: string[];
  appId?: string;
  tenantId?: string;
  botTokenSecretName?: string;
  signingSecretName?: string;
  appTokenSecretName?: string;
  createdAt: string;
  updatedAt: string;
}

export interface MessagingBridgeSnapshot {
  id: string;
  orgId: string;
  provider: MessagingBridgeProvider;
  name: string;
  botId: string;
  botName?: string;
  botSlug?: string;
  targetChannelId?: string;
  mode: MessagingBridgeMode;
  enabled: boolean;
  externalSenderPolicy: ExternalSenderPolicy;
  externalChannelAllowlist: string[];
  appId?: string;
  tenantId?: string;
  hasBotToken: boolean;
  hasSigningSecret: boolean;
  hasAppToken: boolean;
  connected: boolean;
  eventsProcessed: number;
  lastEventAt?: string;
  lastError?: string;
  webhookPath: string;
  interactivePath?: string;
  createdAt: string;
  updatedAt: string;
}

