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

export type WorkforceRole =
  | 'owner'
  | 'admin'
  | 'security_admin'
  | 'auditor'
  | 'team_admin'
  | 'member'
  | 'viewer';

export interface RoleDefinition {
  id: WorkforceRole;
  label: string;
  description: string;
  scope: 'org' | 'team' | 'personal';
  canManageUsers: boolean;
  canManageGroups: boolean;
  canManageSecurity: boolean;
  canReadOrgAudit: boolean;
  canWriteWorkspace: boolean;
  canApproveAllChannels: boolean;
}

export const WORKFORCE_ROLE_DEFINITIONS: readonly RoleDefinition[] = [
  {
    id: 'owner',
    label: 'Owner',
    description: 'Full organization authority including billing, backups, kill switch, users, roles, and policies.',
    scope: 'org',
    canManageUsers: true,
    canManageGroups: true,
    canManageSecurity: true,
    canReadOrgAudit: true,
    canWriteWorkspace: true,
    canApproveAllChannels: true,
  },
  {
    id: 'admin',
    label: 'Admin',
    description: 'Workspace administrator managing teammates, teams, specialist coworkers, connectors, bridges, and policies.',
    scope: 'org',
    canManageUsers: true,
    canManageGroups: true,
    canManageSecurity: true,
    canReadOrgAudit: true,
    canWriteWorkspace: true,
    canApproveAllChannels: true,
  },
  {
    id: 'security_admin',
    label: 'Security Admin',
    description: 'Controls emergency kill switches, policy rules, approvals, DLP, secrets metadata, and SIEM audit exports.',
    scope: 'org',
    canManageUsers: false,
    canManageGroups: false,
    canManageSecurity: true,
    canReadOrgAudit: true,
    canWriteWorkspace: true,
    canApproveAllChannels: true,
  },
  {
    id: 'auditor',
    label: 'Auditor',
    description: 'Read-only compliance access across organization audit trails, hash-chain verification, SIEM exports, and effective permissions.',
    scope: 'org',
    canManageUsers: false,
    canManageGroups: false,
    canManageSecurity: false,
    canReadOrgAudit: true,
    canWriteWorkspace: false,
    canApproveAllChannels: false,
  },
  {
    id: 'team_admin',
    label: 'Team Admin',
    description: 'Manages assigned teams/groups, team channels, shared coworkers, and team approval workflows.',
    scope: 'team',
    canManageUsers: false,
    canManageGroups: true,
    canManageSecurity: false,
    canReadOrgAudit: false,
    canWriteWorkspace: true,
    canApproveAllChannels: false,
  },
  {
    id: 'member',
    label: 'Member',
    description: 'Creates personal coworkers, joins channels, runs routines, and approves actions within their channels.',
    scope: 'personal',
    canManageUsers: false,
    canManageGroups: false,
    canManageSecurity: false,
    canReadOrgAudit: false,
    canWriteWorkspace: true,
    canApproveAllChannels: false,
  },
  {
    id: 'viewer',
    label: 'Viewer',
    description: 'Read-only participant in assigned channels and shared coworkers. Cannot run mutating commands or create coworkers.',
    scope: 'personal',
    canManageUsers: false,
    canManageGroups: false,
    canManageSecurity: false,
    canReadOrgAudit: false,
    canWriteWorkspace: false,
    canApproveAllChannels: false,
  },
] as const;

export interface WorkforceGroup {
  id: string;
  orgId: string;
  name: string;
  slug: string;
  description?: string;
  memberUserIds: string[];
  adminUserIds: string[];
  createdByUserId: string;
  createdAt: string;
  updatedAt: string;
}

export interface UserSessionInfo {
  tokenHashPrefix: string;
  userId: string;
  orgId: string;
  createdAt: string;
  expiresAt: string;
  current?: boolean;
}

export interface EffectiveCapabilityDecision {
  capability: string;
  resource: string;
  risk: string;
  effect: 'allow' | 'prepare_confirm' | 'human_review' | 'denied';
  reasonCode: string;
  blockedByChannelCeiling: boolean;
  guardrailEscalated: boolean;
}

export interface EffectivePermissionReport {
  userId: string;
  userRoles: string[];
  userGroups: string[];
  botId?: string;
  channelId?: string;
  guardrailArmed: boolean;
  botAccess: { allowed: boolean; reason: string };
  channelAccess: { allowed: boolean; reason: string };
  canApproveInChannel: { allowed: boolean; reason: string };
  controlPlane: Record<string, { allowed: boolean; reasonCode: string }>;
  capabilities: EffectiveCapabilityDecision[];
}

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

export type WatchtowerVisibility = 'none' | 'metadata' | 'read' | 'read_reply';

export interface SubagentLimitsConfig {
  enabled: boolean;
  maxParallel: number;
  maxDepth: 0;
  maxTurnsPerSubagent: number;
  allowReviewerLoop: boolean;
  maxReviewerRevisions: number;
  allowedCapabilities?: string[];
}

export interface RemoteAguiConfig {
  endpointUrl: string;
  authSecretId?: string;
  frameworkLabel?: string;
  timeoutMs?: number;
  allowPrivateLoopback?: boolean;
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
  defaultWatchtowerVisibility?: WatchtowerVisibility;
  subagentLimits?: SubagentLimitsConfig;
  runtimeKind?: 'native' | 'remote_agui';
  remoteAguiConfig?: RemoteAguiConfig;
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

export type ChannelApprovalPolicy = 'any_member' | 'admins_only' | 'actor_only' | 'group_only';
export type ChannelMemoryPolicy = 'channel' | 'none';

export interface ChannelPermissions {
  /** Who is authorized to approve coworker actions in this channel */
  approvalPolicy: ChannelApprovalPolicy;
  /** Optional group/team slug or ID authorized to approve actions in this channel (used with group_only or delegated routing) */
  approverGroupId?: string;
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
  taskId?: string;
  parentBotId?: string;
  watchtowerVisibility?: WatchtowerVisibility;
  archived?: boolean;
  createdAt: string;
}

export interface ChannelGuardrailState {
  channelId: string;
  orgId: string;
  armed: boolean;
  triggerUri?: string;
  armedAt: string;
}

export interface MessageAttachment {
  id: string;
  orgId: string;
  channelId: string;
  uploadedByUserId: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  kind: 'image' | 'text' | 'binary';
  /** Relative path staged inside channel coworkers' sandboxes (e.g. `uploads/<safeName>`). */
  sandboxPath?: string;
  /** Optional bounded inline text preview for text/code/markdown attachments. */
  textPreview?: string;
  truncated?: boolean;
  createdAt: string;
}

export interface ChannelMessage {
  id: string;
  orgId: string;
  channelId: string;
  authorId: string;
  authorType: 'human' | 'bot' | 'system';
  authorName: string;
  content: string;
  attachments?: MessageAttachment[];
  runId?: string;
  authorizedView?: import('./generative-ui.js').AuthorizedView;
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
  initiatorKind?: InitiatorKind;
  credentialKind?: CredentialKind;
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
  authorizedView?: import('./generative-ui.js').AuthorizedView;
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
    | 'agui_event'
    | 'user_revoked'
    | 'group_updated'
    | 'org_resumed'
    | 'workspace_archived'
    | 'workspace_restored'
    | 'task_updated'
    | 'subagent_updated'
    | 'decision_required'
    | 'decision_resolved'
    | 'visibility_updated'
    | 'run_stopped'
    | 'artifact_created'
    | 'artifact_updated'
    | 'takeover_required'
    | 'takeover_resolved'
    | 'skill_updated'
    | 'browser_login_updated';
  payload: Record<string, unknown>;
  at: string;
}

export interface WorkspaceRetentionPolicy {
  enabled: boolean;
  /** Days of inactivity before an active coworker workspace is archived and removed from active storage (default: 30). */
  inactiveDaysBeforeArchive: number;
  /** How frequently (in hours) the automatic cleanup sweeper runs (default: 24). */
  cleanupIntervalHours: number;
  lastCleanupAt?: string;
  lastArchivedCount?: number;
  updatedAt?: string;
}

export interface ArchivedWorkspaceFile {
  path: string;
  sizeBytes: number;
  modifiedAt: string;
  preview: string;
}

export interface WorkspaceArchiveRecord {
  id: string;
  orgId: string;
  botId: string;
  botName: string;
  scopeKey: string;
  channelId?: string;
  ownerUserId?: string;
  fileCount: number;
  totalBytes: number;
  compressedBytes: number;
  files: ArchivedWorkspaceFile[];
  archivePath: string;
  lastActivityAt: string;
  archivedAt: string;
  archivedBy: string;
  reason: 'retention_policy' | 'manual';
  restoredAt?: string;
}

export type MessagingBridgeProvider = 'slack' | 'teams' | 'email' | 'telegram' | 'whatsapp';
export type MessagingBridgeMode = 'socket_mode' | 'events_api' | 'bot_framework' | 'webhook' | 'smtp_imap';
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

// =========================================================================
// Wave 5: Watchtower, Tasks & Plans, Subagents, Decisions & Visibility
// =========================================================================

export type TaskStatus =
  | 'draft'
  | 'awaiting_plan_approval'
  | 'running'
  | 'needs_input'
  | 'completed'
  | 'stopped'
  | 'failed';

export type TaskStepStatus = 'pending' | 'running' | 'needs_review' | 'completed' | 'failed' | 'stopped';

export interface WorkforceTaskStep {
  id: string;
  taskId: string;
  orderIndex: number;
  title: string;
  description?: string;
  assigneeType: 'lead' | 'subagent';
  assigneeLabel: string;
  status: TaskStepStatus;
  subagentRunId?: string;
  workspacePath?: string;
  summary?: string;
  startedAt?: string;
  completedAt?: string;
}

export interface WorkforceTask {
  id: string;
  orgId: string;
  title: string;
  objective: string;
  status: TaskStatus;
  leadBotId: string;
  channelId: string;
  createdByUserId: string;
  planSummary?: string;
  planApprovedByUserId?: string;
  planApprovedAt?: string;
  guardrailTriggered: boolean;
  estimatedUsd: number;
  steps: WorkforceTaskStep[];
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
}

export interface SubagentLogEntry {
  at: string;
  kind: 'info' | 'tool' | 'policy' | 'review' | 'error';
  summary: string;
}

export interface SubagentRunRecord {
  id: string;
  orgId: string;
  taskId?: string;
  taskStepId?: string;
  parentRunId: string;
  parentBotId: string;
  channelId: string;
  actorUserId: string;
  name: string;
  role: 'worker' | 'reviewer';
  objective: string;
  status: 'running' | 'revising' | 'completed' | 'stopped' | 'failed';
  workspacePath: string;
  isolationMode: 'git_worktree' | 'isolated_dir';
  allowedCapabilities: string[];
  blockedCapabilities: string[];
  grantIds: string[];
  grantsRevoked: boolean;
  guardrailTriggered: boolean;
  revisionCount: number;
  reviewVerdict?: 'PASS' | 'REVISE';
  outputSummary?: string;
  logs: SubagentLogEntry[];
  startedAt: string;
  completedAt?: string;
}

export interface HumanDecisionOption {
  id: string;
  label: string;
  description?: string;
  recommended?: boolean;
}

export interface HumanDecision {
  id: string;
  orgId: string;
  channelId: string;
  taskId?: string;
  runId?: string;
  botId: string;
  actorUserId: string;
  title: string;
  question: string;
  reason?: string;
  options: HumanDecisionOption[];
  allowFreeform: boolean;
  status: 'pending' | 'resolved' | 'dismissed';
  selectedOptionId?: string;
  freeformText?: string;
  resolvedByUserId?: string;
  resolvedAt?: string;
  createdAt: string;
}

export interface VisibilityPrincipalEntry {
  userId: string;
  displayName: string;
  email: string;
  roleLabel: string;
  reason: string;
  access: WatchtowerVisibility | 'owner' | 'audit_log_only';
  canReply: boolean;
  canSeeMessages: boolean;
  canSeeMetadata: boolean;
}

export interface VisibilityReport {
  scope: 'global' | 'channel';
  channelId?: string;
  channelName?: string;
  channelKind?: ChannelKind;
  level: WatchtowerVisibility;
  inheritedFromGlobal?: boolean;
  examplePreview: string;
  people: VisibilityPrincipalEntry[];
  botDefaults?: Array<{ botId: string; botName: string; visibility: WatchtowerVisibility }>;
}

export interface WatchtowerNeedsYouItem {
  kind: 'approval' | 'decision' | 'plan_approval' | 'computer_takeover';
  id: string;
  channelId: string;
  channelName: string;
  botId: string;
  botName: string;
  botSlug: string;
  title: string;
  summary: string;
  guardrailTriggered: boolean;
  createdAt: string;
  approval?: PendingApproval;
  decision?: HumanDecision;
  task?: WorkforceTask;
  takeover?: ComputerTakeoverRequest;
}

export interface WatchtowerRunningItem {
  kind: 'run' | 'task';
  id: string;
  runId?: string;
  taskId?: string;
  channelId: string;
  channelName: string;
  botId: string;
  botName: string;
  botSlug: string;
  actorUserId: string;
  actorName: string;
  title: string;
  currentStep: string;
  subagentsActive: number;
  subagentsTotal: number;
  guardrailTriggered: boolean;
  startedAt: string;
  canStop: boolean;
}

export interface WatchtowerOtherWorkItem {
  id: string;
  channelId: string;
  channelName: string;
  channelKind: ChannelKind;
  botId: string;
  botName: string;
  botSlug: string;
  requesterUserId: string;
  requesterName: string;
  visibility: WatchtowerVisibility;
  canOpenThread: boolean;
  canReply: boolean;
  status: 'running' | 'waiting' | 'idle' | 'completed';
  summary?: string;
  capabilitiesUsed: string[];
  guardrailTriggered: boolean;
  lastActivityAt: string;
}

export interface WatchtowerSnapshot {
  needsYou: WatchtowerNeedsYouItem[];
  runningNow: WatchtowerRunningItem[];
  workingForOthers: WatchtowerOtherWorkItem[];
  globalVisibility: WatchtowerVisibility;
  counts: {
    needsYou: number;
    runningNow: number;
    workingForOthers: number;
  };
}

// =========================================================================
// Wave 6: Computer 2.0 & First-Class Artifacts
// =========================================================================

export type ArtifactKind =
  | 'document'
  | 'slide_deck'
  | 'spreadsheet'
  | 'dashboard'
  | 'html_app'
  | 'diagram'
  | 'code_bundle';

export interface ArtifactVersion {
  id: string;
  artifactId: string;
  version: number;
  content: string;
  changeNote?: string;
  createdById: string;
  createdAt: string;
}

export interface ArtifactComment {
  id: string;
  artifactId: string;
  orgId: string;
  authorUserId: string;
  authorName: string;
  content: string;
  createdAt: string;
}

export interface WorkforceArtifact {
  id: string;
  orgId: string;
  channelId: string;
  taskId?: string;
  botId: string;
  createdByUserId: string;
  title: string;
  kind: ArtifactKind;
  mimeType: string;
  summary?: string;
  currentVersion: number;
  content: string;
  guardrailTriggered: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ComputerTakeoverRequest {
  id: string;
  orgId: string;
  channelId: string;
  botId: string;
  scopeKey: string;
  actorUserId: string;
  reason: string;
  url?: string;
  status: 'pending' | 'resolved' | 'dismissed';
  resolvedByUserId?: string;
  resolvedAt?: string;
  createdAt: string;
}

// =========================================================================
// Wave 7: External AG-UI, Skills Registry, Conditional Routines & Login Vault
// =========================================================================

export type SkillScope = 'personal' | 'bot' | 'org';
export type SkillStatus = 'active' | 'pending_review' | 'disabled';

export interface WorkforceSkill {
  id: string;
  orgId: string;
  slug: string;
  name: string;
  description: string;
  scope: SkillScope;
  ownerUserId: string;
  botId?: string;
  instructions: string;
  status: SkillStatus;
  createdAt: string;
  updatedAt: string;
}

export type RoutineMode = 'act' | 'notify_only';
export type RoutineThreadRouting = 'same_thread' | 'new_per_run' | 'per_event_key';

export interface RoutineOnlyIfRule {
  field: string;
  operator: 'contains' | 'not_contains' | 'equals' | 'gt' | 'lt' | 'regex';
  value: string;
  failClosedTimeoutMs?: number;
}

export interface BrowserLoginEntry {
  id: string;
  orgId: string;
  ownerUserId: string;
  botId?: string;
  label: string;
  hostname: string;
  username: string;
  secretRef: string;
  usernameSelector: string;
  passwordSelector: string;
  submitSelector?: string;
  createdAt: string;
  lastUsedAt?: string;
}



