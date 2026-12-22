import type { GroupView, RoleDefinitionView } from './components/TeamsAndAccessView';

export interface User {
  id: string;
  displayName: string;
  email: string;
  roles: string[];
  groups: string[];
  active: boolean;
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

export interface Bot {
  id: string;
  name: string;
  slug: string;
  kind: 'personal' | 'specialist';
  ownerUserId: string;
  rolePrompt: string;
  modelEndpointId?: string;
  egressPolicy: 'allowlist_only' | 'internal_only' | 'deny_all';
  egressAllowlist?: string[];
  allowedCapabilities: string[];
  frozen: boolean;
  dailyBudgetUsd: number;
  dailyBudgetTokens: number;
  defaultWatchtowerVisibility?: WatchtowerVisibility;
  subagentLimits?: SubagentLimitsConfig;
  runtimeKind?: 'native' | 'remote_agui';
  remoteAguiConfig?: RemoteAguiConfig;
}

export interface BotShare {
  id: string;
  botId: string;
  grantedByUserId: string;
  targetType: 'user' | 'group' | 'org';
  targetId: string;
  createdAt: string;
}

export interface ChannelPermissions {
  approvalPolicy: 'any_member' | 'admins_only' | 'actor_only' | 'group_only';
  approverGroupId?: string;
  allowedCapabilities?: string[];
  allowBotHandoffs: boolean;
  memoryScope: 'channel' | 'none';
  requireApprovalForAllWrites: boolean;
}

export interface Channel {
  id: string;
  name: string;
  description?: string;
  kind: string;
  createdByUserId: string;
  memberUserIds: string[];
  botIds: string[];
  permissions?: ChannelPermissions;
  taskId?: string;
  parentBotId?: string;
  watchtowerVisibility?: WatchtowerVisibility;
  archived?: boolean;
}

export type AuthorizedViewKind =
  | 'approval_card'
  | 'sql_table'
  | 'diff_editor'
  | 'incident_triage'
  | 'record_card';

export interface AuthorizedViewAction {
  id: string;
  label: string;
  style: 'primary' | 'danger' | 'secondary';
  capability: string;
  requiresApproval?: boolean;
}

export interface AuthorizedViewBase {
  id: string;
  kind: AuthorizedViewKind;
  title: string;
  subtitle?: string;
  capability: string;
  risk: 'low' | 'medium' | 'high';
  projectedByGrantbound: true;
  redactedFields?: string[];
  actions?: AuthorizedViewAction[];
}

export interface SqlTableAuthorizedView extends AuthorizedViewBase {
  kind: 'sql_table';
  query?: string;
  columns: string[];
  rows: Array<Record<string, string | number | boolean | null>>;
  rowCount: number;
  truncated?: boolean;
}

export interface DiffEditorAuthorizedView extends AuthorizedViewBase {
  kind: 'diff_editor';
  filePath: string;
  before: string;
  after: string;
  mode: 'create' | 'edit' | 'delete';
}

export interface IncidentTriageAuthorizedView extends AuthorizedViewBase {
  kind: 'incident_triage';
  severity: 'low' | 'medium' | 'high' | 'critical';
  service: string;
  status: 'open' | 'investigating' | 'mitigated';
  summary: string;
  signals: Array<{ label: string; value: string }>;
}

export interface RecordCardAuthorizedView extends AuthorizedViewBase {
  kind: 'record_card';
  connector?: string;
  fields: Array<{ key: string; value: string; sensitive?: boolean }>;
}

export interface ApprovalCardAuthorizedView extends AuthorizedViewBase {
  kind: 'approval_card';
  approvalId: string;
  fields: Array<{ key: string; value: string }>;
}

export type AuthorizedView =
  | SqlTableAuthorizedView
  | DiffEditorAuthorizedView
  | IncidentTriageAuthorizedView
  | RecordCardAuthorizedView
  | ApprovalCardAuthorizedView;

export interface MessageAttachment {
  id: string;
  orgId: string;
  channelId: string;
  uploadedByUserId: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  kind: 'image' | 'text' | 'binary';
  sandboxPath?: string;
  textPreview?: string;
  truncated?: boolean;
  createdAt: string;
}

export interface QueuedChannelMessage {
  id: string;
  channelId: string;
  text: string;
  attachments?: MessageAttachment[];
  createdAt: string;
}

export interface Message {
  id: string;
  authorId: string;
  authorName: string;
  authorType: string;
  content: string;
  attachments?: MessageAttachment[];
  authorizedView?: AuthorizedView;
  createdAt: string;
}

export interface Approval {
  requestId: string;
  channelId: string;
  botId: string;
  actorUserId: string;
  capability: string;
  input: Record<string, unknown>;
  inputHash: string;
  actionToken: string;
  reason: string;
  guardrailTriggered: boolean;
  status: string;
  authorizedView?: AuthorizedView;
  createdAt: string;
}

export interface Memory {
  id: string;
  scope: string;
  ownerUserId?: string;
  botId: string;
  content: string;
  status: string;
  provenanceSource?: string;
  expiresAt?: string;
  createdAt: string;
}

export interface AuditEvent {
  seq: number;
  id: string;
  botId?: string;
  capability: string;
  actorId: string;
  initiatorKind: string;
  credentialKind: string;
  decision: string;
  guardrailTriggered: boolean;
  receiptId?: string;
  checkpointId?: string;
  summary: string;
  eventHash: string;
  createdAt: string;
}

export interface ComputerSnapshot {
  computerId: string;
  botId: string;
  scopeKey: string;
  driver: string;
  status: string;
  egressPolicy: { mode: string; allowlistHosts: string[] };
  controlledByUserId?: string;
  lastActivityAt: string;
  page: { url: string; title: string; trust: string; previewLines?: string[]; lastUpdatedAt: string };
  terminal: Array<{
    id: string;
    command: string;
    output: string;
    exitCode: number;
    scrubbedEnvKeys: string[];
    at: string;
  }>;
  activity: Array<{ at: string; kind: string; summary: string }>;
}

export interface Routine {
  id: string;
  name: string;
  botId: string;
  channelId: string;
  ownerUserId?: string;
  triggerKind: string;
  intervalMs?: number;
  cronExpression?: string;
  timezone?: string;
  webhookSecret?: string;
  prompt: string;
  enabled: boolean;
  maxDailyUsd: number;
  mode?: 'act' | 'notify_only';
  untilCriteria?: string;
  goalCompletedAt?: string;
  onlyIf?: RoutineOnlyIfRule;
  threadRouting?: 'same_thread' | 'new_per_run' | 'per_event_key';
  lastRunAt?: string;
  nextRunAt?: string;
  lastStatus?: string;
  lastError?: string;
  runCount?: number;
}

export interface Checkpoint {
  id: string;
  botId: string;
  scopeKey: string;
  relPath: string;
  existedBefore: boolean;
  trashedPath?: string;
  revertedAt?: string;
  createdAt: string;
}

export interface PolicyRow {
  botId: string;
  botName: string;
  capability: string;
  resource: string;
  risk: string;
  mode: 'allow' | 'prepare_confirm' | 'guardrail_escalated' | 'denied';
  guardrailProtected: boolean;
}

export interface PolicySimulation {
  botId: string;
  capability: string;
  initiatorKind: string;
  externalInputGuardrail: boolean;
  effect: 'allow' | 'deny';
  requiresHumanApproval: boolean;
  unattendedHalted: boolean;
  reasonCode: string;
  matchedObligations: string[];
}

export interface ConnectorItem {
  id: string;
  name: string;
  category: string;
  authMode: string;
  enabled: boolean;
  userConnected?: boolean;
  tools: Array<{ name: string; description: string; effect: string }>;
  accessByBot: Record<string, string>;
}

export interface AccessRequest {
  id: string;
  userId: string;
  botId: string;
  connectorId: string;
  reason: string;
  status: string;
  createdAt: string;
}

export interface SecretMeta {
  name: string;
  allowTargets: string[];
  provider: string;
  createdAt: string;
}

export interface IdpMeta {
  id: string;
  name: string;
  protocol: string;
  emailDomains: string[];
  issuerUrl: string;
  clientId?: string;
  idpCertificatePem?: string;
  samlSsoUrl?: string;
  samlAudience?: string;
  samlAcsUrl?: string;
  hasSecret: boolean;
}

export interface ModelEndpoint {
  id: string;
  label: string;
  provider: string;
  model: string;
  sovereignVpcOnly: boolean;
  hasApiKey?: boolean;
  isDefault?: boolean;
}

export interface UsageRec {
  dateKey: string;
  inputTokens: number;
  outputTokens: number;
  estimatedUsd: number;
}

export interface ChannelGuardrail {
  channelId: string;
  armed: boolean;
  triggerUri?: string;
  armedAt: string;
}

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

export interface LiveAgUiRun {
  runId: string;
  channelId: string;
  botId: string;
  botName: string;
  botSlug: string;
  currentStep: string;
  completedSteps: string[];
  streamingText: string;
}

export interface AgUiWireEvent {
  type: string;
  threadId: string;
  runId: string;
  botId?: string;
  botName?: string;
  botSlug?: string;
  stepName?: string;
  toolCallName?: string;
  delta?: string;
  name?: string;
  value?: Record<string, unknown>;
  message?: string;
}

export type MessagingBridgeProvider = 'slack' | 'teams' | 'email' | 'telegram' | 'whatsapp';
export type MessagingBridgeMode = 'socket_mode' | 'events_api' | 'bot_framework' | 'webhook' | 'smtp_imap';

export interface MessagingBridgeSnapshot {
  id: string;
  orgId: string;
  provider: MessagingBridgeProvider;
  name: string;
  botId: string;
  botName?: string;
  botSlug?: string;
  mode: MessagingBridgeMode;
  enabled: boolean;
  externalSenderPolicy: 'deny' | 'guardrail_p50';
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
}

export interface WorkspaceRetentionPolicy {
  enabled: boolean;
  inactiveDaysBeforeArchive: number;
  cleanupIntervalHours: number;
  lastCleanupAt?: string;
  lastArchivedCount?: number;
  updatedAt?: string;
}

export interface ActiveWorkspaceSummary {
  botId: string;
  botName: string;
  scopeKey: string;
  fileCount: number;
  totalBytes: number;
  lastActivityAt: string;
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
  reason: 'manual' | 'retention_policy';
  restoredAt?: string;
}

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
  channelKind?: string;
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
  approval?: Approval;
  decision?: HumanDecision;
  task?: WorkforceTask;
  takeover?: ComputerTakeoverRequest;
}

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

export interface ComputerFileEntry {
  path: string;
  sizeBytes: number;
  modifiedAt: string;
}

export interface WorkforceSkill {
  id: string;
  orgId: string;
  slug: string;
  name: string;
  description: string;
  scope: 'personal' | 'bot' | 'org';
  ownerUserId: string;
  botId?: string;
  instructions: string;
  status: 'active' | 'pending_review' | 'disabled';
  createdAt: string;
  updatedAt: string;
}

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
  channelKind: string;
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

export interface WorkspaceState {
  orgId: string;
  orgFrozen?: boolean;
  activeUser?: User;
  permissions?: {
    isOwner?: boolean;
    isAdmin: boolean;
    isSecurityAdmin: boolean;
    canReadOrgAudit: boolean;
    canManageGroups: boolean;
    canWriteWorkspace: boolean;
  };
  roleDefinitions?: RoleDefinitionView[];
  users: User[];
  groups?: GroupView[];
  bots: Bot[];
  shares?: BotShare[];
  channels: Channel[];
  approvals: Approval[];
  memories: Memory[];
  auditEvents: AuditEvent[];
  auditChain: { valid: boolean; checked: number };
  computers: ComputerSnapshot[];
  routines: Routine[];
  checkpoints: Checkpoint[];
  channelGuardrails: ChannelGuardrail[];
  policyMatrix: PolicyRow[];
  connectors: ConnectorItem[];
  accessRequests: AccessRequest[];
  secrets: SecretMeta[];
  idpProviders: IdpMeta[];
  modelEndpoints: ModelEndpoint[];
  dlpStats: { totalRedactions: number; rulesCount: number };
  usage: Record<string, UsageRec>;
  pushSubscribersCount: number;
  userPushSubscribed?: boolean;
  activeRuns?: ActiveRunState[];
  bridges?: MessagingBridgeSnapshot[];
  workspaceRetention?: WorkspaceRetentionPolicy;
  workspaceArchives?: WorkspaceArchiveRecord[];
  tasks?: WorkforceTask[];
  subagentRuns?: SubagentRunRecord[];
  decisions?: HumanDecision[];
  watchtower?: WatchtowerSnapshot;
  artifacts?: WorkforceArtifact[];
  takeoverRequests?: ComputerTakeoverRequest[];
  skills?: WorkforceSkill[];
  browserLogins?: BrowserLoginEntry[];
}

export type NavTab =
  | 'workspace'
  | 'watchtower'
  | 'tasks'
  | 'artifacts'
  | 'approvals'
  | 'apps'
  | 'automations'
  | 'activity'
  | 'settings';
export type SettingsSubTab = 'preferences' | 'team' | 'workspace';
export type ThemeMode = 'system' | 'light' | 'dark';

export const ALL_COWORKER_CAPABILITIES = [
  'workspace_list',
  'workspace_grep',
  'workspace_read',
  'workspace_write',
  'workspace_edit',
  'workspace_delete',
  'external_inbox_read',
  'mail_send',
  'computer_navigate',
  'computer_shell',
  'computer_request_human',
  'connector_search_tools',
  'connector_invoke',
  'bot_handoff',
  'human_ask',
  'task_create',
  'task_step_update',
  'subagent_run',
  'artifact_create',
  'artifact_update',
  'artifact_export',
  'skill_propose',
  'vault_browser_fill',
];

export const SETUP_COWORKER_CAPABILITIES = [
  'workforce_create_bot',
  'workforce_create_channel',
  'workforce_create_routine',
  'workforce_register_mcp',
  'workforce_add_user',
];

export const PREF_SHOW_COMPUTER_KEY = 'gb_show_computer_default';
export const PREF_THEME_KEY = 'gb_theme_mode';

export function readInitialTab(): NavTab {
  if (typeof window === 'undefined') return 'workspace';
  const q = new URLSearchParams(window.location.search).get('tab');
  if (
    q === 'workspace' ||
    q === 'watchtower' ||
    q === 'tasks' ||
    q === 'artifacts' ||
    q === 'approvals' ||
    q === 'apps' ||
    q === 'automations' ||
    q === 'activity' ||
    q === 'settings'
  ) {
    return q;
  }
  // Backward-compatible aliases for old tab links
  if (q === 'control-plane') return 'activity';
  if (q === 'routines') return 'automations';
  if (q === 'connectors') return 'apps';
  if (q === 'mobile') return 'approvals';
  return 'workspace';
}

export function readComputerDefaultPref(): boolean {
  try {
    return localStorage.getItem(PREF_SHOW_COMPUTER_KEY) === 'true';
  } catch {
    return false;
  }
}

export function readThemePref(): ThemeMode {
  try {
    const saved = localStorage.getItem(PREF_THEME_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

export function toggleListItem(list: string[], id: string): string[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
}
