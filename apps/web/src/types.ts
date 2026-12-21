import type { GroupView, RoleDefinitionView } from './components/TeamsAndAccessView';

export interface User {
  id: string;
  displayName: string;
  email: string;
  roles: string[];
  groups: string[];
  active: boolean;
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

export interface Message {
  id: string;
  authorId: string;
  authorName: string;
  authorType: string;
  content: string;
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
}

export type NavTab = 'workspace' | 'approvals' | 'apps' | 'automations' | 'activity' | 'settings';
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
  'connector_search_tools',
  'connector_invoke',
  'bot_handoff',
  'human_ask',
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
  if (q === 'workspace' || q === 'approvals' || q === 'apps' || q === 'automations' || q === 'activity' || q === 'settings') {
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
