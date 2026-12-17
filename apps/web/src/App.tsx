import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import './styles.css';
import { MarkdownText } from './MarkdownText';
import { ModelProviderForm, SetupWizard, type ProviderDraft } from './SetupWizard';
import { usePwa } from './usePwa';
import { ChatComposer } from './components/ChatComposer';
import type { GroupView, RoleDefinitionView } from './components/TeamsAndAccessView';
import {
  cleanDirectChannelName,
  formatApprovalFields,
  formatApprovalTitle,
  formatDecision,
  formatInitiator,
  formatModelLocation,
  formatNetworkEventKind,
  formatPolicyMode,
  formatRoleLabel,
  formatSecretLabel,
  formatWebAccess,
  getCapabilityMeta,
  getPrimaryRole,
} from './friendly';

const AuditAndSpendView = lazy(() =>
  import('./components/AuditAndSpendView').then((m) => ({ default: m.AuditAndSpendView })),
);
const TeamsAndAccessView = lazy(() =>
  import('./components/TeamsAndAccessView').then((m) => ({ default: m.TeamsAndAccessView })),
);

interface User {
  id: string;
  displayName: string;
  email: string;
  roles: string[];
  groups: string[];
  active: boolean;
}
interface Bot {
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
interface BotShare {
  id: string;
  botId: string;
  grantedByUserId: string;
  targetType: 'user' | 'group' | 'org';
  targetId: string;
  createdAt: string;
}
interface ChannelPermissions {
  approvalPolicy: 'any_member' | 'admins_only' | 'actor_only' | 'group_only';
  approverGroupId?: string;
  allowedCapabilities?: string[];
  allowBotHandoffs: boolean;
  memoryScope: 'channel' | 'none';
  requireApprovalForAllWrites: boolean;
}
interface Channel {
  id: string;
  name: string;
  description?: string;
  kind: string;
  createdByUserId: string;
  memberUserIds: string[];
  botIds: string[];
  permissions?: ChannelPermissions;
}
interface Message {
  id: string;
  authorId: string;
  authorName: string;
  authorType: string;
  content: string;
  createdAt: string;
}
interface Approval {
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
  createdAt: string;
}
interface Memory {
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
interface AuditEvent {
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
interface ComputerSnapshot {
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
interface Routine {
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
interface Checkpoint {
  id: string;
  botId: string;
  scopeKey: string;
  relPath: string;
  existedBefore: boolean;
  trashedPath?: string;
  revertedAt?: string;
  createdAt: string;
}
interface PolicyRow {
  botId: string;
  botName: string;
  capability: string;
  resource: string;
  risk: string;
  mode: 'allow' | 'prepare_confirm' | 'guardrail_escalated' | 'denied';
  guardrailProtected: boolean;
}
interface PolicySimulation {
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
interface ConnectorItem {
  id: string;
  name: string;
  category: string;
  authMode: string;
  enabled: boolean;
  userConnected?: boolean;
  tools: Array<{ name: string; description: string; effect: string }>;
  accessByBot: Record<string, string>;
}
interface AccessRequest {
  id: string;
  userId: string;
  botId: string;
  connectorId: string;
  reason: string;
  status: string;
  createdAt: string;
}
interface SecretMeta {
  name: string;
  allowTargets: string[];
  provider: string;
  createdAt: string;
}
interface IdpMeta {
  id: string;
  name: string;
  protocol: string;
  emailDomains: string[];
  issuerUrl: string;
  hasSecret: boolean;
}
interface ModelEndpoint {
  id: string;
  label: string;
  provider: string;
  model: string;
  sovereignVpcOnly: boolean;
  hasApiKey?: boolean;
  isDefault?: boolean;
}
interface UsageRec {
  dateKey: string;
  inputTokens: number;
  outputTokens: number;
  estimatedUsd: number;
}
interface ChannelGuardrail {
  channelId: string;
  armed: boolean;
  triggerUri?: string;
  armedAt: string;
}

interface ActiveRunState {
  runId: string;
  channelId: string;
  botId: string;
  botName: string;
  botSlug: string;
  actorUserId: string;
  currentStep: string;
  startedAt: string;
}

interface LiveAgUiRun {
  runId: string;
  channelId: string;
  botId: string;
  botName: string;
  botSlug: string;
  currentStep: string;
  completedSteps: string[];
  streamingText: string;
}

interface AgUiWireEvent {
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

interface MessagingBridgeSnapshot {
  id: string;
  orgId: string;
  provider: 'slack' | 'teams';
  name: string;
  botId: string;
  botName?: string;
  botSlug?: string;
  mode: 'socket_mode' | 'events_api' | 'bot_framework';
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

interface WorkspaceState {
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
}

const ALL_COWORKER_CAPABILITIES = [
  'workspace_read',
  'workspace_write',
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

const SETUP_COWORKER_CAPABILITIES = [
  'workforce_create_bot',
  'workforce_create_channel',
  'workforce_create_routine',
  'workforce_register_mcp',
  'workforce_add_user',
];

const BOT_ACCENTS = ['#4f46e5', '#059669', '#0284c7', '#7c3aed', '#d97706', '#e11d48', '#0d9488'];

function getBotAccent(slug: string): string {
  if (slug.includes('architect')) return '#4f46e5';
  if (slug.includes('deal')) return '#059669';
  if (slug.includes('secops')) return '#d97706';
  if (slug.includes('release')) return '#0284c7';
  if (slug.includes('finance')) return '#0d9488';
  if (slug.includes('helpdesk') || slug.includes('support') || slug.includes('it')) return '#7c3aed';
  let hash = 0;
  for (let i = 0; i < slug.length; i++) hash = (hash * 31 + slug.charCodeAt(i)) >>> 0;
  return BOT_ACCENTS[hash % BOT_ACCENTS.length]!;
}

function getInitials(name: string): string {
  // Strip parenthetical labels like "Alice Chen (Admin)" -> "Alice Chen" -> "AC"
  const cleaned = name.replace(/\s*\([^)]*\)\s*/g, ' ').trim();
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0]!.slice(0, 2).toUpperCase();
  return `${parts[0]![0] ?? ''}${parts[parts.length - 1]![0] ?? ''}`.toUpperCase();
}

function renderBotIconSvg(slug: string, size = 15) {
  if (slug.includes('architect')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z" />
      </svg>
    );
  }
  if (slug.includes('secops')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
    );
  }
  if (slug.includes('release')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
        <path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
      </svg>
    );
  }
  if (slug.includes('deal') || slug.includes('sales') || slug.includes('finance')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="7" width="20" height="14" rx="2" />
        <path d="M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2" />
      </svg>
    );
  }
  if (slug.includes('helpdesk') || slug.includes('support') || slug.includes('it')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M3 18v-6a9 9 0 0 1 18 0v6" />
        <path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3zM3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="8" width="18" height="12" rx="3" />
      <path d="M12 2v6" />
      <circle cx="9" cy="14" r="1.2" fill="currentColor" />
      <circle cx="15" cy="14" r="1.2" fill="currentColor" />
    </svg>
  );
}

function BotAvatar(props: { slug: string; name?: string; size?: 'sm' | 'md'; pulse?: boolean }) {
  const { slug, name, size = 'md', pulse = false } = props;
  return (
    <span
      className={`msg-avatar ${size === 'sm' ? 'sm' : ''} ${pulse ? 'working-pulse' : ''}`}
      style={{ background: getBotAccent(slug) }}
      title={name}
      aria-hidden="true"
    >
      {renderBotIconSvg(slug, size === 'sm' ? 14 : 16)}
    </span>
  );
}

type NavTab = 'workspace' | 'approvals' | 'apps' | 'automations' | 'activity' | 'settings';
type SettingsSubTab = 'preferences' | 'team' | 'workspace';
type ThemeMode = 'system' | 'light' | 'dark';

const PREF_SHOW_COMPUTER_KEY = 'gb_show_computer_default';
const PREF_THEME_KEY = 'gb_theme_mode';

function readInitialTab(): NavTab {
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

function readComputerDefaultPref(): boolean {
  try {
    return localStorage.getItem(PREF_SHOW_COMPUTER_KEY) === 'true';
  } catch {
    return false;
  }
}

function readThemePref(): ThemeMode {
  try {
    const saved = localStorage.getItem(PREF_THEME_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

function ApprovalCard(props: {
  approval: Approval;
  botName?: string;
  botSlug?: string;
  channelName?: string;
  busy: boolean;
  canApprove?: boolean;
  cannotApproveReason?: string;
  onResolve: (decision: 'approve' | 'deny') => void;
}) {
  const { approval, botName, botSlug, channelName, busy, canApprove = true, cannotApproveReason, onResolve } = props;
  const title = formatApprovalTitle(approval.capability, approval.input);
  const fields = formatApprovalFields(approval.input);
  const meta = getCapabilityMeta(approval.capability);

  return (
    <div className="approval-card">
      <div className="approval-head">
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
          {botSlug && <BotAvatar slug={botSlug} name={botName} size="sm" />}
          <div>
            <div style={{ display: 'flex', gap: 6, marginBottom: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              <span className={`pill ${approval.guardrailTriggered ? 'pill-amber' : 'pill-blue'}`}>
                {approval.guardrailTriggered ? 'Extra Review Required' : 'Approval Needed'}
              </span>
              {botName && <span className="pill pill-slate">{botName}</span>}
              {channelName && <span className="pill pill-slate">{channelName}</span>}
            </div>
            <div className="approval-title">{title}</div>
          </div>
        </div>
      </div>

      <div className="approval-reason">
        {approval.guardrailTriggered
          ? 'External content was read in this conversation, so this action needs your approval before running.'
          : meta.description}
      </div>

      {fields.length > 0 && (
        <div className="approval-kv">
          {fields.map((row) => (
            <div key={row.label} className="approval-kv-row">
              <span className="approval-kv-key">{row.label}</span>
              <span className="approval-kv-val">{row.value}</span>
            </div>
          ))}
        </div>
      )}

      {canApprove ? (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
          <button className="btn btn-danger-outline" disabled={busy} onClick={() => onResolve('deny')}>
            Deny
          </button>
          <button className="btn btn-primary" disabled={busy} onClick={() => onResolve('approve')}>
            {busy ? 'Applying…' : 'Approve'}
          </button>
        </div>
      ) : (
        <div
          style={{
            padding: '9px 12px',
            borderRadius: 8,
            background: 'var(--accent-amber-bg)',
            border: '1px solid var(--accent-amber-border)',
            color: 'var(--accent-amber)',
            fontSize: 12.5,
            fontWeight: 600,
          }}
        >
          {cannotApproveReason ?? 'Waiting for a workspace admin to approve this action.'}
        </div>
      )}

      <details className="approval-details">
        <summary>Technical details</summary>
        <div className="approval-details-body">
          <div>Action ID: {approval.capability}</div>
          <div>Verification hash: {approval.inputHash.slice(0, 16)}…</div>
          <div>Request ID: {approval.requestId}</div>
        </div>
      </details>
    </div>
  );
}

export function App() {
  const pwa = usePwa();
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [userId, setUserId] = useState<string>('');
  const [activeChannelId, setActiveChannelId] = useState<string>('');
  const [messagesByChannel, setMessagesByChannel] = useState<Record<string, Message[]>>({});
  const [liveRunsByChannel, setLiveRunsByChannel] = useState<Record<string, LiveAgUiRun>>({});
  const [sendingChannels, setSendingChannels] = useState<Record<string, boolean>>({});
  const activeChannelIdRef = useRef<string>('');
  const userIdRef = useRef<string>('');
  // Tracks channels currently receiving a direct POST /agui SSE stream so global EventSource doesn't double-append text
  const activePostStreamsRef = useRef<Set<string>>(new Set());
  const messageFeedEndRef = useRef<HTMLDivElement | null>(null);
  const prefDirtyRef = useRef<boolean>(false);

  const [tab, setTab] = useState<NavTab>(() => readInitialTab());
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>('preferences');
  const [computerTab, setComputerTab] = useState<'screen' | 'terminal' | 'network'>('screen');
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => readThemePref());
  const [showComputerDefault, setShowComputerDefault] = useState<boolean>(() => readComputerDefaultPref());
  const [showComputerPane, setShowComputerPane] = useState<boolean>(() => readComputerDefaultPref());
  const [mobilePane, setMobilePane] = useState<'chat' | 'computer'>('chat');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [installModalOpen, setInstallModalOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [resolvingId, setResolvingId] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    activeChannelIdRef.current = activeChannelId;
  }, [activeChannelId]);

  useEffect(() => {
    userIdRef.current = userId;
  }, [userId]);

  // Apply Light / Dark / System theme to documentElement
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const effective = themeMode === 'system' ? (mq.matches ? 'dark' : 'light') : themeMode;
      document.documentElement.dataset.theme = effective;
    };
    apply();
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [themeMode]);

  function updateThemeMode(next: ThemeMode) {
    setThemeMode(next);
    try {
      localStorage.setItem(PREF_THEME_KEY, next);
    } catch {
      // ignore storage errors
    }
  }

  // Creation Modals
  const [createBotOpen, setCreateBotOpen] = useState(false);
  const [newBotName, setNewBotName] = useState('');
  const [newBotKind, setNewBotKind] = useState<'personal' | 'specialist'>('specialist');
  const [newBotPrompt, setNewBotPrompt] = useState(
    'You are a helpful AI coworker that asks for approval before sensitive actions.',
  );
  const [newBotEgress, setNewBotEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');
  const [newBotAllowlist, setNewBotAllowlist] = useState('');

  // Unified Create / Edit Team Channel Modal state
  const [channelModalMode, setChannelModalMode] = useState<'create' | 'edit' | null>(null);
  const [editingChannelId, setEditingChannelId] = useState<string | null>(null);
  const [chanName, setChanName] = useState('');
  const [chanDesc, setChanDesc] = useState('');
  const [chanMemberIds, setChanMemberIds] = useState<string[]>([]);
  const [chanBotIds, setChanBotIds] = useState<string[]>([]);
  const [chanApprovalPolicy, setChanApprovalPolicy] = useState<'any_member' | 'admins_only' | 'actor_only' | 'group_only'>('any_member');
  const [chanApproverGroupId, setChanApproverGroupId] = useState('');
  const [chanMemoryScope, setChanMemoryScope] = useState<'channel' | 'none'>('channel');
  const [chanAllowHandoffs, setChanAllowHandoffs] = useState(true);
  const [chanRequireWriteApproval, setChanRequireWriteApproval] = useState(false);
  const [chanAllowedCaps, setChanAllowedCaps] = useState<string[]>([]);

  // Edit Coworker & Sharing Modal state
  const [editBotId, setEditBotId] = useState<string | null>(null);
  const [editBotName, setEditBotName] = useState('');
  const [editBotPrompt, setEditBotPrompt] = useState('');
  const [editBotKind, setEditBotKind] = useState<'personal' | 'specialist'>('specialist');
  const [editBotModelId, setEditBotModelId] = useState('');
  const [editBotBudget, setEditBotBudget] = useState('10');
  const [editBotEgress, setEditBotEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');
  const [editBotAllowlist, setEditBotAllowlist] = useState('');
  const [editBotCaps, setEditBotCaps] = useState<string[]>([]);
  const [shareTargetType, setShareTargetType] = useState<'org' | 'user' | 'group'>('org');
  const [shareTargetId, setShareTargetId] = useState('default');

  // SSO IdP & Encrypted Backup Modals
  const [addIdpOpen, setAddIdpOpen] = useState(false);
  const [idpName, setIdpName] = useState('');
  const [idpProtocol, setIdpProtocol] = useState<'oidc' | 'saml'>('oidc');
  const [idpDomains, setIdpDomains] = useState('');
  const [idpIssuerUrl, setIdpIssuerUrl] = useState('');
  const [idpClientId, setIdpClientId] = useState('');
  const [idpSecret, setIdpSecret] = useState('');

  const [backupOpen, setBackupOpen] = useState(false);
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restorePayload, setRestorePayload] = useState('');

  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<string>('member');

  // Session Auth state (HttpOnly signed cookie — no insecure user-switcher dropdown)
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [hasUsers, setHasUsers] = useState(false);
  const [authIdpProviders, setAuthIdpProviders] = useState<IdpMeta[]>([]);
  const [loginEmail, setLoginEmail] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginError, setLoginError] = useState<string | null>(null);
  const [curPassword, setCurPassword] = useState('');
  const [nextPassword, setNextPassword] = useState('');

  const [addModelOpen, setAddModelOpen] = useState(false);
  const [modelDraft, setModelDraft] = useState<ProviderDraft>({
    provider: 'openai-compat',
    label: 'OpenAI / OpenAI-Compatible',
    model: 'gpt-4.1-mini',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    sovereignVpcOnly: false,
  });

  const [addMcpOpen, setAddMcpOpen] = useState(false);
  const [mcpName, setMcpName] = useState('');
  const [mcpUrl, setMcpUrl] = useState('');
  const [mcpApiKey, setMcpApiKey] = useState('');
  const [mcpGrantAll, setMcpGrantAll] = useState(true);

  const [addRoutineOpen, setAddRoutineOpen] = useState(false);
  const [editingRoutineId, setEditingRoutineId] = useState<string | null>(null);
  const [routineName, setRoutineName] = useState('');
  const [routineBotId, setRoutineBotId] = useState('');
  const [routineChannelId, setRoutineChannelId] = useState('');
  const [routineTriggerKind, setRoutineTriggerKind] = useState<'interval' | 'cron' | 'webhook'>('interval');
  const [routineIntervalMin, setRoutineIntervalMin] = useState('60');
  const [routineCron, setRoutineCron] = useState('0 9 * * 1-5');
  const [routineTimezone, setRoutineTimezone] = useState(() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    } catch {
      return 'UTC';
    }
  });
  const [routinePrompt, setRoutinePrompt] = useState('');
  const [routineBudget, setRoutineBudget] = useState('2.00');

  const [addBridgeOpen, setAddBridgeOpen] = useState(false);
  const [editingBridgeId, setEditingBridgeId] = useState<string | null>(null);
  const [bridgeProvider, setBridgeProvider] = useState<'slack' | 'teams'>('slack');
  const [bridgeBotId, setBridgeBotId] = useState('');
  const [bridgeName, setBridgeName] = useState('');
  const [bridgeMode, setBridgeMode] = useState<'socket_mode' | 'events_api' | 'bot_framework'>('socket_mode');
  const [bridgeBotToken, setBridgeBotToken] = useState('');
  const [bridgeAppToken, setBridgeAppToken] = useState('');
  const [bridgeSigningSecret, setBridgeSigningSecret] = useState('');
  const [bridgeAppId, setBridgeAppId] = useState('');
  const [bridgeTenantId, setBridgeTenantId] = useState('');
  const [bridgeAllowlist, setBridgeAllowlist] = useState('');
  const [bridgeExternalPolicy, setBridgeExternalPolicy] = useState<'deny' | 'guardrail_p50'>('deny');

  // My Preferences form state
  const [prefName, setPrefName] = useState('');
  const [prefEmail, setPrefEmail] = useState('');

  // Activity & Safety filters & Simulator
  const [policySearch, setPolicySearch] = useState('');
  const [showAllMatrix, setShowAllMatrix] = useState(false);
  const [showAllRecentAudit, setShowAllRecentAudit] = useState(false);
  const [sidebarSearch, setSidebarSearch] = useState('');
  const [automaticOnly, setAutomaticOnly] = useState(false);
  const [simBotId, setSimBotId] = useState('');
  const [simCapability, setSimCapability] = useState('workspace_write');
  const [simInitiator, setSimInitiator] = useState<'person' | 'routine' | 'handoff'>('routine');
  const [simGuardrail, setSimGuardrail] = useState(true);
  const [simResult, setSimResult] = useState<PolicySimulation | null>(null);

  // Global Escape key closes any open modal or mobile drawer
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (installModalOpen) setInstallModalOpen(false);
      else if (createBotOpen) setCreateBotOpen(false);
      else if (channelModalMode !== null) setChannelModalMode(null);
      else if (editBotId) setEditBotId(null);
      else if (addIdpOpen) setAddIdpOpen(false);
      else if (backupOpen) setBackupOpen(false);
      else if (restoreOpen) setRestoreOpen(false);
      else if (createUserOpen) setCreateUserOpen(false);
      else if (addModelOpen) setAddModelOpen(false);
      else if (addMcpOpen) setAddMcpOpen(false);
      else if (addRoutineOpen) setAddRoutineOpen(false);
      else if (addBridgeOpen) setAddBridgeOpen(false);
      else if (drawerOpen) setDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    installModalOpen,
    createBotOpen,
    channelModalMode,
    editBotId,
    addIdpOpen,
    backupOpen,
    restoreOpen,
    createUserOpen,
    addModelOpen,
    addMcpOpen,
    addRoutineOpen,
    addBridgeOpen,
    drawerOpen,
  ]);

  const notify = useCallback((text: string) => {
    setToast(text);
    setTimeout(() => setToast((cur) => (cur === text ? null : cur)), 4200);
  }, []);

  function selectTab(next: NavTab) {
    setTab(next);
    setDrawerOpen(false);
  }

  async function selectCoworker(bot: Bot, allowCreateDirect = true) {
    if (!state) return;
    const direct = state.channels.find(
      (c) => c.kind !== 'group_multi_bot' && c.botIds.includes(bot.id) && c.memberUserIds.includes(userId),
    );
    if (direct) {
      setActiveChannelId(direct.id);
      setTab('workspace');
      setMobilePane('chat');
      setDrawerOpen(false);
      return;
    }
    if (!allowCreateDirect) {
      const fallback = state.channels.find((c) => c.botIds.includes(bot.id));
      if (fallback) {
        setActiveChannelId(fallback.id);
        setTab('workspace');
        setMobilePane('chat');
        setDrawerOpen(false);
      } else {
        notify('Read-only roles cannot start new direct chats.');
      }
      return;
    }
    // Lazily create a private 1-on-1 direct channel for this user with a shared coworker
    try {
      const res = await fetch('/api/v1/orgs/default/channels', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: bot.name,
          kind: 'direct',
          createdByUserId: userId,
          memberUserIds: [userId],
          botIds: [bot.id],
        }),
      });
      const data = (await res.json()) as { channel?: Channel; detail?: string };
      if (res.ok && data.channel) {
        setActiveChannelId(data.channel.id);
        await refreshState(userId);
      } else {
        const fallback = state.channels.find((c) => c.botIds.includes(bot.id));
        if (fallback) setActiveChannelId(fallback.id);
      }
    } catch {
      const fallback = state.channels.find((c) => c.botIds.includes(bot.id));
      if (fallback) setActiveChannelId(fallback.id);
    }
    setTab('workspace');
    setMobilePane('chat');
    setDrawerOpen(false);
  }

  function updateComputerDefaultPref(next: boolean) {
    setShowComputerDefault(next);
    setShowComputerPane(next);
    try {
      localStorage.setItem(PREF_SHOW_COMPUTER_KEY, String(next));
    } catch {
      // ignore storage errors
    }
    notify(next ? 'Coworker Computer panel will stay open by default.' : 'Coworker Computer panel will stay hidden by default.');
  }

  async function handleInstallClick() {
    if (pwa.canPromptInstall) {
      const outcome = await pwa.triggerInstall();
      if (outcome === 'accepted') {
        notify('Grantbound Workforce installed as an app.');
      }
      return;
    }
    setInstallModalOpen(true);
  }

  async function checkAuth() {
    try {
      const res = await fetch('/api/v1/orgs/default/auth/me');
      if (!res.ok) return;
      const data = (await res.json()) as {
        authenticated: boolean;
        hasUsers: boolean;
        user?: User;
        idpProviders?: IdpMeta[];
      };
      setHasUsers(data.hasUsers);
      setAuthenticated(data.authenticated);
      setAuthIdpProviders(data.idpProviders ?? []);
      if (data.authenticated && data.user) {
        setUserId(data.user.id);
        // Auditors land directly on Activity & Safety unless a specific tab query param was requested
        if (
          !new URLSearchParams(window.location.search).get('tab') &&
          getPrimaryRole(data.user.roles) === 'auditor'
        ) {
          setTab('activity');
        }
        await refreshState(data.user.id);
      } else {
        setState(null);
        setUserId('');
      }
      setAuthChecked(true);
    } catch {
      // Offline banner handles network loss
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!loginEmail.trim() || !loginPassword) return;
    setBusy(true);
    setLoginError(null);
    try {
      const res = await fetch('/api/v1/orgs/default/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: loginEmail.trim(), password: loginPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { user?: User; detail?: string };
      if (!res.ok || !data.user) {
        setLoginError(data.detail ?? 'Invalid email or password.');
        return;
      }
      setLoginPassword('');
      setLoginError(null);
      setAuthenticated(true);
      setHasUsers(true);
      setUserId(data.user.id);
      setActiveChannelId('');
      setMessagesByChannel({});
      setLiveRunsByChannel({});
      setSettingsTab('preferences');
      prefDirtyRef.current = false;
      setTab(getPrimaryRole(data.user.roles) === 'auditor' ? 'activity' : 'workspace');
      await refreshState(data.user.id);
      notify(`Signed in as ${data.user.displayName}.`);
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);
    try {
      await fetch('/api/v1/orgs/default/auth/logout', { method: 'POST' });
      if (state?.idpProviders) {
        setAuthIdpProviders(state.idpProviders);
      }
      setAuthenticated(false);
      setState(null);
      setUserId('');
      setActiveChannelId('');
      setMessagesByChannel({});
      setLiveRunsByChannel({});
      setSettingsTab('preferences');
      setDrawerOpen(false);
      setLoginPassword('');
      setLoginError(null);
      prefDirtyRef.current = false;
    } finally {
      setBusy(false);
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (nextPassword.length < 8) {
      notify('New password must be at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword: curPassword, newPassword: nextPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { detail?: string };
      if (res.ok) {
        setCurPassword('');
        setNextPassword('');
        notify('Updated your password.');
      } else {
        notify(data.detail ?? 'Could not update password.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function refreshState(uid = userId) {
    try {
      const res = await fetch('/api/v1/orgs/default/state');
      if (res.status === 401) {
        setAuthenticated(false);
        setHasUsers(true);
        setState(null);
        setUserId('');
        return;
      }
      if (!res.ok) return;
      const data = (await res.json()) as WorkspaceState;
      setState(data);
      if (Array.isArray(data.activeRuns) && data.activeRuns.length > 0) {
        setLiveRunsByChannel((prev) => {
          const next = { ...prev };
          for (const run of data.activeRuns ?? []) {
            if (!next[run.channelId]) {
              next[run.channelId] = {
                runId: run.runId,
                channelId: run.channelId,
                botId: run.botId,
                botName: run.botName,
                botSlug: run.botSlug,
                currentStep: run.currentStep,
                completedSteps: [],
                streamingText: '',
              };
            }
          }
          return next;
        });
      }
      if (data.activeUser) {
        if (data.activeUser.id !== uid) setUserId(data.activeUser.id);
        if (!prefDirtyRef.current) {
          setPrefName(data.activeUser.displayName);
          setPrefEmail(data.activeUser.email);
        }
      }
      if (data.bots.length > 0) {
        setSimBotId((prev) => (prev && data.bots.some((b) => b.id === prev) ? prev : data.bots[0]!.id));
        setRoutineBotId((prev) => (prev && data.bots.some((b) => b.id === prev) ? prev : data.bots[0]!.id));
        setBridgeBotId((prev) => (prev && data.bots.some((b) => b.id === prev) ? prev : data.bots[0]!.id));
      }
      setActiveChannelId((prev) => {
        if (prev && data.channels.some((c) => c.id === prev)) return prev;
        return data.channels[0]?.id ?? '';
      });
      if (data.channels.length > 0) {
        setRoutineChannelId((prev) => (prev && data.channels.some((c) => c.id === prev) ? prev : data.channels[0]!.id));
      }
    } catch {
      // Offline banner informs user
    }
  }

  async function launchSetupArchitect() {
    if (!userId) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/setup/architect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ownerUserId: userId }),
      });
      if (res.ok) {
        const data = (await res.json()) as { channel: Channel };
        await refreshState(userId);
        setActiveChannelId(data.channel.id);
        setTab('workspace');
        setDrawerOpen(false);
        notify('Setup Architect is ready — describe what coworkers or channels you need.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(err.detail ?? 'Could not launch Setup Architect.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveModel(e: React.FormEvent) {
    e.preventDefault();
    if (!modelDraft.model.trim()) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/models', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: modelDraft.label,
          provider: modelDraft.provider,
          model: modelDraft.model.trim(),
          baseUrl: modelDraft.baseUrl.trim() || undefined,
          apiKey: modelDraft.apiKey.trim() || undefined,
          sovereignVpcOnly: modelDraft.sovereignVpcOnly,
          makeDefault: true,
        }),
      });
      if (res.ok) {
        setAddModelOpen(false);
        setModelDraft((prev) => ({ ...prev, apiKey: '' }));
        await refreshState(userId);
        notify(`Saved AI model "${modelDraft.model}" and set as active.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not save AI model: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function setDefaultModel(ep: ModelEndpoint) {
    const res = await fetch(`/api/v1/orgs/default/models/${encodeURIComponent(ep.id)}/default`, { method: 'POST' });
    if (res.ok) {
      await refreshState(userId);
      notify(`Now using ${ep.label} (${ep.model}) as the active AI model.`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not switch default model: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function deleteModel(ep: ModelEndpoint) {
    if (!window.confirm(`Remove AI model "${ep.label}" (${ep.model})?`)) return;
    const res = await fetch(`/api/v1/orgs/default/models/${encodeURIComponent(ep.id)}`, { method: 'DELETE' });
    if (res.ok) {
      await refreshState(userId);
      notify(`Removed ${ep.label}.`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not remove model: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function handleCreateBot(e: React.FormEvent) {
    e.preventDefault();
    if (!newBotName.trim() || !userId) return;
    setBusy(true);
    try {
      const allowlist = newBotAllowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const isAdminActor = Boolean(
        state?.permissions?.isAdmin ?? (state?.activeUser?.roles.includes('admin') || state?.activeUser?.roles.includes('owner')),
      );
      const res = await fetch('/api/v1/orgs/default/bots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newBotName.trim(),
          kind: isAdminActor ? newBotKind : 'personal',
          ownerUserId: userId,
          rolePrompt: newBotPrompt.trim(),
          egressPolicy: newBotEgress,
          egressAllowlist: allowlist.length > 0 ? allowlist : undefined,
          createDirectChannel: true,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { bot: Bot; channel?: Channel };
        setCreateBotOpen(false);
        setNewBotName('');
        setNewBotAllowlist('');
        await refreshState(userId);
        if (data.channel) {
          setActiveChannelId(data.channel.id);
          setTab('workspace');
        }
        notify(`Created coworker "${data.bot.name}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not create coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  function toggleListItem(list: string[], id: string): string[] {
    return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
  }

  function openCreateChannelModal() {
    if (!state) return;
    setChannelModalMode('create');
    setEditingChannelId(null);
    setChanName('');
    setChanDesc('');
    setChanMemberIds(state.users.filter((u) => u.active).map((u) => u.id));
    setChanBotIds(state.bots.map((b) => b.id));
    setChanApprovalPolicy('any_member');
    setChanApproverGroupId(state.groups?.[0]?.slug ?? '');
    setChanMemoryScope('channel');
    setChanAllowHandoffs(true);
    setChanRequireWriteApproval(false);
    setChanAllowedCaps([]);
  }

  function openEditChannelModal(ch: Channel) {
    setChannelModalMode('edit');
    setEditingChannelId(ch.id);
    setChanName(ch.name);
    setChanDesc(ch.description ?? '');
    setChanMemberIds([...ch.memberUserIds]);
    setChanBotIds([...ch.botIds]);
    setChanApprovalPolicy(ch.permissions?.approvalPolicy ?? 'any_member');
    setChanApproverGroupId(ch.permissions?.approverGroupId ?? state?.groups?.[0]?.slug ?? '');
    setChanMemoryScope(ch.permissions?.memoryScope ?? 'channel');
    setChanAllowHandoffs(ch.permissions?.allowBotHandoffs !== false);
    setChanRequireWriteApproval(Boolean(ch.permissions?.requireApprovalForAllWrites));
    setChanAllowedCaps(ch.permissions?.allowedCapabilities ? [...ch.permissions.allowedCapabilities] : []);
  }

  async function handleSaveChannel(e: React.FormEvent) {
    e.preventDefault();
    if (!chanName.trim() || !userId || !state) return;
    if (chanMemberIds.length === 0) {
      notify('Select at least one team member for this channel.');
      return;
    }
    setBusy(true);
    try {
      const cleanName = chanName.trim().startsWith('#') ? chanName.trim() : `#${chanName.trim()}`;
      const permissions: ChannelPermissions = {
        approvalPolicy: chanApprovalPolicy,
        approverGroupId: chanApprovalPolicy === 'group_only' ? (chanApproverGroupId.trim() || undefined) : undefined,
        memoryScope: chanMemoryScope,
        allowBotHandoffs: chanAllowHandoffs,
        requireApprovalForAllWrites: chanRequireWriteApproval,
        allowedCapabilities: chanAllowedCaps.length > 0 ? chanAllowedCaps : undefined,
      };
      if (channelModalMode === 'edit' && editingChannelId) {
        const res = await fetch(`/api/v1/orgs/default/channels/${encodeURIComponent(editingChannelId)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            actorUserId: userId,
            name: cleanName,
            description: chanDesc.trim() || null,
            memberUserIds: chanMemberIds,
            botIds: chanBotIds,
            permissions,
          }),
        });
        if (res.ok) {
          setChannelModalMode(null);
          setEditingChannelId(null);
          await refreshState(userId);
          notify(`Saved settings for ${cleanName}.`);
        } else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          notify(`Could not update channel: ${err.detail ?? 'Permission denied'}`);
        }
      } else {
        const res = await fetch('/api/v1/orgs/default/channels', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: cleanName,
            description: chanDesc.trim() || undefined,
            kind: 'group_multi_bot',
            createdByUserId: userId,
            memberUserIds: chanMemberIds,
            botIds: chanBotIds,
            permissions,
          }),
        });
        if (res.ok) {
          const { channel } = (await res.json()) as { channel: Channel };
          setChannelModalMode(null);
          setChanName('');
          await refreshState(userId);
          setActiveChannelId(channel.id);
          setTab('workspace');
          notify(`Created channel ${channel.name}.`);
        } else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          notify(`Could not create channel: ${err.detail ?? 'Request failed'}`);
        }
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteChannel(chId: string, chName: string) {
    if (!userId) return;
    if (!window.confirm(`Delete team channel "${chName}" and its message history?`)) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/v1/orgs/default/channels/${encodeURIComponent(chId)}?actorUserId=${encodeURIComponent(userId)}`,
        { method: 'DELETE' },
      );
      if (res.ok) {
        setChannelModalMode(null);
        setEditingChannelId(null);
        setActiveChannelId('');
        await refreshState(userId);
        notify(`Deleted channel ${chName}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not delete channel: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  function openEditBotModal(bot: Bot) {
    setEditBotId(bot.id);
    setEditBotName(bot.name);
    setEditBotPrompt(bot.rolePrompt ?? '');
    setEditBotKind(bot.kind === 'personal' ? 'personal' : 'specialist');
    setEditBotModelId(bot.modelEndpointId ?? '');
    setEditBotBudget(String(bot.dailyBudgetUsd ?? 10));
    setEditBotEgress(bot.egressPolicy ?? 'allowlist_only');
    setEditBotAllowlist((bot.egressAllowlist ?? []).join(', '));
    setEditBotCaps([...bot.allowedCapabilities]);
    setShareTargetType('org');
    setShareTargetId('default');
  }

  async function handleSaveBot(e: React.FormEvent) {
    e.preventDefault();
    if (!editBotId || !editBotName.trim() || !userId) return;
    setBusy(true);
    try {
      const allowlist = editBotAllowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch(`/api/v1/orgs/default/bots/${encodeURIComponent(editBotId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actorUserId: userId,
          name: editBotName.trim(),
          rolePrompt: editBotPrompt.trim(),
          kind: editBotKind,
          modelEndpointId: editBotModelId || null,
          egressPolicy: editBotEgress,
          egressAllowlist: allowlist,
          allowedCapabilities: editBotCaps,
          dailyBudgetUsd: Math.max(0.5, Number(editBotBudget) || 5),
        }),
      });
      if (res.ok) {
        setEditBotId(null);
        await refreshState(userId);
        notify(`Saved settings for ${editBotName.trim()}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not update coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleShareBot(e: React.FormEvent) {
    e.preventDefault();
    if (!editBotId || !userId) return;
    const tid = shareTargetType === 'org' ? 'default' : shareTargetId.trim();
    if (!tid) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/v1/orgs/default/bots/${encodeURIComponent(editBotId)}/share`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantedByUserId: userId,
          targetType: shareTargetType,
          targetId: tid,
        }),
      });
      if (res.ok) {
        await refreshState(userId);
        notify('Updated coworker sharing access.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not share coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeBotShare(botId: string, shareId: string) {
    if (!userId) return;
    const res = await fetch(
      `/api/v1/orgs/default/bots/${encodeURIComponent(botId)}/shares/${encodeURIComponent(shareId)}?actorUserId=${encodeURIComponent(userId)}`,
      { method: 'DELETE' },
    );
    if (res.ok) {
      await refreshState(userId);
      notify('Revoked coworker sharing access.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not revoke access: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function handleDeleteBot(bot: Bot) {
    if (!userId) return;
    if (!window.confirm(`Delete coworker "${bot.name}" and stop its computer?`)) return;
    setBusy(true);
    try {
      const res = await fetch(
        `/api/v1/orgs/default/bots/${encodeURIComponent(bot.id)}?actorUserId=${encodeURIComponent(userId)}`,
        { method: 'DELETE' },
      );
      if (res.ok) {
        setEditBotId(null);
        setActiveChannelId('');
        await refreshState(userId);
        notify(`Deleted coworker ${bot.name}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not delete coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleAddIdp(e: React.FormEvent) {
    e.preventDefault();
    if (!idpName.trim() || !idpIssuerUrl.trim() || !idpDomains.trim() || !userId) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/idp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actorUserId: userId,
          name: idpName.trim(),
          protocol: idpProtocol,
          emailDomains: idpDomains
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          issuerUrl: idpIssuerUrl.trim(),
          clientId: idpClientId.trim() || undefined,
          clientSecretOrCert: idpSecret.trim() || undefined,
        }),
      });
      if (res.ok) {
        setAddIdpOpen(false);
        setIdpName('');
        setIdpDomains('');
        setIdpIssuerUrl('');
        setIdpClientId('');
        setIdpSecret('');
        await refreshState(userId);
        notify(`Configured SSO provider "${idpName.trim()}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not save SSO provider: ${err.detail ?? 'Admin role required'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleExportBackup(e: React.FormEvent) {
    e.preventDefault();
    if (backupPassphrase.trim().length < 8) {
      notify('Enter a backup passphrase of at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/backup/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: backupPassphrase.trim() }),
      });
      if (res.ok) {
        const { backup } = (await res.json()) as { backup: unknown };
        const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
        const dlUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = dlUrl;
        a.download = `grantbound-workforce-backup-${new Date().toISOString().slice(0, 10)}.enc.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(dlUrl);
        setBackupOpen(false);
        setBackupPassphrase('');
        notify('Downloaded encrypted workspace backup.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not export backup: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRestoreBackup(e: React.FormEvent) {
    e.preventDefault();
    if (!restorePayload.trim() || restorePassphrase.trim().length < 8) {
      notify('Select an encrypted backup file and enter your passphrase (8+ characters).');
      return;
    }
    if (!window.confirm('Restore workspace from this encrypted backup? Current workspace records will be overwritten.')) {
      return;
    }
    setBusy(true);
    try {
      let parsedBackup: unknown;
      try {
        parsedBackup = JSON.parse(restorePayload);
      } catch {
        notify('Invalid backup JSON file.');
        return;
      }
      const res = await fetch('/api/v1/orgs/default/backup/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ backup: parsedBackup, passphrase: restorePassphrase.trim() }),
      });
      if (res.ok) {
        setRestoreOpen(false);
        setRestorePassphrase('');
        setRestorePayload('');
        await refreshState(userId);
        notify('Restored workspace from encrypted backup.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not restore backup: ${err.detail ?? 'Invalid passphrase or corrupted file'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    if (!newUserName.trim() || !newUserEmail.trim()) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          displayName: newUserName.trim(),
          email: newUserEmail.trim(),
          password: newUserPassword || undefined,
          roles: newUserRole === 'admin' || newUserRole === 'owner' ? [newUserRole, 'member'] : [newUserRole],
          groups:
            newUserRole === 'admin' || newUserRole === 'owner' || newUserRole === 'security_admin'
              ? ['all-employees', 'approvers']
              : ['all-employees'],
        }),
      });
      if (res.ok) {
        const { user } = (await res.json()) as { user: User };
        setCreateUserOpen(false);
        setNewUserName('');
        setNewUserEmail('');
        setNewUserPassword('');
        setNewUserRole('member');
        await refreshState(userId);
        notify(`Added ${user.displayName} to your team.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not add team member: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function updateUser(targetId: string, patch: { displayName?: string; email?: string; roles?: string[]; active?: boolean }, successMsg: string) {
    setBusy(true);
    try {
      const res = await fetch(`/api/v1/orgs/default/users/${encodeURIComponent(targetId)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      if (res.ok) {
        if (targetId === userId) prefDirtyRef.current = false;
        await refreshState(userId);
        notify(successMsg);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(err.detail ?? 'Could not update team member.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSavePreferences(e: React.FormEvent) {
    e.preventDefault();
    if (!userId || !prefName.trim()) return;
    const isAdminNow = Boolean(
      state?.permissions?.isAdmin ?? (state?.activeUser?.roles.includes('admin') || state?.activeUser?.roles.includes('owner')),
    );
    const patch: { displayName?: string; email?: string } = { displayName: prefName.trim() };
    if (isAdminNow && prefEmail.trim()) {
      patch.email = prefEmail.trim();
    }
    await updateUser(userId, patch, 'Saved your profile preferences.');
  }

  async function toggleConnectorConnection(c: ConnectorItem) {
    if (!userId) return;
    setBusy(true);
    try {
      if (c.userConnected) {
        const res = await fetch('/api/v1/orgs/default/connectors/disconnect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId, connectorId: c.id }),
        });
        if (res.ok) notify(`Disconnected ${c.name}.`);
        else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          notify(err.detail ?? `Could not disconnect ${c.name}.`);
        }
      } else {
        const res = await fetch('/api/v1/orgs/default/connectors/connect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId, connectorId: c.id, grantAllBots: true }),
        });
        if (res.ok) notify(`Connected ${c.name}.`);
        else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          notify(err.detail ?? `Could not connect ${c.name}.`);
        }
      }
      await refreshState(userId);
    } finally {
      setBusy(false);
    }
  }

  async function toggleBotConnectorGrant(botId: string, connectorId: string, currentlyGranted: boolean) {
    const res = await fetch('/api/v1/orgs/default/connectors/grant', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ botId, connectorId, granted: !currentlyGranted }),
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not update connector access.');
    }
    await refreshState(userId);
  }

  async function requestConnectorAccess(botId: string, connectorId: string, connectorName: string) {
    const reason = window.prompt(`Why do you need ${connectorName} access for this coworker?`, `Needed for daily workflow with ${connectorName}`);
    if (reason === null) return;
    const res = await fetch('/api/v1/orgs/default/connectors/access-requests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, botId, connectorId, reason: reason.trim() || `Access requested for ${connectorName}` }),
    });
    if (res.ok) {
      notify(`Submitted access request for ${connectorName}.`);
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not submit access request.');
    }
  }

  async function handleAddMcp(e: React.FormEvent) {
    e.preventDefault();
    if (!mcpName.trim() || !mcpUrl.trim()) return;
    setBusy(true);
    try {
      const slugId = mcpName
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || `mcp-${Date.now()}`;
      const res = await fetch('/api/v1/orgs/default/connectors/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: slugId,
          name: mcpName.trim(),
          url: mcpUrl.trim(),
          apiKey: mcpApiKey.trim() || undefined,
          grantAllBots: mcpGrantAll,
          tools: [{ name: 'run_tool', description: `Run tools provided by ${mcpName.trim()}`, effect: 'write' }],
        }),
      });
      if (res.ok) {
        if (userId) {
          await fetch('/api/v1/orgs/default/connectors/connect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ userId, connectorId: `mcp:${slugId}`, grantAllBots: mcpGrantAll }),
          });
        }
        const savedName = mcpName.trim();
        setAddMcpOpen(false);
        setMcpName('');
        setMcpUrl('');
        setMcpApiKey('');
        await refreshState(userId);
        notify(`Connected MCP server "${savedName}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not connect MCP server: ${err.detail ?? 'Invalid URL or permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  function openNewRoutineModal() {
    setEditingRoutineId(null);
    setRoutineName('');
    setRoutineTriggerKind('interval');
    setRoutineIntervalMin('60');
    setRoutineCron('0 9 * * 1-5');
    setRoutinePrompt('');
    setRoutineBudget('2.00');
    setAddRoutineOpen(true);
  }

  function openEditRoutineModal(r: Routine) {
    setEditingRoutineId(r.id);
    setRoutineName(r.name);
    setRoutineBotId(r.botId);
    setRoutineChannelId(r.channelId);
    setRoutineTriggerKind(
      r.triggerKind === 'cron' ? 'cron' : r.triggerKind === 'webhook' ? 'webhook' : 'interval',
    );
    setRoutineIntervalMin(String(Math.max(1, Math.round((r.intervalMs ?? 3_600_000) / 60_000))));
    setRoutineCron(r.cronExpression ?? '0 9 * * 1-5');
    setRoutineTimezone(r.timezone ?? 'UTC');
    setRoutinePrompt(r.prompt);
    setRoutineBudget(String(r.maxDailyUsd));
    setAddRoutineOpen(true);
  }

  async function handleSaveRoutine(e: React.FormEvent) {
    e.preventDefault();
    if (!routineName.trim() || !routineBotId || !routineChannelId || !routinePrompt.trim() || !userId) return;
    setBusy(true);
    try {
      const intervalMs = Math.max(1, Number(routineIntervalMin) || 60) * 60_000;
      const maxDailyUsd = Math.max(0.5, Number(routineBudget) || 2.0);
      const payload = {
        name: routineName.trim(),
        botId: routineBotId,
        channelId: routineChannelId,
        ownerUserId: userId,
        triggerKind: routineTriggerKind,
        intervalMs: routineTriggerKind === 'interval' ? intervalMs : undefined,
        cronExpression: routineTriggerKind === 'cron' ? routineCron.trim() : undefined,
        timezone: routineTriggerKind === 'cron' ? routineTimezone.trim() || 'UTC' : undefined,
        prompt: routinePrompt.trim(),
        maxDailyUsd,
      };
      const res = editingRoutineId
        ? await fetch(`/api/v1/orgs/default/routines/${encodeURIComponent(editingRoutineId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          })
        : await fetch('/api/v1/orgs/default/routines', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
      if (res.ok) {
        const savedName = routineName.trim();
        setAddRoutineOpen(false);
        setEditingRoutineId(null);
        setRoutineName('');
        setRoutinePrompt('');
        await refreshState(userId);
        notify(editingRoutineId ? `Updated automation "${savedName}".` : `Created automation "${savedName}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not save automation: ${err.detail ?? 'Invalid schedule or permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteRoutine(r: Routine) {
    if (!window.confirm(`Delete automation "${r.name}"?`)) return;
    const res = await fetch(`/api/v1/orgs/default/routines/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
    if (res.ok) {
      await refreshState(userId);
      notify(`Deleted automation "${r.name}".`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not delete automation: ${err.detail ?? 'Permission denied'}`);
    }
  }

  function openNewBridgeModal(defaultBotId?: string) {
    setEditingBridgeId(null);
    setBridgeProvider('slack');
    setBridgeMode('socket_mode');
    if (defaultBotId) setBridgeBotId(defaultBotId);
    setBridgeName('');
    setBridgeBotToken('');
    setBridgeAppToken('');
    setBridgeSigningSecret('');
    setBridgeAppId('');
    setBridgeTenantId('');
    setBridgeAllowlist('');
    setBridgeExternalPolicy('deny');
    setAddBridgeOpen(true);
  }

  function openEditBridgeModal(b: MessagingBridgeSnapshot) {
    setEditingBridgeId(b.id);
    setBridgeProvider(b.provider);
    setBridgeMode(b.mode);
    setBridgeBotId(b.botId);
    setBridgeName(b.name);
    setBridgeBotToken('');
    setBridgeAppToken('');
    setBridgeSigningSecret('');
    setBridgeAppId(b.appId ?? '');
    setBridgeTenantId(b.tenantId ?? '');
    setBridgeAllowlist((b.externalChannelAllowlist ?? []).join(', '));
    setBridgeExternalPolicy(b.externalSenderPolicy);
    setAddBridgeOpen(true);
  }

  async function handleSaveBridge(e: React.FormEvent) {
    e.preventDefault();
    if (!bridgeBotId) return;
    setBusy(true);
    try {
      const allowlist = bridgeAllowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const bodyPayload = {
        provider: bridgeProvider,
        botId: bridgeBotId,
        name: bridgeName.trim() || undefined,
        mode: bridgeProvider === 'teams' ? 'bot_framework' : bridgeMode,
        externalSenderPolicy: bridgeExternalPolicy,
        externalChannelAllowlist: allowlist,
        appId: bridgeAppId.trim() || undefined,
        tenantId: bridgeTenantId.trim() || undefined,
        botToken: bridgeBotToken.trim() || undefined,
        appToken: bridgeAppToken.trim() || undefined,
        signingSecret: bridgeSigningSecret.trim() || undefined,
      };
      const res = editingBridgeId
        ? await fetch(`/api/v1/orgs/default/bridges/${encodeURIComponent(editingBridgeId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyPayload),
          })
        : await fetch('/api/v1/orgs/default/bridges', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyPayload),
          });
      if (res.ok) {
        setAddBridgeOpen(false);
        setEditingBridgeId(null);
        setBridgeName('');
        setBridgeBotToken('');
        setBridgeAppToken('');
        setBridgeSigningSecret('');
        setBridgeAppId('');
        setBridgeTenantId('');
        setBridgeAllowlist('');
        await refreshState(userId);
        notify(
          editingBridgeId
            ? 'Updated messaging bridge settings.'
            : bridgeProvider === 'slack'
              ? 'Connected coworker to Slack.'
              : 'Connected coworker to Microsoft Teams.',
        );
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not save bridge: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function testBridgeConnection(b: MessagingBridgeSnapshot) {
    setBusy(true);
    try {
      const res = await fetch(`/api/v1/orgs/default/bridges/${encodeURIComponent(b.id)}/test`, { method: 'POST' });
      const data = (await res.json().catch(() => ({}))) as { ok?: boolean; detail?: string; teamName?: string };
      if (res.ok && data.ok) {
        notify(`✓ ${b.name}: ${data.detail ?? 'Connected'}${data.teamName ? ` (${data.teamName})` : ''}`);
      } else {
        notify(`✕ ${b.name}: ${data.detail ?? 'Connection test failed'}`);
      }
      await refreshState(userId);
    } finally {
      setBusy(false);
    }
  }

  async function copyBridgeManifest(provider: 'slack' | 'teams', botId?: string) {
    const qs = botId ? `?botId=${encodeURIComponent(botId)}` : '';
    const res = await fetch(`/api/v1/orgs/default/bridges/manifests/${provider}${qs}`);
    if (!res.ok) {
      notify(`Could not generate ${provider === 'slack' ? 'Slack' : 'Teams'} manifest.`);
      return;
    }
    const data = (await res.json()) as { manifest?: string | Record<string, unknown> };
    const text =
      typeof data.manifest === 'string'
        ? data.manifest
        : JSON.stringify(data.manifest ?? data, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      notify(
        provider === 'slack'
          ? 'Copied Slack App Manifest YAML — paste into api.slack.com/apps → Create from Manifest.'
          : 'Copied Microsoft Teams App Manifest JSON — import into Teams Developer Portal.',
      );
    } catch {
      notify('Manifest generated (clipboard blocked by browser permissions).');
    }
  }

  async function toggleBridge(b: MessagingBridgeSnapshot) {
    const res = await fetch(`/api/v1/orgs/default/bridges/${encodeURIComponent(b.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !b.enabled }),
    });
    if (res.ok) {
      notify(b.enabled ? `Paused ${b.name}.` : `Enabled ${b.name}.`);
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not update bridge: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function deleteBridge(b: MessagingBridgeSnapshot) {
    if (!window.confirm(`Remove messaging connection "${b.name}"?`)) return;
    const res = await fetch(`/api/v1/orgs/default/bridges/${encodeURIComponent(b.id)}`, { method: 'DELETE' });
    if (res.ok) {
      notify(`Removed ${b.name}.`);
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not remove bridge: ${err.detail ?? 'Permission denied'}`);
    }
  }

  function applyAgUiEvent(ev: AgUiWireEvent, source: 'post' | 'sse' = 'post') {
    const cid = ev.threadId;
    if (!cid) return;
    // Prevent doubled streaming text & redundant refreshes when a direct POST /agui stream is active for this channel
    if (source === 'sse' && activePostStreamsRef.current.has(cid)) {
      return;
    }
    if (ev.type === 'RUN_STARTED') {
      setLiveRunsByChannel((prev) => ({
        ...prev,
        [cid]: {
          runId: ev.runId,
          channelId: cid,
          botId: ev.botId ?? prev[cid]?.botId ?? '',
          botName: ev.botName ?? prev[cid]?.botName ?? 'Coworker',
          botSlug: ev.botSlug ?? prev[cid]?.botSlug ?? 'coworker',
          currentStep: 'Thinking',
          completedSteps: [],
          streamingText: '',
        },
      }));
      return;
    }
    if (ev.type === 'STEP_STARTED' && ev.stepName) {
      setLiveRunsByChannel((prev) => {
        const cur = prev[cid];
        return {
          ...prev,
          [cid]: {
            runId: ev.runId,
            channelId: cid,
            botId: ev.botId ?? cur?.botId ?? '',
            botName: ev.botName ?? cur?.botName ?? 'Coworker',
            botSlug: ev.botSlug ?? cur?.botSlug ?? 'coworker',
            currentStep: ev.stepName!,
            completedSteps: cur?.completedSteps ?? [],
            streamingText: cur?.streamingText ?? '',
          },
        };
      });
      return;
    }
    if (ev.type === 'STEP_FINISHED' && ev.stepName) {
      setLiveRunsByChannel((prev) => {
        const cur = prev[cid];
        if (!cur) return prev;
        const doneLabel = ev.stepName!;
        const completedSteps = cur.completedSteps.includes(doneLabel)
          ? cur.completedSteps
          : [...cur.completedSteps, doneLabel];
        return { ...prev, [cid]: { ...cur, completedSteps } };
      });
      return;
    }
    if (ev.type === 'TOOL_CALL_START' && ev.toolCallName) {
      const friendly = getCapabilityMeta(ev.toolCallName).shortLabel;
      setLiveRunsByChannel((prev) => {
        const cur = prev[cid];
        if (!cur) return prev;
        return { ...prev, [cid]: { ...cur, currentStep: `Preparing: ${friendly}` } };
      });
      return;
    }
    if (ev.type === 'CUSTOM' && ev.name === 'grantbound.policy_check' && ev.value) {
      const requiresApproval = Boolean(ev.value.requiresApproval);
      const effect = String(ev.value.effect ?? 'allow');
      const label =
        effect === 'deny'
          ? 'Blocked by safety rules'
          : requiresApproval
            ? 'Prepared approval card'
            : 'Safety check passed';
      setLiveRunsByChannel((prev) => {
        const cur = prev[cid];
        if (!cur) return prev;
        const completedSteps = cur.completedSteps.includes(label)
          ? cur.completedSteps
          : [...cur.completedSteps, label];
        return { ...prev, [cid]: { ...cur, completedSteps } };
      });
      return;
    }
    if (ev.type === 'TEXT_MESSAGE_CONTENT' && ev.delta) {
      setLiveRunsByChannel((prev) => {
        const cur = prev[cid];
        if (!cur) {
          return {
            ...prev,
            [cid]: {
              runId: ev.runId,
              channelId: cid,
              botId: ev.botId ?? '',
              botName: ev.botName ?? 'Coworker',
              botSlug: ev.botSlug ?? 'coworker',
              currentStep: 'Writing response',
              completedSteps: [],
              streamingText: ev.delta!,
            },
          };
        }
        return {
          ...prev,
          [cid]: {
            ...cur,
            currentStep: 'Writing response',
            streamingText: cur.streamingText + ev.delta!,
          },
        };
      });
      return;
    }
    if (ev.type === 'RUN_FINISHED' || ev.type === 'RUN_ERROR') {
      setLiveRunsByChannel((prev) => {
        if (!prev[cid]) return prev;
        const next = { ...prev };
        delete next[cid];
        return next;
      });
      if (ev.type === 'RUN_ERROR' && ev.message) {
        notify(`Coworker error: ${ev.message}`);
      }
      // Only trigger refresh from SSE events (direct POST stream refreshes once cleanly after stream ends)
      if (source === 'sse') {
        void refreshMessages(cid);
        void refreshState(userIdRef.current);
      }
    }
  }

  async function refreshMessages(cid: string) {
    if (!cid) return;
    try {
      const res = await fetch(`/api/v1/orgs/default/channels/${cid}/messages`);
      if (!res.ok) return;
      const data = (await res.json()) as { messages: Message[] };
      setMessagesByChannel((prev) => ({ ...prev, [cid]: data.messages }));
    } catch {
      // Offline
    }
  }

  useEffect(() => {
    void checkAuth();
  }, []);

  useEffect(() => {
    if (authenticated && activeChannelId) void refreshMessages(activeChannelId);
  }, [authenticated, activeChannelId]);

  // Smooth auto-scroll message feed when new messages or live streaming chunks arrive
  const activeMessagesLen = activeChannelId ? (messagesByChannel[activeChannelId]?.length ?? 0) : 0;
  const activeStreamingLen = activeChannelId ? (liveRunsByChannel[activeChannelId]?.streamingText.length ?? 0) : 0;
  useEffect(() => {
    if (tab !== 'workspace') return;
    messageFeedEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [tab, activeChannelId, activeMessagesLen, activeStreamingLen]);

  useEffect(() => {
    if (!state) return;
    const count = state.approvals.filter((a) => a.status === 'pending').length;
    pwa.syncAppBadge(count);
  }, [state, pwa]);

  // Single stable SSE connection — never torn down on channel switch, routes strictly by event.channelId
  useEffect(() => {
    if (!pwa.isOnline || !authenticated) return;
    const es = new EventSource('/api/v1/orgs/default/events?channelId=*');
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);

    let stateDebounce: ReturnType<typeof setTimeout> | undefined;
    const pendingMsgChannels = new Set<string>();
    const scheduleRefresh = (channelToRefresh?: string) => {
      if (channelToRefresh) pendingMsgChannels.add(channelToRefresh);
      if (stateDebounce) return;
      stateDebounce = setTimeout(() => {
        stateDebounce = undefined;
        void refreshState(userIdRef.current);
        for (const cid of pendingMsgChannels) {
          void refreshMessages(cid);
        }
        pendingMsgChannels.clear();
      }, 250);
    };

    es.addEventListener('agui_event', (raw) => {
      try {
        const envelope = JSON.parse((raw as MessageEvent).data) as { payload?: { event?: AgUiWireEvent } };
        if (envelope.payload?.event) {
          applyAgUiEvent(envelope.payload.event, 'sse');
        }
      } catch {
        // ignore malformed event
      }
    });

    const onWorkspaceEvent = (raw: Event) => {
      try {
        const envelope = JSON.parse((raw as MessageEvent).data) as {
          channelId?: string;
          type?: string;
          payload?: { capability?: string; summary?: string };
        };
        if (
          envelope.type === 'approval_required' &&
          typeof Notification !== 'undefined' &&
          Notification.permission === 'granted' &&
          document.visibilityState !== 'visible'
        ) {
          const capLabel = envelope.payload?.capability
            ? getCapabilityMeta(envelope.payload.capability).title
            : 'Action awaiting approval';
          try {
            new Notification('Grantbound Approval Needed', {
              body: capLabel,
              icon: '/icons/icon-192.png',
              tag: 'grantbound-approval',
            });
          } catch {
            // ignore browser notification errors
          }
        }
        const evCid = envelope.channelId;
        const msgChannel =
          evCid && evCid !== '*'
            ? evCid
            : activeChannelIdRef.current || undefined;
        scheduleRefresh(msgChannel);
      } catch {
        scheduleRefresh();
      }
    };

    const types = [
      'message_created',
      'approval_required',
      'approval_resolved',
      'guardrail_armed',
      'run_completed',
      'run_killed',
      'org_resumed',
      'computer_updated',
      'checkpoint_reverted',
      'memory_proposed',
      'group_updated',
    ];
    for (const t of types) es.addEventListener(t, onWorkspaceEvent);
    return () => {
      if (stateDebounce) clearTimeout(stateDebounce);
      es.close();
      setSseConnected(false);
    };
  }, [pwa.isOnline, authenticated]);

  const sendMessage = useCallback(async (text: string) => {
    const targetChannelId = activeChannelIdRef.current;
    const senderId = userIdRef.current;
    if (!text || !targetChannelId || activePostStreamsRef.current.has(targetChannelId)) return;

    const targetChan = state?.channels.find((c) => c.id === targetChannelId);
    const targetBot = targetChan?.botIds[0] ? state?.bots.find((b) => b.id === targetChan.botIds[0]) : undefined;

    activePostStreamsRef.current.add(targetChannelId);
    setSendingChannels((prev) => ({ ...prev, [targetChannelId]: true }));
    const optimisticId = `opt_${Date.now()}`;
    setMessagesByChannel((prev) => ({
      ...prev,
      [targetChannelId]: [
        ...(prev[targetChannelId] ?? []),
        {
          id: optimisticId,
          authorId: senderId,
          authorName: state?.activeUser?.displayName ?? 'You',
          authorType: 'human',
          content: text,
          createdAt: new Date().toISOString(),
        },
      ],
    }));

    // Immediately show live working progress indicator for THIS channel
    setLiveRunsByChannel((prev) => ({
      ...prev,
      [targetChannelId]: {
        runId: `pending_${Date.now()}`,
        channelId: targetChannelId,
        botId: targetBot?.id ?? '',
        botName: targetBot?.name ?? 'Coworker',
        botSlug: targetBot?.slug ?? 'coworker',
        currentStep: 'Thinking',
        completedSteps: [],
        streamingText: '',
      },
    }));

    try {
      const res = await fetch(`/api/v1/orgs/default/channels/${targetChannelId}/agui`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
        body: JSON.stringify({ actorUserId: senderId, content: text }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { detail?: string; error?: string };
        notify(`Could not send message: ${err.detail ?? err.error ?? `HTTP ${res.status}`}`);
      } else if (res.body) {
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const frames = buf.split('\n\n');
          buf = frames.pop() ?? '';
          for (const frame of frames) {
            const dataLine = frame
              .split('\n')
              .find((l) => l.startsWith('data: '));
            if (!dataLine) continue;
            try {
              const ev = JSON.parse(dataLine.slice(6)) as AgUiWireEvent;
              applyAgUiEvent(ev, 'post');
            } catch {
              // ignore non-JSON frame
            }
          }
        }
      }
      await Promise.all([refreshMessages(targetChannelId), refreshState(userIdRef.current)]);
    } catch (err) {
      notify(`Send failed: ${err instanceof Error ? err.message : 'Network error'}`);
      await refreshMessages(targetChannelId);
    } finally {
      activePostStreamsRef.current.delete(targetChannelId);
      setSendingChannels((prev) => {
        const next = { ...prev };
        delete next[targetChannelId];
        return next;
      });
      setLiveRunsByChannel((prev) => {
        if (!prev[targetChannelId]) return prev;
        const next = { ...prev };
        delete next[targetChannelId];
        return next;
      });
    }
  }, [state?.channels, state?.bots, state?.activeUser?.displayName, notify]);

  async function resolveApproval(ap: Approval, decision: 'approve' | 'deny') {
    setResolvingId(ap.requestId);
    try {
      const res = await fetch(`/api/v1/orgs/default/approvals/${ap.requestId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          approverUserId: userId,
          decision,
          actionToken: ap.actionToken,
          inputHash: ap.inputHash,
        }),
      });
      const label = formatApprovalTitle(ap.capability, ap.input);
      if (res.ok) {
        notify(decision === 'approve' ? `Approved: ${label}.` : `Denied: ${label}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        notify(`Could not complete approval: ${err.detail ?? 'Authorization check failed'}`);
      }
      await Promise.all([
        refreshState(userId),
        activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve(),
      ]);
    } finally {
      setResolvingId(null);
    }
  }

  async function togglePauseBot(bot: Bot) {
    const action = bot.frozen ? 'resume' : 'kill';
    const res = await fetch(`/api/v1/orgs/default/bots/${bot.id}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    if (res.ok) {
      notify(bot.frozen ? `Resumed ${bot.name}.` : `Paused ${bot.name}.`);
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not update coworker status: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function pauseAllCoworkers() {
    if (!window.confirm('Pause all AI coworkers and stop their active computers? You can resume them anytime from Settings.')) {
      return;
    }
    const res = await fetch('/api/v1/orgs/default/kill-org', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    if (res.ok) {
      notify('All coworkers have been paused.');
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not pause coworkers: ${err.detail ?? 'Security admin role required'}`);
    }
  }

  async function resumeAllCoworkers() {
    const res = await fetch('/api/v1/orgs/default/resume-all', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    if (res.ok) {
      notify('All coworkers are active again.');
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not resume coworkers: ${err.detail ?? 'Security admin role required'}`);
    }
  }

  async function toggleTakeControl(comp: ComputerSnapshot) {
    const taking = !comp.controlledByUserId;
    const action = taking ? 'take-control' : 'release-control';
    const res = await fetch(`/api/v1/orgs/default/computers/${comp.botId}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeKey: comp.scopeKey, userId }),
    });
    if (res.ok) {
      notify(
        taking
          ? 'You are now in control of the coworker screen (coworker paused).'
          : 'Handed control back to the coworker.',
      );
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not switch screen control: ${err.detail ?? 'Currently in use'}`);
    }
    await refreshState(userId);
  }

  async function runSimulation() {
    const res = await fetch('/api/v1/orgs/default/policies/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        botId: simBotId,
        actorUserId: userId,
        capability: simCapability,
        initiatorKind: simInitiator,
        externalInputGuardrail: simGuardrail,
      }),
    });
    if (res.ok) {
      const data = (await res.json()) as { simulation: PolicySimulation };
      setSimResult(data.simulation);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not test safety rule: ${err.detail ?? 'Request failed'}`);
    }
  }

  async function revertCheckpoint(checkpointId: string) {
    if (!window.confirm('Restore this file to its previous state before the coworker edit?')) return;
    const res = await fetch(`/api/v1/orgs/default/checkpoints/${checkpointId}/revert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    if (res.ok) {
      const data = (await res.json()) as { relPath: string };
      notify(`Restored ${data.relPath} to its previous state.`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Could not undo file change: ${err.detail ?? 'Permission denied'}`);
    }
    await refreshState(userId);
  }

  async function reviewMemory(id: string, status: 'approved' | 'paused') {
    const res = await fetch(`/api/v1/orgs/default/memories/${id}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      notify(status === 'approved' ? 'Saved knowledge approved.' : 'Saved knowledge paused.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not review saved knowledge.');
    }
    await refreshState(userId);
  }

  async function runRoutineNow(routineId: string) {
    const res = await fetch(`/api/v1/orgs/default/routines/${routineId}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      const data = (await res.json()) as { fired: boolean; reason?: string };
      notify(data.fired ? 'Automation ran successfully.' : `Automation skipped: ${data.reason ?? 'Budget or pause rule'}`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(`Automation failed: ${err.detail ?? 'Permission denied'}`);
    }
    await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
  }

  async function toggleRoutine(r: Routine) {
    const res = await fetch(`/api/v1/orgs/default/routines/${r.id}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !r.enabled }),
    });
    if (res.ok) {
      await refreshState(userId);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not update automation.');
    }
  }

  async function approveAccessReq(reqId: string) {
    const res = await fetch(`/api/v1/orgs/default/connectors/access-requests/${reqId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      notify('App access approved for coworker.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not approve app access.');
    }
    await refreshState(userId);
  }

  async function denyAccessReq(reqId: string) {
    const res = await fetch(`/api/v1/orgs/default/connectors/access-requests/${reqId}/deny`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      notify('App access request denied.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      notify(err.detail ?? 'Could not deny app access.');
    }
    await refreshState(userId);
  }

  async function registerPush() {
    if ('Notification' in window && Notification.permission === 'default') {
      await Notification.requestPermission().catch(() => {});
    }
    const res = await fetch('/api/v1/orgs/default/push/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        device: pwa.isInstalled ? 'Installed App' : 'Web Browser',
        subscribedAt: new Date().toISOString(),
      }),
    });
    if (res.ok) {
      notify('Browser alerts enabled for approval requests.');
      await refreshState(userId);
    } else {
      notify('Could not enable browser alerts.');
    }
  }

  const botById = useMemo(() => new Map((state?.bots ?? []).map((b) => [b.id, b])), [state?.bots]);
  const channelById = useMemo(() => new Map((state?.channels ?? []).map((c) => [c.id, c])), [state?.channels]);
  const userById = useMemo(() => new Map((state?.users ?? []).map((u) => [u.id, u])), [state?.users]);
  const checkpointById = useMemo(() => new Map((state?.checkpoints ?? []).map((c) => [c.id, c])), [state?.checkpoints]);

  const activeChannel = useMemo(
    () => (activeChannelId ? channelById.get(activeChannelId) : undefined),
    [channelById, activeChannelId],
  );

  const activeChannelBots = useMemo(() => {
    if (!activeChannel) return [];
    return activeChannel.botIds
      .map((bid) => botById.get(bid))
      .filter((b): b is Bot => Boolean(b));
  }, [activeChannel, botById]);

  const activeChannelGuardrail = useMemo(
    () => state?.channelGuardrails.find((g) => g.channelId === activeChannelId && g.armed),
    [state?.channelGuardrails, activeChannelId],
  );

  const activeComputer = useMemo(() => {
    if (!state || !activeChannel) return state?.computers[0];
    const botId = activeChannel.botIds[0];
    return state.computers.find((c) => c.botId === botId) ?? state.computers[0];
  }, [state, activeChannel]);

  const activeDirectBot = useMemo(() => {
    if (!activeChannel || activeChannel.kind === 'group_multi_bot') return undefined;
    const bid = activeChannel.botIds[0];
    return bid ? botById.get(bid) : undefined;
  }, [activeChannel, botById]);

  if (!authChecked) {
    return <div style={{ padding: 32, fontSize: 14, color: '#475569' }}>Loading Grantbound Workforce…</div>;
  }

  if (!hasUsers) {
    return (
      <SetupWizard
        onComplete={async ({ userId: newUid, channelId, message }) => {
          setHasUsers(true);
          setAuthenticated(true);
          setUserId(newUid);
          await refreshState(newUid);
          if (channelId) {
            setActiveChannelId(channelId);
            await refreshMessages(channelId);
          }
          setTab('workspace');
          notify(message);
        }}
      />
    );
  }

  if (!authenticated) {
    return (
      <div className="setup-shell">
        <div className="setup-card" style={{ maxWidth: 420 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 18 }}>
            <div className="brand-mark" aria-hidden="true">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </div>
            <div>
              <h1 style={{ margin: 0, fontSize: 19 }}>Sign in to Grantbound Workforce</h1>
              <p className="setup-sub" style={{ margin: '2px 0 0' }}>
                Enter your workspace email and password
              </p>
            </div>
          </div>

          {loginError && (
            <div
              role="alert"
              style={{
                marginBottom: 12,
                padding: '9px 11px',
                borderRadius: 8,
                background: '#fef2f2',
                border: '1px solid #fecaca',
                color: '#991b1b',
                fontSize: 12.5,
              }}
            >
              {loginError}
            </div>
          )}

          <form className="modal-form" onSubmit={(e) => void handleLogin(e)}>
            <label className="field-label">
              Email Address
              <input
                className="field-input"
                type="email"
                required
                autoComplete="username"
                placeholder="you@company.com"
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
              />
            </label>
            <label className="field-label">
              Password
              <input
                className="field-input"
                type="password"
                required
                autoComplete="current-password"
                placeholder="Enter your password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
              />
            </label>
            <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={busy}>
              {busy ? 'Signing in…' : 'Sign In'}
            </button>
          </form>

          <div style={{ marginTop: 12, fontSize: 11.5, color: '#6b7280', lineHeight: 1.5 }}>
            Need workspace access or a password reset? Contact your workspace administrator.
          </div>

          {authIdpProviders.length > 0 && (
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
              <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 6 }}>
                Single Sign-On (SSO)
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {authIdpProviders.map((idp) =>
                  idp.protocol === 'oidc' ? (
                    <a
                      key={idp.id}
                      href={`/api/v1/orgs/default/auth/oidc/${encodeURIComponent(idp.id)}/start`}
                      className="btn btn-secondary"
                      style={{ width: '100%', justifyContent: 'space-between', fontSize: 12 }}
                    >
                      <span>
                        Continue with <strong>{idp.name}</strong>
                      </span>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({idp.emailDomains.join(', ')})</span>
                    </a>
                  ) : (
                    <div
                      key={idp.id}
                      style={{
                        fontSize: 12,
                        padding: '6px 10px',
                        borderRadius: 7,
                        background: '#eff6ff',
                        border: '1px solid #bfdbfe',
                        color: '#1e40af',
                      }}
                    >
                      <strong>{idp.name}</strong> ({idp.emailDomains.join(', ')})
                    </div>
                  ),
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  if (!state) {
    return <div style={{ padding: 32, fontSize: 14, color: 'var(--text-muted)' }}>Loading workspace…</div>;
  }

  const activeUser = state.activeUser ?? state.users[0]!;
  const isAdmin = Boolean(
    state.permissions?.isAdmin ?? (activeUser?.roles.includes('admin') || activeUser?.roles.includes('owner')),
  );
  const isSecurityAdmin = Boolean(
    state.permissions?.isSecurityAdmin ?? (isAdmin || state.activeUser?.roles.includes('security_admin')),
  );
  const canReadOrgAudit = Boolean(
    state.permissions?.canReadOrgAudit ?? (isSecurityAdmin || state.activeUser?.roles.includes('auditor')),
  );
  const canManageGroups = Boolean(
    state.permissions?.canManageGroups ?? (isAdmin || state.activeUser?.roles.includes('team_admin')),
  );
  const canWriteWorkspace = Boolean(
    state.permissions?.canWriteWorkspace ??
      (!state.activeUser?.roles.every((r) => r === 'viewer' || r === 'auditor')),
  );
  const canManageBot = (b: Bot | undefined | null) => Boolean(b && (isAdmin || (canWriteWorkspace && b.ownerUserId === userId)));
  const canEditChannel = (ch: Channel | undefined | null) =>
    Boolean(ch && (isAdmin || (canWriteWorkspace && ch.createdByUserId === userId)));
  const manageableBots = state.bots.filter((b) => canManageBot(b));
  const messages = activeChannelId ? messagesByChannel[activeChannelId] ?? [] : [];
  const activeChannelRun = activeChannelId ? liveRunsByChannel[activeChannelId] : undefined;
  const isChannelSending = Boolean(activeChannelId && (sendingChannels[activeChannelId] || activeChannelRun));
  const groupChannels = state.channels.filter((ch) => ch.kind === 'group_multi_bot');
  const canApproveItem = (ap: Approval): { ok: boolean; reason?: string } => {
    const ch = channelById.get(ap.channelId);
    if (ch?.permissions?.approvalPolicy === 'admins_only' && !isSecurityAdmin) {
      return { ok: false, reason: 'Waiting for a workspace or security admin to approve this channel action.' };
    }
    if (ch?.permissions?.approvalPolicy === 'actor_only' && ap.actorUserId !== userId) {
      return { ok: false, reason: 'Only the person who requested this action can approve it.' };
    }
    if (ch?.permissions?.approvalPolicy === 'group_only' && !ap.actionToken) {
      return {
        ok: false,
        reason: `Waiting for a member of @${ch.permissions.approverGroupId ?? 'approvers'} to approve this action.`,
      };
    }
    if (ap.status === 'pending' && !ap.actionToken) {
      return { ok: false, reason: 'You do not have approval authority for this request.' };
    }
    return { ok: true };
  };
  const pendingApprovals = state.approvals.filter((a) => a.status === 'pending');
  const channelPendingApprovals = pendingApprovals.filter((a) => a.channelId === activeChannelId);
  const pendingMemories = state.memories.filter((m) => m.status === 'pending_review');
  const unattendedBlocked = state.auditEvents.filter((e) => e.initiatorKind !== 'person' && e.decision === 'denied').length;
  const activeModel = state.modelEndpoints.find((e) => e.isDefault) ?? state.modelEndpoints[0];

  const filteredMatrix = state.policyMatrix.filter((row) => {
    const meta = getCapabilityMeta(row.capability);
    return `${row.botName} ${meta.shortLabel} ${meta.category} ${row.capability}`
      .toLowerCase()
      .includes(policySearch.toLowerCase());
  });
  const filteredAudit = automaticOnly
    ? state.auditEvents.filter((e) => e.initiatorKind !== 'person')
    : state.auditEvents;

  const activeChatTitle = activeChannel
    ? activeChannel.kind === 'group_multi_bot'
      ? activeChannel.name
      : cleanDirectChannelName(activeChannel.name)
    : 'Workspace';

  const mobileBarTitle =
    tab === 'workspace'
      ? activeChatTitle
      : tab === 'approvals'
        ? 'Approvals'
        : tab === 'apps'
          ? 'Apps & AI Models'
          : tab === 'automations'
            ? 'Automations'
            : tab === 'activity'
              ? 'Activity & Safety'
              : 'Settings';

  return (
    <div className="app-shell">
      {/* Mobile Top Bar */}
      <header className="mobile-top-bar">
        <button className="mobile-menu-btn" aria-label="Open Workspace Menu" onClick={() => setDrawerOpen(true)}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
            <line x1="3" y1="6" x2="21" y2="6" />
            <line x1="3" y1="12" x2="21" y2="12" />
            <line x1="3" y1="18" x2="21" y2="18" />
          </svg>
        </button>

        <div className="mobile-top-title">
          <strong>{mobileBarTitle}</strong>
          <span>
            {state.activeUser?.displayName} · {sseConnected ? 'Connected' : 'Reconnecting'}
          </span>
        </div>
      </header>

      {drawerOpen && <div className="drawer-backdrop" onClick={() => setDrawerOpen(false)} />}

      {/* Left Sidebar */}
      <aside className={`sidebar ${drawerOpen ? 'drawer-open' : ''}`}>
        <div className="brand-row">
          <div className="brand-mark" aria-hidden="true">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div>
            <div className="brand-title">Grantbound</div>
            <div className="brand-sub">Workforce</div>
          </div>
          <button className="sidebar-close-btn" aria-label="Close Menu" onClick={() => setDrawerOpen(false)}>
            ✕
          </button>
        </div>

        <div className="principal-pill" style={{ gap: 8 }}>
          <span
            className="msg-avatar human sm"
            style={{ width: 26, height: 26, fontSize: 10.5, flexShrink: 0 }}
            aria-hidden="true"
          >
            {getInitials(state.activeUser?.displayName ?? 'U')}
          </span>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div
              style={{
                fontSize: 12.5,
                fontWeight: 600,
                color: '#f9fafb',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
              title={state.activeUser?.email}
            >
              {state.activeUser?.displayName}
            </div>
            <div style={{ fontSize: 10.5, color: '#9ca3af' }}>{formatRoleLabel(activeUser?.roles)}</div>
          </div>
          <button
            type="button"
            className="kill-btn"
            style={{ opacity: 1, background: '#374151', color: '#e5e7eb', borderColor: '#4b5563' }}
            onClick={() => {
              setSettingsTab('preferences');
              selectTab('settings');
            }}
            title="My Preferences"
            aria-label="My Preferences"
          >
            ⚙
          </button>
          <button
            type="button"
            className="kill-btn"
            style={{ opacity: 1, background: '#1f2937', color: '#e5e7eb', borderColor: '#4b5563' }}
            onClick={() => void handleLogout()}
            disabled={busy}
            title="Log out to switch accounts"
          >
            Log Out
          </button>
        </div>

        <div className="sidebar-search-wrap">
          <input
            type="text"
            className="sidebar-search"
            placeholder="Search coworkers & channels…"
            aria-label="Search coworkers and channels"
            value={sidebarSearch}
            onChange={(e) => setSidebarSearch(e.target.value)}
          />
        </div>

        {/* Coworkers (Direct 1-on-1 Chats) */}
        <div>
          <div className="sidebar-label">Coworkers (Direct Chat)</div>
          {state.bots
            .filter((b) => b.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
            .map((b) => {
              const directCh = state.channels.find((c) => c.kind !== 'group_multi_bot' && c.botIds.includes(b.id));
              const isSelected =
                tab === 'workspace' &&
                activeChannel?.kind !== 'group_multi_bot' &&
                activeChannel?.botIds[0] === b.id;
              const isWorking = Boolean(
                (directCh && (liveRunsByChannel[directCh.id] || sendingChannels[directCh.id])) ||
                  Object.values(liveRunsByChannel).some((r) => r.botId === b.id),
              );
              const canPauseThis = canManageBot(b) || isSecurityAdmin;
              return (
                <div key={b.id} className={`coworker-item ${isSelected ? 'active' : ''}`}>
                  <button type="button" className="coworker-select-btn" onClick={() => void selectCoworker(b, canWriteWorkspace)}>
                    <span className="coworker-ico" style={{ color: getBotAccent(b.slug) }}>
                      {renderBotIconSvg(b.slug, 15)}
                    </span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>
                      {b.name}
                    </span>
                    {isWorking ? (
                      <span className="bot-status-dot working" title="Working in background…" />
                    ) : (
                      <span className={`bot-status-dot ${b.frozen ? 'frozen' : 'online'}`} title={b.frozen ? 'Paused' : 'Active'} />
                    )}
                  </button>
                  {canPauseThis ? (
                    <button
                      type="button"
                      className={`kill-btn ${b.frozen ? 'resume' : ''}`}
                      onClick={() => void togglePauseBot(b)}
                      title={b.frozen ? `Resume ${b.name}` : `Pause ${b.name}`}
                    >
                      {b.frozen ? 'Resume' : 'Pause'}
                    </button>
                  ) : (
                    <span
                      style={{ fontSize: 10, color: '#94a3b8', padding: '0 6px', fontWeight: 600 }}
                      title="Shared with you"
                    >
                      Shared
                    </span>
                  )}
                </div>
              );
            })}
          {canWriteWorkspace && (
            <button
              type="button"
              className="sidebar-add-btn"
              onClick={() => {
                setNewBotKind(isAdmin ? 'specialist' : 'personal');
                setCreateBotOpen(true);
              }}
            >
              + New Coworker
            </button>
          )}
          {isAdmin && !state.bots.some((b) => b.slug === 'setup-architect') && (
            <button type="button" className="sidebar-add-btn" onClick={() => void launchSetupArchitect()}>
              ✨ Launch Setup Architect
            </button>
          )}
        </div>

        {/* Team Channels ONLY (never Direct channels) */}
        <div>
          <div className="sidebar-label">Team Channels</div>
          {groupChannels
            .filter((ch) => ch.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
            .map((ch) => {
              const isSelected = tab === 'workspace' && activeChannel?.kind === 'group_multi_bot' && ch.id === activeChannelId;
              const guarded = state.channelGuardrails.some((g) => g.channelId === ch.id && g.armed);
              const chWorking = Boolean(liveRunsByChannel[ch.id] || sendingChannels[ch.id]);
              return (
                <div key={ch.id} className={`channel-item ${isSelected ? 'active' : ''}`}>
                  <button
                    type="button"
                    className={`channel-btn ${isSelected ? 'active' : ''}`}
                    onClick={() => {
                      setActiveChannelId(ch.id);
                      setTab('workspace');
                      setMobilePane('chat');
                      setDrawerOpen(false);
                    }}
                  >
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ch.name}</span>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      {chWorking && <span className="bot-status-dot working" title="Coworker responding…" />}
                      {guarded && (
                        <span style={{ fontSize: 10, color: '#fbbf24', fontWeight: 700 }} title="Extra review active">
                          Review
                        </span>
                      )}
                    </span>
                  </button>
                  {canEditChannel(ch) && (
                    <button
                      type="button"
                      className="channel-edit-btn"
                      onClick={() => openEditChannelModal(ch)}
                      title={`Edit ${ch.name} (name, members, coworkers, permissions)`}
                      aria-label={`Edit ${ch.name}`}
                    >
                      Edit
                    </button>
                  )}
                </div>
              );
            })}
          {groupChannels.length === 0 && (
            <div style={{ fontSize: 11.5, color: '#9ca3af', padding: '4px 8px' }}>No team channels yet</div>
          )}
          {canWriteWorkspace && (
            <button type="button" className="sidebar-add-btn" onClick={() => openCreateChannelModal()}>
              + New Channel
            </button>
          )}
        </div>

        {/* Primary Workspace Navigation */}
        <nav className="nav-stack" aria-label="Primary Navigation">
          <div className="sidebar-label">Workspace</div>
          <button className={`nav-item ${tab === 'approvals' ? 'active' : ''}`} onClick={() => selectTab('approvals')}>
            <span>Approvals</span>
            {pendingApprovals.length > 0 && <span className="nav-badge">{pendingApprovals.length}</span>}
          </button>
          <button className={`nav-item ${tab === 'apps' ? 'active' : ''}`} onClick={() => selectTab('apps')}>
            <span>Apps &amp; AI Models</span>
          </button>
          <button className={`nav-item ${tab === 'automations' ? 'active' : ''}`} onClick={() => selectTab('automations')}>
            <span>Automations</span>
            {pendingMemories.length > 0 && <span className="nav-badge">{pendingMemories.length}</span>}
          </button>
          <button className={`nav-item ${tab === 'activity' ? 'active' : ''}`} onClick={() => selectTab('activity')}>
            <span>Activity &amp; Safety</span>
          </button>
          <button className={`nav-item ${tab === 'settings' ? 'active' : ''}`} onClick={() => selectTab('settings')}>
            <span>Settings</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="sse-status">
            <span>{sseConnected ? '● Connected' : '○ Reconnecting…'}</span>
            <button
              type="button"
              onClick={() => {
                setSettingsTab('team');
                selectTab('settings');
              }}
              style={{ background: 'none', border: 'none', color: '#9ca3af', fontSize: 11, cursor: 'pointer', padding: 0 }}
            >
              {state.users.length} {state.users.length === 1 ? 'member' : 'members'}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Area */}
      <main className="main-area">
        {!pwa.isOnline && (
          <div className="pwa-banner offline" role="status">
            <span>You&apos;re offline. Reconnect to chat with coworkers or approve actions.</span>
          </div>
        )}
        {state.orgFrozen && (
          <div className="pwa-banner offline" role="alert">
            <span>Emergency Pause is active — all AI coworkers and automations are currently paused.</span>
            {isSecurityAdmin && (
              <button className="btn btn-secondary btn-sm" onClick={() => void resumeAllCoworkers()}>
                Resume All
              </button>
            )}
          </div>
        )}
        {pwa.updateAvailable && (
          <div className="pwa-banner update" role="status">
            <span>A newer version of Grantbound Workforce is ready.</span>
            <button className="btn btn-primary btn-sm" onClick={() => pwa.applyUpdate()}>
              Reload
            </button>
          </div>
        )}
        {toast && (
          <div className="toast-float" role="status" aria-live="polite">
            <span>{toast}</span>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => setToast(null)}
              style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0 2px' }}
            >
              ✕
            </button>
          </div>
        )}

        {/* TAB 1: WORKSPACE CHAT + COLLAPSIBLE COWORKER COMPUTER */}
        {tab === 'workspace' && (
          <div className={`workspace-split ${showComputerPane ? '' : 'computer-hidden'}`}>
            {/* Mobile-only switcher between Chat and Computer */}
            <div className="mobile-pane-toggle">
              <button className={mobilePane === 'chat' ? 'active' : ''} onClick={() => setMobilePane('chat')}>
                Chat ({messages.length})
              </button>
              <button
                className={mobilePane === 'computer' ? 'active' : ''}
                onClick={() => {
                  setShowComputerPane(true);
                  setMobilePane('computer');
                }}
              >
                Computer {activeComputer?.controlledByUserId ? '· You Control' : ''}
              </button>
            </div>

            <section className={`chat-pane ${mobilePane === 'computer' ? 'mobile-hidden' : ''}`}>
              <header className="pane-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  {activeDirectBot && (
                    <BotAvatar slug={activeDirectBot.slug} name={activeDirectBot.name} pulse={Boolean(activeChannelRun)} />
                  )}
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <h1 className="pane-title">{activeChatTitle}</h1>
                      {activeChannel && (
                        <span className={`pill ${activeChannel.kind === 'group_multi_bot' ? 'pill-blue' : 'pill-slate'}`}>
                          {activeChannel.kind === 'group_multi_bot' ? 'Team Channel' : 'Direct Message'}
                        </span>
                      )}
                      {activeChannelRun && (
                        <span className="pill pill-blue">{activeChannelRun.currentStep}…</span>
                      )}
                      {activeDirectBot?.frozen && <span className="pill pill-red">Paused</span>}
                    </div>
                    <div className="pane-subtitle">
                      {!activeChannel
                        ? 'Choose a coworker or team channel from the sidebar'
                        : activeChannel.kind === 'group_multi_bot'
                          ? `${activeChannel.memberUserIds.length} ${activeChannel.memberUserIds.length === 1 ? 'person' : 'people'} · ${activeChannel.botIds.length} ${activeChannel.botIds.length === 1 ? 'coworker' : 'coworkers'}${activeChannel.description ? ` · ${activeChannel.description}` : ''}${activeChannel.permissions?.approvalPolicy === 'admins_only' ? ' · Admin approvals only' : activeChannel.permissions?.approvalPolicy === 'actor_only' ? ' · Requester approvals only' : ''}`
                          : `Private 1-on-1 chat with ${cleanDirectChannelName(activeChannel.name)}`}
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  {activeChannelGuardrail ? (
                    <span
                      className="pill pill-amber"
                      title="External content was read in this chat. Sensitive actions will ask for your approval first."
                    >
                      Extra Review Active
                    </span>
                  ) : (
                    <span className="pill pill-green" title="Sensitive actions always ask for your approval before running.">
                      Protected
                    </span>
                  )}
                  {activeChannel?.kind === 'group_multi_bot' && canEditChannel(activeChannel) && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => openEditChannelModal(activeChannel)}
                      title="Edit channel name, members, coworkers, and permissions"
                    >
                      Channel Settings
                    </button>
                  )}
                  {activeDirectBot &&
                    (canManageBot(activeDirectBot) ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => openEditBotModal(activeDirectBot)}
                        title="Edit coworker instructions, permissions, web access, budget, and team sharing"
                      >
                        Coworker Settings
                      </button>
                    ) : (
                      <span className="pill pill-slate" title="This coworker is shared with you by your team">
                        Shared Coworker
                      </span>
                    ))}
                  {activeChannel && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm desktop-only-btn"
                      onClick={() => setShowComputerPane((v) => !v)}
                      title="View this coworker's browser, terminal, and network activity"
                    >
                      {showComputerPane ? 'Hide Computer' : 'Show Computer'}
                    </button>
                  )}
                </div>
              </header>

              <div className="message-feed">
                {!activeChannel && (
                  <div className="empty-state-card">
                    <strong style={{ fontSize: 15 }}>Welcome to your workspace</strong>
                    <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
                      {!canWriteWorkspace
                        ? 'Your account has read-only access. Choose a channel from the sidebar or review Activity & Safety.'
                        : isAdmin
                          ? 'Use the Setup Architect to create coworkers and channels through chat, or add your first coworker manually.'
                          : 'Select a shared coworker or team channel from the sidebar, or create your own personal coworker.'}
                    </div>
                    {canWriteWorkspace ? (
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                        {isAdmin && (
                          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void launchSetupArchitect()}>
                            ✨ Launch Setup Architect
                          </button>
                        )}
                        <button
                          type="button"
                          className={`btn ${isAdmin ? 'btn-secondary' : 'btn-primary'}`}
                          onClick={() => {
                            setNewBotKind(isAdmin ? 'specialist' : 'personal');
                            setCreateBotOpen(true);
                          }}
                        >
                          + New Coworker
                        </button>
                        {isAdmin ? (
                          <button type="button" className="btn btn-secondary" onClick={() => setAddModelOpen(true)}>
                            Set Up AI Model
                          </button>
                        ) : (
                          <button type="button" className="btn btn-secondary" onClick={() => openCreateChannelModal()}>
                            + New Channel
                          </button>
                        )}
                      </div>
                    ) : (
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => selectTab('activity')}>
                        Open Activity &amp; Safety
                      </button>
                    )}
                  </div>
                )}

                {messages.map((m) => {
                  const msgBot = m.authorType === 'bot' ? botById.get(m.authorId) : undefined;
                  const slug = msgBot?.slug ?? m.authorName.toLowerCase().replace(/\s+/g, '-');
                  const authorRoleLabel =
                    m.authorType === 'bot'
                      ? 'Coworker'
                      : m.authorType === 'human'
                        ? m.authorId === userId
                          ? 'You'
                          : 'Teammate'
                        : 'System';
                  return (
                    <div key={m.id} className={`msg-card ${m.authorType}`}>
                      {m.authorType === 'bot' ? (
                        <BotAvatar slug={slug} name={m.authorName} />
                      ) : m.authorType === 'human' ? (
                        <span className="msg-avatar human" aria-hidden="true">
                          {getInitials(m.authorName)}
                        </span>
                      ) : (
                        <span className="msg-avatar system" aria-hidden="true">
                          !
                        </span>
                      )}
                      <div className="msg-content-col">
                        <div className="msg-meta">
                          <span className="msg-author">{m.authorName}</span>
                          <span>
                            {authorRoleLabel} ·{' '}
                            {new Date(m.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                        </div>
                        <div className="msg-body">
                          <MarkdownText content={m.content} />
                        </div>
                      </div>
                    </div>
                  );
                })}

                {/* Live AG-UI Working / Streaming Card (strictly scoped to this channel) */}
                {activeChannelRun && (
                  <div className="msg-card bot working" role="status" aria-live="polite">
                    <BotAvatar slug={activeChannelRun.botSlug} name={activeChannelRun.botName} pulse />
                    <div className="msg-content-col">
                      <div className="msg-meta">
                        <span className="msg-author">
                          {activeChannelRun.botName}
                          <span className="agui-status-row">
                            <span>{activeChannelRun.currentStep}</span>
                            <span className="agui-dots" aria-hidden="true">
                              <span />
                              <span />
                              <span />
                            </span>
                          </span>
                        </span>
                        <span>Working…</span>
                      </div>
                      {activeChannelRun.completedSteps.length > 0 && (
                        <div className="agui-step-pills">
                          {activeChannelRun.completedSteps.map((st) => (
                            <span key={st} className="agui-step-pill done">
                              ✓ {st}
                            </span>
                          ))}
                        </div>
                      )}
                      {activeChannelRun.streamingText && (
                        <div className="msg-body">
                          <MarkdownText content={activeChannelRun.streamingText} />
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {channelPendingApprovals.map((ap) => {
                  const apBot = botById.get(ap.botId);
                  const auth = canApproveItem(ap);
                  return (
                    <ApprovalCard
                      key={ap.requestId}
                      approval={ap}
                      botName={apBot?.name}
                      botSlug={apBot?.slug}
                      busy={resolvingId === ap.requestId}
                      canApprove={auth.ok}
                      cannotApproveReason={auth.reason}
                      onResolve={(decision) => void resolveApproval(ap, decision)}
                    />
                  );
                })}
                <div ref={messageFeedEndRef} />
              </div>

              <ChatComposer
                activeChannel={activeChannel}
                activeChatTitle={activeChatTitle}
                channelBots={activeChannelBots}
                canWriteWorkspace={canWriteWorkspace}
                isChannelSending={isChannelSending}
                orgFrozen={state.orgFrozen}
                onSend={sendMessage}
              />
            </section>

            {/* Right Pane: Collapsible Coworker Computer */}
            {showComputerPane && (
              <aside className={`computer-pane ${mobilePane === 'chat' ? 'mobile-hidden' : ''}`}>
                <header className="pane-header">
                  <div>
                    <div className="pane-title" style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                      <span className={`bot-status-dot ${activeComputer?.status === 'running' ? 'online' : 'frozen'}`} />
                      <span>Coworker Computer</span>
                    </div>
                    <div className="pane-subtitle">
                      {activeComputer
                        ? `Web Access: ${formatWebAccess(activeComputer.egressPolicy.mode)}`
                        : 'Starts automatically when needed'}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    {activeComputer && (canWriteWorkspace || isSecurityAdmin) && (
                      <button
                        className={`btn btn-sm ${activeComputer.controlledByUserId ? 'btn-primary' : 'btn-dark'}`}
                        onClick={() => void toggleTakeControl(activeComputer)}
                        title="Pause this coworker so you can interact with its browser directly (for example to sign in or inspect a page)."
                      >
                        {activeComputer.controlledByUserId ? 'Hand Back Control' : 'Take Over Screen'}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setShowComputerPane(false)}
                      title="Hide Computer Panel"
                      aria-label="Hide Computer Panel"
                    >
                      ✕
                    </button>
                  </div>
                </header>

                <div className="tab-bar">
                  <button className={`tab-btn ${computerTab === 'screen' ? 'active' : ''}`} onClick={() => setComputerTab('screen')}>
                    Screen
                  </button>
                  <button className={`tab-btn ${computerTab === 'terminal' ? 'active' : ''}`} onClick={() => setComputerTab('terminal')}>
                    Terminal
                  </button>
                  <button className={`tab-btn ${computerTab === 'network' ? 'active' : ''}`} onClick={() => setComputerTab('network')}>
                    Network Activity
                  </button>
                </div>

                <div className="computer-body">
                  {activeComputer ? (
                    <>
                      <div className="helper-banner">
                        {activeComputer.controlledByUserId ? (
                          activeComputer.controlledByUserId === userId ? (
                            <>
                              <strong>You&apos;re in control.</strong> The coworker is paused while you use its screen. Click{' '}
                              <strong>Hand Back Control</strong> when you&apos;re done.
                            </>
                          ) : (
                            <>
                              <strong>
                                {userById.get(activeComputer.controlledByUserId)?.displayName ?? activeComputer.controlledByUserId} is in
                                control.
                              </strong>{' '}
                              The coworker is paused until they release control{isSecurityAdmin ? ' (or an admin overrides).' : '.'}
                            </>
                          )
                        ) : (
                          <>
                            Watch what this coworker is doing in its private computer.
                            {(canWriteWorkspace || isSecurityAdmin) && (
                              <>
                                {' '}
                                Click <strong>Take Over Screen</strong> anytime to pause the coworker and take over yourself.
                              </>
                            )}
                          </>
                        )}
                      </div>

                      {computerTab === 'screen' && (
                        <div className="browser-frame">
                          <div className="browser-chrome">
                            <div className="chrome-dots">
                              <span className="chrome-dot" style={{ background: '#ef4444' }} />
                              <span className="chrome-dot" style={{ background: '#f59e0b' }} />
                              <span className="chrome-dot" style={{ background: '#10b981' }} />
                            </div>
                            <div className="browser-url">{activeComputer.page.url}</div>
                          </div>
                          <div className="browser-viewport">
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 6 }}>
                              <strong style={{ fontSize: 13 }}>{activeComputer.page.title}</strong>
                              <span className={`pill ${activeComputer.page.trust === 'untrusted' ? 'pill-amber' : 'pill-green'}`}>
                                {activeComputer.page.trust === 'untrusted' ? 'External Site' : 'Internal'}
                              </span>
                            </div>
                            <div style={{ fontSize: 12, color: '#334155', display: 'flex', flexDirection: 'column', gap: 6 }}>
                              {(activeComputer.page.previewLines ?? []).length === 0 ? (
                                <div style={{ color: '#64748b' }}>No web page open yet.</div>
                              ) : (
                                (activeComputer.page.previewLines ?? []).map((line, i) => (
                                  <div
                                    key={i}
                                    style={{
                                      padding: '6px 8px',
                                      background: '#f8fafc',
                                      borderRadius: 6,
                                      border: '1px solid #e2e8f0',
                                      wordBreak: 'break-word',
                                    }}
                                  >
                                    {line}
                                  </div>
                                ))
                              )}
                            </div>
                          </div>
                        </div>
                      )}

                      {computerTab === 'terminal' && (
                        <div className="terminal-box">
                          <div style={{ color: '#94a3b8', marginBottom: 8 }}># Commands run by this coworker (passwords &amp; keys are never exposed here)</div>
                          {activeComputer.terminal.length === 0 ? (
                            <div style={{ color: '#94a3b8' }}>No commands have been run yet.</div>
                          ) : (
                            activeComputer.terminal.map((t) => (
                              <div key={t.id} style={{ marginBottom: 10 }}>
                                <div style={{ color: '#38bdf8' }}>$ {t.command}</div>
                                <div style={{ color: '#e2e8f0', whiteSpace: 'pre-wrap' }}>{t.output}</div>
                                <div style={{ color: '#64748b', fontSize: 10.5 }}>Exit code: {t.exitCode}</div>
                              </div>
                            ))
                          )}
                        </div>
                      )}

                      {computerTab === 'network' && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                          <div style={{ fontSize: 12, color: '#e2e8f0' }}>
                            <strong>Allowed websites:</strong>{' '}
                            {activeComputer.egressPolicy.allowlistHosts.length > 0
                              ? activeComputer.egressPolicy.allowlistHosts.join(', ')
                              : formatWebAccess(activeComputer.egressPolicy.mode)}
                          </div>
                          {activeComputer.activity.length === 0 ? (
                            <div style={{ fontSize: 12, color: '#94a3b8' }}>No network activity recorded yet.</div>
                          ) : (
                            activeComputer.activity.map((a, idx) => {
                              const ev = formatNetworkEventKind(a.kind);
                              return (
                                <div
                                  key={idx}
                                  style={{
                                    padding: '8px 10px',
                                    borderRadius: 6,
                                    fontSize: 12,
                                    background: ev.blocked ? '#fef2f2' : '#f8fafc',
                                    border: `1px solid ${ev.blocked ? '#fecaca' : '#e2e8f0'}`,
                                    color: '#1e293b',
                                  }}
                                >
                                  <div style={{ fontWeight: 700, fontSize: 11, color: ev.blocked ? '#b91c1c' : '#334155' }}>
                                    {ev.label}
                                  </div>
                                  <div style={{ marginTop: 2, wordBreak: 'break-word' }}>
                                    {a.summary
                                      .replace(/Egress policy set to allowlist_only/gi, 'Web access set to allowed websites only')
                                      .replace(/Egress policy set to internal_only/gi, 'Web access set to internal network only')
                                      .replace(/Egress policy set to deny_all/gi, 'Web access set to no internet access')
                                      .replace(/\(CLOUD_IMDS_BLOCKED\)/g, '(blocked internal cloud metadata address)')}
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    <div style={{ fontSize: 13, color: '#cbd5e1' }}>
                      Send a message to this coworker to start its private computer.
                    </div>
                  )}
                </div>

                <div className="computer-footer">
                  <span>Private sandbox</span>
                  <span>Auto-pauses when idle</span>
                </div>
              </aside>
            )}
          </div>
        )}

        {/* TAB 2: APPROVALS */}
        {tab === 'approvals' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Approvals</h1>
                <div className="pane-subtitle">
                  Review sensitive actions requested by your coworkers before they run.
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <span className={`pill ${pendingApprovals.length > 0 ? 'pill-amber' : 'pill-green'}`}>
                  {pendingApprovals.length} pending
                </span>
                <button className="btn btn-secondary btn-sm" onClick={() => void registerPush()}>
                  {state.userPushSubscribed ? 'Alerts Enabled' : 'Enable Browser Alerts'}
                </button>
              </div>
            </div>

            <div className="approvals-list">
              {pendingApprovals.length === 0 ? (
                <div className="panel" style={{ textAlign: 'center', padding: 36 }}>
                  <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 6 }}>You&apos;re all caught up</div>
                  <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
                    When a coworker wants to create something, send an email, or update a connected app, its request will appear here for your approval.
                  </div>
                </div>
              ) : (
                pendingApprovals.map((ap) => {
                  const bot = botById.get(ap.botId);
                  const ch = channelById.get(ap.channelId);
                  const auth = canApproveItem(ap);
                  return (
                    <ApprovalCard
                      key={ap.requestId}
                      approval={ap}
                      botName={bot?.name}
                      botSlug={bot?.slug}
                      channelName={ch ? cleanDirectChannelName(ch.name) : undefined}
                      busy={resolvingId === ap.requestId}
                      canApprove={auth.ok}
                      cannotApproveReason={auth.reason}
                      onResolve={(decision) => void resolveApproval(ap, decision)}
                    />
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* TAB 3: APPS & AI MODELS */}
        {tab === 'apps' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Apps &amp; AI Models</h1>
                <div className="pane-subtitle">
                  {isAdmin
                    ? 'Connect tools and MCP servers your coworkers can use, and choose which AI model powers them.'
                    : 'Connect your personal apps for your coworkers to use. Workspace AI models and custom MCP servers are managed by admins.'}
                </div>
              </div>
              {!isAdmin && <span className="pill pill-slate">Personal Connections</span>}
            </div>

            {/* Messaging Channels: Slack & Microsoft Teams (Admin-managed) */}
            {isAdmin && (
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">Messaging Channels (Slack &amp; Microsoft Teams)</h2>
                  <div className="pane-subtitle">
                    Add any coworker you manage to Slack DMs/channels or Microsoft Teams so your team can message them directly and approve actions with one click.
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyBridgeManifest('slack', manageableBots[0]?.id)}
                    title="Copy ready-to-import Slack App Manifest YAML"
                  >
                    Copy Slack Manifest
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyBridgeManifest('teams', manageableBots[0]?.id)}
                    title="Copy ready-to-import Microsoft Teams App Manifest JSON"
                  >
                    Copy Teams Manifest
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={manageableBots.length === 0}
                    onClick={() => {
                      const defaultId = manageableBots.some((b) => b.id === bridgeBotId)
                        ? bridgeBotId
                        : manageableBots[0]?.id;
                      openNewBridgeModal(defaultId);
                    }}
                  >
                    + Add to Slack / Teams
                  </button>
                </div>
              </div>

              {(state.bridges ?? []).length === 0 ? (
                <div style={{ padding: '18px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
                  No Slack or Microsoft Teams channels connected yet.
                  {manageableBots.length > 0 && (
                    <>
                      {' '}
                      Click <strong>+ Add to Slack / Teams</strong> to make a coworker messageable right inside Slack or Teams.
                    </>
                  )}
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Coworker</th>
                        <th>Platform</th>
                        <th>Endpoint &amp; Access</th>
                        <th>Status</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(state.bridges ?? []).map((b) => {
                        const bot = botById.get(b.botId);
                        const canEditBridge = canManageBot(bot);
                        const origin = typeof window !== 'undefined' ? window.location.origin : '';
                        const modeLabel =
                          b.provider === 'teams'
                            ? 'Microsoft Teams'
                            : b.mode === 'socket_mode'
                              ? 'Slack · Socket Mode'
                              : 'Slack · Events Webhook';
                        return (
                          <tr key={b.id}>
                            <td>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                <BotAvatar slug={b.botSlug ?? bot?.slug ?? 'coworker'} name={b.botName ?? bot?.name} size="sm" />
                                <div>
                                  <strong>{b.name}</strong>
                                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                                    Coworker: {b.botName ?? bot?.name ?? b.botId}
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td>
                              <span className={`pill ${b.provider === 'slack' ? 'pill-blue' : 'pill-slate'}`}>
                                {modeLabel}
                              </span>
                            </td>
                            <td style={{ fontSize: 11.5 }}>
                              {b.mode === 'socket_mode' ? (
                                <div style={{ color: 'var(--text-secondary)' }}>Outbound WebSocket (no public URL needed)</div>
                              ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                                  <div>
                                    <span style={{ color: 'var(--text-muted)' }}>Events: </span>
                                    <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{origin}{b.webhookPath}</code>
                                  </div>
                                  {b.interactivePath && (
                                    <div>
                                      <span style={{ color: 'var(--text-muted)' }}>Interactivity: </span>
                                      <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{origin}{b.interactivePath}</code>
                                    </div>
                                  )}
                                </div>
                              )}
                              <div style={{ color: 'var(--text-muted)', marginTop: 2 }}>
                                {b.externalSenderPolicy === 'guardrail_p50'
                                  ? 'External senders allowed (Extra Review)'
                                  : 'Workspace members only'}
                                {b.externalChannelAllowlist.length > 0
                                  ? ` · ${b.externalChannelAllowlist.length} allowed channel(s)`
                                  : ''}
                              </div>
                              {b.lastError && (
                                <div style={{ color: 'var(--accent-red)', marginTop: 2 }}>{b.lastError}</div>
                              )}
                            </td>
                            <td>
                              <span className={`pill ${b.enabled ? 'pill-green' : 'pill-slate'}`}>
                                {b.enabled ? 'Active' : 'Paused'}
                              </span>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 3 }}>
                                {b.eventsProcessed} {b.eventsProcessed === 1 ? 'message' : 'messages'}
                              </div>
                            </td>
                            <td>
                              {canEditBridge ? (
                                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm"
                                    disabled={busy}
                                    onClick={() => void testBridgeConnection(b)}
                                  >
                                    Test
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm"
                                    onClick={() => openEditBridgeModal(b)}
                                  >
                                    Edit
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm"
                                    onClick={() => void toggleBridge(b)}
                                  >
                                    {b.enabled ? 'Pause' : 'Enable'}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-danger-outline btn-sm"
                                    onClick={() => void deleteBridge(b)}
                                  >
                                    Remove
                                  </button>
                                </div>
                              ) : (
                                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Managed by owner</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
            )}

            {/* Connected Apps & MCP Servers */}
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">Connected Apps &amp; MCP Servers</h2>
                  <div className="pane-subtitle">
                    Connect your own accounts. Coworkers only act using your connected credentials and only for apps you grant them.
                  </div>
                </div>
                {isAdmin && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAddMcpOpen(true)}>
                    + Connect MCP Server
                  </button>
                )}
              </div>

              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>App / Server</th>
                      <th>Your Connection</th>
                      <th>Coworker Access</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.connectors.map((c) => {
                      const connected = Boolean(c.userConnected);
                      return (
                        <tr key={c.id}>
                          <td>
                            <strong>{c.name}</strong>
                            <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                              {c.category === 'custom_mcp' || c.category === 'mcp_custom' ? 'Custom MCP Server' : c.category} · {c.tools.length}{' '}
                              {c.tools.length === 1 ? 'tool' : 'tools'}
                            </div>
                          </td>
                          <td>
                            <span className={`pill ${connected ? 'pill-green' : 'pill-slate'}`}>
                              {connected ? 'Connected' : 'Not Connected'}
                            </span>
                          </td>
                          <td>
                            {state.bots.length === 0 ? (
                              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>No coworkers yet</span>
                            ) : (
                              <div className="bot-grant-list">
                                {state.bots.map((b) => {
                                  const st = c.accessByBot[b.id] ?? 'not_granted';
                                  const granted = st === 'ready' || st === 'not_connected';
                                  const editable = canManageBot(b);
                                  if (!editable) {
                                    if (!granted && canWriteWorkspace) {
                                      return (
                                        <button
                                          key={b.id}
                                          type="button"
                                          className="bot-grant-chip"
                                          onClick={() => void requestConnectorAccess(b.id, c.id, c.name)}
                                          title={`Request admin approval for ${b.name} to use ${c.name}`}
                                        >
                                          Request: {b.name}
                                        </button>
                                      );
                                    }
                                    return (
                                      <span
                                        key={b.id}
                                        className={`bot-grant-chip ${granted ? 'granted' : ''}`}
                                        style={{ opacity: 0.75, cursor: 'default' }}
                                        title={`Managed by coworker owner (${granted ? 'allowed' : 'not allowed'})`}
                                      >
                                        {granted ? '✓ ' : ''}
                                        {b.name}
                                      </span>
                                    );
                                  }
                                  return (
                                    <button
                                      key={b.id}
                                      type="button"
                                      className={`bot-grant-chip ${granted ? 'granted' : ''}`}
                                      onClick={() => void toggleBotConnectorGrant(b.id, c.id, granted)}
                                      title={granted ? `Revoke ${c.name} access from ${b.name}` : `Allow ${b.name} to use ${c.name}`}
                                    >
                                      {granted ? '✓ ' : '+ '}
                                      {b.name}
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </td>
                          <td>
                            {canWriteWorkspace ? (
                              <button
                                type="button"
                                className={`btn btn-sm ${connected ? 'btn-secondary' : 'btn-primary'}`}
                                disabled={busy}
                                onClick={() => void toggleConnectorConnection(c)}
                              >
                                {connected ? 'Disconnect' : 'Connect'}
                              </button>
                            ) : (
                              <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Read-only</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {state.accessRequests.length > 0 && (
                <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                  <strong style={{ fontSize: 12.5 }}>App Access Requests</strong>
                  {state.accessRequests.map((req) => (
                    <div
                      key={req.id}
                      className="perm-box"
                      style={{
                        flexDirection: 'row',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginTop: 8,
                        padding: '8px 10px',
                        fontSize: 12,
                      }}
                    >
                      <div>
                        <strong>{req.connectorId}</strong> ({botById.get(req.botId)?.name ?? req.botId}) — {req.reason}
                      </div>
                      {req.status === 'pending' ? (
                        isAdmin ? (
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button className="btn btn-primary btn-sm" onClick={() => void approveAccessReq(req.id)}>
                              Approve
                            </button>
                            <button className="btn btn-danger-outline btn-sm" onClick={() => void denyAccessReq(req.id)}>
                              Deny
                            </button>
                          </div>
                        ) : (
                          <span className="pill pill-amber">Waiting for Admin</span>
                        )
                      ) : (
                        <span className={`pill ${req.status === 'denied' ? 'pill-red' : 'pill-green'}`}>
                          {req.status === 'denied' ? 'Denied' : 'Approved'}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* AI Models */}
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">AI Models</h2>
                  <div className="pane-subtitle">
                    {isAdmin
                      ? 'Choose which AI model your coworkers use to think and respond. API keys are stored encrypted in Settings.'
                      : 'Active AI models powering your workspace. Contact a workspace admin to add or switch providers.'}
                  </div>
                </div>
                {isAdmin ? (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setAddModelOpen(true)}>
                    + Add AI Model
                  </button>
                ) : (
                  <span className="pill pill-slate">Managed by Admins</span>
                )}
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>Model</th>
                      <th>Where It Runs</th>
                      {isAdmin && <th>Actions</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {state.modelEndpoints.map((ep) => {
                      const loc = formatModelLocation(ep.provider, ep.sovereignVpcOnly);
                      return (
                        <tr key={ep.id}>
                          <td>
                            <strong>{ep.label}</strong>
                            {ep.isDefault && (
                              <span className="pill pill-blue" style={{ marginLeft: 6 }}>
                                Active
                              </span>
                            )}
                            {isAdmin && ep.hasApiKey && (
                              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 8 }}>Key saved</span>
                            )}
                          </td>
                          <td>
                            <code>{ep.model}</code>
                          </td>
                          <td>
                            <span className={`pill ${loc.pillClass}`}>{loc.label}</span>
                          </td>
                          {isAdmin && (
                            <td>
                              <div style={{ display: 'flex', gap: 6 }}>
                                {!ep.isDefault && (
                                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => void setDefaultModel(ep)}>
                                    Use as Default
                                  </button>
                                )}
                                {ep.provider !== 'local-sim' && (
                                  <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => void deleteModel(ep)}>
                                    Remove
                                  </button>
                                )}
                              </div>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* TAB 4: AUTOMATIONS & SAVED KNOWLEDGE */}
        {tab === 'automations' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Automations</h1>
                <div className="pane-subtitle">
                  Schedule recurring interval/cron jobs or signed webhooks for your coworkers, and review facts they want to remember.
                </div>
              </div>
              {canWriteWorkspace && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={state.bots.length === 0 || state.channels.length === 0}
                  onClick={() => openNewRoutineModal()}
                >
                  + New Automation
                </button>
              )}
            </div>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Scheduled Tasks &amp; Webhooks</h2>
                <span className="pill pill-slate">{state.routines.length} configured</span>
              </div>
              {state.routines.length === 0 ? (
                <div style={{ padding: '18px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
                  No scheduled tasks yet.{canWriteWorkspace && <> Click <strong>+ New Automation</strong> to have a coworker run on a schedule, cron expression, or signed webhook.</>}
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Name &amp; Schedule</th>
                        <th>Coworker</th>
                        <th>Task</th>
                        <th>Daily Limit</th>
                        <th>Status</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {state.routines.map((r) => {
                        const canControlRoutine = canWriteWorkspace && (isAdmin || r.ownerUserId === userId);
                        const origin = typeof window !== 'undefined' ? window.location.origin : '';
                        const schedLabel =
                          r.triggerKind === 'cron'
                            ? `Cron: ${r.cronExpression ?? '* * * * *'}${r.timezone ? ` (${r.timezone})` : ''}`
                            : r.triggerKind === 'webhook'
                              ? `Webhook: POST ${origin}/api/v1/orgs/${state.orgId}/webhooks/routines/${r.id}`
                              : `Every ${Math.max(1, Math.round((r.intervalMs ?? 3_600_000) / 60_000))} min`;
                        return (
                          <tr key={r.id}>
                            <td>
                              <strong>{r.name}</strong>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>{schedLabel}</div>
                              {r.nextRunAt && r.enabled && r.triggerKind !== 'webhook' && (
                                <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                                  Next: {new Date(r.nextRunAt).toLocaleString()}
                                </div>
                              )}
                            </td>
                            <td>{botById.get(r.botId)?.name ?? r.botId}</td>
                            <td style={{ maxWidth: 260 }}>
                              <div>{r.prompt}</div>
                              {r.lastError && (
                                <div style={{ fontSize: 11, color: 'var(--accent-red)', marginTop: 2 }}>{r.lastError}</div>
                              )}
                            </td>
                            <td>${r.maxDailyUsd.toFixed(2)}/day</td>
                            <td>
                              <span className={`pill ${r.enabled ? 'pill-green' : 'pill-slate'}`}>
                                {r.enabled ? 'Active' : 'Paused'}
                              </span>
                              {(r.runCount ?? 0) > 0 && (
                                <div style={{ fontSize: 10.5, color: 'var(--text-muted)', marginTop: 2 }}>
                                  {r.runCount} run{r.runCount === 1 ? '' : 's'}
                                  {r.lastStatus ? ` · ${r.lastStatus}` : ''}
                                </div>
                              )}
                            </td>
                            <td>
                              {canControlRoutine ? (
                                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                  <button className="btn btn-primary btn-sm" onClick={() => void runRoutineNow(r.id)}>
                                    Run Now
                                  </button>
                                  <button className="btn btn-secondary btn-sm" onClick={() => openEditRoutineModal(r)}>
                                    Edit
                                  </button>
                                  <button className="btn btn-secondary btn-sm" onClick={() => void toggleRoutine(r)}>
                                    {r.enabled ? 'Pause' : 'Resume'}
                                  </button>
                                  <button className="btn btn-danger-outline btn-sm" onClick={() => void handleDeleteRoutine(r)}>
                                    Delete
                                  </button>
                                </div>
                              ) : (
                                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Shared schedule</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">Saved Knowledge</h2>
                  <div className="pane-subtitle">
                    Review notes and facts coworkers propose saving for future conversations.
                  </div>
                </div>
                <span className={`pill ${pendingMemories.length > 0 ? 'pill-amber' : 'pill-green'}`}>
                  {pendingMemories.length} awaiting review
                </span>
              </div>
              {state.memories.length === 0 ? (
                <div style={{ padding: '18px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
                  No saved knowledge entries yet.
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Shared With</th>
                        <th>Note</th>
                        <th>Expires</th>
                        <th>Status</th>
                        <th>Review</th>
                      </tr>
                    </thead>
                    <tbody>
                      {state.memories.map((m) => (
                        <tr key={m.id}>
                          <td>
                            <span className="pill pill-slate">{m.scope.replace(/_/g, ' ')}</span>
                          </td>
                          <td>
                            <div>{m.content}</div>
                            {m.provenanceSource && (
                              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                                Source: {m.provenanceSource}
                              </div>
                            )}
                          </td>
                          <td>{m.expiresAt ? new Date(m.expiresAt).toLocaleDateString() : 'Never'}</td>
                          <td>
                            <span
                              className={`pill ${
                                m.status === 'approved'
                                  ? 'pill-green'
                                  : m.status === 'pending_review'
                                    ? 'pill-amber'
                                    : 'pill-slate'
                              }`}
                            >
                              {m.status === 'pending_review'
                                ? 'Needs Review'
                                : m.status === 'approved'
                                  ? 'Approved'
                                  : 'Paused'}
                            </span>
                          </td>
                          <td>
                            {m.status === 'pending_review' ? (
                              isSecurityAdmin || (canWriteWorkspace && m.scope === 'personal' && m.ownerUserId === userId) ? (
                                <div style={{ display: 'flex', gap: 6 }}>
                                  <button className="btn btn-primary btn-sm" onClick={() => void reviewMemory(m.id, 'approved')}>
                                    Approve
                                  </button>
                                  <button className="btn btn-secondary btn-sm" onClick={() => void reviewMemory(m.id, 'paused')}>
                                    Pause
                                  </button>
                                </div>
                              ) : (
                                <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Awaiting admin/owner review</span>
                              )
                            ) : (
                              <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Reviewed</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )}

        {/* TAB 5: ACTIVITY & SAFETY */}
        {tab === 'activity' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>{canReadOrgAudit ? 'Activity & Safety' : 'My Activity & Safety'}</h1>
                <div className="pane-subtitle">
                  {canReadOrgAudit
                    ? 'See what coworkers across your workspace are allowed to do, test safety rules, and review or undo recent actions.'
                    : 'Review your own activity, shared-channel actions, and safety rules for coworkers you can access.'}
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                {canReadOrgAudit ? (
                  <a
                    className="btn btn-secondary btn-sm"
                    href="/api/v1/orgs/default/audit/export.csv"
                    download="grantbound-audit.csv"
                  >
                    Export Activity CSV
                  </a>
                ) : (
                  <span className="pill pill-slate">Scoped to your activity &amp; shared channels</span>
                )}
              </div>
            </div>

            <div className="kpi-grid">
              <div className="kpi-card">
                <div className="kpi-label">{canReadOrgAudit ? 'Active Coworkers' : 'Your Coworkers'}</div>
                <div className="kpi-value">{state.bots.filter((b) => !b.frozen).length}</div>
                <div className="kpi-sub">
                  of {state.bots.length} {canReadOrgAudit ? 'total in workspace' : 'accessible to you'}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Safety Mode</div>
                <div
                  className="kpi-value"
                  style={{
                    color: state.orgFrozen || !state.auditChain.valid ? 'var(--accent-red)' : 'var(--accent-emerald)',
                  }}
                >
                  {state.orgFrozen
                    ? 'Emergency Pause'
                    : !state.auditChain.valid
                      ? 'Integrity Warning'
                      : 'Protected'}
                </div>
                <div className="kpi-sub">
                  {state.orgFrozen
                    ? 'Org-wide Kill Switch is active'
                    : !state.auditChain.valid
                      ? 'Audit hash chain mismatch detected'
                      : 'Sensitive actions require approval'}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Active AI Model</div>
                <div className="kpi-value" style={{ fontSize: 17 }}>
                  {activeModel?.model ?? 'None configured'}
                </div>
                <div className="kpi-sub">
                  Privacy filter: {state.dlpStats.rulesCount} rules active ({state.dlpStats.totalRedactions} redacted)
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">{canReadOrgAudit ? 'Blocked Automatic Actions' : 'Your Blocked Runs'}</div>
                <div className="kpi-value" style={{ color: 'var(--accent-amber)' }}>
                  {unattendedBlocked}
                </div>
                <div className="kpi-sub">Stopped while running unattended</div>
              </div>
            </div>

            {/* Test a Safety Rule */}
            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2 className="panel-title">Test a Safety Rule</h2>
                  <div className="pane-subtitle">
                    Preview whether a coworker would be allowed, asked for approval, or blocked before running an action.
                  </div>
                </div>
              </div>
              {state.bots.length === 0 ? (
                <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Create a coworker first to test safety rules.</div>
              ) : (
                <>
                  <div className="sim-grid">
                    <label className="field-label">
                      Coworker
                      <select className="field-select" value={simBotId} onChange={(e) => setSimBotId(e.target.value)}>
                        {state.bots.map((b) => (
                          <option key={b.id} value={b.id}>
                            {b.name}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="field-label">
                      Action
                      <select className="field-select" value={simCapability} onChange={(e) => setSimCapability(e.target.value)}>
                        {['workspace_read', 'workspace_write', 'workspace_delete', 'mail_send', 'computer_navigate', 'computer_shell', 'connector_invoke', 'bot_handoff'].map(
                          (c) => (
                            <option key={c} value={c}>
                              {getCapabilityMeta(c).shortLabel}
                            </option>
                          ),
                        )}
                      </select>
                    </label>
                    <label className="field-label">
                      Started By
                      <select
                        className="field-select"
                        value={simInitiator}
                        onChange={(e) => setSimInitiator(e.target.value as 'person' | 'routine' | 'handoff')}
                      >
                        <option value="person">You (in chat)</option>
                        <option value="routine">Scheduled automation</option>
                        <option value="handoff">Another coworker</option>
                      </select>
                    </label>
                    <label className="field-label">
                      External Content Read?
                      <select
                        className="field-select"
                        value={simGuardrail ? 'armed' : 'clean'}
                        onChange={(e) => setSimGuardrail(e.target.value === 'armed')}
                      >
                        <option value="armed">Yes (external content)</option>
                        <option value="clean">No (internal)</option>
                      </select>
                    </label>
                    <button className="btn btn-primary" onClick={() => void runSimulation()}>
                      Test Rule
                    </button>
                  </div>
                  {simResult && (
                    <div
                      style={{
                        marginTop: 12,
                        padding: 12,
                        borderRadius: 8,
                        background:
                          simResult.effect === 'deny'
                            ? 'var(--accent-red-bg)'
                            : simResult.requiresHumanApproval
                              ? 'var(--accent-amber-bg)'
                              : 'var(--accent-emerald-bg)',
                        border: '1px solid var(--border-strong)',
                      }}
                    >
                      <strong>
                        Result:{' '}
                        {simResult.unattendedHalted
                          ? 'Blocked automatically (unattended task after reading external content)'
                          : simResult.effect === 'deny'
                            ? 'Not allowed'
                            : simResult.requiresHumanApproval
                              ? 'Will ask for your approval first'
                              : 'Allowed automatically'}
                      </strong>
                    </div>
                  )}
                </>
              )}
            </section>

            <div className="two-col">
              {/* Coworker Permissions */}
              <section className="panel">
                <div className="panel-head">
                  <h2 className="panel-title">Coworker Permissions</h2>
                  <input
                    className="field-input"
                    style={{ width: 170 }}
                    aria-label="Filter coworker or action"
                    placeholder="Filter coworker or action…"
                    value={policySearch}
                    onChange={(e) => setPolicySearch(e.target.value)}
                  />
                </div>
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Coworker</th>
                        <th>Action</th>
                        <th>Permission</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(showAllMatrix ? filteredMatrix : filteredMatrix.slice(0, 16)).map((r) => {
                        const meta = getCapabilityMeta(r.capability);
                        const badge = formatPolicyMode(r.mode);
                        return (
                          <tr key={`${r.botId}:${r.capability}`}>
                            <td>
                              <strong>{r.botName}</strong>
                            </td>
                            <td>
                              <div>{meta.shortLabel}</div>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{meta.category}</div>
                            </td>
                            <td>
                              <span className={`pill ${badge.pillClass}`}>{badge.label}</span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {filteredMatrix.length > 16 && (
                  <div style={{ marginTop: 10, textAlign: 'center' }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setShowAllMatrix((v) => !v)}
                    >
                      {showAllMatrix ? 'Show fewer' : `Show all ${filteredMatrix.length} rules`}
                    </button>
                  </div>
                )}
              </section>

              {/* Recent Activity & Undo */}
              <section className="panel">
                <div className="panel-head">
                  <h2 className="panel-title">{canReadOrgAudit ? 'Recent Activity & Undo' : 'My Recent Activity & Undo'}</h2>
                  <label style={{ fontSize: 12, display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={automaticOnly}
                      onChange={(e) => setAutomaticOnly(e.target.checked)}
                    />
                    Automatic runs only
                  </label>
                </div>
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Started By</th>
                        <th>Action</th>
                        <th>Result</th>
                        <th>Undo</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(showAllRecentAudit ? filteredAudit : filteredAudit.slice(0, 16)).map((e) => {
                        const cp = e.checkpointId ? checkpointById.get(e.checkpointId) : undefined;
                        return (
                          <tr key={e.seq}>
                            <td>
                              <span className="pill pill-slate">{formatInitiator(e.initiatorKind)}</span>
                            </td>
                            <td>
                              <div>
                                <strong>{getCapabilityMeta(e.capability).shortLabel}</strong>
                              </div>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{e.summary}</div>
                            </td>
                            <td>
                              <span
                                className={`pill ${
                                  e.decision === 'denied' || e.decision === 'killed'
                                    ? 'pill-red'
                                    : e.decision === 'pending_approval'
                                      ? 'pill-amber'
                                      : e.decision === 'reversed'
                                        ? 'pill-blue'
                                        : 'pill-green'
                                }`}
                              >
                                {formatDecision(e.decision)}
                              </span>
                            </td>
                            <td>
                              {canWriteWorkspace && cp && !cp.revertedAt ? (
                                <button className="btn btn-secondary btn-sm" onClick={() => void revertCheckpoint(cp.id)}>
                                  Undo
                                </button>
                              ) : cp?.revertedAt ? (
                                <span style={{ fontSize: 11, color: 'var(--accent-emerald)', fontWeight: 600 }}>Undone</span>
                              ) : (
                                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {filteredAudit.length > 16 && (
                  <div style={{ marginTop: 10, textAlign: 'center' }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setShowAllRecentAudit((v) => !v)}
                    >
                      {showAllRecentAudit ? 'Show fewer' : `Show all ${filteredAudit.length} recent events`}
                    </button>
                  </div>
                )}
              </section>
            </div>

            <div style={{ marginTop: 18 }}>
              <Suspense fallback={<div style={{ padding: 16, fontSize: 13, color: 'var(--text-muted)' }}>Loading compliance &amp; spend explorer…</div>}>
                <AuditAndSpendView
                  orgId={state.orgId}
                  users={state.users}
                  bots={state.bots}
                  shares={state.shares ?? []}
                  connectors={state.connectors}
                  usage={state.usage}
                  checkpoints={state.checkpoints}
                  canReadOrgAudit={canReadOrgAudit}
                  canWriteWorkspace={canWriteWorkspace}
                  auditChainSummary={state.auditChain}
                  onRevertCheckpoint={revertCheckpoint}
                  onNotify={notify}
                />
              </Suspense>
            </div>
          </div>
        )}

        {/* TAB 6: SETTINGS (MY PREFERENCES, TEAM & ACCESS, WORKSPACE & SECURITY) */}
        {tab === 'settings' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Settings</h1>
                <div className="pane-subtitle">
                  {isSecurityAdmin
                    ? 'Manage your preferences, team members and roles, and workspace security controls.'
                    : 'Manage your profile, password, display preferences, and view your team directory.'}
                </div>
              </div>
            </div>

            <div className="subtab-bar">
              <button
                type="button"
                className={`subtab-btn ${settingsTab === 'preferences' || (!isSecurityAdmin && settingsTab === 'workspace') ? 'active' : ''}`}
                onClick={() => setSettingsTab('preferences')}
              >
                My Preferences
              </button>
              <button
                type="button"
                className={`subtab-btn ${settingsTab === 'team' ? 'active' : ''}`}
                onClick={() => setSettingsTab('team')}
              >
                {isAdmin ? `Team & Access (${state.users.length})` : `Team Directory (${state.users.length})`}
              </button>
              {isSecurityAdmin && (
                <button
                  type="button"
                  className={`subtab-btn ${settingsTab === 'workspace' ? 'active' : ''}`}
                  onClick={() => setSettingsTab('workspace')}
                >
                  Workspace &amp; Security
                </button>
              )}
            </div>

            {/* SUB-TAB 1: MY PREFERENCES */}
            {(settingsTab === 'preferences' || (!isSecurityAdmin && settingsTab === 'workspace')) && (
              <div className="settings-stack">
                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">Your Profile</h2>
                    <span className="pill pill-blue">{formatRoleLabel(activeUser.roles)}</span>
                  </div>
                  <form className="modal-form" style={{ marginTop: 0 }} onSubmit={(e) => void handleSavePreferences(e)}>
                    <label className="field-label">
                      Display Name
                      <input
                        className="field-input"
                        required
                        value={prefName}
                        onChange={(e) => {
                          prefDirtyRef.current = true;
                          setPrefName(e.target.value);
                        }}
                      />
                    </label>
                    <label className="field-label">
                      Email Address {!isAdmin && <span style={{ fontWeight: 400, color: 'var(--text-muted)' }}>(managed by workspace admin)</span>}
                      <input
                        className="field-input"
                        type="email"
                        required
                        disabled={!isAdmin}
                        value={prefEmail}
                        onChange={(e) => {
                          prefDirtyRef.current = true;
                          setPrefEmail(e.target.value);
                        }}
                      />
                    </label>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => void handleLogout()}>
                        Log Out
                      </button>
                      <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                        Save Profile
                      </button>
                    </div>
                  </form>
                </section>

                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">Change Password</h2>
                  </div>
                  <form className="modal-form" style={{ marginTop: 0 }} onSubmit={(e) => void handleChangePassword(e)}>
                    <div className="form-grid-2">
                      <label className="field-label">
                        Current Password
                        <input
                          className="field-input"
                          type="password"
                          autoComplete="current-password"
                          value={curPassword}
                          onChange={(e) => setCurPassword(e.target.value)}
                        />
                      </label>
                      <label className="field-label">
                        New Password (8+ characters)
                        <input
                          className="field-input"
                          type="password"
                          required
                          minLength={8}
                          autoComplete="new-password"
                          value={nextPassword}
                          onChange={(e) => setNextPassword(e.target.value)}
                        />
                      </label>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                      <button type="submit" className="btn btn-secondary btn-sm" disabled={busy || nextPassword.length < 8}>
                        Update Password
                      </button>
                    </div>
                  </form>
                </section>

                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">Workspace Display &amp; Alerts</h2>
                  </div>
                  <div className="toggle-row">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>Appearance Theme</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        Switch between Light, Dark, or match your system preference.
                      </div>
                    </div>
                    <select
                      className="field-select"
                      aria-label="Appearance Theme"
                      style={{ width: 'auto' }}
                      value={themeMode}
                      onChange={(e) => updateThemeMode(e.target.value as ThemeMode)}
                    >
                      <option value="system">System</option>
                      <option value="light">Light</option>
                      <option value="dark">Dark</option>
                    </select>
                  </div>
                  <div className="toggle-row">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>Show Coworker Computer panel by default</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        Keep the right-hand Screen, Terminal, and Network Activity panel open automatically when chatting.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label="Show Coworker Computer panel by default"
                      checked={showComputerDefault}
                      onChange={(e) => updateComputerDefaultPref(e.target.checked)}
                      style={{ width: 18, height: 18, cursor: 'pointer' }}
                    />
                  </div>
                  <div className="toggle-row">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>Browser approval alerts</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        Receive a desktop notification when a coworker is waiting for your approval.
                      </div>
                    </div>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => void registerPush()}>
                      {state.userPushSubscribed ? 'Enabled' : 'Enable Alerts'}
                    </button>
                  </div>
                  {!pwa.isInstalled && (
                    <div className="toggle-row">
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 13 }}>Install as Desktop or Mobile App</div>
                        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                          Add Grantbound Workforce to your Dock or Home Screen for quick access.
                        </div>
                      </div>
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => void handleInstallClick()}>
                        Install App
                      </button>
                    </div>
                  )}
                </section>
              </div>
            )}

            {/* SUB-TAB 2: TEAM & ACCESS */}
            {settingsTab === 'team' && (
              <div className="settings-stack">
                <section className="panel">
                  <div className="panel-head">
                    <div>
                      <h2 className="panel-title">{isAdmin ? 'Team Members & Access' : 'Team Directory'}</h2>
                      <div className="pane-subtitle">
                        {isAdmin
                          ? 'Assign fine-grained workspace roles (Owner, Admin, Security Admin, Auditor, Team Admin, Member, Viewer) enforced by Grantbound policy.'
                          : 'View workspace members, roles, and teams. Contact a workspace admin to add members or change permissions.'}
                      </div>
                    </div>
                    {isAdmin ? (
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreateUserOpen(true)}>
                        + Add Team Member
                      </button>
                    ) : (
                      <span className="pill pill-slate">Read-Only</span>
                    )}
                  </div>
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Email</th>
                          <th>Role</th>
                          <th>Teams</th>
                          <th>Status</th>
                          {isAdmin && <th>Actions</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {state.users.map((u) => {
                          const primaryRole = getPrimaryRole(u.roles);
                          const isElevated = ['owner', 'admin', 'security_admin'].includes(primaryRole);
                          const isSelf = u.id === userId;
                          return (
                            <tr key={u.id}>
                              <td>
                                <strong>{u.displayName}</strong>
                                {isSelf && (
                                  <span className="pill pill-slate" style={{ marginLeft: 6 }}>
                                    You
                                  </span>
                                )}
                              </td>
                              <td>{u.email || <span style={{ color: 'var(--text-muted)' }}>Hidden</span>}</td>
                              <td>
                                {isAdmin ? (
                                  <select
                                    className="field-select"
                                    aria-label={`Role for ${u.displayName}`}
                                    style={{ padding: '4px 8px', fontSize: 12 }}
                                    value={primaryRole}
                                    disabled={busy || isSelf}
                                    onChange={(e) => {
                                      const picked = e.target.value;
                                      const nextRoles = picked === 'owner' || picked === 'admin' ? [picked, 'member'] : [picked];
                                      void updateUser(
                                        u.id,
                                        { roles: nextRoles },
                                        `Updated ${u.displayName}'s role to ${picked.replace(/_/g, ' ')}.`,
                                      );
                                    }}
                                  >
                                    <option value="owner">Owner</option>
                                    <option value="admin">Admin</option>
                                    <option value="security_admin">Security Admin</option>
                                    <option value="auditor">Auditor (Read-Only)</option>
                                    <option value="team_admin">Team Admin</option>
                                    <option value="member">Member</option>
                                    <option value="viewer">Viewer (Read-Only)</option>
                                  </select>
                                ) : (
                                  <span className={`pill ${isElevated ? 'pill-blue' : 'pill-slate'}`}>
                                    {formatRoleLabel(u.roles)}
                                  </span>
                                )}
                              </td>
                              <td>
                                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                                  {(u.groups ?? []).length === 0 ? (
                                    <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>—</span>
                                  ) : (
                                    u.groups.map((g) => (
                                      <span key={g} className="pill pill-slate" style={{ fontSize: 11 }}>
                                        @{g}
                                      </span>
                                    ))
                                  )}
                                </div>
                              </td>
                              <td>
                                <span className={`pill ${u.active ? 'pill-green' : 'pill-red'}`}>
                                  {u.active ? 'Active' : 'Deactivated'}
                                </span>
                              </td>
                              {isAdmin && (
                                <td>
                                  {!isSelf ? (
                                    <button
                                      type="button"
                                      className={`btn btn-sm ${u.active ? 'btn-danger-outline' : 'btn-secondary'}`}
                                      disabled={busy}
                                      onClick={() =>
                                        void updateUser(
                                          u.id,
                                          { active: !u.active },
                                          u.active ? `Deactivated ${u.displayName}.` : `Reactivated ${u.displayName}.`,
                                        )
                                      }
                                    >
                                      {u.active ? 'Deactivate' : 'Reactivate'}
                                    </button>
                                  ) : (
                                    <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Current session</span>
                                  )}
                                </td>
                              )}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </section>

                <Suspense fallback={<div className="panel" style={{ padding: 18, color: 'var(--text-muted)' }}>Loading teams, role matrix, and effective permission inspector…</div>}>
                  <TeamsAndAccessView
                    orgId={state.orgId}
                    activeUser={activeUser}
                    users={state.users}
                    groups={state.groups ?? []}
                    bots={state.bots}
                    channels={state.channels}
                    shares={state.shares ?? []}
                    roleDefinitions={state.roleDefinitions ?? []}
                    isAdmin={isAdmin}
                    canManageGroups={canManageGroups}
                    canReadOrgAudit={canReadOrgAudit}
                    onEditBot={(botId) => {
                      const found = state.bots.find((b) => b.id === botId);
                      if (found) openEditBotModal(found);
                    }}
                    onRefresh={async () => {
                      if (userId) await refreshState(userId);
                    }}
                    onNotify={notify}
                  />
                </Suspense>
              </div>
            )}

            {/* SUB-TAB 3: WORKSPACE & SECURITY (Admin + Security Admin) */}
            {isSecurityAdmin && settingsTab === 'workspace' && (
              <div className="settings-stack">
                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">Workspace Overview</h2>
                    <span className={`pill ${state.auditChain.valid ? 'pill-green' : 'pill-red'}`}>
                      {state.auditChain.valid
                        ? `Activity Log Verified (${state.auditChain.checked} entries)`
                        : 'Activity Log Integrity Warning'}
                    </span>
                  </div>
                  <div className="toggle-row">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>Export Activity Logs</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        Stream a complete tamper-evident record of all coworker actions with SHA-256 hash chain for compliance or SIEM ingestion.
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.csv" download="grantbound-audit.csv">
                        CSV
                      </a>
                      <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.ocsf" download="grantbound-audit.ocsf.ndjson">
                        OCSF
                      </a>
                      <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.cef" download="grantbound-audit.cef.log">
                        CEF
                      </a>
                      <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.json" download="grantbound-audit.json">
                        JSON
                      </a>
                    </div>
                  </div>
                  {isAdmin && (
                    <div className="toggle-row" style={{ marginTop: 10 }}>
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 13 }}>Encrypted Workspace Backup &amp; Restore</div>
                        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                          Download or restore a full AES-256-GCM encrypted backup of users, coworkers, channels, routines, models, bridges, and audit history.
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setBackupOpen(true)}>
                          Download Encrypted Backup
                        </button>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRestoreOpen(true)}>
                          Restore Backup
                        </button>
                      </div>
                    </div>
                  )}
                </section>

                <section className="panel">
                  <div className="panel-head">
                    <div>
                      <h2 className="panel-title">Encrypted API Keys</h2>
                      <div className="pane-subtitle">
                        API keys are encrypted on your machine. Coworkers can never read your raw keys.
                      </div>
                    </div>
                  </div>
                  {state.secrets.length === 0 ? (
                    <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>No API keys stored yet.</div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {state.secrets.map((s) => {
                        const info = formatSecretLabel(s.name, s.allowTargets);
                        return (
                          <div
                            key={s.name}
                            className="perm-box"
                            style={{
                              flexDirection: 'row',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              flexWrap: 'wrap',
                              gap: 8,
                              padding: '8px 12px',
                              fontSize: 12.5,
                            }}
                          >
                            <div>
                              <strong>{info.title}</strong>
                              <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{info.scope}</div>
                            </div>
                            <span className="pill pill-green">Encrypted locally</span>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                      <div style={{ fontWeight: 600, fontSize: 12.5 }}>Single Sign-On (SSO)</div>
                      {isAdmin && (
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAddIdpOpen(true)}>
                          + Configure SSO
                        </button>
                      )}
                    </div>
                    {state.idpProviders.length === 0 ? (
                      <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                        No enterprise SSO provider configured yet (Okta, Microsoft Entra ID, Google Workspace, OIDC, or SAML).
                      </div>
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {state.idpProviders.map((idp) => (
                          <div
                            key={idp.id}
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              padding: '8px 12px',
                              background: 'var(--bg-elevated)',
                              borderRadius: 8,
                              border: '1px solid var(--border-strong)',
                              fontSize: 12.5,
                            }}
                          >
                            <span>
                              <strong>{idp.name}</strong>
                              {!idp.name.toUpperCase().includes(idp.protocol.toUpperCase())
                                ? ` (${idp.protocol.toUpperCase()})`
                                : ''}
                            </span>
                            <span>{idp.emailDomains.join(', ')}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </section>

                {/* Danger Zone (available to Admins & Security Admins) */}
                <section className="danger-panel">
                  <h2>Emergency Controls</h2>
                  <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--accent-red)' }}>
                    Pause every coworker immediately and stop all running coworker computers. You can resume them whenever you&apos;re ready.
                  </p>
                  <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                    <button type="button" className="btn btn-danger btn-sm" onClick={() => void pauseAllCoworkers()}>
                      Pause All Coworkers
                    </button>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => void resumeAllCoworkers()}>
                      Resume All Coworkers
                    </button>
                  </div>
                </section>
              </div>
            )}
          </div>
        )}
      </main>

      {/* Mobile Bottom Nav */}
      <nav className="mobile-bottom-nav" aria-label="Mobile Navigation">
        <button className={`mobile-tab-btn ${tab === 'workspace' ? 'active' : ''}`} onClick={() => selectTab('workspace')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
          <span>Chat</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'approvals' ? 'active' : ''}`} onClick={() => selectTab('approvals')}>
          {pendingApprovals.length > 0 && <span className="mobile-tab-badge">{pendingApprovals.length}</span>}
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
          <span>Approvals</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'apps' ? 'active' : ''}`} onClick={() => selectTab('apps')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="7" />
            <rect x="14" y="3" width="7" height="7" />
            <rect x="14" y="14" width="7" height="7" />
            <rect x="3" y="14" width="7" height="7" />
          </svg>
          <span>Apps</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'automations' ? 'active' : ''}`} onClick={() => selectTab('automations')}>
          {pendingMemories.length > 0 && <span className="mobile-tab-badge">{pendingMemories.length}</span>}
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="10" />
            <polyline points="12 6 12 12 16 14" />
          </svg>
          <span>Jobs</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'activity' ? 'active' : ''}`} onClick={() => selectTab('activity')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
          </svg>
          <span>Activity</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'settings' ? 'active' : ''}`} onClick={() => selectTab('settings')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
          </svg>
          <span>Settings</span>
        </button>
      </nav>

      {/* Install Guide Modal */}
      {installModalOpen && (
        <div className="modal-backdrop" onClick={() => setInstallModalOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Install Grantbound Workforce" onClick={(e) => e.stopPropagation()}>
            <h2>Install Grantbound Workforce</h2>
            <div style={{ fontSize: 12.5, color: '#64748b' }}>Add to your Desktop Dock or Home Screen</div>
            {pwa.isIosInstallable ? (
              <ol className="modal-steps">
                <li>Tap the <strong>Share</strong> button in Safari.</li>
                <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                <li>Tap <strong>Add</strong>.</li>
              </ol>
            ) : (
              <ol className="modal-steps">
                <li><strong>Desktop (Chrome / Edge / Safari):</strong> Click the <strong>Install</strong> icon in your address bar (or <em>File → Add to Dock</em> on macOS Safari).</li>
                <li><strong>iPhone / iPad (Safari):</strong> Tap <strong>Share → Add to Home Screen</strong>.</li>
                <li><strong>Android (Chrome):</strong> Tap <strong>⋮ → Install app</strong>.</li>
              </ol>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button className="btn btn-secondary" onClick={() => setInstallModalOpen(false)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New Coworker Modal */}
      {createBotOpen && (
        <div className="modal-backdrop" onClick={() => setCreateBotOpen(false)}>
          <div className="modal-sheet modal-sheet-lg" style={{ maxWidth: 580 }} role="dialog" aria-modal="true" aria-label="New Coworker" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header-sticky">
              <div>
                <h2 style={{ margin: 0 }}>New Coworker</h2>
                <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                  Create an AI coworker with its own private chat, instructions, and safety rules.
                </div>
              </div>
              <button type="button" className="modal-close-btn" aria-label="Close" onClick={() => setCreateBotOpen(false)}>
                ✕
              </button>
            </div>
            <form id="create-coworker-form" className="modal-body-scroll" onSubmit={(e) => void handleCreateBot(e)}>
              <div className={isAdmin ? 'form-grid-2' : undefined}>
                <label className="field-label">
                  Coworker Name
                  <input
                    className="field-input"
                    required
                    placeholder="e.g. Deal Desk Bot"
                    value={newBotName}
                    onChange={(e) => setNewBotName(e.target.value)}
                  />
                </label>
                {isAdmin && (
                  <label className="field-label">
                    Coworker Type
                    <select
                      className="field-select"
                      value={newBotKind}
                      onChange={(e) => setNewBotKind(e.target.value as 'personal' | 'specialist')}
                    >
                      <option value="specialist">Shared Specialist (multiplayer-ready)</option>
                      <option value="personal">Personal Coworker</option>
                    </select>
                  </label>
                )}
              </div>
              <label className="field-label">
                <span className="field-label-row">
                  <span>Instructions</span>
                  <span className="field-meta-hint">{newBotPrompt.length.toLocaleString()} chars</span>
                </span>
                <textarea
                  className="field-textarea"
                  rows={5}
                  placeholder="Describe this coworker's role, tone, workflows, and boundaries..."
                  value={newBotPrompt}
                  onChange={(e) => setNewBotPrompt(e.target.value)}
                />
              </label>
              <div className={newBotEgress === 'allowlist_only' ? 'form-grid-2' : undefined}>
                <label className="field-label">
                  Web Access
                  <select
                    className="field-select"
                    value={newBotEgress}
                    onChange={(e) => setNewBotEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
                  >
                    <option value="allowlist_only">Allowed websites only</option>
                    <option value="internal_only">Internal network only</option>
                    <option value="deny_all">No internet access</option>
                  </select>
                </label>
                {newBotEgress === 'allowlist_only' && (
                  <label className="field-label">
                    Allowed Websites (comma-separated, optional)
                    <input
                      className="field-input"
                      placeholder="salesforce.com, github.com"
                      value={newBotAllowlist}
                      onChange={(e) => setNewBotAllowlist(e.target.value)}
                    />
                  </label>
                )}
              </div>
            </form>
            <div className="modal-footer-sticky" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateBotOpen(false)}>
                Cancel
              </button>
              <button type="submit" form="create-coworker-form" className="btn btn-primary" disabled={busy}>
                Create Coworker
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Create / Edit Team Channel Modal (Name, Members, Coworkers, Permissions) */}
      {channelModalMode !== null && (
        <div className="modal-backdrop" onClick={() => setChannelModalMode(null)}>
          <div
            className="modal-sheet"
            style={{ maxWidth: 600 }}
            role="dialog"
            aria-modal="true"
            aria-label={channelModalMode === 'edit' ? 'Channel Settings' : 'New Team Channel'}
            onClick={(e) => e.stopPropagation()}
          >
            <h2>{channelModalMode === 'edit' ? 'Channel Settings' : 'New Team Channel'}</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Choose who participates in this channel, which coworkers can join, and what permissions apply inside the room.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleSaveChannel(e)}>
              <div className="form-grid-2">
                <label className="field-label">
                  Channel Name
                  <input
                    className="field-input"
                    required
                    placeholder="e.g. #ops-war-room"
                    value={chanName}
                    onChange={(e) => setChanName(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Topic / Description (optional)
                  <input
                    className="field-input"
                    placeholder="e.g. Incident triage & deal desk"
                    value={chanDesc}
                    onChange={(e) => setChanDesc(e.target.value)}
                  />
                </label>
              </div>

              {/* Team Members Picker */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <span className="field-label" style={{ margin: 0 }}>
                    Team Members ({chanMemberIds.length} selected)
                  </span>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '2px 8px', fontSize: 11 }}
                      onClick={() => setChanMemberIds(state.users.filter((u) => u.active).map((u) => u.id))}
                    >
                      Select All
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '2px 8px', fontSize: 11 }}
                      onClick={() => setChanMemberIds(userId ? [userId] : [])}
                    >
                      Only Me
                    </button>
                  </div>
                </div>
                <div className="check-picker-list">
                  {state.users.map((u) => {
                    const checked = chanMemberIds.includes(u.id);
                    const primaryRole = getPrimaryRole(u.roles);
                    return (
                      <label key={u.id} className="check-picker-row">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => setChanMemberIds((prev) => toggleListItem(prev, u.id))}
                        />
                        <span style={{ fontWeight: 600 }}>{u.displayName}</span>
                        <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{u.email}</span>
                        {primaryRole !== 'member' && (
                          <span className="pill pill-blue" style={{ marginLeft: 'auto', fontSize: 10 }}>
                            {formatRoleLabel(u.roles)}
                          </span>
                        )}
                      </label>
                    );
                  })}
                </div>
              </div>

              {/* AI Coworkers Picker */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                  <span className="field-label" style={{ margin: 0 }}>
                    AI Coworkers in Channel ({chanBotIds.length} selected)
                  </span>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '2px 8px', fontSize: 11 }}
                      onClick={() => setChanBotIds(state.bots.map((b) => b.id))}
                    >
                      All Coworkers
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ padding: '2px 8px', fontSize: 11 }}
                      onClick={() => setChanBotIds([])}
                    >
                      None
                    </button>
                  </div>
                </div>
                {state.bots.length === 0 ? (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No coworkers created yet — you can add coworkers later.</div>
                ) : (
                  <div className="check-picker-list">
                    {state.bots.map((b) => {
                      const checked = chanBotIds.includes(b.id);
                      return (
                        <label key={b.id} className="check-picker-row">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => setChanBotIds((prev) => toggleListItem(prev, b.id))}
                          />
                          <BotAvatar slug={b.slug} name={b.name} size="sm" />
                          <span style={{ fontWeight: 600 }}>{b.name}</span>
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>@{b.slug}</span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Channel Permissions */}
              <div className="perm-box">
                <div style={{ fontWeight: 700, fontSize: 12.5 }}>Channel Permissions &amp; Safety</div>
                <div className="form-grid-2">
                  <label className="field-label">
                    Who Can Approve Actions
                    <select
                      className="field-select"
                      value={chanApprovalPolicy}
                      onChange={(e) => setChanApprovalPolicy(e.target.value as 'any_member' | 'admins_only' | 'actor_only' | 'group_only')}
                    >
                      <option value="any_member">Any channel member</option>
                      <option value="admins_only">Workspace / security admins only</option>
                      <option value="actor_only">Only the person who asked</option>
                      <option value="group_only">Designated approver team only</option>
                    </select>
                  </label>
                  <label className="field-label">
                    Channel Memory
                    <select
                      className="field-select"
                      value={chanMemoryScope}
                      onChange={(e) => setChanMemoryScope(e.target.value as 'channel' | 'none')}
                    >
                      <option value="channel">Channel-only (no personal memory bleed)</option>
                      <option value="none">Disabled (ephemeral room)</option>
                    </select>
                  </label>
                </div>

                {chanApprovalPolicy === 'group_only' && (
                  <label className="field-label">
                    Approver Team
                    {(state.groups ?? []).length > 0 ? (
                      <select
                        className="field-select"
                        value={chanApproverGroupId}
                        onChange={(e) => setChanApproverGroupId(e.target.value)}
                      >
                        {(state.groups ?? []).map((g) => (
                          <option key={g.id} value={g.slug}>
                            {g.name} (@{g.slug})
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        className="field-input"
                        placeholder="e.g. engineering or ops-approvers"
                        value={chanApproverGroupId}
                        onChange={(e) => setChanApproverGroupId(e.target.value)}
                      />
                    )}
                  </label>
                )}

                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={chanAllowHandoffs}
                    onChange={(e) => setChanAllowHandoffs(e.target.checked)}
                  />
                  Allow coworkers to hand off tasks to each other (@mentions)
                </label>

                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={chanRequireWriteApproval}
                    onChange={(e) => setChanRequireWriteApproval(e.target.checked)}
                  />
                  Require human approval for every file or app write in this channel
                </label>

                <div>
                  <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
                    Restrict Coworker Actions in This Channel (optional)
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 6 }}>
                    {chanAllowedCaps.length === 0
                      ? 'Unchecked = coworkers keep their default permissions. Check specific actions to limit this channel to only those actions.'
                      : `Limited to ${chanAllowedCaps.length} selected action(s); all other actions will be blocked in this channel.`}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {ALL_COWORKER_CAPABILITIES.map((cap) => {
                      const active = chanAllowedCaps.includes(cap);
                      return (
                        <button
                          key={cap}
                          type="button"
                          className={`bot-grant-chip ${active ? 'granted' : ''}`}
                          onClick={() => setChanAllowedCaps((prev) => toggleListItem(prev, cap))}
                        >
                          {active ? '✓ ' : '+ '}
                          {getCapabilityMeta(cap).shortLabel}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                {channelModalMode === 'edit' && editingChannelId ? (
                  <button
                    type="button"
                    className="btn btn-danger-outline btn-sm"
                    disabled={busy}
                    onClick={() => void handleDeleteChannel(editingChannelId, chanName)}
                  >
                    Delete Channel
                  </button>
                ) : (
                  <span />
                )}
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn btn-secondary" onClick={() => setChannelModalMode(null)}>
                    Cancel
                  </button>
                  <button type="submit" className="btn btn-primary" disabled={busy || !chanName.trim()}>
                    {busy ? 'Saving…' : channelModalMode === 'edit' ? 'Save Channel Settings' : 'Create Channel'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Coworker Settings & Sharing Modal */}
      {editBotId && (() => {
        const editingBot = botById.get(editBotId);
        if (!editingBot) return null;
        const botShares = (state.shares ?? []).filter((s) => s.botId === editingBot.id);
        return (
          <div className="modal-backdrop" onClick={() => setEditBotId(null)}>
            <div
              className="modal-sheet modal-sheet-lg"
              role="dialog"
              aria-modal="true"
              aria-label="Coworker Settings"
              onClick={(e) => e.stopPropagation()}
            >
              {/* Sticky Header */}
              <div className="modal-header-sticky">
                <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
                  <BotAvatar slug={editingBot.slug} name={editingBot.name} />
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <h2 style={{ margin: 0 }}>Coworker Settings</h2>
                      <span className="pill pill-slate" style={{ fontSize: 11 }}>
                        @{editingBot.slug}
                      </span>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                      Configure instructions, AI model, daily budget, web access, permissions, and team sharing for {editingBot.name}.
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                  <a
                    className="btn btn-secondary btn-sm"
                    href={`/api/v1/orgs/default/bots/${encodeURIComponent(editingBot.id)}/yaml`}
                    download={`${editingBot.slug}.gb-bot.yaml`}
                  >
                    Export YAML
                  </a>
                  <button
                    type="button"
                    className="modal-close-btn"
                    aria-label="Close Coworker Settings"
                    onClick={() => setEditBotId(null)}
                  >
                    ✕
                  </button>
                </div>
              </div>

              {/* Scrollable Body */}
              <div className="modal-body-scroll">
                <form id="edit-coworker-form" style={{ display: 'flex', flexDirection: 'column', gap: 16 }} onSubmit={(e) => void handleSaveBot(e)}>
                  {/* Section 1: Identity & Instructions */}
                  <div className="modal-section">
                    <div className="modal-section-header">
                      <span className="modal-section-title">Identity &amp; Instructions</span>
                    </div>
                    <div className="form-grid-2">
                      <label className="field-label">
                        Coworker Name
                        <input
                          className="field-input"
                          required
                          value={editBotName}
                          onChange={(e) => setEditBotName(e.target.value)}
                        />
                      </label>
                      <label className="field-label">
                        Coworker Type
                        <select
                          className="field-select"
                          value={editBotKind}
                          disabled={!isAdmin}
                          onChange={(e) => setEditBotKind(e.target.value as 'personal' | 'specialist')}
                        >
                          <option value="specialist">Shared Specialist (multiplayer-ready)</option>
                          <option value="personal">Personal Coworker</option>
                        </select>
                      </label>
                    </div>

                    <label className="field-label">
                      <span className="field-label-row">
                        <span>Role &amp; Instructions</span>
                        <span className="field-meta-hint">{editBotPrompt.length.toLocaleString()} chars · resizable</span>
                      </span>
                      <textarea
                        className="field-textarea"
                        rows={7}
                        placeholder="Describe this coworker's responsibilities, tone, workflows, and escalation rules..."
                        value={editBotPrompt}
                        onChange={(e) => setEditBotPrompt(e.target.value)}
                      />
                    </label>
                  </div>

                  {/* Section 2: AI Model, Budget & Web Access */}
                  <div className="modal-section">
                    <div className="modal-section-header">
                      <span className="modal-section-title">AI Model, Spend Limit &amp; Web Access</span>
                    </div>
                    <div className="form-grid-2">
                      <label className="field-label">
                        AI Model
                        <select
                          className="field-select"
                          value={editBotModelId}
                          onChange={(e) => setEditBotModelId(e.target.value)}
                        >
                          <option value="">Workspace Default</option>
                          {state.modelEndpoints.map((ep) => (
                            <option key={ep.id} value={ep.id}>
                              {ep.label} ({ep.model})
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="field-label">
                        Daily Spend Limit (USD)
                        <input
                          className="field-input"
                          type="number"
                          min="0.5"
                          step="0.5"
                          value={editBotBudget}
                          onChange={(e) => setEditBotBudget(e.target.value)}
                        />
                      </label>
                    </div>

                    <div className={editBotEgress === 'allowlist_only' ? 'form-grid-2' : undefined}>
                      <label className="field-label">
                        Web Access
                        <select
                          className="field-select"
                          value={editBotEgress}
                          onChange={(e) => setEditBotEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
                        >
                          <option value="allowlist_only">Allowed websites only</option>
                          <option value="internal_only">Internal network only</option>
                          <option value="deny_all">No internet access</option>
                        </select>
                      </label>
                      {editBotEgress === 'allowlist_only' && (
                        <label className="field-label">
                          Allowed Websites (comma-separated)
                          <input
                            className="field-input"
                            placeholder="salesforce.com, api.github.com"
                            value={editBotAllowlist}
                            onChange={(e) => setEditBotAllowlist(e.target.value)}
                          />
                        </label>
                      )}
                    </div>
                  </div>

                  {/* Section 3: Allowed Actions */}
                  {(() => {
                    const extraCaps = editBotCaps.filter(
                      (cap) => !ALL_COWORKER_CAPABILITIES.includes(cap) && cap !== 'workforce_manage',
                    );
                    const setupCapsToShow = Array.from(
                      new Set([
                        ...extraCaps,
                        ...(editingBot.slug === 'setup-architect' || extraCaps.some((c) => SETUP_COWORKER_CAPABILITIES.includes(c))
                          ? SETUP_COWORKER_CAPABILITIES
                          : []),
                      ]),
                    );
                    const hasWorkforceManage = editBotCaps.includes('workforce_manage');
                    return (
                      <div className="modal-section">
                        <div className="modal-section-header">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <span className="modal-section-title">Allowed Actions (Enforced by Grantbound)</span>
                            <span className="pill pill-slate" style={{ fontSize: 11 }}>
                              {editBotCaps.length} granted
                            </span>
                          </div>
                          <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              style={{ padding: '2px 8px', fontSize: 11 }}
                              onClick={() =>
                                setEditBotCaps((prev) =>
                                  Array.from(
                                    new Set([
                                      ...ALL_COWORKER_CAPABILITIES,
                                      ...prev.filter((c) => !ALL_COWORKER_CAPABILITIES.includes(c)),
                                    ]),
                                  ),
                                )
                              }
                            >
                              All Standard
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              style={{ padding: '2px 8px', fontSize: 11 }}
                              onClick={() =>
                                setEditBotCaps((prev) =>
                                  Array.from(
                                    new Set([
                                      'workspace_read',
                                      'connector_search_tools',
                                      'human_ask',
                                      ...prev.filter((c) => !ALL_COWORKER_CAPABILITIES.includes(c)),
                                    ]),
                                  ),
                                )
                              }
                            >
                              Read-Only
                            </button>
                          </div>
                        </div>
                        <div className="modal-section-hint">
                          Toggle what this coworker is allowed to do. Every turn receives these exact Grantbound rules; high-risk actions and untrusted external inputs still require 1-click human approval.
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                          {ALL_COWORKER_CAPABILITIES.map((cap) => {
                            const active = editBotCaps.includes(cap);
                            return (
                              <button
                                key={cap}
                                type="button"
                                className={`bot-grant-chip ${active ? 'granted' : ''}`}
                                title={getCapabilityMeta(cap).description}
                                onClick={() => setEditBotCaps((prev) => toggleListItem(prev, cap))}
                              >
                                {active ? '✓ ' : '+ '}
                                {getCapabilityMeta(cap).shortLabel}
                              </button>
                            );
                          })}
                        </div>

                        {setupCapsToShow.length > 0 && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
                            <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)' }}>
                              Workspace Setup &amp; Special Actions
                            </div>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                              {setupCapsToShow.map((cap) => {
                                const active = editBotCaps.includes(cap);
                                const locked = !isAdmin && !editingBot.allowedCapabilities.includes(cap);
                                return (
                                  <button
                                    key={cap}
                                    type="button"
                                    disabled={locked}
                                    className={`bot-grant-chip ${active ? 'granted' : ''}`}
                                    title={getCapabilityMeta(cap).description}
                                    onClick={() => setEditBotCaps((prev) => toggleListItem(prev, cap))}
                                  >
                                    {active ? '✓ ' : '+ '}
                                    {getCapabilityMeta(cap).shortLabel}
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        <div className={`admin-cap-card ${hasWorkforceManage ? 'enabled' : ''}`}>
                          <div className="admin-cap-card-head">
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontSize: 12.5, fontWeight: 700, color: 'var(--text-primary)' }}>
                                Manage Grantbound (Admin)
                              </div>
                              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2, lineHeight: 1.45 }}>
                                Allows this coworker to inspect and manage users, roles, teams, coworkers, channels, routines, apps, and bridges strictly within the messaging user&apos;s workspace role.
                              </div>
                            </div>
                            {isAdmin ? (
                              <button
                                type="button"
                                className={`bot-grant-chip ${hasWorkforceManage ? 'granted' : ''}`}
                                style={{ flexShrink: 0 }}
                                title={getCapabilityMeta('workforce_manage').description}
                                onClick={() => setEditBotCaps((prev) => toggleListItem(prev, 'workforce_manage'))}
                              >
                                {hasWorkforceManage ? '✓ Enabled' : '+ Opt In'}
                              </button>
                            ) : (
                              <span
                                className={`pill ${hasWorkforceManage ? 'pill-blue' : 'pill-slate'}`}
                                style={{ fontSize: 11, flexShrink: 0 }}
                              >
                                {hasWorkforceManage ? 'Enabled (Admin)' : 'Owner / Admin only'}
                              </span>
                            )}
                          </div>
                          <div className="admin-cap-card-note">
                            High-risk role, security, and deletion changes always pause for 1-click human approval and are automatically blocked during unattended routines or bot-to-bot handoffs.
                          </div>
                        </div>
                      </div>
                    );
                  })()}
                </form>

                {/* Section 4: Share Coworker (Multiplayer Per-User Isolated 1:1 Access) */}
                <div className="modal-section">
                  <div className="modal-section-header">
                    <span className="modal-section-title">Share With Team</span>
                    <span className="pill pill-slate" style={{ fontSize: 11 }}>
                      {botShares.length === 0 ? 'Private' : `${botShares.length} share${botShares.length === 1 ? '' : 's'}`}
                    </span>
                  </div>
                  <div className="modal-section-hint">
                    Teammates get their own isolated 1-on-1 chat and computer using their own connected apps — never yours.
                  </div>
                  <form
                    onSubmit={(e) => void handleShareBot(e)}
                    style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}
                  >
                    <select
                      className="field-select"
                      style={{ width: 'auto' }}
                      value={shareTargetType}
                      onChange={(e) => {
                        const next = e.target.value as 'org' | 'user' | 'group';
                        setShareTargetType(next);
                        if (next === 'org') setShareTargetId('default');
                        else if (next === 'user') setShareTargetId(state.users.find((u) => u.id !== userId)?.id ?? userId);
                        else setShareTargetId(state.groups?.[0]?.slug ?? 'all-employees');
                      }}
                    >
                      <option value="org">Everyone in Workspace</option>
                      <option value="user">Specific Teammate</option>
                      <option value="group">Team Group</option>
                    </select>
                    {shareTargetType === 'user' && (
                      <select
                        className="field-select"
                        style={{ flex: 1 }}
                        value={shareTargetId}
                        onChange={(e) => setShareTargetId(e.target.value)}
                      >
                        {state.users.map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.displayName} ({u.email})
                          </option>
                        ))}
                      </select>
                    )}
                    {shareTargetType === 'group' &&
                      ((state.groups ?? []).length > 0 ? (
                        <select
                          className="field-select"
                          style={{ flex: 1 }}
                          value={shareTargetId}
                          onChange={(e) => setShareTargetId(e.target.value)}
                        >
                          {(state.groups ?? []).map((g) => (
                            <option key={g.id} value={g.slug}>
                              {g.name} (@{g.slug})
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input
                          className="field-input"
                          style={{ flex: 1 }}
                          placeholder="e.g. revops, approvers"
                          value={shareTargetId}
                          onChange={(e) => setShareTargetId(e.target.value)}
                        />
                      ))}
                    <button type="submit" className="btn btn-secondary btn-sm" disabled={busy}>
                      + Share
                    </button>
                  </form>

                  {botShares.length === 0 ? (
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Private to owner and workspace admins.</div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {botShares.map((sh) => {
                        const targetLabel =
                          sh.targetType === 'org'
                            ? 'Everyone in Workspace'
                            : sh.targetType === 'user'
                              ? state.users.find((u) => u.id === sh.targetId)?.displayName ?? sh.targetId
                              : `Group: ${(state.groups ?? []).find((g) => g.slug === sh.targetId || g.id === sh.targetId)?.name ?? sh.targetId}`;
                        return (
                          <div
                            key={sh.id}
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              padding: '7px 11px',
                              background: 'var(--bg-surface)',
                              border: '1px solid var(--border-subtle)',
                              borderRadius: 8,
                              fontSize: 12.5,
                            }}
                          >
                            <span>
                              <strong>{targetLabel}</strong>
                            </span>
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-sm"
                              style={{ padding: '2px 8px', fontSize: 11 }}
                              onClick={() => void handleRevokeBotShare(editingBot.id, sh.id)}
                            >
                              Revoke
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              {/* Sticky Footer */}
              <div className="modal-footer-sticky">
                <button
                  type="button"
                  className="btn btn-danger-outline btn-sm"
                  disabled={busy}
                  onClick={() => void handleDeleteBot(editingBot)}
                >
                  Delete Coworker
                </button>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn btn-secondary" onClick={() => setEditBotId(null)}>
                    Cancel
                  </button>
                  <button type="submit" form="edit-coworker-form" className="btn btn-primary" disabled={busy}>
                    {busy ? 'Saving…' : 'Save Coworker'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Configure Enterprise SSO (OIDC / SAML) Modal */}
      {addIdpOpen && (
        <div className="modal-backdrop" onClick={() => setAddIdpOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Configure Single Sign-On" onClick={(e) => e.stopPropagation()}>
            <h2>Configure Single Sign-On (SSO)</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Connect Okta, Microsoft Entra ID, Google Workspace, or any OIDC / SAML 2.0 identity provider.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleAddIdp(e)}>
              <div className="form-grid-2">
                <label className="field-label">
                  Provider Name
                  <input
                    className="field-input"
                    required
                    placeholder="e.g. Okta Workforce"
                    value={idpName}
                    onChange={(e) => setIdpName(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Protocol
                  <select className="field-select" value={idpProtocol} onChange={(e) => setIdpProtocol(e.target.value as 'oidc' | 'saml')}>
                    <option value="oidc">OIDC</option>
                    <option value="saml">SAML 2.0</option>
                  </select>
                </label>
              </div>
              <label className="field-label">
                Company Email Domains (comma-separated)
                <input
                  className="field-input"
                  required
                  placeholder="acme.com, acme.io"
                  value={idpDomains}
                  onChange={(e) => setIdpDomains(e.target.value)}
                />
              </label>
              <label className="field-label">
                Issuer / Metadata URL
                <input
                  className="field-input"
                  type="url"
                  required
                  placeholder="https://acme.okta.com/oauth2/default"
                  value={idpIssuerUrl}
                  onChange={(e) => setIdpIssuerUrl(e.target.value)}
                />
              </label>
              <label className="field-label">
                Client ID (optional)
                <input className="field-input" value={idpClientId} onChange={(e) => setIdpClientId(e.target.value)} />
              </label>
              <label className="field-label">
                Client Secret or SAML Certificate (optional)
                <input
                  className="field-input"
                  type="password"
                  autoComplete="off"
                  placeholder="Stored encrypted locally"
                  value={idpSecret}
                  onChange={(e) => setIdpSecret(e.target.value)}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddIdpOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  Save SSO Provider
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Download Encrypted Backup Modal */}
      {backupOpen && (
        <div className="modal-backdrop" onClick={() => setBackupOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Download Encrypted Backup" onClick={(e) => e.stopPropagation()}>
            <h2>Download Encrypted Backup</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Your workspace backup is encrypted with AES-256-GCM using your passphrase. Keep this passphrase safe — it is required to restore.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleExportBackup(e)}>
              <label className="field-label">
                Backup Passphrase (minimum 8 characters)
                <input
                  className="field-input"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="Enter a strong passphrase"
                  value={backupPassphrase}
                  onChange={(e) => setBackupPassphrase(e.target.value)}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setBackupOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy || backupPassphrase.trim().length < 8}>
                  {busy ? 'Encrypting…' : 'Download Backup'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Restore Encrypted Backup Modal */}
      {restoreOpen && (
        <div className="modal-backdrop" onClick={() => setRestoreOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Restore Encrypted Backup" onClick={(e) => e.stopPropagation()}>
            <h2>Restore Encrypted Backup</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Select a <code>.enc.json</code> backup file and enter its passphrase to restore workspace users, coworkers, audit chain, models, routines, and bridges.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleRestoreBackup(e)}>
              <label className="field-label">
                Encrypted Backup File (.enc.json)
                <input
                  className="field-input"
                  type="file"
                  accept=".json,.enc.json,application/json"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) {
                      setRestorePayload('');
                      return;
                    }
                    void file.text().then((text) => setRestorePayload(text));
                  }}
                />
              </label>
              <label className="field-label">
                Backup Passphrase (minimum 8 characters)
                <input
                  className="field-input"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="off"
                  placeholder="Enter the passphrase used when exporting"
                  value={restorePassphrase}
                  onChange={(e) => setRestorePassphrase(e.target.value)}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setRestoreOpen(false)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy || !restorePayload.trim() || restorePassphrase.trim().length < 8}
                >
                  {busy ? 'Restoring…' : 'Restore Backup'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Team Member Modal */}
      {createUserOpen && (
        <div className="modal-backdrop" onClick={() => setCreateUserOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Add Team Member" onClick={(e) => e.stopPropagation()}>
            <h2>Add Team Member</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>
              Each team member gets their own private coworker chats and approval permissions.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleCreateUser(e)}>
              <label className="field-label">
                Full Name
                <input
                  className="field-input"
                  required
                  placeholder="e.g. Jordan Lee"
                  value={newUserName}
                  onChange={(e) => setNewUserName(e.target.value)}
                />
              </label>
              <label className="field-label">
                Email
                <input
                  className="field-input"
                  type="email"
                  required
                  placeholder="jordan@company.com"
                  value={newUserEmail}
                  onChange={(e) => setNewUserEmail(e.target.value)}
                />
              </label>
              <label className="field-label">
                Initial Password (required, 8+ characters)
                <input
                  className="field-input"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder="Minimum 8 characters"
                  value={newUserPassword}
                  onChange={(e) => setNewUserPassword(e.target.value)}
                />
              </label>
              <label className="field-label">
                Role
                <select
                  className="field-select"
                  value={newUserRole}
                  onChange={(e) => setNewUserRole(e.target.value)}
                >
                  <option value="member">Member (chat, create personal coworkers, approve own requests)</option>
                  <option value="team_admin">Team Admin (manage teams/groups &amp; share coworkers)</option>
                  <option value="security_admin">Security Admin (policies, kill switches, approvals, audit)</option>
                  <option value="auditor">Auditor (read-only org-wide audit logs &amp; SIEM exports)</option>
                  <option value="viewer">Viewer (read-only access to assigned channels)</option>
                  <option value="admin">Admin (full workspace management)</option>
                  <option value="owner">Owner (full workspace &amp; billing/ownership authority)</option>
                </select>
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setCreateUserOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy || newUserPassword.trim().length < 8}>
                  Add Team Member
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add AI Model Modal */}
      {addModelOpen && (
        <div className="modal-backdrop" onClick={() => setAddModelOpen(false)}>
          <div className="modal-sheet" style={{ maxWidth: 560 }} role="dialog" aria-modal="true" aria-label="Add AI Model" onClick={(e) => e.stopPropagation()}>
            <h2>Add AI Model</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>
              Connect OpenAI, Anthropic, Google Gemini, local Ollama / MLX, AWS Bedrock, or Google Vertex AI.
            </div>
            <form onSubmit={(e) => void handleSaveModel(e)}>
              <ModelProviderForm draft={modelDraft} onChange={setModelDraft} />
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 14 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddModelOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy || !modelDraft.model.trim()}>
                  {busy ? 'Saving…' : 'Save & Set Active'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Connect MCP Server Modal */}
      {addMcpOpen && (
        <div className="modal-backdrop" onClick={() => setAddMcpOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Connect MCP Server" onClick={(e) => e.stopPropagation()}>
            <h2>Connect MCP Server</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>
              Add any Model Context Protocol (MCP) tool server so your coworkers can use its tools.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleAddMcp(e)}>
              <label className="field-label">
                Server Name
                <input
                  className="field-input"
                  required
                  placeholder="e.g. Linear, Notion, or Internal Docs"
                  value={mcpName}
                  onChange={(e) => setMcpName(e.target.value)}
                />
              </label>
              <label className="field-label">
                Server URL
                <input
                  className="field-input"
                  required
                  type="url"
                  placeholder="https://mcp.example.com/sse"
                  value={mcpUrl}
                  onChange={(e) => setMcpUrl(e.target.value)}
                />
              </label>
              <label className="field-label">
                API Key / Token (optional)
                <input
                  className="field-input"
                  type="password"
                  autoComplete="off"
                  placeholder="Saved encrypted locally; coworkers cannot read it"
                  value={mcpApiKey}
                  onChange={(e) => setMcpApiKey(e.target.value)}
                />
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
                <input type="checkbox" checked={mcpGrantAll} onChange={(e) => setMcpGrantAll(e.target.checked)} />
                Allow all current coworkers to use this server
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddMcpOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  {busy ? 'Connecting…' : 'Connect Server'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create / Edit Automation Modal */}
      {addRoutineOpen && (
        <div className="modal-backdrop" onClick={() => setAddRoutineOpen(false)}>
          <div
            className="modal-sheet"
            role="dialog"
            aria-modal="true"
            aria-label={editingRoutineId ? 'Edit Automation' : 'New Automation'}
            onClick={(e) => e.stopPropagation()}
          >
            <h2>{editingRoutineId ? 'Edit Automation' : 'New Automation'}</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Schedule a coworker to run automatically on a timer, cron calendar schedule, or signed webhook trigger.
            </div>
            <form className="modal-form" onSubmit={(e) => void handleSaveRoutine(e)}>
              <label className="field-label">
                Automation Name
                <input
                  className="field-input"
                  required
                  placeholder="e.g. Morning Pipeline Summary"
                  value={routineName}
                  onChange={(e) => setRoutineName(e.target.value)}
                />
              </label>
              <div className="form-grid-2">
                <label className="field-label">
                  Coworker
                  <select className="field-select" value={routineBotId} onChange={(e) => setRoutineBotId(e.target.value)}>
                    {state.bots.map((b) => (
                      <option key={b.id} value={b.id}>
                        {b.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field-label">
                  Post Results In
                  <select className="field-select" value={routineChannelId} onChange={(e) => setRoutineChannelId(e.target.value)}>
                    {state.channels.map((c) => (
                      <option key={c.id} value={c.id}>
                        {cleanDirectChannelName(c.name)} {c.kind === 'group_multi_bot' ? '(Channel)' : '(Direct)'}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="field-label">
                <span className="field-label-row">
                  <span>Task Instructions</span>
                  <span className="field-meta-hint">{routinePrompt.length.toLocaleString()} chars</span>
                </span>
                <textarea
                  className="field-textarea"
                  rows={4}
                  required
                  placeholder="e.g. Summarize open deals and flag any blockers"
                  value={routinePrompt}
                  onChange={(e) => setRoutinePrompt(e.target.value)}
                />
              </label>
              <div className="form-grid-2">
                <label className="field-label">
                  Schedule Type
                  <select
                    className="field-select"
                    value={routineTriggerKind}
                    onChange={(e) => setRoutineTriggerKind(e.target.value as 'interval' | 'cron' | 'webhook')}
                  >
                    <option value="interval">Repeating Interval (every N minutes)</option>
                    <option value="cron">Cron Calendar Schedule (with timezone)</option>
                    <option value="webhook">Signed Webhook Trigger (on demand)</option>
                  </select>
                </label>
                <label className="field-label">
                  Daily Budget (USD)
                  <input
                    className="field-input"
                    type="number"
                    step="0.5"
                    min="0.5"
                    value={routineBudget}
                    onChange={(e) => setRoutineBudget(e.target.value)}
                  />
                </label>
              </div>
              {routineTriggerKind === 'interval' && (
                <label className="field-label">
                  Run Every (minutes)
                  <input
                    className="field-input"
                    type="number"
                    min={1}
                    value={routineIntervalMin}
                    onChange={(e) => setRoutineIntervalMin(e.target.value)}
                  />
                </label>
              )}
              {routineTriggerKind === 'cron' && (
                <>
                  <div className="form-grid-2">
                    <label className="field-label">
                      Cron Expression (5-field)
                      <input
                        className="field-input"
                        required
                        placeholder="0 9 * * 1-5"
                        value={routineCron}
                        onChange={(e) => setRoutineCron(e.target.value)}
                      />
                    </label>
                    <label className="field-label">
                      IANA Timezone
                      <input
                        className="field-input"
                        required
                        placeholder="America/New_York or UTC"
                        value={routineTimezone}
                        onChange={(e) => setRoutineTimezone(e.target.value)}
                      />
                    </label>
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {[
                      { label: 'Weekdays 9am', expr: '0 9 * * 1-5' },
                      { label: 'Daily 8am', expr: '0 8 * * *' },
                      { label: 'Hourly', expr: '0 * * * *' },
                      { label: 'Mondays 9am', expr: '0 9 * * 1' },
                    ].map((preset) => (
                      <button
                        key={preset.expr}
                        type="button"
                        className="btn btn-secondary btn-sm"
                        style={{ padding: '2px 8px', fontSize: 11 }}
                        onClick={() => setRoutineCron(preset.expr)}
                      >
                        {preset.label} (<code>{preset.expr}</code>)
                      </button>
                    ))}
                  </div>
                </>
              )}
              {routineTriggerKind === 'webhook' && (
                <div style={{ fontSize: 12, color: 'var(--text-muted)', background: 'var(--bg-subtle)', border: '1px solid var(--border)', borderRadius: 8, padding: '8px 10px' }}>
                  After saving, trigger this automation via <code>POST /api/v1/orgs/default/webhooks/routines/:id</code> with the signed HMAC header <code>x-grantbound-signature</code>. Untrusted webhook payloads automatically arm Priority-50 review guardrails.
                </div>
              )}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddRoutineOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  {busy ? 'Saving…' : editingRoutineId ? 'Save Automation' : 'Create Automation'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add / Edit Coworker in Slack or Microsoft Teams Modal */}
      {addBridgeOpen && (
        <div className="modal-backdrop" onClick={() => setAddBridgeOpen(false)}>
          <div
            className="modal-sheet"
            style={{ maxWidth: 560 }}
            role="dialog"
            aria-modal="true"
            aria-label={editingBridgeId ? 'Edit Messaging Connection' : 'Add Coworker to Slack or Microsoft Teams'}
            onClick={(e) => e.stopPropagation()}
          >
            <h2>{editingBridgeId ? 'Edit Messaging Connection' : 'Add Coworker to Slack or Microsoft Teams'}</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Connect a coworker so team members can DM or @mention them directly in Slack or Microsoft Teams. All credentials are stored encrypted locally and never shared with sandboxes.
            </div>

            <div style={{ display: 'flex', gap: 8, marginTop: 12, flexWrap: 'wrap', alignItems: 'center' }}>
              <button
                type="button"
                disabled={Boolean(editingBridgeId)}
                className={`btn btn-sm ${bridgeProvider === 'slack' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => {
                  setBridgeProvider('slack');
                  if (bridgeMode === 'bot_framework') setBridgeMode('socket_mode');
                }}
              >
                Slack
              </button>
              <button
                type="button"
                disabled={Boolean(editingBridgeId)}
                className={`btn btn-sm ${bridgeProvider === 'teams' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => {
                  setBridgeProvider('teams');
                  setBridgeMode('bot_framework');
                }}
              >
                Microsoft Teams
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                style={{ marginLeft: 'auto' }}
                onClick={() => void copyBridgeManifest(bridgeProvider, bridgeBotId || undefined)}
              >
                Copy {bridgeProvider === 'slack' ? 'Slack Manifest YAML' : 'Teams Manifest JSON'}
              </button>
            </div>

            <form className="modal-form" onSubmit={(e) => void handleSaveBridge(e)}>
              <label className="field-label">
                Coworker
                <select
                  className="field-select"
                  value={bridgeBotId}
                  onChange={(e) => setBridgeBotId(e.target.value)}
                  required
                >
                  {manageableBots.map((b) => (
                    <option key={b.id} value={b.id}>
                      {b.name}
                    </option>
                  ))}
                </select>
              </label>

              <label className="field-label">
                Connection Name (optional)
                <input
                  className="field-input"
                  placeholder={bridgeProvider === 'slack' ? 'e.g. Ops Helper in #it-helpdesk' : 'e.g. Ops Helper in Teams'}
                  value={bridgeName}
                  onChange={(e) => setBridgeName(e.target.value)}
                />
              </label>

              {bridgeProvider === 'slack' ? (
                <>
                  <label className="field-label">
                    Connection Mode
                    <select
                      className="field-select"
                      value={bridgeMode === 'events_api' ? 'events_api' : 'socket_mode'}
                      onChange={(e) => setBridgeMode(e.target.value as 'socket_mode' | 'events_api')}
                    >
                      <option value="socket_mode">Socket Mode (Recommended — works behind firewalls, no public URL needed)</option>
                      <option value="events_api">Events API Webhook (Cloud / VPC HTTPS URL)</option>
                    </select>
                  </label>
                  <label className="field-label">
                    Slack Bot Token (<code>xoxb-...</code>)
                    <input
                      className="field-input"
                      type="password"
                      autoComplete="off"
                      placeholder={editingBridgeId ? 'Leave blank to keep existing token' : 'xoxb-...'}
                      value={bridgeBotToken}
                      onChange={(e) => setBridgeBotToken(e.target.value)}
                    />
                  </label>
                  {bridgeMode !== 'events_api' ? (
                    <label className="field-label">
                      Slack App-Level Token (<code>xapp-...</code>)
                      <input
                        className="field-input"
                        type="password"
                        autoComplete="off"
                        placeholder={editingBridgeId ? 'Leave blank to keep existing app token' : 'xapp-1-...'}
                        value={bridgeAppToken}
                        onChange={(e) => setBridgeAppToken(e.target.value)}
                      />
                    </label>
                  ) : (
                    <label className="field-label">
                      Slack Signing Secret
                      <input
                        className="field-input"
                        type="password"
                        autoComplete="off"
                        placeholder={editingBridgeId ? 'Leave blank to keep existing signing secret' : 'Used to verify incoming Slack webhook requests'}
                        value={bridgeSigningSecret}
                        onChange={(e) => setBridgeSigningSecret(e.target.value)}
                      />
                    </label>
                  )}
                </>
              ) : (
                <>
                  <div className="form-grid-2">
                    <label className="field-label">
                      Azure Bot App ID
                      <input
                        className="field-input"
                        placeholder="00000000-0000-0000-0000-000000000000"
                        value={bridgeAppId}
                        onChange={(e) => setBridgeAppId(e.target.value)}
                      />
                    </label>
                    <label className="field-label">
                      Entra Tenant ID (optional)
                      <input
                        className="field-input"
                        placeholder="Single-tenant directory ID"
                        value={bridgeTenantId}
                        onChange={(e) => setBridgeTenantId(e.target.value)}
                      />
                    </label>
                  </div>
                  <label className="field-label">
                    Azure Bot Client Secret
                    <input
                      className="field-input"
                      type="password"
                      autoComplete="off"
                      placeholder={editingBridgeId ? 'Leave blank to keep existing client secret' : 'Saved encrypted locally'}
                      value={bridgeBotToken}
                      onChange={(e) => setBridgeBotToken(e.target.value)}
                    />
                  </label>
                  <label className="field-label">
                    Webhook Shared Secret (optional)
                    <input
                      className="field-input"
                      type="password"
                      autoComplete="off"
                      placeholder={editingBridgeId ? 'Leave blank to keep existing webhook secret' : 'Optional extra secret checked on incoming Teams webhooks'}
                      value={bridgeSigningSecret}
                      onChange={(e) => setBridgeSigningSecret(e.target.value)}
                    />
                  </label>
                </>
              )}

              <label className="field-label">
                Allowed Channel IDs (optional, comma-separated)
                <input
                  className="field-input"
                  placeholder={bridgeProvider === 'slack' ? 'Leave blank for all channels, or e.g. C0123456, D0987654' : 'Leave blank for all Teams conversations'}
                  value={bridgeAllowlist}
                  onChange={(e) => setBridgeAllowlist(e.target.value)}
                />
              </label>

              <label className="field-label">
                Who Can Message This Coworker
                <select
                  className="field-select"
                  value={bridgeExternalPolicy}
                  onChange={(e) => setBridgeExternalPolicy(e.target.value as 'deny' | 'guardrail_p50')}
                >
                  <option value="deny">Workspace members only (Recommended)</option>
                  <option value="guardrail_p50">Allow external senders with Extra Review</option>
                </select>
              </label>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddBridgeOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy || !bridgeBotId}>
                  {busy
                    ? editingBridgeId
                      ? 'Saving…'
                      : 'Connecting…'
                    : editingBridgeId
                      ? 'Save Changes'
                      : bridgeProvider === 'slack'
                        ? 'Connect to Slack'
                        : 'Connect to Teams'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
