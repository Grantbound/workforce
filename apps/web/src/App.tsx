import { useEffect, useMemo, useState } from 'react';
import './styles.css';
import { ModelProviderForm, SetupWizard, type ProviderDraft } from './SetupWizard';
import { usePwa } from './usePwa';

interface User { id: string; displayName: string; email: string; roles: string[]; groups: string[]; active: boolean; }
interface Bot {
  id: string; name: string; slug: string; kind: string; egressPolicy: string;
  egressAllowlist?: string[]; allowedCapabilities: string[]; frozen: boolean;
  dailyBudgetUsd: number; dailyBudgetTokens: number;
}
interface Channel { id: string; name: string; kind: string; memberUserIds: string[]; botIds: string[]; }
interface Message { id: string; authorId: string; authorName: string; authorType: string; content: string; createdAt: string; }
interface Approval {
  requestId: string; channelId: string; botId: string; actorUserId: string; capability: string;
  input: Record<string, unknown>; inputHash: string; actionToken: string;
  reason: string; guardrailTriggered: boolean; status: string; createdAt: string;
}
interface Memory {
  id: string; scope: string; botId: string; content: string; status: string;
  provenanceSource?: string; expiresAt?: string; createdAt: string;
}
interface AuditEvent {
  seq: number; id: string; botId?: string; capability: string; actorId: string;
  initiatorKind: string; credentialKind: string; decision: string;
  guardrailTriggered: boolean; receiptId?: string; checkpointId?: string;
  summary: string; eventHash: string; createdAt: string;
}
interface ComputerSnapshot {
  computerId: string; botId: string; scopeKey: string; driver: string; status: string;
  egressPolicy: { mode: string; allowlistHosts: string[] };
  controlledByUserId?: string; lastActivityAt: string;
  page: { url: string; title: string; trust: string; previewLines?: string[]; lastUpdatedAt: string };
  terminal: Array<{ id: string; command: string; output: string; exitCode: number; scrubbedEnvKeys: string[]; at: string }>;
  activity: Array<{ at: string; kind: string; summary: string }>;
}
interface Routine {
  id: string; name: string; botId: string; channelId: string; triggerKind: string;
  intervalMs?: number; prompt: string; enabled: boolean; maxDailyUsd: number;
  lastRunAt?: string; nextRunAt?: string;
}
interface Checkpoint {
  id: string; botId: string; scopeKey: string; relPath: string;
  existedBefore: boolean; trashedPath?: string; revertedAt?: string; createdAt: string;
}
interface PolicyRow {
  botId: string; botName: string; capability: string; resource: string;
  risk: string; mode: 'allow' | 'prepare_confirm' | 'guardrail_escalated' | 'denied';
  guardrailProtected: boolean;
}
interface PolicySimulation {
  botId: string; capability: string; initiatorKind: string; externalInputGuardrail: boolean;
  effect: 'allow' | 'deny'; requiresHumanApproval: boolean; unattendedHalted: boolean;
  reasonCode: string; matchedObligations: string[];
}
interface ConnectorItem {
  id: string; name: string; category: string; authMode: string; enabled: boolean;
  tools: Array<{ name: string; description: string; effect: string }>;
  accessByBot: Record<string, string>;
}
interface AccessRequest {
  id: string; userId: string; botId: string; connectorId: string; reason: string; status: string; createdAt: string;
}
interface SecretMeta { name: string; allowTargets: string[]; provider: string; createdAt: string; }
interface IdpMeta { id: string; name: string; protocol: string; emailDomains: string[]; issuerUrl: string; hasSecret: boolean; }
interface ModelEndpoint {
  id: string; label: string; provider: string; model: string; sovereignVpcOnly: boolean;
  hasApiKey?: boolean; isDefault?: boolean;
}
interface UsageRec { dateKey: string; inputTokens: number; outputTokens: number; estimatedUsd: number; }
interface ChannelGuardrail { channelId: string; armed: boolean; triggerUri?: string; armedAt: string; }

interface WorkspaceState {
  orgId: string;
  activeUser?: User;
  users: User[];
  bots: Bot[];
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
}

type NavTab = 'workspace' | 'control-plane' | 'routines' | 'connectors' | 'mobile';

function readInitialTab(): NavTab {
  if (typeof window === 'undefined') return 'workspace';
  const q = new URLSearchParams(window.location.search).get('tab');
  if (q === 'control-plane' || q === 'routines' || q === 'connectors' || q === 'mobile' || q === 'workspace') {
    return q;
  }
  return 'workspace';
}

export function App() {
  const pwa = usePwa();
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [userId, setUserId] = useState<string>('');
  const [activeChannelId, setActiveChannelId] = useState<string>('');
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState('');
  const [tab, setTab] = useState<NavTab>(() => readInitialTab());
  const [computerTab, setComputerTab] = useState<'screen' | 'terminal' | 'egress'>('screen');
  const [mobilePane, setMobilePane] = useState<'chat' | 'computer'>('chat');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [installModalOpen, setInstallModalOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // In-App Creation Modals
  const [createBotOpen, setCreateBotOpen] = useState(false);
  const [newBotName, setNewBotName] = useState('');
  const [newBotPrompt, setNewBotPrompt] = useState('You are a helpful AI coworker operating under strict Grantbound deny-by-default policies.');
  const [newBotEgress, setNewBotEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');
  const [newBotAllowlist, setNewBotAllowlist] = useState('');
  const [createChannelOpen, setCreateChannelOpen] = useState(false);
  const [newChanName, setNewChanName] = useState('');
  const [newChanKind, setNewChanKind] = useState<'direct' | 'group_multi_bot'>('group_multi_bot');
  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserRole, setNewUserRole] = useState<'member' | 'admin'>('member');
  const [addModelOpen, setAddModelOpen] = useState(false);
  const [modelDraft, setModelDraft] = useState<ProviderDraft>({
    provider: 'openai-compat',
    label: 'OpenAI / OpenAI-Compatible',
    model: 'gpt-4.1-mini',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    sovereignVpcOnly: false,
  });

  // Control Plane filters & Dry-Run Policy Simulator
  const [policySearch, setPolicySearch] = useState('');
  const [sidebarSearch, setSidebarSearch] = useState('');
  const [nobodyWatchingOnly, setNobodyWatchingOnly] = useState(false);
  const [simBotId, setSimBotId] = useState('');
  const [simCapability, setSimCapability] = useState('workspace_write');
  const [simInitiator, setSimInitiator] = useState<'person' | 'routine' | 'handoff'>('routine');
  const [simGuardrail, setSimGuardrail] = useState(true);
  const [simResult, setSimResult] = useState<PolicySimulation | null>(null);

  function notify(text: string) {
    setToast(text);
    setTimeout(() => setToast((cur) => (cur === text ? null : cur)), 3600);
  }

  function selectTab(next: NavTab) {
    setTab(next);
    setDrawerOpen(false);
  }

  function selectCoworker(bot: Bot) {
    if (!state) return;
    const direct = state.channels.find((c) => c.kind !== 'group_multi_bot' && c.botIds.includes(bot.id));
    const fallback = state.channels.find((c) => c.botIds.includes(bot.id));
    if (direct) setActiveChannelId(direct.id);
    else if (fallback) setActiveChannelId(fallback.id);
    setTab('workspace');
    setMobilePane('chat');
    setDrawerOpen(false);
  }

  function renderBotIcon(slug: string) {
    if (slug.includes('secops')) {
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>
      );
    }
    if (slug.includes('release')) {
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
          <path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
        </svg>
      );
    }
    if (slug.includes('helpdesk') || slug.includes('it')) {
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
          <path d="M3 18v-6a9 9 0 0 1 18 0v6" />
          <path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3zM3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z" />
        </svg>
      );
    }
    return (
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="8" width="18" height="12" rx="3" />
        <path d="M12 2v6" />
        <circle cx="9" cy="14" r="1.2" fill="currentColor" />
        <circle cx="15" cy="14" r="1.2" fill="currentColor" />
      </svg>
    );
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

  async function refreshState(uid = userId) {
    try {
      const qs = uid ? `?userId=${encodeURIComponent(uid)}` : '';
      const res = await fetch(`/api/v1/orgs/default/state${qs}`);
      if (!res.ok) return;
      const data = (await res.json()) as WorkspaceState;
      setState(data);
      if (data.activeUser && data.activeUser.id !== uid) {
        setUserId(data.activeUser.id);
      }
      if (data.bots.length > 0) {
        setSimBotId((prev) => (prev && data.bots.some((b) => b.id === prev) ? prev : data.bots[0]!.id));
      }
      setActiveChannelId((prev) => {
        if (prev && data.channels.some((c) => c.id === prev)) return prev;
        return data.channels[0]?.id ?? '';
      });
    } catch {
      // Offline — banner will inform the user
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
        notify('Setup Architect ready — propose coworkers, channels, or routines via chat.');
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
        notify(`Saved encrypted model provider "${modelDraft.model}".`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function setDefaultModel(id: string) {
    await fetch(`/api/v1/orgs/default/models/${encodeURIComponent(id)}/default`, { method: 'POST' });
    await refreshState(userId);
    notify(`Active model endpoint switched to ${id}.`);
  }

  async function deleteModel(id: string) {
    await fetch(`/api/v1/orgs/default/models/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await refreshState(userId);
    notify(`Removed model endpoint ${id}.`);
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
      const res = await fetch('/api/v1/orgs/default/bots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newBotName.trim(),
          kind: 'specialist',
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
        notify(`Provisioned AI coworker "${data.bot.name}".`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateChannel(e: React.FormEvent) {
    e.preventDefault();
    if (!newChanName.trim() || !userId || !state) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/channels', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newChanName.trim(),
          kind: newChanKind,
          createdByUserId: userId,
          memberUserIds: state.users.map((u) => u.id),
          botIds: state.bots.map((b) => b.id),
        }),
      });
      if (res.ok) {
        const { channel } = (await res.json()) as { channel: Channel };
        setCreateChannelOpen(false);
        setNewChanName('');
        await refreshState(userId);
        setActiveChannelId(channel.id);
        setTab('workspace');
        notify(`Created channel "${channel.name}".`);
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
          roles: newUserRole === 'admin' ? ['admin', 'member'] : ['member'],
          groups: ['all-employees'],
        }),
      });
      if (res.ok) {
        const { user } = (await res.json()) as { user: User };
        setCreateUserOpen(false);
        setNewUserName('');
        setNewUserEmail('');
        await refreshState(userId);
        notify(`Added user "${user.displayName}".`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function refreshMessages(cid: string) {
    if (!cid) return;
    try {
      const res = await fetch(`/api/v1/orgs/default/channels/${cid}/messages`);
      if (!res.ok) return;
      const data = (await res.json()) as { messages: Message[] };
      setMessages(data.messages);
    } catch {
      // Offline
    }
  }

  useEffect(() => {
    void refreshState(userId);
  }, [userId]);

  useEffect(() => {
    if (activeChannelId) void refreshMessages(activeChannelId);
  }, [activeChannelId]);

  // Sync OS Dock / Home Screen app badge count with pending guarded approvals
  useEffect(() => {
    if (!state) return;
    const count = state.approvals.filter((a) => a.status === 'pending').length;
    pwa.syncAppBadge(count);
  }, [state, pwa]);

  // Live SSE realtime stream with Last-Event-ID replay
  useEffect(() => {
    if (!pwa.isOnline) return;
    const es = new EventSource('/api/v1/orgs/default/events?channelId=*');
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    const onEvent = () => {
      void refreshState(userId);
      if (activeChannelId) void refreshMessages(activeChannelId);
    };
    const types = [
      'message_created',
      'approval_required',
      'approval_resolved',
      'guardrail_armed',
      'run_killed',
      'computer_updated',
      'checkpoint_reverted',
      'memory_proposed',
    ];
    for (const t of types) es.addEventListener(t, onEvent);
    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [userId, activeChannelId, pwa.isOnline]);

  async function send(overrideText?: string) {
    const text = (overrideText ?? draft).trim();
    if (!text || !activeChannelId || busy) return;
    if (!overrideText) setDraft('');
    setBusy(true);
    const optimisticId = `opt_${Date.now()}`;
    setMessages((prev) => [
      ...prev,
      {
        id: optimisticId,
        authorId: userId,
        authorName: state?.activeUser?.displayName ?? 'You',
        authorType: 'human',
        content: text,
        createdAt: new Date().toISOString(),
      },
    ]);
    try {
      const res = await fetch(`/api/v1/orgs/default/channels/${activeChannelId}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actorUserId: userId, content: text }),
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { detail?: string; error?: string };
        notify(`Error: ${err.detail ?? err.error ?? `HTTP ${res.status}`}`);
      }
      await Promise.all([refreshMessages(activeChannelId), refreshState(userId)]);
    } catch (err) {
      notify(`Send failed: ${err instanceof Error ? err.message : 'Network error'}`);
      await refreshMessages(activeChannelId);
    } finally {
      setBusy(false);
    }
  }

  async function resolveApproval(ap: Approval, decision: 'approve' | 'deny') {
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
    if (res.ok) {
      notify(decision === 'approve' ? `Approved & executed ${ap.capability} with HMAC receipt.` : `Denied ${ap.capability}.`);
    } else {
      const err = (await res.json()) as { detail?: string };
      notify(`Blocked: ${err.detail ?? 'Authorization failed'}`);
    }
    await Promise.all([refreshState(userId), refreshMessages(activeChannelId)]);
  }

  async function toggleKill(bot: Bot) {
    const action = bot.frozen ? 'resume' : 'kill';
    await fetch(`/api/v1/orgs/default/bots/${bot.id}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    notify(bot.frozen ? `Resumed ${bot.name}.` : `Kill Switch froze ${bot.name} & stopped sandboxes.`);
    await refreshState(userId);
  }

  async function killOrgAll() {
    await fetch('/api/v1/orgs/default/kill-org', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    notify('Org-wide Kill Switch triggered: all bots & computers stopped.');
    await refreshState(userId);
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
      notify(taking ? `Took exclusive control of ${comp.computerId} (bot paused).` : `Released control of ${comp.computerId}.`);
    } else {
      const err = (await res.json()) as { detail?: string };
      notify(`Control error: ${err.detail ?? 'Locked'}`);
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
    const data = (await res.json()) as { simulation: PolicySimulation };
    setSimResult(data.simulation);
  }

  async function revertCheckpoint(checkpointId: string) {
    const res = await fetch(`/api/v1/orgs/default/checkpoints/${checkpointId}/revert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    if (res.ok) {
      const data = (await res.json()) as { relPath: string };
      notify(`Reverted checkpoint ${checkpointId.slice(0, 12)} -> restored ${data.relPath}.`);
    }
    await refreshState(userId);
  }

  async function reviewMemory(id: string, status: 'approved' | 'paused') {
    await fetch(`/api/v1/orgs/default/memories/${id}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    notify(`Memory ${status}.`);
    await refreshState(userId);
  }

  async function runRoutineNow(routineId: string) {
    const res = await fetch(`/api/v1/orgs/default/routines/${routineId}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = (await res.json()) as { fired: boolean; reason?: string };
    notify(data.fired ? 'Routine executed (logged with initiatorKind=routine).' : `Routine skipped: ${data.reason}`);
    await Promise.all([refreshState(userId), refreshMessages(activeChannelId)]);
  }

  async function toggleRoutine(r: Routine) {
    await fetch(`/api/v1/orgs/default/routines/${r.id}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: !r.enabled }),
    });
    await refreshState(userId);
  }

  async function approveAccessReq(reqId: string) {
    await fetch(`/api/v1/orgs/default/connectors/access-requests/${reqId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    notify('Connector access request approved & granted to bot.');
    await refreshState(userId);
  }

  async function registerPush() {
    if ('Notification' in window && Notification.permission === 'default') {
      await Notification.requestPermission().catch(() => {});
    }
    await fetch('/api/v1/orgs/default/push/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        userId,
        device: pwa.isInstalled ? 'Installed PWA' : 'Web Browser',
        subscribedAt: new Date().toISOString(),
      }),
    });
    notify('Push approval alerts registered for this device.');
    await refreshState(userId);
  }

  const activeChannel = useMemo(
    () => state?.channels.find((c) => c.id === activeChannelId),
    [state, activeChannelId],
  );

  const activeChannelGuardrail = useMemo(
    () => state?.channelGuardrails.find((g) => g.channelId === activeChannelId && g.armed),
    [state, activeChannelId],
  );

  const activeComputer = useMemo(() => {
    if (!state || !activeChannel) return state?.computers[0];
    const botId = activeChannel.botIds[0];
    return state.computers.find((c) => c.botId === botId) ?? state.computers[0];
  }, [state, activeChannel]);

  if (!state) {
    return <div style={{ padding: 32, fontSize: 14, color: '#475569' }}>Connecting to Grantbound Workforce Control Plane…</div>;
  }

  if (state.users.length === 0) {
    return (
      <SetupWizard
        onComplete={async ({ userId: newUid, channelId, message }) => {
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

  const pendingApprovals = state.approvals.filter((a) => a.status === 'pending');
  const channelPendingApprovals = pendingApprovals.filter((a) => a.channelId === activeChannelId);
  const pendingMemories = state.memories.filter((m) => m.status === 'pending_review');
  const unattendedBlocked = state.auditEvents.filter((e) => e.initiatorKind !== 'person' && e.decision === 'denied').length;
  const filteredMatrix = state.policyMatrix.filter((row) =>
    `${row.botName} ${row.capability} ${row.resource} ${row.mode}`.toLowerCase().includes(policySearch.toLowerCase()),
  );
  const filteredAudit = nobodyWatchingOnly
    ? state.auditEvents.filter((e) => e.initiatorKind !== 'person')
    : state.auditEvents;

  const checkpointById = new Map(state.checkpoints.map((c) => [c.id, c]));

  const mobileBarTitle =
    tab === 'workspace'
      ? activeChannel?.name ?? 'Workspace'
      : tab === 'control-plane'
        ? 'Security Control Plane'
        : tab === 'routines'
          ? 'Routines & Memory'
          : tab === 'connectors'
            ? 'Connectors & BYOM'
            : 'Approvals Inbox';

  return (
    <div className="app-shell">
      {/* Mobile Top App Bar (visible <= 860px) */}
      <header className="mobile-top-bar">
        <button
          className="mobile-menu-btn"
          aria-label="Open Workspace Menu"
          onClick={() => setDrawerOpen(true)}
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
            <line x1="3" y1="6" x2="21" y2="6" />
            <line x1="3" y1="12" x2="21" y2="12" />
            <line x1="3" y1="18" x2="21" y2="18" />
          </svg>
        </button>

        <div className="mobile-top-title">
          <strong>{mobileBarTitle}</strong>
          <span>{state.activeUser?.displayName} · {sseConnected ? 'Live' : 'Reconnecting'}</span>
        </div>

        {!pwa.isInstalled ? (
          <button className="mobile-install-pill" onClick={() => void handleInstallClick()}>
            + Install
          </button>
        ) : (
          <span className="pill pill-green" style={{ fontSize: 10.5 }}>App</span>
        )}
      </header>

      {/* Mobile Drawer Backdrop */}
      {drawerOpen && <div className="drawer-backdrop" onClick={() => setDrawerOpen(false)} />}

      {/* Left Navigation Sidebar (Desktop permanent / Mobile slide-over drawer) */}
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
            <div className="brand-sub">Workforce · Sovereign</div>
          </div>
          <button
            className="sidebar-close-btn"
            aria-label="Close Menu"
            onClick={() => setDrawerOpen(false)}
          >
            ✕
          </button>
        </div>

        <div className="principal-pill">
          <span className="bot-status-dot online" />
          <select
            aria-label="Active Principal"
            className="principal-select"
            value={userId}
            onChange={(e) => { setUserId(e.target.value); setActiveChannelId(''); setDrawerOpen(false); }}
          >
            {state.users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.displayName} {u.active ? '' : '(Deactivated)'}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="kill-btn resume"
            style={{ background: '#374151', color: '#e5e7eb' }}
            onClick={() => setCreateUserOpen(true)}
            title="Add teammate"
          >
            +
          </button>
        </div>

        <div className="sidebar-search-wrap">
          <input
            type="text"
            className="sidebar-search"
            placeholder="Search workspace..."
            aria-label="Search coworkers and channels"
            value={sidebarSearch}
            onChange={(e) => setSidebarSearch(e.target.value)}
          />
          <span className="sidebar-search-kbd">⌘K</span>
        </div>

        <div>
          <div className="sidebar-label">AI Coworkers</div>
          {state.bots
            .filter((b) => b.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
            .map((b) => {
              const isSelected = tab === 'workspace' && activeChannel?.botIds[0] === b.id && activeChannel?.kind !== 'group_multi_bot';
              return (
                <div key={b.id} className={`coworker-item ${isSelected ? 'active' : ''}`}>
                  <button
                    type="button"
                    className="coworker-select-btn"
                    onClick={() => selectCoworker(b)}
                  >
                    <span className="coworker-ico">{renderBotIcon(b.slug)}</span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>{b.name}</span>
                    <span className={`bot-status-dot ${b.frozen ? 'frozen' : 'online'}`} />
                  </button>
                  <button
                    type="button"
                    className={`kill-btn ${b.frozen ? 'resume' : ''}`}
                    onClick={() => void toggleKill(b)}
                    title={b.frozen ? `Resume ${b.name}` : `Kill Switch: freeze ${b.name}`}
                  >
                    {b.frozen ? 'Resume' : 'Kill'}
                  </button>
                </div>
              );
            })}
          <button type="button" className="sidebar-add-btn" onClick={() => setCreateBotOpen(true)}>
            + New Coworker
          </button>
          {!state.bots.some((b) => b.slug === 'setup-architect') && (
            <button type="button" className="sidebar-add-btn" onClick={() => void launchSetupArchitect()}>
              ✨ Launch Setup Architect
            </button>
          )}
        </div>

        <div>
          <div className="sidebar-label">Channels</div>
          {state.channels
            .filter((ch) => ch.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
            .map((ch) => {
              const guarded = state.channelGuardrails.some((g) => g.channelId === ch.id && g.armed);
              return (
                <button
                  key={ch.id}
                  className={`channel-btn ${ch.id === activeChannelId && tab === 'workspace' ? 'active' : ''}`}
                  onClick={() => { setActiveChannelId(ch.id); setTab('workspace'); setMobilePane('chat'); setDrawerOpen(false); }}
                >
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ch.name}</span>
                  {guarded && <span style={{ fontSize: 10, color: '#fbbf24', fontWeight: 700 }}>P50</span>}
                </button>
              );
            })}
          <button type="button" className="sidebar-add-btn" onClick={() => setCreateChannelOpen(true)}>
            + New Channel
          </button>
        </div>

        <nav className="nav-stack" aria-label="Primary Navigation">
          <div className="sidebar-label">Navigation</div>
          <button className={`nav-item ${tab === 'control-plane' ? 'active' : ''}`} onClick={() => selectTab('control-plane')}>
            <span>Policies &amp; Control Plane</span>
          </button>
          <button className={`nav-item ${tab === 'routines' ? 'active' : ''}`} onClick={() => selectTab('routines')}>
            <span>Routines &amp; Memory</span>
            {pendingMemories.length > 0 && <span className="nav-badge">{pendingMemories.length}</span>}
          </button>
          <button className={`nav-item ${tab === 'connectors' ? 'active' : ''}`} onClick={() => selectTab('connectors')}>
            <span>Connectors &amp; BYOM</span>
          </button>
          <button className={`nav-item ${tab === 'mobile' ? 'active' : ''}`} onClick={() => selectTab('mobile')}>
            <span>Approvals Inbox (PWA)</span>
            {pendingApprovals.length > 0 && <span className="nav-badge">{pendingApprovals.length}</span>}
          </button>
        </nav>

        <div className="sidebar-footer">
          {pwa.isInstalled ? (
            <div className="pwa-installed-badge">
              <span>✓ Installed Standalone App</span>
            </div>
          ) : (
            <button className="pwa-install-btn" onClick={() => void handleInstallClick()}>
              <span>⬇ Install Desktop / Mobile App</span>
            </button>
          )}
          <button className="org-kill-btn" onClick={() => void killOrgAll()}>
            ORG EMERGENCY STOP
          </button>
          <div className="sse-status">
            <span>{sseConnected ? '● SSE Live Stream' : '○ Connecting SSE'}</span>
            <span>{state.auditChain.valid ? `Chain OK (${state.auditChain.checked})` : 'Chain Error'}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="main-area">
        {!pwa.isOnline && (
          <div className="pwa-banner offline" role="status">
            <span>Offline — Control Plane unreachable. Guarded approvals are fail-closed until reconnected.</span>
          </div>
        )}
        {pwa.updateAvailable && (
          <div className="pwa-banner update" role="status">
            <span>A newer version of Grantbound Workforce is ready.</span>
            <button className="btn btn-primary btn-sm" onClick={() => pwa.applyUpdate()}>Reload App</button>
          </div>
        )}
        {toast && (
          <div style={{ background: '#0f172a', color: '#f8fafc', padding: '9px 18px', fontSize: 12.5, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>{toast}</span>
            <button onClick={() => setToast(null)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>✕</button>
          </div>
        )}

        {/* TAB 1: WORKSPACE + LIVE ISOLATED COMPUTER */}
        {tab === 'workspace' && (
          <div className="workspace-split">
            {/* Mobile-only switcher between Chat and Live Isolated Computer */}
            <div className="mobile-pane-toggle">
              <button className={mobilePane === 'chat' ? 'active' : ''} onClick={() => setMobilePane('chat')}>
                Conversation ({messages.length})
              </button>
              <button className={mobilePane === 'computer' ? 'active' : ''} onClick={() => setMobilePane('computer')}>
                Live Computer {activeComputer?.controlledByUserId ? '· Lock' : ''}
              </button>
            </div>

            <section className={`chat-pane ${mobilePane === 'computer' ? 'mobile-hidden' : ''}`}>
              <header className="pane-header">
                <div>
                  <h1 className="pane-title">{activeChannel?.name ?? 'Select a Channel'}</h1>
                  <div className="pane-subtitle">
                    {activeChannel?.kind === 'group_multi_bot'
                      ? `Multiplayer Room · ${activeChannel.memberUserIds.length} humans, ${activeChannel.botIds.length} bots · Channel-Scoped Memory`
                      : 'Direct 1:1 Sandbox · Dedicated Per-(User, Bot) Credentials & Filesystem'}
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {activeChannelGuardrail ? (
                    <span className="pill pill-amber" title={activeChannelGuardrail.triggerUri}>
                      GUARDRAIL P50 ARMED
                    </span>
                  ) : (
                    <span className="pill pill-green">Policy: Deny-by-Default</span>
                  )}
                </div>
              </header>

              <div className="message-feed">
                {!activeChannel && (
                  <div className="empty-state-card">
                    <strong style={{ fontSize: 15 }}>Your workspace is ready</strong>
                    <div style={{ fontSize: 13, color: '#6b7280' }}>
                      Launch the Grantbound-governed Setup Architect to configure coworkers, channels, and routines via chat (with HMAC approval cards), or create them manually.
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                      <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void launchSetupArchitect()}>
                        ✨ Launch Setup Architect
                      </button>
                      <button type="button" className="btn btn-secondary" onClick={() => setCreateBotOpen(true)}>
                        + New Coworker
                      </button>
                      <button type="button" className="btn btn-secondary" onClick={() => setAddModelOpen(true)}>
                        Configure Model Provider
                      </button>
                    </div>
                  </div>
                )}

                {messages.map((m) => (
                  <div key={m.id} className={`msg-card ${m.authorType}`}>
                    <div className="msg-meta">
                      <span className="msg-author">{m.authorName}</span>
                      <span>{m.authorType} · {new Date(m.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                    </div>
                    <div className="msg-body">{m.content}</div>
                  </div>
                ))}

                {channelPendingApprovals.map((ap) => {
                  const flatPayload =
                    ap.input.payload && typeof ap.input.payload === 'object'
                      ? { connectorId: ap.input.connectorId, toolName: ap.input.toolName, ...(ap.input.payload as Record<string, unknown>) }
                      : ap.input;
                  return (
                    <div key={ap.requestId} className="approval-card">
                      <div className="approval-head">
                        <div>
                          <div style={{ display: 'flex', gap: 6, marginBottom: 4, flexWrap: 'wrap' }}>
                            {ap.guardrailTriggered && <span className="pill pill-amber">GUARDRAIL P50</span>}
                            <span className="pill pill-slate"><code>{ap.capability}</code></span>
                            <span className="pill pill-blue">HMAC: <code>{ap.inputHash.slice(0, 12)}…</code></span>
                          </div>
                          <div className="approval-title">Human Approval Required: {ap.capability}</div>
                        </div>
                      </div>
                      <div className="approval-reason">{ap.reason}</div>
                      <div className="approval-kv">
                        {Object.entries(flatPayload).map(([k, v]) => (
                          <div key={k} className="approval-kv-row">
                            <span className="approval-kv-key">{k}</span>
                            <span className="approval-kv-val">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</span>
                          </div>
                        ))}
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                        <button className="btn btn-danger-outline" onClick={() => void resolveApproval(ap, 'deny')}>
                          Deny Action
                        </button>
                        <button className="btn btn-primary" onClick={() => void resolveApproval(ap, 'approve')}>
                          🔒 Approve Action (HMAC-Bound)
                        </button>
                      </div>
                      <div style={{ marginTop: 8, fontSize: 11.5, color: '#6b7280' }}>
                        Grantbound Sandbox: Action isolated inside bot microVM. Waiting for HMAC-bound authorization.
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="composer-wrap">
                <div className="quick-chips">
                  {activeChannel?.name.toLowerCase().includes('setup architect') ? (
                    <>
                      <button className="chip" onClick={() => void send('Create coworker named Deal Desk Bot')}>create coworker</button>
                      <button className="chip" onClick={() => void send('Create channel #ops-war-room')}>create #ops-war-room</button>
                      <button className="chip" onClick={() => void send('Create routine for daily morning summary')}>create daily routine</button>
                    </>
                  ) : (
                    <>
                      <button className="chip" onClick={() => void send('read external vendor email ext-9914')}>read external</button>
                      <button className="chip" onClick={() => void send('write note Q4 security review notes')}>write note</button>
                      <button className="chip" onClick={() => void send('update salesforce OPP-2026-941')}>update salesforce</button>
                      <button className="chip" onClick={() => void send('browse https://na142.salesforce.com/opportunity/941')}>browse salesforce</button>
                      <button className="chip" onClick={() => void send('run shell whoami')}>run shell</button>
                    </>
                  )}
                </div>
                <div className="composer-row">
                  <input
                    className="composer-input"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') void send(); }}
                    placeholder='Message coworker or @mention…'
                  />
                  <button className="btn btn-primary" disabled={busy} onClick={() => void send()}>
                    {busy ? 'Running…' : 'Send'}
                  </button>
                </div>
              </div>
            </section>

            {/* Right Pane: Live Isolated Bot Computer */}
            <aside className={`computer-pane ${mobilePane === 'chat' ? 'mobile-hidden' : ''}`}>
              <header className="pane-header">
                <div>
                  <div className="pane-title" style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                    <span className={`bot-status-dot ${activeComputer?.status === 'running' ? 'online' : 'frozen'}`} />
                    <span>Live Isolated Computer</span>
                  </div>
                  <div className="pane-subtitle">
                    {activeComputer
                      ? `${activeComputer.driver} · Egress: ${activeComputer.egressPolicy.mode}`
                      : 'No active sandbox'}
                  </div>
                </div>
                {activeComputer && (
                  <button
                    className={`btn btn-sm ${activeComputer.controlledByUserId ? 'btn-primary' : 'btn-dark'}`}
                    onClick={() => void toggleTakeControl(activeComputer)}
                  >
                    {activeComputer.controlledByUserId ? 'Release Control' : 'Take Control'}
                  </button>
                )}
              </header>

              <div className="tab-bar">
                <button className={`tab-btn ${computerTab === 'screen' ? 'active' : ''}`} onClick={() => setComputerTab('screen')}>Live Screen</button>
                <button className={`tab-btn ${computerTab === 'terminal' ? 'active' : ''}`} onClick={() => setComputerTab('terminal')}>Terminal (PTY)</button>
                <button className={`tab-btn ${computerTab === 'egress' ? 'active' : ''}`} onClick={() => setComputerTab('egress')}>Egress Log</button>
              </div>

              <div className="computer-body">
                {activeComputer ? (
                  <>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <span className={`pill ${activeComputer.status === 'running' ? 'pill-green' : 'pill-red'}`}>
                        VM: {activeComputer.status}
                      </span>
                      <span className="pill pill-slate">ID: <code>{activeComputer.computerId}</code></span>
                      {activeComputer.controlledByUserId && (
                        <span className="pill pill-blue">Human Lock: {activeComputer.controlledByUserId}</span>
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
                              {activeComputer.page.trust === 'untrusted' ? 'UNTRUSTED → P50' : 'INTERNAL'}
                            </span>
                          </div>
                          <div style={{ fontSize: 12, color: '#334155', display: 'flex', flexDirection: 'column', gap: 6 }}>
                            {(activeComputer.page.previewLines ?? []).map((line, i) => (
                              <div key={i} style={{ padding: '6px 8px', background: '#f8fafc', borderRadius: 6, border: '1px solid #e2e8f0', wordBreak: 'break-word' }}>
                                {line}
                              </div>
                            ))}
                          </div>
                          <div style={{ marginTop: 12, padding: 8, borderRadius: 6, background: '#0f172a', color: '#94a3b8', fontSize: 11, textAlign: 'center', fontWeight: 600 }}>
                            {activeComputer.controlledByUserId
                              ? 'INTERACTIVE HANDOVER ACTIVE — BOT ACTIONS PAUSED'
                              : 'SANDBOX VIEW ONLY · ZERO AMBIENT CREDENTIALS · IMDS BLOCKED'}
                          </div>
                        </div>
                      </div>
                    )}

                    {computerTab === 'terminal' && (
                      <div className="terminal-box">
                        <div style={{ color: '#64748b', marginBottom: 8 }}># Isolated PTY · Ambient secrets scrubbed (PATH, HOME, LANG only)</div>
                        {activeComputer.terminal.length === 0 ? (
                          <div style={{ color: '#94a3b8' }}>No shell commands run yet. Try &quot;run shell whoami&quot;.</div>
                        ) : (
                          activeComputer.terminal.map((t) => (
                            <div key={t.id} style={{ marginBottom: 10 }}>
                              <div style={{ color: '#38bdf8' }}>$ {t.command}</div>
                              <div style={{ color: '#e2e8f0', whiteSpace: 'pre-wrap' }}>{t.output}</div>
                              <div style={{ color: '#64748b', fontSize: 10.5 }}>exit={t.exitCode} · env=[{t.scrubbedEnvKeys.join(', ')}]</div>
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {computerTab === 'egress' && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <div style={{ fontSize: 12, color: '#475569' }}>
                          Allowlist: <code>{activeComputer.egressPolicy.allowlistHosts.join(', ') || 'none (deny_all)'}</code>
                        </div>
                        {activeComputer.activity.map((a, idx) => (
                          <div
                            key={idx}
                            style={{
                              padding: '8px 10px',
                              borderRadius: 6,
                              fontSize: 12,
                              background: a.kind === 'egress_blocked' ? '#fef2f2' : '#f8fafc',
                              border: `1px solid ${a.kind === 'egress_blocked' ? '#fecaca' : '#e2e8f0'}`,
                            }}
                          >
                            <div style={{ fontWeight: 700, fontSize: 11, color: a.kind === 'egress_blocked' ? '#b91c1c' : '#334155' }}>
                              {a.kind.toUpperCase()}
                            </div>
                            <div style={{ marginTop: 2, wordBreak: 'break-word' }}>{a.summary}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                ) : (
                  <div style={{ fontSize: 13, color: '#64748b' }}>Send a message to provision an isolated per-bot computer.</div>
                )}
              </div>

              <div className="computer-footer">
                <span>IMDS 169.254.169.254: Blocked</span>
                <span>Auto-Suspend: 10m idle</span>
              </div>
            </aside>
          </div>
        )}

        {/* TAB 2: ENTERPRISE SECURITY & GOVERNANCE CONTROL PLANE */}
        {tab === 'control-plane' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Grantbound Workforce Security &amp; Governance Control Plane</h1>
                <div className="pane-subtitle">Deterministic capability enforcement via @grantbound/core · Hash-chained immutable ledger</div>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <span className={`pill ${state.auditChain.valid ? 'pill-green' : 'pill-red'}`}>
                  Audit Chain: {state.auditChain.valid ? `Verified (${state.auditChain.checked} events)` : 'TAMPERED'}
                </span>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.csv">Export CSV</a>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.ocsf">Export OCSF</a>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.cef">Export CEF</a>
              </div>
            </div>

            <div className="kpi-grid">
              <div className="kpi-card">
                <div className="kpi-label">Active Isolated Computers</div>
                <div className="kpi-value">{state.computers.filter((c) => c.status === 'running').length}</div>
                <div className="kpi-sub">Per-(Bot, Scope) microVMs / gVisor</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Authorization Kernel</div>
                <div className="kpi-value" style={{ color: '#059669' }}>Deny-by-Default</div>
                <div className="kpi-sub">Priority-50 External-Input Guardrails</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">BYOM Router &amp; Inline DLP</div>
                <div className="kpi-value">{state.modelEndpoints[0]?.provider ?? 'local'}</div>
                <div className="kpi-sub">{state.dlpStats.rulesCount} DLP rules · {state.dlpStats.totalRedactions} redactions</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Unattended Runs Halted</div>
                <div className="kpi-value" style={{ color: '#b45309' }}>{unattendedBlocked}</div>
                <div className="kpi-sub">Blocked deterministically by P50</div>
              </div>
            </div>

            {/* Dry-Run Policy Simulator */}
            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Live Guardrail &amp; Policy Dry-Run Simulator</h2>
                <span className="pill pill-blue">Powered by @grantbound/core authorize()</span>
              </div>
              <div className="sim-grid">
                <label className="field-label">
                  Bot Principal
                  <select className="field-select" value={simBotId} onChange={(e) => setSimBotId(e.target.value)}>
                    {state.bots.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                  </select>
                </label>
                <label className="field-label">
                  Capability
                  <select className="field-select" value={simCapability} onChange={(e) => setSimCapability(e.target.value)}>
                    {['workspace_read', 'workspace_write', 'workspace_delete', 'mail_send', 'computer_navigate', 'computer_shell', 'connector_invoke'].map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </label>
                <label className="field-label">
                  Initiator Kind
                  <select className="field-select" value={simInitiator} onChange={(e) => setSimInitiator(e.target.value as 'person' | 'routine' | 'handoff')}>
                    <option value="person">person (interactive)</option>
                    <option value="routine">routine (unattended)</option>
                    <option value="handoff">handoff (bot-to-bot)</option>
                  </select>
                </label>
                <label className="field-label">
                  External-Input Guardrail
                  <select className="field-select" value={simGuardrail ? 'armed' : 'clean'} onChange={(e) => setSimGuardrail(e.target.value === 'armed')}>
                    <option value="armed">Armed (P50 untrusted input)</option>
                    <option value="clean">Clean (no external input)</option>
                  </select>
                </label>
                <button className="btn btn-primary" onClick={() => void runSimulation()}>Simulate</button>
              </div>
              {simResult && (
                <div style={{ marginTop: 12, padding: 12, borderRadius: 8, background: simResult.effect === 'deny' ? '#fef2f2' : simResult.requiresHumanApproval ? '#fffbeb' : '#ecfdf5', border: '1px solid #cbd5e1', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                  <div>
                    <strong>Verdict: {simResult.unattendedHalted ? 'HALTED (Priority-50 Unattended Block)' : simResult.effect === 'deny' ? 'DENIED' : simResult.requiresHumanApproval ? 'ESCALATED TO HUMAN APPROVAL (HMAC)' : 'ALLOWED DIRECTLY'}</strong>
                    <div style={{ fontSize: 12, color: '#475569', marginTop: 2 }}>
                      Reason: <code>{simResult.reasonCode}</code> · Obligations: <code>{simResult.matchedObligations.join(', ') || 'none'}</code>
                    </div>
                  </div>
                </div>
              )}
            </section>

            <div className="two-col">
              {/* Capability Policy Matrix */}
              <section className="panel">
                <div className="panel-head">
                  <h2 className="panel-title">Grantbound Capability Policy Matrix</h2>
                  <input
                    className="field-input"
                    style={{ width: 170 }}
                    placeholder="Filter bot or cap…"
                    value={policySearch}
                    onChange={(e) => setPolicySearch(e.target.value)}
                  />
                </div>
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Bot Principal</th>
                        <th>Resource</th>
                        <th>Capability</th>
                        <th>Rule Mode</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredMatrix.slice(0, 14).map((r) => (
                        <tr key={`${r.botId}:${r.capability}`}>
                          <td><strong>{r.botName}</strong></td>
                          <td>{r.resource}</td>
                          <td><code>{r.capability}</code></td>
                          <td>
                            {r.mode === 'allow' && <span className="pill pill-green">Allow</span>}
                            {r.mode === 'prepare_confirm' && <span className="pill pill-amber">Prepare+Confirm</span>}
                            {r.mode === 'guardrail_escalated' && <span className="pill pill-blue">P50 Escalated</span>}
                            {r.mode === 'denied' && <span className="pill pill-red">Denied</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* Immutable Audit & Receipts Timeline */}
              <section className="panel">
                <div className="panel-head">
                  <h2 className="panel-title">Immutable Audit &amp; Receipts Timeline</h2>
                  <label style={{ fontSize: 12, display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={nobodyWatchingOnly}
                      onChange={(e) => setNobodyWatchingOnly(e.target.checked)}
                    />
                    &quot;Nobody Watching&quot; only
                  </label>
                </div>
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Initiator</th>
                        <th>Capability</th>
                        <th>Decision</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAudit.slice(0, 14).map((e) => {
                        const cp = e.checkpointId ? checkpointById.get(e.checkpointId) : undefined;
                        return (
                          <tr key={e.seq}>
                            <td><code>#{e.seq}</code></td>
                            <td><span className="pill pill-slate">{e.initiatorKind}</span></td>
                            <td>
                              <code>{e.capability}</code>
                              <div style={{ fontSize: 11, color: '#64748b' }}>{e.summary}</div>
                            </td>
                            <td>
                              <span className={`pill ${e.decision === 'denied' || e.decision === 'killed' ? 'pill-red' : e.decision === 'pending_approval' ? 'pill-amber' : e.decision === 'reversed' ? 'pill-blue' : 'pill-green'}`}>
                                {e.guardrailTriggered ? 'P50 · ' : ''}{e.decision}
                              </span>
                            </td>
                            <td>
                              {cp && !cp.revertedAt ? (
                                <button className="btn btn-secondary btn-sm" onClick={() => void revertCheckpoint(cp.id)}>
                                  Revert
                                </button>
                              ) : cp?.revertedAt ? (
                                <span style={{ fontSize: 11, color: '#059669', fontWeight: 600 }}>Reverted</span>
                              ) : (
                                <span style={{ fontSize: 11, color: '#94a3b8' }}>—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          </div>
        )}

        {/* TAB 3: ROUTINES & MEMORY HYGIENE */}
        {tab === 'routines' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Proactive Routines &amp; Memory Hygiene</h1>
                <div className="pane-subtitle">Unattended scheduler with spend circuit breakers + 1-click memory review queue with provenance &amp; TTL</div>
              </div>
            </div>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Scheduled Routines &amp; Webhooks</h2>
                <span className="pill pill-slate">initiatorKind=&quot;routine&quot; | &quot;webhook&quot;</span>
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Routine</th>
                      <th>Trigger</th>
                      <th>Prompt</th>
                      <th>Daily Cap</th>
                      <th>Status</th>
                      <th>Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.routines.map((r) => (
                      <tr key={r.id}>
                        <td><strong>{r.name}</strong></td>
                        <td><span className="pill pill-blue">{r.triggerKind}</span></td>
                        <td style={{ maxWidth: 280 }}>{r.prompt}</td>
                        <td><code>${r.maxDailyUsd.toFixed(2)}</code></td>
                        <td><span className={`pill ${r.enabled ? 'pill-green' : 'pill-red'}`}>{r.enabled ? 'Enabled' : 'Paused'}</span></td>
                        <td>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button className="btn btn-primary btn-sm" onClick={() => void runRoutineNow(r.id)}>Run Now</button>
                            <button className="btn btn-secondary btn-sm" onClick={() => void toggleRoutine(r)}>{r.enabled ? 'Pause' : 'Enable'}</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Memory Hygiene Review Queue</h2>
                <span className="pill pill-amber">{pendingMemories.length} awaiting human review</span>
              </div>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Scope</th>
                      <th>Memory Content &amp; Provenance</th>
                      <th>Expiration TTL</th>
                      <th>Status</th>
                      <th>Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.memories.map((m) => (
                      <tr key={m.id}>
                        <td><span className="pill pill-slate">{m.scope}</span></td>
                        <td>
                          <div>{m.content}</div>
                          <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>
                            Provenance: <code>{m.provenanceSource ?? 'manual'}</code>
                          </div>
                        </td>
                        <td>{m.expiresAt ? new Date(m.expiresAt).toLocaleDateString() : 'No TTL'}</td>
                        <td>
                          <span className={`pill ${m.status === 'approved' ? 'pill-green' : m.status === 'pending_review' ? 'pill-amber' : 'pill-slate'}`}>
                            {m.status}
                          </span>
                        </td>
                        <td>
                          {m.status === 'pending_review' ? (
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button className="btn btn-primary btn-sm" onClick={() => void reviewMemory(m.id, 'approved')}>Approve</button>
                              <button className="btn btn-secondary btn-sm" onClick={() => void reviewMemory(m.id, 'paused')}>Pause</button>
                            </div>
                          ) : (
                            <span style={{ fontSize: 11.5, color: '#64748b' }}>Reviewed</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}

        {/* TAB 4: CONNECTORS, KMS VAULT & BYOM MODEL ROUTER */}
        {tab === 'connectors' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Enterprise Connectors, Secret Broker &amp; BYOM Router</h1>
                <div className="pane-subtitle">Zero ambient sandbox secrets · OAuth/OBO + AccessRequest workflow · Sovereign VPC model routing</div>
              </div>
            </div>

            <div className="two-col">
              <section className="panel">
                <div className="panel-head">
                  <h2 className="panel-title">Enterprise Connectors &amp; MCP Gateway</h2>
                </div>
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Connector</th>
                        <th>Auth Mode</th>
                        <th>Tools</th>
                        <th>Deal Desk State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {state.connectors.map((c) => {
                        const st = c.accessByBot['bot_deal_desk'] ?? 'not_granted';
                        return (
                          <tr key={c.id}>
                            <td><strong>{c.name}</strong></td>
                            <td><code>{c.authMode}</code></td>
                            <td>{c.tools.length}</td>
                            <td>
                              <span className={`pill ${st === 'ready' ? 'pill-green' : st === 'disabled' ? 'pill-red' : 'pill-amber'}`}>
                                {st}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {state.accessRequests.length > 0 && (
                  <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid #e2e8f0' }}>
                    <strong style={{ fontSize: 12.5 }}>Pending Self-Service Access Requests</strong>
                    {state.accessRequests.map((req) => (
                      <div key={req.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, marginTop: 8, padding: '8px 10px', background: '#f8fafc', borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }}>
                        <div>
                          <strong>{req.connectorId}</strong> requested by <code>{req.userId}</code> — {req.reason}
                        </div>
                        {req.status === 'pending' ? (
                          <button className="btn btn-primary btn-sm" onClick={() => void approveAccessReq(req.id)}>Approve</button>
                        ) : (
                          <span className="pill pill-green">{req.status}</span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">BYOM Model Router &amp; Spend Circuit Breakers</h2>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <span className="pill pill-green">Inline DLP: {state.dlpStats.rulesCount} rules</span>
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => setAddModelOpen(true)}>
                        + Add Provider
                      </button>
                    </div>
                  </div>
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Endpoint</th>
                          <th>Model</th>
                          <th>Sovereignty</th>
                          <th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {state.modelEndpoints.map((ep) => (
                          <tr key={ep.id}>
                            <td>
                              <strong>{ep.label}</strong>
                              {ep.isDefault && <span className="pill pill-blue" style={{ marginLeft: 6 }}>Default</span>}
                            </td>
                            <td><code>{ep.model}</code></td>
                            <td>
                              <span className={`pill ${ep.sovereignVpcOnly ? 'pill-green' : 'pill-amber'}`}>
                                {ep.sovereignVpcOnly ? 'Sovereign / VPC-Only' : 'External ZDR'}
                              </span>
                            </td>
                            <td>
                              <div style={{ display: 'flex', gap: 6 }}>
                                {!ep.isDefault && (
                                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => void setDefaultModel(ep.id)}>
                                    Set Default
                                  </button>
                                )}
                                {ep.provider !== 'local-sim' && (
                                  <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => void deleteModel(ep.id)}>
                                    Remove
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">KMS / Vault Secret Broker &amp; SSO Identity</h2>
                    <span className="pill pill-slate">Zero Plaintext Exposed</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12.5 }}>
                    {state.secrets.map((s) => (
                      <div key={s.name} style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6, padding: '7px 10px', background: '#f8fafc', borderRadius: 6, border: '1px solid #e2e8f0' }}>
                        <span><code>{s.name}</code> ({s.provider})</span>
                        <span className="pill pill-blue">--allow {s.allowTargets.join(', ')}</span>
                      </div>
                    ))}
                    {state.idpProviders.map((idp) => (
                      <div key={idp.id} style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6, padding: '7px 10px', background: '#eff6ff', borderRadius: 6, border: '1px solid #bfdbfe' }}>
                        <span><strong>{idp.name}</strong> ({idp.protocol.toUpperCase()})</span>
                        <span>{idp.emailDomains.join(', ')}</span>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: MOBILE PWA APPROVAL INBOX */}
        {tab === 'mobile' && (
          <div className="page-scroll">
            <div className="page-header">
              <div>
                <h1>Mobile &amp; Desktop PWA Approval Inbox</h1>
                <div className="pane-subtitle">Inspect canonical HMAC diffs and tap Approve, Deny, or Kill Switch in 2 seconds</div>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {!pwa.isInstalled && (
                  <button className="btn btn-secondary" onClick={() => void handleInstallClick()}>
                    Install as App
                  </button>
                )}
                <button className="btn btn-primary" onClick={() => void registerPush()}>
                  Enable Push Alerts ({state.pushSubscribersCount} active)
                </button>
              </div>
            </div>

            <div className="mobile-frame-wrap">
              <div className="mobile-pwa-card">
                <div className="mobile-pwa-bar">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 14 }}>Grantbound Workforce</div>
                    <div style={{ fontSize: 11, color: '#94a3b8' }}>Approvals · {state.activeUser?.displayName}</div>
                  </div>
                  <span className="pill pill-amber">{pendingApprovals.length} pending</span>
                </div>
                <div style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 12, background: '#f8fafc' }}>
                  {pendingApprovals.length === 0 ? (
                    <div style={{ padding: 20, textAlign: 'center', color: '#64748b', fontSize: 13 }}>
                      All caught up. No pending guarded approvals.
                    </div>
                  ) : (
                    pendingApprovals.map((ap) => {
                      const flatPayload =
                        ap.input.payload && typeof ap.input.payload === 'object'
                          ? { connectorId: ap.input.connectorId, toolName: ap.input.toolName, ...(ap.input.payload as Record<string, unknown>) }
                          : ap.input;
                      return (
                        <div key={ap.requestId} className="approval-card">
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                            <span className="pill pill-amber">{ap.guardrailTriggered ? 'GUARDRAIL P50' : 'CONFIRM'}</span>
                            <code style={{ fontSize: 11 }}>{ap.inputHash.slice(0, 10)}…</code>
                          </div>
                          <div style={{ fontWeight: 700, fontSize: 13.5, color: '#78350f', marginBottom: 4 }}>{ap.capability}</div>
                          <div style={{ fontSize: 12, color: '#92400e', marginBottom: 8 }}>{ap.reason}</div>
                          <div className="approval-kv">
                            {Object.entries(flatPayload).map(([k, v]) => (
                              <div key={k} className="approval-kv-row">
                                <span className="approval-kv-key">{k}</span>
                                <span className="approval-kv-val">{typeof v === 'object' ? JSON.stringify(v) : String(v)}</span>
                              </div>
                            ))}
                          </div>
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                            <button className="btn btn-primary" onClick={() => void resolveApproval(ap, 'approve')}>Approve</button>
                            <button className="btn btn-danger-outline" onClick={() => void resolveApproval(ap, 'deny')}>Deny</button>
                          </div>
                        </div>
                      );
                    })
                  )}
                  <button className="org-kill-btn" onClick={() => void killOrgAll()}>
                    BIG RED STOP — FREEZE ALL BOTS
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* Mobile Bottom Tab Navigation Bar (visible <= 860px) */}
      <nav className="mobile-bottom-nav" aria-label="Mobile Navigation">
        <button className={`mobile-tab-btn ${tab === 'workspace' ? 'active' : ''}`} onClick={() => selectTab('workspace')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
          <span>Chat</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'mobile' ? 'active' : ''}`} onClick={() => selectTab('mobile')}>
          {pendingApprovals.length > 0 && <span className="mobile-tab-badge">{pendingApprovals.length}</span>}
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
          <span>Approvals</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'control-plane' ? 'active' : ''}`} onClick={() => selectTab('control-plane')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" /><rect x="14" y="14" width="7" height="7" /><rect x="3" y="14" width="7" height="7" />
          </svg>
          <span>Control</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'routines' ? 'active' : ''}`} onClick={() => selectTab('routines')}>
          {pendingMemories.length > 0 && <span className="mobile-tab-badge">{pendingMemories.length}</span>}
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="10" /><polyline points="12 6 12 12 16 14" />
          </svg>
          <span>Routines</span>
        </button>
        <button className={`mobile-tab-btn ${tab === 'connectors' ? 'active' : ''}`} onClick={() => selectTab('connectors')}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
          </svg>
          <span>BYOM</span>
        </button>
      </nav>

      {/* Install Desktop / Mobile PWA Guide Modal */}
      {installModalOpen && (
        <div className="modal-backdrop" onClick={() => setInstallModalOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Install Grantbound Workforce" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <div className="brand-mark">GB</div>
              <div>
                <h2>Install Grantbound Workforce</h2>
                <div style={{ fontSize: 12, color: '#64748b' }}>Native-feeling standalone app for Desktop &amp; Mobile</div>
              </div>
            </div>

            {pwa.isIosInstallable ? (
              <ol className="modal-steps">
                <li>Tap the <strong>Share</strong> button in Safari&apos;s toolbar.</li>
                <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                <li>Tap <strong>Add</strong> — Workforce opens full-screen with safe-area support, bottom navigation, and instant HMAC approval cards.</li>
              </ol>
            ) : (
              <ol className="modal-steps">
                <li><strong>Desktop (Chrome / Edge / Brave / Safari):</strong> Click the <strong>Install App</strong> icon in the address bar (or <em>File → Add to Dock</em> on macOS Safari).</li>
                <li><strong>iPhone / iPad (Safari):</strong> Tap <strong>Share → Add to Home Screen</strong>.</li>
                <li><strong>Android (Chrome):</strong> Tap the <strong>⋮ menu → Install app</strong>.</li>
              </ol>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              {pwa.canPromptInstall && (
                <button className="btn btn-primary" onClick={() => { setInstallModalOpen(false); void handleInstallClick(); }}>
                  Install Now
                </button>
              )}
              <button className="btn btn-secondary" onClick={() => setInstallModalOpen(false)}>Close</button>
            </div>
          </div>
        </div>
      )}

      {/* Create AI Coworker Modal */}
      {createBotOpen && (
        <div className="modal-backdrop" onClick={() => setCreateBotOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="New AI Coworker" onClick={(e) => e.stopPropagation()}>
            <h2>New AI Coworker</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>Provisions an isolated bot with deny-by-default Grantbound policies and a dedicated Direct channel.</div>
            <form className="modal-form" onSubmit={(e) => void handleCreateBot(e)}>
              <label className="field-label">
                Coworker Name
                <input className="field-input" required placeholder="e.g. Deal Desk Bot" value={newBotName} onChange={(e) => setNewBotName(e.target.value)} />
              </label>
              <label className="field-label">
                Role Prompt
                <input className="field-input" value={newBotPrompt} onChange={(e) => setNewBotPrompt(e.target.value)} />
              </label>
              <label className="field-label">
                Sandbox Egress Policy
                <select className="field-select" value={newBotEgress} onChange={(e) => setNewBotEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}>
                  <option value="allowlist_only">allowlist_only</option>
                  <option value="internal_only">internal_only</option>
                  <option value="deny_all">deny_all (air-gapped)</option>
                </select>
              </label>
              <label className="field-label">
                Allowed Egress Hosts (comma-separated, optional)
                <input className="field-input" placeholder="*.salesforce.com, api.github.com" value={newBotAllowlist} onChange={(e) => setNewBotAllowlist(e.target.value)} />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setCreateBotOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Create Coworker</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Create Channel Modal */}
      {createChannelOpen && (
        <div className="modal-backdrop" onClick={() => setCreateChannelOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="New Channel" onClick={(e) => e.stopPropagation()}>
            <h2>New Channel</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>Create a direct or multiplayer room with channel-scoped memory.</div>
            <form className="modal-form" onSubmit={(e) => void handleCreateChannel(e)}>
              <label className="field-label">
                Channel Name
                <input className="field-input" required placeholder="e.g. #ops-war-room" value={newChanName} onChange={(e) => setNewChanName(e.target.value)} />
              </label>
              <label className="field-label">
                Channel Kind
                <select className="field-select" value={newChanKind} onChange={(e) => setNewChanKind(e.target.value as 'direct' | 'group_multi_bot')}>
                  <option value="group_multi_bot">Multiplayer Room (@mention routing)</option>
                  <option value="direct">Direct 1:1 Sandbox</option>
                </select>
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setCreateChannelOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Create Channel</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add User Modal */}
      {createUserOpen && (
        <div className="modal-backdrop" onClick={() => setCreateUserOpen(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Add Teammate" onClick={(e) => e.stopPropagation()}>
            <h2>Add Teammate</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>Each teammate runs bots under their own Grantbound credentials with zero personal memory bleed.</div>
            <form className="modal-form" onSubmit={(e) => void handleCreateUser(e)}>
              <label className="field-label">
                Full Name
                <input className="field-input" required placeholder="e.g. Jordan Lee" value={newUserName} onChange={(e) => setNewUserName(e.target.value)} />
              </label>
              <label className="field-label">
                Email
                <input className="field-input" type="email" required placeholder="jordan@company.com" value={newUserEmail} onChange={(e) => setNewUserEmail(e.target.value)} />
              </label>
              <label className="field-label">
                Role
                <select className="field-select" value={newUserRole} onChange={(e) => setNewUserRole(e.target.value as 'member' | 'admin')}>
                  <option value="member">Member</option>
                  <option value="admin">Admin</option>
                </select>
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setCreateUserOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Add Teammate</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add BYOM Model Provider Modal */}
      {addModelOpen && (
        <div className="modal-backdrop" onClick={() => setAddModelOpen(false)}>
          <div className="modal-sheet" style={{ maxWidth: 560 }} role="dialog" aria-modal="true" aria-label="Configure Model Provider" onClick={(e) => e.stopPropagation()}>
            <h2>Configure Model Provider (BYOM)</h2>
            <div style={{ fontSize: 12.5, color: '#6b7280' }}>
              Connect OpenAI, Anthropic, Gemini, local Ollama/MLX, Bedrock, or Vertex AI. API keys are encrypted at rest in the Control Plane Vault.
            </div>
            <form onSubmit={(e) => void handleSaveModel(e)}>
              <ModelProviderForm draft={modelDraft} onChange={setModelDraft} />
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 14 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setAddModelOpen(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy || !modelDraft.model.trim()}>
                  {busy ? 'Saving…' : 'Save & Set Active'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
