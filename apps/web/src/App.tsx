import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import './styles.css';
import { usePwa } from './usePwa';
import { useWorkspaceRealtime } from './useWorkspaceRealtime';
import { cleanDirectChannelName, formatApprovalTitle, getPrimaryRole } from './friendly';
import { setActiveOrgId, workforceApi } from './api';
import {
  PREF_SHOW_COMPUTER_KEY,
  PREF_THEME_KEY,
  readComputerDefaultPref,
  readInitialTab,
  readThemePref,
  type Approval,
  type Bot,
  type Channel,
  type ComputerSnapshot,
  type ConnectorItem,
  type IdpMeta,
  type Memory,
  type MessagingBridgeSnapshot,
  type ModelEndpoint,
  type NavTab,
  type Routine,
  type SettingsSubTab,
  type ThemeMode,
  type User,
  type WorkspaceState,
} from './types';
import { MobileBottomNav, MobileTopBar, Sidebar } from './components/Sidebar';
import { ApprovalsPanel, ChatWorkspace } from './components/ChatWorkspace';

const SetupWizard = lazy(() => import('./SetupWizard').then((m) => ({ default: m.SetupWizard })));
const AuthView = lazy(() => import('./components/AuthView').then((m) => ({ default: m.AuthView })));
const ConnectorsPanel = lazy(() => import('./components/ConnectorsPanel').then((m) => ({ default: m.ConnectorsPanel })));
const AutomationsPanel = lazy(() => import('./components/AutomationsPanel').then((m) => ({ default: m.AutomationsPanel })));
const SecurityPanel = lazy(() => import('./components/SecurityPanel').then((m) => ({ default: m.SecurityPanel })));
const SettingsPanel = lazy(() => import('./components/SettingsPanel').then((m) => ({ default: m.SettingsPanel })));
const WatchtowerView = lazy(() => import('./components/WatchtowerView').then((m) => ({ default: m.WatchtowerView })));
const TasksView = lazy(() => import('./components/TasksView').then((m) => ({ default: m.TasksView })));
const ArtifactsView = lazy(() => import('./components/ArtifactsView').then((m) => ({ default: m.ArtifactsView })));
const VisibilityModal = lazy(() => import('./components/VisibilityModal').then((m) => ({ default: m.VisibilityModal })));
const NewTaskModal = lazy(() => import('./components/NewTaskModal').then((m) => ({ default: m.NewTaskModal })));

const ChannelModal = lazy(() => import('./components/BotsPanel').then((m) => ({ default: m.ChannelModal })));
const CreateBotModal = lazy(() => import('./components/BotsPanel').then((m) => ({ default: m.CreateBotModal })));
const EditBotModal = lazy(() => import('./components/BotsPanel').then((m) => ({ default: m.EditBotModal })));
const ImportBotYamlModal = lazy(() => import('./components/BotsPanel').then((m) => ({ default: m.ImportBotYamlModal })));

const AddIdpModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.AddIdpModal })));
const AddMcpModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.AddMcpModal })));
const AddModelModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.AddModelModal })));
const BackupModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.BackupModal })));
const BridgeModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.BridgeModal })));
const CreateUserModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.CreateUserModal })));
const InstallGuideModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.InstallGuideModal })));
const RestoreModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.RestoreModal })));
const RoutineModal = lazy(() => import('./components/AdminPanels').then((m) => ({ default: m.RoutineModal })));

const LazyViewFallback = (
  <div style={{ padding: 24, fontSize: 13, color: 'var(--text-muted)' }}>Loading…</div>
);

export function App() {
  const pwa = usePwa();
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [userId, setUserId] = useState<string>('');
  const [activeChannelId, setActiveChannelId] = useState<string>('');
  const messageFeedRef = useRef<HTMLDivElement | null>(null);
  const messageFeedEndRef = useRef<HTMLDivElement | null>(null);
  const prevChannelIdRef = useRef<string>('');

  const [tab, setTab] = useState<NavTab>(() => readInitialTab());
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>('preferences');
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => readThemePref());
  const [showComputerDefault, setShowComputerDefault] = useState<boolean>(() => readComputerDefaultPref());
  const [showComputerPane, setShowComputerPane] = useState<boolean>(() => readComputerDefaultPref());
  const [showSubagentsPane, setShowSubagentsPane] = useState(false);
  const [showArtifactsPane, setShowArtifactsPane] = useState(false);
  const [selectedSubagentId, setSelectedSubagentId] = useState<string | undefined>(undefined);
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | undefined>(undefined);
  const [mobilePane, setMobilePane] = useState<'chat' | 'computer'>('chat');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [resolvingId, setResolvingId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  // Session Auth state (HttpOnly signed cookie — no insecure user-switcher dropdown)
  const [authChecked, setAuthChecked] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authenticated, setAuthenticated] = useState(false);
  const [hasUsers, setHasUsers] = useState(false);
  const [setupTokenRequired, setSetupTokenRequired] = useState(false);
  const [authIdpProviders, setAuthIdpProviders] = useState<IdpMeta[]>([]);

  // Modal coordination state
  const [installModalOpen, setInstallModalOpen] = useState(false);
  const [createBotOpen, setCreateBotOpen] = useState(false);
  const [importBotOpen, setImportBotOpen] = useState(false);
  const [channelModal, setChannelModal] = useState<{ mode: 'create' } | { mode: 'edit'; channel: Channel } | null>(null);
  const [editBotId, setEditBotId] = useState<string | null>(null);
  const [idpModal, setIdpModal] = useState<{ mode: 'create' } | { mode: 'edit'; provider: IdpMeta } | null>(null);
  const [backupOpen, setBackupOpen] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [addModelOpen, setAddModelOpen] = useState(false);
  const [addMcpOpen, setAddMcpOpen] = useState(false);
  const [routineModal, setRoutineModal] = useState<{ mode: 'create' } | { mode: 'edit'; routine: Routine } | null>(null);
  const [bridgeModal, setBridgeModal] = useState<
    { mode: 'create'; defaultBotId?: string } | { mode: 'edit'; bridge: MessagingBridgeSnapshot } | null
  >(null);
  const [visibilityModal, setVisibilityModal] = useState<{ scope: 'global' | 'channel'; channelId?: string } | null>(null);
  const [newTaskOpen, setNewTaskOpen] = useState(false);

  const notify = useCallback((text: string) => {
    setToast(text);
    setTimeout(() => setToast((cur) => (cur === text ? null : cur)), 4200);
  }, []);

  const hydrateActiveRunsRef = useRef<(runs?: WorkspaceState['activeRuns']) => void>(() => {});
  const resetRealtimeRef = useRef<() => void>(() => {});
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const pendingRefreshUidRef = useRef<string | null>(null);

  const refreshState = useCallback(async (uid = userId) => {
    if (refreshInFlightRef.current) {
      pendingRefreshUidRef.current = uid;
      return refreshInFlightRef.current;
    }
    const run = async (targetUid: string) => {
      try {
        const { ok, status, data } = await workforceApi.fetchState();
        if (status === 401) {
          setAuthenticated(false);
          setHasUsers(true);
          setState(null);
          setUserId('');
          return;
        }
        if (!ok) return;
        if (data.orgId) setActiveOrgId(data.orgId);
        setState(data);
        hydrateActiveRunsRef.current(data.activeRuns);
        if (data.activeUser && data.activeUser.id !== targetUid) setUserId(data.activeUser.id);
        setActiveChannelId((prev) => (prev && data.channels.some((c) => c.id === prev) ? prev : data.channels[0]?.id ?? ''));
      } catch {
        // Offline banner informs user
      }
    };
    const promise = (async () => {
      await run(uid);
      while (pendingRefreshUidRef.current !== null) {
        const nextUid = pendingRefreshUidRef.current;
        pendingRefreshUidRef.current = null;
        await run(nextUid);
      }
    })().finally(() => {
      refreshInFlightRef.current = null;
    });
    refreshInFlightRef.current = promise;
    return promise;
  }, [userId]);

  const handleSessionRevoked = useCallback(() => {
    setAuthenticated(false);
    setHasUsers(true);
    setState(null);
    setUserId('');
    setActiveChannelId('');
    resetRealtimeRef.current();
    notify('Your session was revoked. Please sign in again.');
  }, [notify]);

  const realtime = useWorkspaceRealtime({
    authenticated,
    isOnline: pwa.isOnline,
    orgId: state?.orgId,
    activeChannelId,
    userId,
    channels: state?.channels,
    bots: state?.bots,
    activeUser: state?.activeUser,
    onRefreshState: refreshState,
    onNotify: notify,
    onSessionRevoked: handleSessionRevoked,
  });
  hydrateActiveRunsRef.current = realtime.hydrateActiveRuns;
  resetRealtimeRef.current = realtime.resetRealtimeState;
  const {
    messagesByChannel,
    channelCanReplyByChannel,
    liveRunsByChannel,
    sendingChannels,
    sseConnected,
    refreshMessages,
    resetRealtimeState,
    sendMessage,
  } = realtime;

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      document.documentElement.dataset.theme = themeMode === 'system' ? (mq.matches ? 'dark' : 'light') : themeMode;
    };
    apply();
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [themeMode]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (visibilityModal !== null) setVisibilityModal(null);
      else if (newTaskOpen) setNewTaskOpen(false);
      else if (installModalOpen) setInstallModalOpen(false);
      else if (createBotOpen) setCreateBotOpen(false);
      else if (importBotOpen) setImportBotOpen(false);
      else if (channelModal !== null) setChannelModal(null);
      else if (editBotId) setEditBotId(null);
      else if (idpModal !== null) setIdpModal(null);
      else if (backupOpen) setBackupOpen(false);
      else if (restoreOpen) setRestoreOpen(false);
      else if (createUserOpen) setCreateUserOpen(false);
      else if (addModelOpen) setAddModelOpen(false);
      else if (addMcpOpen) setAddMcpOpen(false);
      else if (routineModal !== null) setRoutineModal(null);
      else if (bridgeModal !== null) setBridgeModal(null);
      else if (drawerOpen) setDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    visibilityModal, newTaskOpen, installModalOpen, createBotOpen, importBotOpen, channelModal, editBotId, idpModal,
    backupOpen, restoreOpen, createUserOpen, addModelOpen, addMcpOpen,
    routineModal, bridgeModal, drawerOpen,
  ]);

  const selectTab = (next: NavTab) => {
    setTab(next);
    setDrawerOpen(false);
  };

  function updateThemeMode(next: ThemeMode) {
    setThemeMode(next);
    try {
      localStorage.setItem(PREF_THEME_KEY, next);
    } catch {
      // ignore storage errors
    }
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
      if (outcome === 'accepted') notify('Grantbound Workforce installed as an app.');
      return;
    }
    setInstallModalOpen(true);
  }

  async function checkAuth() {
    setAuthError(null);
    try {
      const { ok, status, data } = await workforceApi.fetchAuthMe();
      if (!ok) {
        setAuthError(`Control plane returned HTTP ${status}. Check that the Grantbound Workforce server is running.`);
        setAuthChecked(true);
        return;
      }
      setHasUsers(data.hasUsers);
      setSetupTokenRequired(Boolean(data.setupTokenRequired));
      setAuthenticated(data.authenticated);
      setAuthIdpProviders(data.idpProviders ?? []);
      if (data.authenticated && data.user) {
        setUserId(data.user.id);
        if (!new URLSearchParams(window.location.search).get('tab') && getPrimaryRole(data.user.roles) === 'auditor') {
          setTab('activity');
        }
        await refreshState(data.user.id);
      } else {
        setState(null);
        setUserId('');
      }
      setAuthChecked(true);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to connect to the Grantbound Workforce control plane.');
      setAuthChecked(true);
    }
  }

  async function handleSignedIn(user: User) {
    setAuthenticated(true);
    setHasUsers(true);
    setUserId(user.id);
    setActiveChannelId('');
    resetRealtimeState();
    setSettingsTab('preferences');
    setTab(getPrimaryRole(user.roles) === 'auditor' ? 'activity' : 'workspace');
    await refreshState(user.id);
    notify(`Signed in as ${user.displayName}.`);
  }

  async function handleLogout() {
    setBusy(true);
    try {
      await workforceApi.logout();
      if (state?.idpProviders) setAuthIdpProviders(state.idpProviders);
      setAuthenticated(false);
      setState(null);
      setUserId('');
      setActiveChannelId('');
      resetRealtimeState();
      setSettingsTab('preferences');
      setDrawerOpen(false);
    } finally {
      setBusy(false);
    }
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
    try {
      const { ok, data } = await workforceApi.createDirectChannel(bot, userId);
      if (ok && data.channel) {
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

  async function launchSetupArchitect() {
    if (!userId) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.launchSetupArchitect(userId);
      if (ok) {
        await refreshState(userId);
        setActiveChannelId(data.channel.id);
        setTab('workspace');
        setDrawerOpen(false);
        notify('Setup Architect is ready — describe what coworkers or channels you need.');
      } else {
        notify(data.detail ?? 'Could not launch Setup Architect.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function withBusyRefresh(task: () => Promise<{ ok: boolean; data: { detail?: string } }>, okMsg: string, errPrefix: string) {
    setBusy(true);
    try {
      const { ok, data } = await task();
      if (ok) {
        await refreshState(userId);
        notify(okMsg);
      } else {
        notify(`${errPrefix}: ${data.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function copyBridgeManifest(provider: 'slack' | 'teams', botId?: string) {
    const { ok, data } = await workforceApi.fetchBridgeManifest(provider, botId);
    if (!ok) {
      notify(`Could not generate ${provider === 'slack' ? 'Slack' : 'Teams'} manifest.`);
      return;
    }
    const text = typeof data.manifest === 'string' ? data.manifest : JSON.stringify(data.manifest ?? data, null, 2);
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

  useEffect(() => {
    void checkAuth();
  }, []);

  const activeMessagesLen = activeChannelId ? (messagesByChannel[activeChannelId]?.length ?? 0) : 0;
  const activeStreamingLen = activeChannelId ? (liveRunsByChannel[activeChannelId]?.streamingText.length ?? 0) : 0;
  useEffect(() => {
    if (tab !== 'workspace') return;
    const channelChanged = prevChannelIdRef.current !== activeChannelId;
    prevChannelIdRef.current = activeChannelId;
    const feed = messageFeedRef.current;
    const nearBottom = !feed || feed.scrollHeight - feed.scrollTop - feed.clientHeight < 140;
    if (channelChanged || nearBottom) {
      messageFeedEndRef.current?.scrollIntoView({
        behavior: channelChanged || activeStreamingLen > 0 ? 'auto' : 'smooth',
        block: 'end',
      });
    }
  }, [tab, activeChannelId, activeMessagesLen, activeStreamingLen]);

  useEffect(() => {
    if (state) pwa.syncAppBadge(state.approvals.filter((a) => a.status === 'pending').length);
  }, [state, pwa]);

  async function resolveApproval(ap: Approval, decision: 'approve' | 'deny') {
    setResolvingId(ap.requestId);
    try {
      const { ok, data } = await workforceApi.resolveApproval(ap, userId, decision);
      const label = formatApprovalTitle(ap.capability, ap.input);
      if (ok) notify(decision === 'approve' ? `Approved: ${label}.` : `Denied: ${label}.`);
      else notify(`Could not complete approval: ${data.detail ?? 'Authorization check failed'}`);
      await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
    } finally {
      setResolvingId(null);
    }
  }

  async function revertCheckpoint(checkpointId: string) {
    if (!window.confirm('Restore this file to its previous state before the coworker edit?')) return;
    const { ok, data } = await workforceApi.revertCheckpoint(checkpointId, userId);
    notify(ok ? `Restored ${data.relPath} to its previous state.` : `Could not undo file change: ${data.detail ?? 'Permission denied'}`);
    await refreshState(userId);
  }

  async function registerPush() {
    if ('Notification' in window && Notification.permission === 'default') {
      await Notification.requestPermission().catch(() => {});
    }
    const swReg = await pwa.getSwRegistration();
    const { ok, data } = await workforceApi.registerPush(userId, pwa.isInstalled, swReg);
    if (ok) {
      notify(
        data.persistent
          ? 'Web Push alerts enabled (VAPID subscription active).'
          : 'Browser alerts enabled for approval requests.',
      );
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
  const activeChannelBots = useMemo(
    () => (activeChannel ? activeChannel.botIds.map((bid) => botById.get(bid)).filter((b): b is Bot => Boolean(b)) : []),
    [activeChannel, botById],
  );
  const activeChannelGuardrail = useMemo(
    () => state?.channelGuardrails.find((g) => g.channelId === activeChannelId && g.armed),
    [state?.channelGuardrails, activeChannelId],
  );
  const activeComputer = useMemo(() => {
    if (!state || !activeChannel) return undefined;
    const expectedScopeKey =
      activeChannel.kind === 'direct'
        ? `user_${activeChannel.memberUserIds.includes(userId) ? userId : activeChannel.memberUserIds[0] ?? userId}`
        : `channel_${activeChannel.id}`;
    const primaryBotId = activeChannel.botIds[0];
    return (
      state.computers.find((c) => c.botId === primaryBotId && c.scopeKey === expectedScopeKey) ??
      state.computers.find((c) => activeChannel.botIds.includes(c.botId) && c.scopeKey === expectedScopeKey)
    );
  }, [state, activeChannel, userId]);
  const activeDirectBot = useMemo(() => {
    if (!activeChannel || activeChannel.kind === 'group_multi_bot') return undefined;
    return activeChannel.botIds[0] ? botById.get(activeChannel.botIds[0]) : undefined;
  }, [activeChannel, botById]);

  if (!authChecked) {
    return <div style={{ padding: 32, fontSize: 14, color: 'var(--text-muted)' }}>Loading Grantbound Workforce…</div>;
  }

  if (authError) {
    return (
      <div style={{ padding: 32, maxWidth: 480, margin: '48px auto' }}>
        <h2 style={{ marginBottom: 8 }}>Unable to reach Grantbound Workforce</h2>
        <p style={{ fontSize: 13.5, color: 'var(--text-muted)', marginBottom: 16 }}>{authError}</p>
        <button type="button" className="btn btn-primary" onClick={() => void checkAuth()}>
          Retry Connection
        </button>
      </div>
    );
  }

  if (!hasUsers) {
    return (
      <Suspense fallback={LazyViewFallback}>
        <SetupWizard
          setupTokenRequired={setupTokenRequired}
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
      </Suspense>
    );
  }

  if (!authenticated) {
    return (
      <Suspense fallback={LazyViewFallback}>
        <AuthView idpProviders={authIdpProviders} onSignedIn={handleSignedIn} />
      </Suspense>
    );
  }

  if (!state) {
    return <div style={{ padding: 32, fontSize: 14, color: 'var(--text-muted)' }}>Loading workspace…</div>;
  }

  const activeUser = state.activeUser ?? state.users[0]!;
  const isAdmin = Boolean(state.permissions?.isAdmin ?? (activeUser?.roles.includes('admin') || activeUser?.roles.includes('owner')));
  const isSecurityAdmin = Boolean(state.permissions?.isSecurityAdmin ?? (isAdmin || state.activeUser?.roles.includes('security_admin')));
  const canReadOrgAudit = Boolean(state.permissions?.canReadOrgAudit ?? (isSecurityAdmin || state.activeUser?.roles.includes('auditor')));
  const canManageGroups = Boolean(state.permissions?.canManageGroups ?? (isAdmin || state.activeUser?.roles.includes('team_admin')));
  const canWriteWorkspace = Boolean(
    state.permissions?.canWriteWorkspace ?? !state.activeUser?.roles.every((r) => r === 'viewer' || r === 'auditor'),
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
      return { ok: false, reason: `Waiting for a member of @${ch.permissions.approverGroupId ?? 'approvers'} to approve this action.` };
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

  const allTasks = state.tasks ?? [];
  const allSubagents = state.subagentRuns ?? [];
  const allDecisions = state.decisions ?? [];
  const allArtifacts = state.artifacts ?? [];
  const allTakeovers = state.takeoverRequests ?? [];
  const activeChannelTask = activeChannelId ? allTasks.find((t) => t.channelId === activeChannelId) : undefined;
  const channelSubagents = activeChannelId ? allSubagents.filter((s) => s.channelId === activeChannelId) : [];
  const channelPendingDecisions = activeChannelId
    ? allDecisions.filter((d) => d.channelId === activeChannelId && d.status === 'pending')
    : [];
  const channelArtifacts = activeChannelId ? allArtifacts.filter((a) => a.channelId === activeChannelId) : [];
  const channelPendingTakeovers = activeChannelId
    ? allTakeovers.filter((t) => t.channelId === activeChannelId && t.status === 'pending')
    : [];
  const isChannelReadOnly = Boolean(activeChannelId && channelCanReplyByChannel[activeChannelId] === false);
  const watchtowerNeedsCount = state.watchtower?.counts.needsYou ?? pendingApprovals.length;
  const openTasksCount = allTasks.filter(
    (t) => t.status === 'awaiting_plan_approval' || t.status === 'running' || t.status === 'needs_input',
  ).length;

  const openThreadById = (chId: string, focusSubagentId?: string) => {
    setActiveChannelId(chId);
    setTab('workspace');
    setMobilePane('chat');
    setDrawerOpen(false);
    setShowArtifactsPane(false);
    if (focusSubagentId) {
      setSelectedSubagentId(focusSubagentId);
      setShowComputerPane(false);
      setShowSubagentsPane(true);
    }
    void refreshMessages(chId);
  };

  const openComputerForThread = (chId: string) => {
    setActiveChannelId(chId);
    setTab('workspace');
    setShowSubagentsPane(false);
    setShowArtifactsPane(false);
    setShowComputerPane(true);
    setMobilePane('computer');
    setDrawerOpen(false);
    void refreshMessages(chId);
  };

  const openArtifactsLibrary = (artifactId?: string) => {
    if (artifactId) setSelectedArtifactId(artifactId);
    setTab('artifacts');
    setDrawerOpen(false);
  };

  const handleResolveTakeover = async (takeoverId: string) => {
    const { ok, data } = await workforceApi.resolveTakeover(takeoverId, true);
    notify(
      ok
        ? 'Marked screen takeover complete and handed control back.'
        : `Could not complete takeover: ${(data as { detail?: string }).detail ?? 'Permission denied'}`,
    );
    await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
  };

  const handleApproveTaskPlan = async (taskId: string) => {
    const { ok, data } = await workforceApi.approveTaskPlan(taskId);
    notify(ok ? 'Plan approved and started.' : `Could not approve plan: ${data.detail ?? 'Permission denied'}`);
    await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
  };

  const handleStopTask = async (taskId: string) => {
    const { ok, data } = await workforceApi.stopTask(taskId);
    notify(ok ? 'Task stopped (coworker remains active).' : `Could not stop task: ${data.detail ?? 'Permission denied'}`);
    await refreshState(userId);
  };

  const handleStopRun = async (runId: string) => {
    const { ok, data } = await workforceApi.stopRun(runId);
    notify(ok ? 'Stopped active run (coworker remains active).' : `Could not stop run: ${data.detail ?? 'Permission denied'}`);
    await refreshState(userId);
  };

  const handleStopSubagent = async (subagentRunId: string) => {
    const { ok, data } = await workforceApi.stopSubagent(subagentRunId);
    notify(
      ok
        ? 'Stopped subagent and revoked its attenuated grants.'
        : `Could not stop subagent: ${data.detail ?? 'Permission denied'}`,
    );
    await refreshState(userId);
  };

  const handleResolveDecision = async (
    decisionId: string,
    payload: { selectedOptionId?: string; freeformText?: string },
  ) => {
    const { ok, data } = await workforceApi.resolveDecision(decisionId, payload);
    notify(ok ? 'Answer sent to coworker.' : `Could not submit decision: ${data.detail ?? 'Permission denied'}`);
    await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
  };

  const activeChatTitle = activeChannel
    ? activeChannel.kind === 'group_multi_bot'
      ? activeChannel.name
      : cleanDirectChannelName(activeChannel.name)
    : 'Workspace';

  const tabTitles: Record<NavTab, string> = {
    workspace: activeChatTitle,
    watchtower: 'Watchtower',
    tasks: 'Tasks',
    artifacts: 'Artifacts',
    approvals: 'Approvals',
    apps: 'Apps & AI Models',
    automations: 'Automations',
    activity: 'Activity & Safety',
    settings: 'Settings',
  };
  const mobileBarTitle = tabTitles[tab];

  const editingBot = editBotId ? botById.get(editBotId) : undefined;

  return (
    <div className="app-shell">
      <MobileTopBar
        title={mobileBarTitle}
        userDisplayName={state.activeUser?.displayName}
        sseConnected={sseConnected}
        onOpenDrawer={() => setDrawerOpen(true)}
      />

      {drawerOpen && <div className="drawer-backdrop" onClick={() => setDrawerOpen(false)} />}

      <Sidebar
        state={state}
        activeUser={activeUser}
        tab={tab}
        activeChannel={activeChannel}
        activeChannelId={activeChannelId}
        groupChannels={groupChannels}
        liveRunsByChannel={liveRunsByChannel}
        sendingChannels={sendingChannels}
        pendingApprovalsCount={pendingApprovals.length}
        pendingMemoriesCount={pendingMemories.length}
        watchtowerNeedsCount={watchtowerNeedsCount}
        openTasksCount={openTasksCount}
        artifactsCount={allArtifacts.length}
        drawerOpen={drawerOpen}
        sseConnected={sseConnected}
        busy={busy}
        isAdmin={isAdmin}
        isSecurityAdmin={isSecurityAdmin}
        canWriteWorkspace={canWriteWorkspace}
        canManageBot={canManageBot}
        canEditChannel={canEditChannel}
        onCloseDrawer={() => setDrawerOpen(false)}
        onSelectTab={selectTab}
        onOpenSettingsSubTab={(sub) => {
          setSettingsTab(sub);
          selectTab('settings');
        }}
        onLogout={() => void handleLogout()}
        onSelectCoworker={(bot, allow) => {
          setShowSubagentsPane(false);
          setShowArtifactsPane(false);
          void selectCoworker(bot, allow);
        }}
        onTogglePauseBot={(bot) =>
          void workforceApi.togglePauseBot(bot, userId).then(async ({ ok, data }) => {
            notify(ok ? (bot.frozen ? `Resumed ${bot.name}.` : `Paused ${bot.name}.`) : `Could not update coworker status: ${data.detail ?? 'Permission denied'}`);
            if (ok) await refreshState(userId);
          })
        }
        onOpenCreateBot={() => setCreateBotOpen(true)}
        onLaunchSetupArchitect={() => void launchSetupArchitect()}
        onSelectGroupChannel={(chId) => {
          setShowSubagentsPane(false);
          setShowArtifactsPane(false);
          setActiveChannelId(chId);
          setTab('workspace');
          setMobilePane('chat');
          setDrawerOpen(false);
        }}
        onSelectTaskChannel={(chId) => openThreadById(chId)}
        onOpenEditChannel={(ch) => setChannelModal({ mode: 'edit', channel: ch })}
        onOpenCreateChannel={() => setChannelModal({ mode: 'create' })}
      />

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
              <button
                className="btn btn-secondary btn-sm"
                onClick={() =>
                  void workforceApi.resumeAllCoworkers(userId).then(async ({ ok, data }) => {
                    notify(ok ? 'All coworkers are active again.' : `Could not resume coworkers: ${data.detail ?? 'Security admin role required'}`);
                    if (ok) await refreshState(userId);
                  })
                }
              >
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

        <Suspense fallback={LazyViewFallback}>
        {tab === 'watchtower' && (
          <WatchtowerView
            watchtower={state.watchtower}
            canWriteWorkspace={canWriteWorkspace}
            resolvingId={resolvingId}
            canApproveItem={canApproveItem}
            onOpenVisibility={() => setVisibilityModal({ scope: 'global' })}
            onOpenThread={(chId) => openThreadById(chId)}
            onOpenComputer={(chId) => openComputerForThread(chId)}
            onResolveApproval={(ap, decision) => void resolveApproval(ap, decision)}
            onApproveTaskPlan={handleApproveTaskPlan}
            onResolveDecision={handleResolveDecision}
            onResolveTakeover={handleResolveTakeover}
            onStopRun={handleStopRun}
            onStopTask={handleStopTask}
          />
        )}

        {tab === 'tasks' && (
          <TasksView
            tasks={allTasks}
            subagentRuns={allSubagents}
            botById={botById}
            canWriteWorkspace={canWriteWorkspace}
            onOpenNewTask={() => setNewTaskOpen(true)}
            onOpenThread={(chId, saId) => openThreadById(chId, saId)}
            onApprovePlan={handleApproveTaskPlan}
            onStopTask={handleStopTask}
          />
        )}

        {tab === 'artifacts' && (
          <ArtifactsView
            artifacts={allArtifacts}
            channels={state.channels}
            bots={state.bots}
            activeChannelId={activeChannelId}
            canWriteWorkspace={canWriteWorkspace}
            initialArtifactId={selectedArtifactId}
            onOpenThread={(chId) => openThreadById(chId)}
            onRefreshState={() => refreshState(userId)}
            onNotify={notify}
          />
        )}

        {tab === 'workspace' && (
          <ChatWorkspace
            activeChannel={activeChannel}
            activeChatTitle={activeChatTitle}
            activeDirectBot={activeDirectBot}
            activeChannelBots={activeChannelBots}
            activeChannelGuardrail={activeChannelGuardrail}
            activeChannelRun={activeChannelRun}
            activeChannelTask={activeChannelTask}
            channelSubagents={channelSubagents}
            channelPendingDecisions={channelPendingDecisions}
            channelArtifacts={channelArtifacts}
            channelPendingTakeovers={channelPendingTakeovers}
            checkpoints={state.checkpoints}
            skills={state.skills ?? []}
            browserLogins={state.browserLogins ?? []}
            activeComputer={activeComputer}
            messages={messages}
            channelPendingApprovals={channelPendingApprovals}
            botById={botById}
            userById={userById}
            userId={userId}
            showComputerPane={showComputerPane}
            showSubagentsPane={showSubagentsPane}
            showArtifactsPane={showArtifactsPane}
            selectedSubagentId={selectedSubagentId}
            selectedArtifactId={selectedArtifactId}
            isChannelReadOnly={isChannelReadOnly}
            mobilePane={mobilePane}
            isChannelSending={isChannelSending}
            orgFrozen={state.orgFrozen}
            busy={busy}
            resolvingId={resolvingId}
            isAdmin={isAdmin}
            isSecurityAdmin={isSecurityAdmin}
            canWriteWorkspace={canWriteWorkspace}
            canManageBot={canManageBot}
            canEditChannel={canEditChannel}
            canApproveItem={canApproveItem}
            messageFeedRef={messageFeedRef}
            messageFeedEndRef={messageFeedEndRef}
            onSetMobilePane={setMobilePane}
            onSetShowComputerPane={setShowComputerPane}
            onSetShowSubagentsPane={setShowSubagentsPane}
            onSetShowArtifactsPane={setShowArtifactsPane}
            onSelectSubagentId={setSelectedSubagentId}
            onSelectArtifactId={setSelectedArtifactId}
            onOpenArtifactsLibrary={openArtifactsLibrary}
            onOpenChannelVisibility={(chId) => setVisibilityModal({ scope: 'channel', channelId: chId })}
            onOpenEditChannel={(ch) => setChannelModal({ mode: 'edit', channel: ch })}
            onOpenEditBot={(bot) => setEditBotId(bot.id)}
            onLaunchSetupArchitect={() => void launchSetupArchitect()}
            onOpenCreateBot={() => setCreateBotOpen(true)}
            onOpenAddModel={() => setAddModelOpen(true)}
            onOpenCreateChannel={() => setChannelModal({ mode: 'create' })}
            onSelectTab={selectTab}
            onSendMessage={sendMessage}
            onAttachFile={async (file) => {
              if (!activeChannel) return false;
              const targetBotId = activeDirectBot?.id ?? activeChannel.botIds[0];
              if (!targetBotId) return false;
              const scopeKey = activeChannel.kind === 'direct' ? `user_${userId}` : `channel_${activeChannel.id}`;
              const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '_');
              const { ok, data } = await workforceApi.uploadWorkspaceFile({
                botId: targetBotId,
                scopeKey,
                path: `uploads/${safeName}`,
                content: file.content,
              });
              notify(
                ok
                  ? `Uploaded "${safeName}" into isolated coworker sandbox.`
                  : `Could not upload file: ${data.detail ?? 'Permission denied'}`,
              );
              if (ok) await refreshState(userId);
              return ok;
            }}
            onResolveApproval={(ap, decision) => void resolveApproval(ap, decision)}
            onApproveTaskPlan={handleApproveTaskPlan}
            onStopTask={handleStopTask}
            onStopRun={handleStopRun}
            onStopSubagent={handleStopSubagent}
            onResolveDecision={handleResolveDecision}
            onResolveTakeover={handleResolveTakeover}
            onRevertCheckpoint={(cpId) => void revertCheckpoint(cpId)}
            onToggleTakeControl={(comp: ComputerSnapshot) =>
              void workforceApi.toggleTakeControl(comp, userId).then(async ({ ok, data }) => {
                const taking = !comp.controlledByUserId;
                notify(
                  ok
                    ? taking
                      ? 'You are now in control of the coworker screen (coworker paused).'
                      : 'Handed control back to the coworker.'
                    : `Could not switch screen control: ${data.detail ?? 'Currently in use'}`,
                );
                await refreshState(userId);
              })
            }
            onRefreshState={() => refreshState(userId)}
            onNotify={notify}
          />
        )}

        {tab === 'approvals' && (
          <ApprovalsPanel
            pendingApprovals={pendingApprovals}
            userPushSubscribed={state.userPushSubscribed}
            botById={botById}
            channelById={channelById}
            resolvingId={resolvingId}
            canApproveItem={canApproveItem}
            onRegisterPush={() => void registerPush()}
            onResolveApproval={(ap, decision) => void resolveApproval(ap, decision)}
          />
        )}

        {tab === 'apps' && (
          <ConnectorsPanel
            state={state}
            userId={userId}
            botById={botById}
            manageableBots={manageableBots}
            isAdmin={isAdmin}
            canWriteWorkspace={canWriteWorkspace}
            canManageBot={canManageBot}
            busy={busy}
            onCopyBridgeManifest={(provider, bid) => void copyBridgeManifest(provider, bid)}
            onOpenNewBridge={(defaultBotId) => setBridgeModal({ mode: 'create', defaultBotId })}
            onTestBridge={(b) => {
              setBusy(true);
              void workforceApi
                .testBridge(b)
                .then(async ({ ok, data }) => {
                  notify(
                    ok && data.ok
                      ? `✓ ${b.name}: ${data.detail ?? 'Connected'}${data.teamName ? ` (${data.teamName})` : ''}`
                      : `✕ ${b.name}: ${data.detail ?? 'Connection test failed'}`,
                  );
                  await refreshState(userId);
                })
                .finally(() => setBusy(false));
            }}
            onOpenEditBridge={(b) => setBridgeModal({ mode: 'edit', bridge: b })}
            onToggleBridge={(b) =>
              void workforceApi.toggleBridge(b).then(async ({ ok, data }) => {
                notify(ok ? (b.enabled ? `Paused ${b.name}.` : `Enabled ${b.name}.`) : `Could not update bridge: ${data.detail ?? 'Permission denied'}`);
                if (ok) await refreshState(userId);
              })
            }
            onDeleteBridge={(b) => {
              if (!window.confirm(`Remove messaging connection "${b.name}"?`)) return;
              void workforceApi.deleteBridge(b).then(async ({ ok, data }) => {
                notify(ok ? `Removed ${b.name}.` : `Could not remove bridge: ${data.detail ?? 'Permission denied'}`);
                if (ok) await refreshState(userId);
              });
            }}
            onOpenAddMcp={() => setAddMcpOpen(true)}
            onToggleConnectorConnection={(c: ConnectorItem) => {
              if (!userId) return;
              void withBusyRefresh(
                () => workforceApi.toggleConnector(c, userId),
                c.userConnected ? `Disconnected ${c.name}.` : `Connected ${c.name}.`,
                c.userConnected ? `Could not disconnect ${c.name}` : `Could not connect ${c.name}`,
              );
            }}
            onToggleBotConnectorGrant={(bid, cid, granted) =>
              void workforceApi.setBotConnectorGrant(bid, cid, !granted).then(async ({ ok, data }) => {
                if (!ok) notify(data.detail ?? 'Could not update connector access.');
                await refreshState(userId);
              })
            }
            onRequestConnectorAccess={(bid, cid, cname) => {
              const reason = window.prompt(
                `Why do you need ${cname} access for this coworker?`,
                `Needed for daily workflow with ${cname}`,
              );
              if (reason === null) return;
              void workforceApi
                .requestConnectorAccess(userId, bid, cid, reason.trim() || `Access requested for ${cname}`)
                .then(async ({ ok, data }) => {
                  notify(ok ? `Submitted access request for ${cname}.` : data.detail ?? 'Could not submit access request.');
                  if (ok) await refreshState(userId);
                });
            }}
            onApproveAccessReq={(reqId) =>
              void workforceApi.decideAccessRequest(reqId, 'approve').then(async ({ ok, data }) => {
                notify(ok ? 'App access approved for coworker.' : data.detail ?? 'Could not approve app access.');
                await refreshState(userId);
              })
            }
            onDenyAccessReq={(reqId) =>
              void workforceApi.decideAccessRequest(reqId, 'deny').then(async ({ ok, data }) => {
                notify(ok ? 'App access request denied.' : data.detail ?? 'Could not deny app access.');
                await refreshState(userId);
              })
            }
            onOpenAddModel={() => setAddModelOpen(true)}
            onSetDefaultModel={(ep: ModelEndpoint) =>
              void workforceApi.setDefaultModel(ep).then(async ({ ok, data }) => {
                notify(ok ? `Now using ${ep.label} (${ep.model}) as the active AI model.` : `Could not switch default model: ${data.detail ?? 'Permission denied'}`);
                if (ok) await refreshState(userId);
              })
            }
            onDeleteModel={(ep: ModelEndpoint) => {
              if (!window.confirm(`Remove AI model "${ep.label}" (${ep.model})?`)) return;
              void workforceApi.deleteModel(ep).then(async ({ ok, data }) => {
                notify(ok ? `Removed ${ep.label}.` : `Could not remove model: ${data.detail ?? 'Permission denied'}`);
                if (ok) await refreshState(userId);
              });
            }}
            onRefresh={() => refreshState(userId)}
            onNotify={notify}
          />
        )}

        {tab === 'automations' && (
          <AutomationsPanel
            state={state}
            userId={userId}
            botById={botById}
            pendingMemories={pendingMemories}
            isAdmin={isAdmin}
            isSecurityAdmin={isSecurityAdmin}
            canWriteWorkspace={canWriteWorkspace}
            onOpenNewRoutine={() => setRoutineModal({ mode: 'create' })}
            onOpenEditRoutine={(r) => setRoutineModal({ mode: 'edit', routine: r })}
            onRunRoutineNow={(rid) =>
              void workforceApi.runRoutineNow(rid).then(async ({ ok, data }) => {
                notify(
                  ok
                    ? data.fired
                      ? 'Automation ran successfully.'
                      : `Automation skipped: ${data.reason ?? 'Budget or pause rule'}`
                    : `Automation failed: ${data.detail ?? 'Permission denied'}`,
                );
                await Promise.all([refreshState(userId), activeChannelId ? refreshMessages(activeChannelId) : Promise.resolve()]);
              })
            }
            onToggleRoutine={(r) =>
              void workforceApi.toggleRoutine(r).then(async ({ ok, data }) => {
                if (ok) await refreshState(userId);
                else notify(data.detail ?? 'Could not update automation.');
              })
            }
            onDeleteRoutine={(r) => {
              if (!window.confirm(`Delete automation "${r.name}"?`)) return;
              void workforceApi.deleteRoutine(r).then(async ({ ok, data }) => {
                notify(ok ? `Deleted automation "${r.name}".` : `Could not delete automation: ${data.detail ?? 'Permission denied'}`);
                if (ok) await refreshState(userId);
              });
            }}
            onReviewMemory={(id, st) =>
              void workforceApi.reviewMemory(id, st).then(async ({ ok, data }) => {
                notify(ok ? (st === 'approved' ? 'Saved knowledge approved.' : 'Saved knowledge paused.') : data.detail ?? 'Could not review saved knowledge.');
                await refreshState(userId);
              })
            }
            onDeleteMemory={(m: Memory) => {
              if (!window.confirm('Permanently delete this saved knowledge item? This action cannot be undone.')) return;
              void workforceApi.deleteMemory(m.id).then(async ({ ok, data }) => {
                notify(ok ? 'Permanently deleted saved knowledge item.' : data.detail ?? data.error ?? 'Could not delete saved knowledge.');
                if (ok) await refreshState(userId);
              });
            }}
          />
        )}

        {tab === 'activity' && (
          <SecurityPanel
            state={state}
            userId={userId}
            activeModel={activeModel}
            checkpointById={checkpointById}
            unattendedBlocked={unattendedBlocked}
            canReadOrgAudit={canReadOrgAudit}
            canWriteWorkspace={canWriteWorkspace}
            onRevertCheckpoint={revertCheckpoint}
            onNotify={notify}
          />
        )}

        {tab === 'settings' && (
          <SettingsPanel
            state={state}
            activeUser={activeUser}
            userId={userId}
            settingsTab={settingsTab}
            themeMode={themeMode}
            showComputerDefault={showComputerDefault}
            isPwaInstalled={pwa.isInstalled}
            isAdmin={isAdmin}
            isSecurityAdmin={isSecurityAdmin}
            canManageGroups={canManageGroups}
            canReadOrgAudit={canReadOrgAudit}
            busy={busy}
            onSetSettingsTab={setSettingsTab}
            onUpdateThemeMode={updateThemeMode}
            onUpdateComputerDefault={updateComputerDefaultPref}
            onRegisterPush={() => void registerPush()}
            onInstallClick={() => void handleInstallClick()}
            onLogout={() => void handleLogout()}
            onUpdateUser={(targetId, patch, successMsg) =>
              withBusyRefresh(() => workforceApi.updateUser(targetId, patch), successMsg, 'Could not update team member')
            }
            onOpenCreateUser={() => setCreateUserOpen(true)}
            onOpenEditBot={(bot) => setEditBotId(bot.id)}
            onOpenBackup={() => setBackupOpen(true)}
            onOpenRestore={() => setRestoreOpen(true)}
            onOpenAddIdp={() => setIdpModal({ mode: 'create' })}
            onOpenEditIdp={(idp) => setIdpModal({ mode: 'edit', provider: idp })}
            onDeleteIdp={(idp) => {
              if (!window.confirm(`Delete SSO provider "${idp.name}"?`)) return;
              void workforceApi.deleteIdp(idp.id).then(async ({ ok, data }) => {
                notify(ok ? `Deleted SSO provider "${idp.name}".` : `Could not delete SSO provider: ${data.detail ?? data.error ?? 'Admin role required'}`);
                if (ok) await refreshState(userId);
              });
            }}
            onPauseAllCoworkers={() => {
              if (!window.confirm('Pause all AI coworkers and stop their active computers? You can resume them anytime from Settings.')) return;
              void workforceApi.pauseAllCoworkers(userId).then(async ({ ok, data }) => {
                notify(ok ? 'All coworkers have been paused.' : `Could not pause coworkers: ${data.detail ?? 'Security admin role required'}`);
                if (ok) await refreshState(userId);
              });
            }}
            onResumeAllCoworkers={() =>
              void workforceApi.resumeAllCoworkers(userId).then(async ({ ok, data }) => {
                notify(ok ? 'All coworkers are active again.' : `Could not resume coworkers: ${data.detail ?? 'Security admin role required'}`);
                if (ok) await refreshState(userId);
              })
            }
            onRefresh={async () => {
              if (userId) await refreshState(userId);
            }}
            onNotify={notify}
          />
        )}
        </Suspense>
      </main>

      <MobileBottomNav
        tab={tab}
        pendingApprovalsCount={pendingApprovals.length}
        pendingMemoriesCount={pendingMemories.length}
        onSelectTab={selectTab}
      />

      <Suspense fallback={null}>
      {installModalOpen && (
        <InstallGuideModal isIosInstallable={pwa.isIosInstallable} onClose={() => setInstallModalOpen(false)} />
      )}

      {createBotOpen && (
        <CreateBotModal
          userId={userId}
          isAdmin={isAdmin}
          onClose={() => setCreateBotOpen(false)}
          onOpenImportYaml={() => {
            setCreateBotOpen(false);
            setImportBotOpen(true);
          }}
          onCreated={async (bot, channel) => {
            setCreateBotOpen(false);
            await refreshState(userId);
            if (channel) {
              setActiveChannelId(channel.id);
              setTab('workspace');
            }
            notify(`Created coworker "${bot.name}".`);
          }}
          onNotify={notify}
        />
      )}

      {importBotOpen && (
        <ImportBotYamlModal
          onClose={() => setImportBotOpen(false)}
          onImported={async (bot) => {
            setImportBotOpen(false);
            await refreshState(userId);
            notify(`Imported coworker "${bot.name}" from YAML.`);
          }}
          onNotify={notify}
        />
      )}

      {channelModal !== null && (
        <ChannelModal
          mode={channelModal.mode}
          channel={channelModal.mode === 'edit' ? channelModal.channel : undefined}
          state={state}
          userId={userId}
          onClose={() => setChannelModal(null)}
          onCreated={async (channel) => {
            await refreshState(userId);
            setActiveChannelId(channel.id);
            setTab('workspace');
          }}
          onSaved={() => refreshState(userId)}
          onDeleted={async () => {
            setActiveChannelId('');
            await refreshState(userId);
          }}
          onNotify={notify}
        />
      )}

      {editingBot && (
        <EditBotModal
          bot={editingBot}
          state={state}
          userId={userId}
          isAdmin={isAdmin}
          onClose={() => setEditBotId(null)}
          onRefresh={() => refreshState(userId)}
          onDeleted={async () => {
            setActiveChannelId('');
            await refreshState(userId);
          }}
          onNotify={notify}
        />
      )}

      {idpModal !== null && (
        <AddIdpModal
          provider={idpModal.mode === 'edit' ? idpModal.provider : undefined}
          userId={userId}
          onClose={() => setIdpModal(null)}
          onSaved={() => refreshState(userId)}
          onNotify={notify}
        />
      )}

      {backupOpen && <BackupModal onClose={() => setBackupOpen(false)} onNotify={notify} />}

      {restoreOpen && (
        <RestoreModal onClose={() => setRestoreOpen(false)} onRestored={() => refreshState(userId)} onNotify={notify} />
      )}

      {createUserOpen && (
        <CreateUserModal onClose={() => setCreateUserOpen(false)} onCreated={() => refreshState(userId)} onNotify={notify} />
      )}

      {addModelOpen && (
        <AddModelModal onClose={() => setAddModelOpen(false)} onSaved={() => refreshState(userId)} onNotify={notify} />
      )}

      {addMcpOpen && (
        <AddMcpModal userId={userId} onClose={() => setAddMcpOpen(false)} onSaved={() => refreshState(userId)} onNotify={notify} />
      )}

      {routineModal !== null && (
        <RoutineModal
          routine={routineModal.mode === 'edit' ? routineModal.routine : undefined}
          bots={state.bots}
          channels={state.channels}
          userId={userId}
          onClose={() => setRoutineModal(null)}
          onSaved={() => refreshState(userId)}
          onNotify={notify}
        />
      )}

      {bridgeModal !== null && (
        <BridgeModal
          bridge={bridgeModal.mode === 'edit' ? bridgeModal.bridge : undefined}
          defaultBotId={bridgeModal.mode === 'create' ? bridgeModal.defaultBotId : undefined}
          manageableBots={manageableBots}
          onClose={() => setBridgeModal(null)}
          onSaved={() => refreshState(userId)}
          onCopyManifest={(provider, bid) => void copyBridgeManifest(provider, bid)}
          onNotify={notify}
        />
      )}

      {visibilityModal !== null && (
        <VisibilityModal
          scope={visibilityModal.scope}
          channelId={visibilityModal.channelId}
          canWriteWorkspace={canWriteWorkspace}
          onClose={() => setVisibilityModal(null)}
          onSaved={(msg) => {
            notify(msg);
            void refreshState(userId);
          }}
        />
      )}

      {newTaskOpen && (
        <NewTaskModal
          bots={state.bots}
          defaultBotId={activeDirectBot?.id ?? state.bots[0]?.id}
          onClose={() => setNewTaskOpen(false)}
          onCreate={async (payload) => {
            const { ok, data } = await workforceApi.createTask(payload);
            if (ok && data.channel) {
              await refreshState(userId);
              openThreadById(data.channel.id);
              notify(`Created task "${data.task.title}".`);
            } else {
              notify(`Could not create task: ${data.detail ?? 'Permission denied'}`);
            }
          }}
        />
      )}
      </Suspense>
    </div>
  );
}
