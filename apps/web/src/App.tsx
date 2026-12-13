import { useEffect, useMemo, useState } from 'react';
import './styles.css';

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
interface ModelEndpoint { id: string; label: string; provider: string; model: string; sovereignVpcOnly: boolean; }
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

export function App() {
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [userId, setUserId] = useState<string>('usr_alice');
  const [activeChannelId, setActiveChannelId] = useState<string>('');
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState('');
  const [tab, setTab] = useState<NavTab>('workspace');
  const [computerTab, setComputerTab] = useState<'screen' | 'terminal' | 'egress'>('screen');
  const [busy, setBusy] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Control Plane filters & Dry-Run Policy Simulator
  const [policySearch, setPolicySearch] = useState('');
  const [nobodyWatchingOnly, setNobodyWatchingOnly] = useState(false);
  const [simBotId, setSimBotId] = useState('bot_deal_desk');
  const [simCapability, setSimCapability] = useState('workspace_write');
  const [simInitiator, setSimInitiator] = useState<'person' | 'routine' | 'handoff'>('routine');
  const [simGuardrail, setSimGuardrail] = useState(true);
  const [simResult, setSimResult] = useState<PolicySimulation | null>(null);

  function notify(text: string) {
    setToast(text);
    setTimeout(() => setToast((cur) => (cur === text ? null : cur)), 3600);
  }

  async function refreshState(uid = userId) {
    const res = await fetch(`/api/v1/orgs/default/state?userId=${encodeURIComponent(uid)}`);
    const data = (await res.json()) as WorkspaceState;
    setState(data);
    setActiveChannelId((prev) => {
      if (prev && data.channels.some((c) => c.id === prev)) return prev;
      return data.channels[0]?.id ?? '';
    });
  }

  async function refreshMessages(cid: string) {
    if (!cid) return;
    const res = await fetch(`/api/v1/orgs/default/channels/${cid}/messages`);
    const data = (await res.json()) as { messages: Message[] };
    setMessages(data.messages);
  }

  useEffect(() => {
    void refreshState(userId);
  }, [userId]);

  useEffect(() => {
    if (activeChannelId) void refreshMessages(activeChannelId);
  }, [activeChannelId]);

  // Live SSE realtime stream with Last-Event-ID replay
  useEffect(() => {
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
  }, [userId, activeChannelId]);

  async function send(overrideText?: string) {
    const text = (overrideText ?? draft).trim();
    if (!text || !activeChannelId) return;
    setBusy(true);
    try {
      await fetch(`/api/v1/orgs/default/channels/${activeChannelId}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actorUserId: userId, content: text }),
      });
      if (!overrideText) setDraft('');
      await Promise.all([refreshMessages(activeChannelId), refreshState(userId)]);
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
    await fetch('/api/v1/orgs/default/push/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, device: 'Mobile PWA', subscribedAt: new Date().toISOString() }),
    });
    notify('Mobile PWA push approval alerts enabled.');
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

  return (
    <div className="app-shell">
      {/* Left Navigation Sidebar */}
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-mark">GB</div>
          <div>
            <div className="brand-title">Grantbound Workforce</div>
            <div className="brand-sub">Sovereign · Zero Telemetry</div>
          </div>
        </div>

        <div>
          <div className="sidebar-label">Active Principal (Multiplayer)</div>
          <select
            aria-label="Active Principal"
            className="principal-select"
            value={userId}
            onChange={(e) => { setUserId(e.target.value); setActiveChannelId(''); }}
          >
            {state.users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.displayName} {u.active ? '' : '(Deactivated)'}
              </option>
            ))}
          </select>
        </div>

        <nav className="nav-stack" aria-label="Primary Navigation">
          <div className="sidebar-label">Platform</div>
          <button className={`nav-item ${tab === 'workspace' ? 'active' : ''}`} onClick={() => setTab('workspace')}>
            <span>Coworker Workspace</span>
            {pendingApprovals.length > 0 && <span className="nav-badge">{pendingApprovals.length}</span>}
          </button>
          <button className={`nav-item ${tab === 'control-plane' ? 'active' : ''}`} onClick={() => setTab('control-plane')}>
            <span>Security Control Plane</span>
          </button>
          <button className={`nav-item ${tab === 'routines' ? 'active' : ''}`} onClick={() => setTab('routines')}>
            <span>Routines &amp; Memory</span>
            {pendingMemories.length > 0 && <span className="nav-badge">{pendingMemories.length}</span>}
          </button>
          <button className={`nav-item ${tab === 'connectors' ? 'active' : ''}`} onClick={() => setTab('connectors')}>
            <span>Connectors &amp; BYOM</span>
          </button>
          <button className={`nav-item ${tab === 'mobile' ? 'active' : ''}`} onClick={() => setTab('mobile')}>
            <span>Mobile PWA Inbox</span>
          </button>
        </nav>

        <div>
          <div className="sidebar-label">Channels</div>
          {state.channels.map((ch) => {
            const guarded = state.channelGuardrails.some((g) => g.channelId === ch.id && g.armed);
            return (
              <button
                key={ch.id}
                className={`channel-btn ${ch.id === activeChannelId && tab === 'workspace' ? 'active' : ''}`}
                onClick={() => { setActiveChannelId(ch.id); setTab('workspace'); }}
              >
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ch.name}</span>
                {guarded && <span style={{ fontSize: 10, color: '#fbbf24', fontWeight: 700 }}>P50</span>}
              </button>
            );
          })}
        </div>

        <div>
          <div className="sidebar-label">AI Coworkers &amp; Kill Switch</div>
          {state.bots.map((b) => (
            <div key={b.id} className="bot-row">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                <span className={`bot-status-dot ${b.frozen ? 'frozen' : 'online'}`} />
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{b.name}</span>
              </div>
              <button
                className={`kill-btn ${b.frozen ? 'resume' : ''}`}
                onClick={() => void toggleKill(b)}
              >
                {b.frozen ? 'Resume' : 'Kill'}
              </button>
            </div>
          ))}
        </div>

        <div className="sidebar-footer">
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
        {toast && (
          <div style={{ background: '#0f172a', color: '#f8fafc', padding: '9px 18px', fontSize: 12.5, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>{toast}</span>
            <button onClick={() => setToast(null)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>✕</button>
          </div>
        )}

        {/* TAB 1: WORKSPACE + LIVE ISOLATED COMPUTER */}
        {tab === 'workspace' && (
          <div className="workspace-split">
            <section className="chat-pane">
              <header className="pane-header">
                <div>
                  <h1 className="pane-title">{activeChannel?.name ?? 'Select a Channel'}</h1>
                  <div className="pane-subtitle">
                    {activeChannel?.kind === 'group_multi_bot'
                      ? `Multiplayer Room · ${activeChannel.memberUserIds.length} humans, ${activeChannel.botIds.length} bots · Channel-Scoped Memory (Zero Personal Bleed)`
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
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button className="btn btn-primary" onClick={() => void resolveApproval(ap, 'approve')}>
                          Approve Action (HMAC-Bound)
                        </button>
                        <button className="btn btn-danger-outline" onClick={() => void resolveApproval(ap, 'deny')}>
                          Deny Action
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="composer-wrap">
                <div className="quick-chips">
                  <button className="chip" onClick={() => void send('read external vendor email ext-9914')}>read external</button>
                  <button className="chip" onClick={() => void send('write note Q4 security review notes')}>write note</button>
                  <button className="chip" onClick={() => void send('update salesforce OPP-2026-941')}>update salesforce</button>
                  <button className="chip" onClick={() => void send('browse https://na142.salesforce.com/opportunity/941')}>browse salesforce</button>
                  <button className="chip" onClick={() => void send('run shell whoami')}>run shell</button>
                  <button className="chip" onClick={() => void send('@secops verify compliance posture')}>@secops triage</button>
                </div>
                <div className="composer-row">
                  <input
                    className="composer-input"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') void send(); }}
                    placeholder='Message coworker or @mention in multiplayer rooms…'
                  />
                  <button className="btn btn-primary" disabled={busy} onClick={() => void send()}>
                    {busy ? 'Running…' : 'Send'}
                  </button>
                </div>
              </div>
            </section>

            {/* Right Pane: Live Isolated Bot Computer */}
            <aside className="computer-pane">
              <header className="pane-header">
                <div>
                  <div className="pane-title">Live Isolated Computer</div>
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
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                            <strong style={{ fontSize: 13 }}>{activeComputer.page.title}</strong>
                            <span className={`pill ${activeComputer.page.trust === 'untrusted' ? 'pill-amber' : 'pill-green'}`}>
                              {activeComputer.page.trust === 'untrusted' ? 'UNTRUSTED → P50' : 'INTERNAL'}
                            </span>
                          </div>
                          <div style={{ fontSize: 12, color: '#334155', display: 'flex', flexDirection: 'column', gap: 6 }}>
                            {(activeComputer.page.previewLines ?? []).map((line, i) => (
                              <div key={i} style={{ padding: '6px 8px', background: '#f8fafc', borderRadius: 6, border: '1px solid #e2e8f0' }}>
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
                            <div style={{ marginTop: 2 }}>{a.summary}</div>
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
                    style={{ width: 190 }}
                    placeholder="Filter bot or capability…"
                    value={policySearch}
                    onChange={(e) => setPolicySearch(e.target.value)}
                  />
                </div>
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
                <span className="pill pill-slate">Runs with initiatorKind=&quot;routine&quot; | &quot;webhook&quot;</span>
              </div>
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
                      <td style={{ display: 'flex', gap: 6 }}>
                        <button className="btn btn-primary btn-sm" onClick={() => void runRoutineNow(r.id)}>Run Now</button>
                        <button className="btn btn-secondary btn-sm" onClick={() => void toggleRoutine(r)}>{r.enabled ? 'Pause' : 'Enable'}</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>

            <section className="panel">
              <div className="panel-head">
                <h2 className="panel-title">Memory Hygiene Review Queue</h2>
                <span className="pill pill-amber">{pendingMemories.length} awaiting human review</span>
              </div>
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

                {state.accessRequests.length > 0 && (
                  <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid #e2e8f0' }}>
                    <strong style={{ fontSize: 12.5 }}>Pending Self-Service Access Requests</strong>
                    {state.accessRequests.map((req) => (
                      <div key={req.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 8, padding: '8px 10px', background: '#f8fafc', borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }}>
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
                    <span className="pill pill-green">Inline DLP: {state.dlpStats.rulesCount} rules</span>
                  </div>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Endpoint</th>
                        <th>Model</th>
                        <th>Sovereignty</th>
                      </tr>
                    </thead>
                    <tbody>
                      {state.modelEndpoints.map((ep) => (
                        <tr key={ep.id}>
                          <td><strong>{ep.label}</strong></td>
                          <td><code>{ep.model}</code></td>
                          <td>
                            <span className={`pill ${ep.sovereignVpcOnly ? 'pill-green' : 'pill-amber'}`}>
                              {ep.sovereignVpcOnly ? 'Sovereign / VPC-Only' : 'External ZDR'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>

                <section className="panel">
                  <div className="panel-head">
                    <h2 className="panel-title">KMS / Vault Secret Broker &amp; SSO Identity</h2>
                    <span className="pill pill-slate">Zero Plaintext Exposed</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 12.5 }}>
                    {state.secrets.map((s) => (
                      <div key={s.name} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 10px', background: '#f8fafc', borderRadius: 6, border: '1px solid #e2e8f0' }}>
                        <span><code>{s.name}</code> ({s.provider})</span>
                        <span className="pill pill-blue">--allow {s.allowTargets.join(', ')}</span>
                      </div>
                    ))}
                    {state.idpProviders.map((idp) => (
                      <div key={idp.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 10px', background: '#eff6ff', borderRadius: 6, border: '1px solid #bfdbfe' }}>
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
                <h1>Mobile PWA Push Approval Inbox</h1>
                <div className="pane-subtitle">Inspect canonical HMAC diffs and tap Approve, Deny, or Kill Switch in 2 seconds</div>
              </div>
              <button className="btn btn-primary" onClick={() => void registerPush()}>
                Enable Web Push Alerts ({state.pushSubscribersCount} active)
              </button>
            </div>

            <div className="mobile-frame-wrap">
              <div className="mobile-pwa-card">
                <div className="mobile-pwa-bar">
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 14 }}>Grantbound Workforce</div>
                    <div style={{ fontSize: 11, color: '#94a3b8' }}>Mobile Approvals · {state.activeUser?.displayName}</div>
                  </div>
                  <span className="pill pill-amber">{pendingApprovals.length} pending</span>
                </div>
                <div style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 12, background: '#f8fafc' }}>
                  {pendingApprovals.length === 0 ? (
                    <div style={{ padding: 20, textAlign: 'center', color: '#64748b', fontSize: 13 }}>
                      All caught up. No pending guarded approvals.
                    </div>
                  ) : (
                    pendingApprovals.map((ap) => (
                      <div key={ap.requestId} className="approval-card">
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                          <span className="pill pill-amber">{ap.guardrailTriggered ? 'GUARDRAIL P50' : 'CONFIRM'}</span>
                          <code style={{ fontSize: 11 }}>{ap.inputHash.slice(0, 10)}…</code>
                        </div>
                        <div style={{ fontWeight: 700, fontSize: 13.5, color: '#78350f', marginBottom: 4 }}>{ap.capability}</div>
                        <div style={{ fontSize: 12, color: '#92400e', marginBottom: 10 }}>{ap.reason}</div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                          <button className="btn btn-primary" onClick={() => void resolveApproval(ap, 'approve')}>Approve</button>
                          <button className="btn btn-danger-outline" onClick={() => void resolveApproval(ap, 'deny')}>Deny</button>
                        </div>
                      </div>
                    ))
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
    </div>
  );
}
