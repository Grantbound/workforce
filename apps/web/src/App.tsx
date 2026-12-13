import { useEffect, useState } from 'react';

interface User { id: string; displayName: string; email: string; roles: string[]; groups: string[]; }
interface Bot { id: string; name: string; slug: string; kind: string; egressPolicy: string; frozen: boolean; dailyBudgetUsd: number; }
interface Channel { id: string; name: string; kind: string; memberUserIds: string[]; botIds: string[]; }
interface Message { id: string; authorName: string; authorType: string; content: string; createdAt: string; }
interface Approval {
  requestId: string; channelId: string; botId: string; capability: string;
  input: Record<string, unknown>; inputHash: string; actionToken: string;
  reason: string; guardrailTriggered: boolean; status: string;
}
interface Memory { id: string; scope: string; content: string; status: string; expiresAt?: string; }
interface AuditEvent { seq: number; capability: string; actorId: string; initiatorKind: string; decision: string; guardrailTriggered: boolean; summary: string; createdAt: string; }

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
}

export function App() {
  const [state, setState] = useState<WorkspaceState | null>(null);
  const [userId, setUserId] = useState<string>('usr_alice');
  const [activeChannelId, setActiveChannelId] = useState<string>('');
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState('');
  const [tab, setTab] = useState<'workspace' | 'control-plane'>('workspace');
  const [busy, setBusy] = useState(false);

  async function refreshState(uid = userId) {
    const res = await fetch(`/api/v1/orgs/default/state?userId=${encodeURIComponent(uid)}`);
    const data = (await res.json()) as WorkspaceState;
    setState(data);
    if (!activeChannelId && data.channels[0]) {
      setActiveChannelId(data.channels[0].id);
    }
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

  async function send() {
    if (!draft.trim() || !activeChannelId) return;
    setBusy(true);
    try {
      await fetch(`/api/v1/orgs/default/channels/${activeChannelId}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actorUserId: userId, content: draft }),
      });
      setDraft('');
      await Promise.all([refreshMessages(activeChannelId), refreshState(userId)]);
    } finally {
      setBusy(false);
    }
  }

  async function resolveApproval(ap: Approval, decision: 'approve' | 'deny') {
    await fetch(`/api/v1/orgs/default/approvals/${ap.requestId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        approverUserId: userId,
        decision,
        actionToken: ap.actionToken,
        inputHash: ap.inputHash,
      }),
    });
    await Promise.all([refreshState(userId), refreshMessages(activeChannelId)]);
  }

  async function toggleKill(bot: Bot) {
    const action = bot.frozen ? 'resume' : 'kill';
    await fetch(`/api/v1/orgs/default/bots/${bot.id}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ actorUserId: userId }),
    });
    await refreshState(userId);
  }

  async function reviewMemory(id: string, status: 'approved' | 'paused') {
    await fetch(`/api/v1/orgs/default/memories/${id}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    await refreshState(userId);
  }

  if (!state) return <div style={{ padding: 24 }}>Connecting to Grantbound Workforce…</div>;

  const pendingApprovals = state.approvals.filter((a) => a.status === 'pending');

  return (
    <div style={{ display: 'flex', minHeight: '100vh' }}>
      {/* Sidebar */}
      <aside style={{ width: 260, background: '#0f172a', borderRight: '1px solid #1e293b', padding: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: 16 }}>Grantbound Workforce</div>
          <div style={{ fontSize: 12, color: '#94a3b8' }}>Sovereign · Zero Telemetry</div>
        </div>

        <label style={{ fontSize: 12, color: '#94a3b8' }}>
          Active Principal (Multiplayer Switch)
          <select
            value={userId}
            onChange={(e) => { setUserId(e.target.value); setActiveChannelId(''); }}
            style={{ width: '100%', marginTop: 6, padding: 6, background: '#1e293b', color: '#e2e8f0', border: '1px solid #334155', borderRadius: 6 }}
          >
            {state.users.map((u) => (
              <option key={u.id} value={u.id}>{u.displayName}</option>
            ))}
          </select>
        </label>

        <div style={{ display: 'flex', gap: 6 }}>
          <button onClick={() => setTab('workspace')} style={navBtn(tab === 'workspace')}>Workspace</button>
          <button onClick={() => setTab('control-plane')} style={navBtn(tab === 'control-plane')}>Control Plane</button>
        </div>

        <div>
          <div style={{ fontSize: 11, textTransform: 'uppercase', color: '#64748b', marginBottom: 6 }}>Channels</div>
          {state.channels.map((ch) => (
            <button
              key={ch.id}
              onClick={() => { setActiveChannelId(ch.id); setTab('workspace'); }}
              style={{
                width: '100%', textAlign: 'left', padding: '8px 10px', marginBottom: 4, borderRadius: 6, cursor: 'pointer',
                background: ch.id === activeChannelId ? '#1d4ed8' : 'transparent', color: '#e2e8f0', border: 'none', fontSize: 13,
              }}
            >
              {ch.name}
            </button>
          ))}
        </div>

        <div>
          <div style={{ fontSize: 11, textTransform: 'uppercase', color: '#64748b', marginBottom: 6 }}>AI Coworkers &amp; Kill Switch</div>
          {state.bots.map((b) => (
            <div key={b.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', fontSize: 13 }}>
              <span>{b.frozen ? '🔴' : '🟢'} {b.name}</span>
              <button
                onClick={() => void toggleKill(b)}
                style={{ fontSize: 11, padding: '3px 8px', borderRadius: 4, border: 'none', cursor: 'pointer', background: b.frozen ? '#15803d' : '#b91c1c', color: '#fff' }}
              >
                {b.frozen ? 'Resume' : 'Kill'}
              </button>
            </div>
          ))}
        </div>
      </aside>

      {/* Main */}
      <main style={{ flex: 1, padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
        {tab === 'workspace' ? (
          <>
            <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 10 }}>
              {messages.map((m) => (
                <div key={m.id} style={{ background: m.authorType === 'human' ? '#1e293b' : '#111827', border: '1px solid #334155', borderRadius: 10, padding: 12 }}>
                  <div style={{ fontSize: 12, color: '#94a3b8', marginBottom: 4 }}>{m.authorName} · {m.authorType}</div>
                  <div style={{ fontSize: 14, whiteSpace: 'pre-wrap' }}>{m.content}</div>
                </div>
              ))}

              {pendingApprovals.map((ap) => (
                <div key={ap.requestId} style={{ background: '#1c1917', border: '2px solid #f59e0b', borderRadius: 10, padding: 14 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                    <strong style={{ color: '#fbbf24' }}>
                      {ap.guardrailTriggered ? '⚠ GUARDRAIL P50 — ' : ''}Approval Required: {ap.capability}
                    </strong>
                    <code style={{ fontSize: 11, color: '#94a3b8' }}>HMAC: {ap.inputHash.slice(0, 14)}…</code>
                  </div>
                  <div style={{ fontSize: 12, color: '#cbd5e1', marginBottom: 8 }}>{ap.reason}</div>
                  <pre style={{ fontSize: 12, background: '#0b1120', padding: 8, borderRadius: 6, overflowX: 'auto' }}>
                    {JSON.stringify(ap.input, null, 2)}
                  </pre>
                  <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                    <button onClick={() => void resolveApproval(ap, 'approve')} style={{ padding: '6px 14px', borderRadius: 6, border: 'none', background: '#2563eb', color: '#fff', cursor: 'pointer' }}>Approve Action</button>
                    <button onClick={() => void resolveApproval(ap, 'deny')} style={{ padding: '6px 14px', borderRadius: 6, border: '1px solid #ef4444', background: 'transparent', color: '#f87171', cursor: 'pointer' }}>Deny</button>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', gap: 8 }}>
              <input
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') void send(); }}
                placeholder='Try: "write note hello", "read external", "send email", or "@secops triage"'
                style={{ flex: 1, padding: 10, borderRadius: 8, background: '#1e293b', border: '1px solid #334155', color: '#e2e8f0' }}
              />
              <button disabled={busy} onClick={() => void send()} style={{ padding: '10px 18px', borderRadius: 8, border: 'none', background: '#2563eb', color: '#fff', fontWeight: 600, cursor: 'pointer' }}>
                Send
              </button>
            </div>
          </>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 style={{ margin: 0 }}>Grantbound Security &amp; Governance Control Plane</h2>
              <span style={{ fontSize: 12, padding: '4px 10px', borderRadius: 99, background: state.auditChain.valid ? '#14532d' : '#7f1d1d' }}>
                Audit Chain: {state.auditChain.valid ? `Verified (${state.auditChain.checked} events)` : 'INVALID'}
              </span>
            </div>

            <section style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: 10, padding: 14 }}>
              <h3 style={{ marginTop: 0, fontSize: 14 }}>Memory Hygiene Review Queue</h3>
              {state.memories.map((m) => (
                <div key={m.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid #1e293b', fontSize: 13 }}>
                  <div>
                    <span style={{ color: '#94a3b8' }}>[{m.scope} · {m.status}]</span> {m.content}
                  </div>
                  {m.status === 'pending_review' && (
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button onClick={() => void reviewMemory(m.id, 'approved')} style={{ fontSize: 11, padding: '4px 8px', background: '#15803d', color: '#fff', border: 'none', borderRadius: 4, cursor: 'pointer' }}>Approve</button>
                      <button onClick={() => void reviewMemory(m.id, 'paused')} style={{ fontSize: 11, padding: '4px 8px', background: '#475569', color: '#fff', border: 'none', borderRadius: 4, cursor: 'pointer' }}>Pause</button>
                    </div>
                  )}
                </div>
              ))}
            </section>

            <section style={{ background: '#0f172a', border: '1px solid #1e293b', borderRadius: 10, padding: 14 }}>
              <h3 style={{ marginTop: 0, fontSize: 14 }}>Immutable Audit &amp; Receipts Timeline</h3>
              <table style={{ width: '100%', fontSize: 12, borderCollapse: 'collapse' }}>
                <thead>
                  <tr style={{ textAlign: 'left', color: '#94a3b8', borderBottom: '1px solid #1e293b' }}>
                    <th style={{ padding: 6 }}>Seq</th>
                    <th style={{ padding: 6 }}>Actor</th>
                    <th style={{ padding: 6 }}>Initiator</th>
                    <th style={{ padding: 6 }}>Capability</th>
                    <th style={{ padding: 6 }}>Decision</th>
                    <th style={{ padding: 6 }}>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {state.auditEvents.map((e) => (
                    <tr key={e.seq} style={{ borderBottom: '1px solid #1e293b' }}>
                      <td style={{ padding: 6 }}>#{e.seq}</td>
                      <td style={{ padding: 6 }}>{e.actorId}</td>
                      <td style={{ padding: 6 }}>{e.initiatorKind}</td>
                      <td style={{ padding: 6 }}><code>{e.capability}</code></td>
                      <td style={{ padding: 6 }}>{e.guardrailTriggered ? '⚠ ' : ''}{e.decision}</td>
                      <td style={{ padding: 6, color: '#cbd5e1' }}>{e.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}

function navBtn(active: boolean) {
  return {
    flex: 1,
    padding: '6px 8px',
    borderRadius: 6,
    border: 'none',
    cursor: 'pointer',
    fontSize: 12,
    fontWeight: 600,
    background: active ? '#2563eb' : '#1e293b',
    color: '#e2e8f0',
  } as const;
}
