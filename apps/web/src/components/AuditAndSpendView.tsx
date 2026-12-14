import { useEffect, useState } from 'react';
import { formatDecision, formatInitiator, formatWebAccess, getCapabilityMeta } from '../friendly';

interface SimpleUser {
  id: string;
  displayName: string;
}

interface SimpleBot {
  id: string;
  name: string;
  kind: 'personal' | 'specialist';
  ownerUserId: string;
  egressPolicy: string;
  egressAllowlist?: string[];
  allowedCapabilities: string[];
  dailyBudgetUsd: number;
  dailyBudgetTokens: number;
  frozen: boolean;
}

interface SimpleShare {
  id: string;
  botId: string;
  targetType: 'user' | 'group' | 'org';
  targetId: string;
}

interface SimpleConnector {
  id: string;
  name: string;
  authMode: string;
  accessByBot: Record<string, string>;
}

interface UsageRec {
  dateKey: string;
  inputTokens: number;
  outputTokens: number;
  estimatedUsd: number;
}

interface AuditRow {
  seq: number;
  id: string;
  botId?: string;
  channelId?: string;
  capability: string;
  actorId: string;
  initiatorKind: string;
  decision: string;
  guardrailTriggered: boolean;
  checkpointId?: string;
  summary: string;
  eventHash: string;
  createdAt: string;
}

interface SimpleCheckpoint {
  id: string;
  revertedAt?: string;
}

interface Props {
  orgId: string;
  users: SimpleUser[];
  bots: SimpleBot[];
  shares: SimpleShare[];
  connectors: SimpleConnector[];
  usage: Record<string, UsageRec>;
  checkpoints: SimpleCheckpoint[];
  canReadOrgAudit: boolean;
  auditChainSummary: { valid: boolean; checked: number };
  onRevertCheckpoint: (checkpointId: string) => Promise<void>;
  onNotify: (msg: string) => void;
}

export function AuditAndSpendView(props: Props) {
  const {
    orgId,
    users,
    bots,
    shares,
    connectors,
    usage,
    checkpoints,
    canReadOrgAudit,
    auditChainSummary,
    onRevertCheckpoint,
    onNotify,
  } = props;

  // Paginated Audit Explorer state
  const [events, setEvents] = useState<AuditRow[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextBeforeSeq, setNextBeforeSeq] = useState<number | undefined>(undefined);
  const [loading, setLoading] = useState(false);

  const [q, setQ] = useState('');
  const [filterActorId, setFilterActorId] = useState('');
  const [filterBotId, setFilterBotId] = useState('');
  const [filterDecision, setFilterDecision] = useState('');
  const [filterInitiator, setFilterInitiator] = useState('');
  const [guardrailOnly, setGuardrailOnly] = useState(false);

  const [chainResult, setChainResult] = useState<{ valid: boolean; checked: number }>(auditChainSummary);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    setChainResult(auditChainSummary);
  }, [auditChainSummary]);

  async function fetchAuditPage(append: boolean, beforeSeq?: number) {
    setLoading(true);
    try {
      const qs = new URLSearchParams({ limit: '50' });
      if (q.trim()) qs.set('q', q.trim());
      if (filterActorId) qs.set('actorId', filterActorId);
      if (filterBotId) qs.set('botId', filterBotId);
      if (filterDecision) qs.set('decision', filterDecision);
      if (filterInitiator) qs.set('initiatorKind', filterInitiator);
      if (guardrailOnly) qs.set('guardrailOnly', '1');
      if (beforeSeq) qs.set('beforeSeq', String(beforeSeq));

      const res = await fetch(`/api/v1/orgs/${encodeURIComponent(orgId)}/audit?${qs.toString()}`);
      if (res.ok) {
        const data = (await res.json()) as {
          events: AuditRow[];
          hasMore: boolean;
          nextBeforeSeq?: number;
        };
        setEvents((prev) => (append ? [...prev, ...data.events] : data.events));
        setHasMore(Boolean(data.hasMore));
        setNextBeforeSeq(data.nextBeforeSeq);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void fetchAuditPage(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterActorId, filterBotId, filterDecision, filterInitiator, guardrailOnly]);

  async function handleVerifyChain() {
    setVerifying(true);
    try {
      const res = await fetch(`/api/v1/orgs/${encodeURIComponent(orgId)}/audit/verify`);
      if (res.ok) {
        const data = (await res.json()) as { auditChain: { valid: boolean; checked: number } };
        setChainResult(data.auditChain);
        onNotify(
          data.auditChain.valid
            ? `Verified SHA-256 hash chain across ${data.auditChain.checked} audit events.`
            : 'WARNING: Audit hash chain integrity check failed!',
        );
      }
    } finally {
      setVerifying(false);
    }
  }

  const userById = new Map(users.map((u) => [u.id, u]));
  const botById = new Map(bots.map((b) => [b.id, b]));
  const cpById = new Map(checkpoints.map((c) => [c.id, c]));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* 1. Per-Coworker Spend, Budget & Credential Scope Matrix */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Coworker Spend, Budgets &amp; Credential Scopes</h3>
            <p className="panel-desc">
              Live daily spend circuit breakers, sharing scopes, outbound network boundaries, and granted apps per coworker.
            </p>
          </div>
          <span className="pill">{bots.length} coworkers</span>
        </div>

        <div style={{ overflowX: 'auto', marginTop: 10 }}>
          <table className="data-table" style={{ width: '100%', fontSize: 12 }}>
            <thead>
              <tr>
                <th>Coworker</th>
                <th>Owner &amp; Scope</th>
                <th>Daily Spend / Budget</th>
                <th>Network Egress</th>
                <th>Granted Apps &amp; Auth Mode</th>
              </tr>
            </thead>
            <tbody>
              {bots.map((b) => {
                const uRec = usage[`${orgId}:${b.id}`] ?? usage[b.id];
                const spentUsd = uRec?.estimatedUsd ?? 0;
                const totalTokens = (uRec?.inputTokens ?? 0) + (uRec?.outputTokens ?? 0);
                const pct = b.dailyBudgetUsd > 0 ? Math.min(100, Math.round((spentUsd / b.dailyBudgetUsd) * 100)) : 0;
                const botShares = shares.filter((s) => s.botId === b.id);
                const grantedConns = connectors.filter((c) => {
                  const st = c.accessByBot[b.id];
                  return st === 'ready' || st === 'not_connected';
                });
                const owner = userById.get(b.ownerUserId);

                return (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.name}</strong>
                      <div style={{ fontSize: 11, color: '#64748b' }}>
                        {b.kind === 'specialist' ? 'Org Specialist' : 'Personal'}
                        {b.frozen ? ' · FROZEN' : ''}
                      </div>
                    </td>
                    <td>
                      <div>{owner?.displayName ?? b.ownerUserId}</div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 4 }}>
                        {botShares.length === 0 ? (
                          <span className="pill" style={{ fontSize: 10 }}>Private</span>
                        ) : (
                          botShares.map((s) => (
                            <span key={s.id} className="pill" style={{ fontSize: 10 }}>
                              {s.targetType === 'org'
                                ? 'Everyone'
                                : s.targetType === 'group'
                                  ? `@${s.targetId}`
                                  : userById.get(s.targetId)?.displayName ?? s.targetId}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td style={{ minWidth: 160 }}>
                      <div>
                        <strong>${spentUsd.toFixed(4)}</strong> / ${b.dailyBudgetUsd.toFixed(2)}
                      </div>
                      <div style={{ height: 6, background: '#e2e8f0', borderRadius: 999, marginTop: 4, overflow: 'hidden' }}>
                        <div
                          style={{
                            height: '100%',
                            width: `${pct}%`,
                            background: pct >= 85 ? '#dc2626' : pct >= 60 ? '#d97706' : '#16a34a',
                          }}
                        />
                      </div>
                      <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>
                        {totalTokens.toLocaleString()} / {b.dailyBudgetTokens.toLocaleString()} tokens
                      </div>
                    </td>
                    <td>
                      <div>{formatWebAccess(b.egressPolicy)}</div>
                      {b.egressAllowlist && b.egressAllowlist.length > 0 && (
                        <div style={{ fontSize: 11, color: '#64748b' }}>
                          {b.egressAllowlist.slice(0, 3).join(', ')}
                          {b.egressAllowlist.length > 3 ? ` +${b.egressAllowlist.length - 3}` : ''}
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {grantedConns.length === 0 ? (
                          <span style={{ color: '#94a3b8' }}>No apps</span>
                        ) : (
                          grantedConns.map((c) => (
                            <span key={c.id} className="pill" style={{ fontSize: 10 }}>
                              {c.name} ({c.authMode === 'user_oauth_obo' ? 'OBO' : 'Service'})
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* 2. Paginated Compliance & Audit Explorer */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Compliance &amp; Audit Explorer</h3>
            <p className="panel-desc">
              Search and filter every tamper-evident Grantbound decision across users, coworkers, routines, and handoffs.
            </p>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <span
              className="pill"
              style={{
                background: chainResult.valid ? '#dcfce7' : '#fee2e2',
                color: chainResult.valid ? '#166534' : '#991b1b',
              }}
            >
              {chainResult.valid ? `SHA-256 Chain Valid (${chainResult.checked})` : 'Chain Mismatch!'}
            </span>
            {canReadOrgAudit && (
              <>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={verifying}
                  onClick={() => void handleVerifyChain()}
                >
                  {verifying ? 'Verifying…' : 'Verify Full Chain'}
                </button>
                <a className="btn-secondary btn-sm" href={`/api/v1/orgs/${encodeURIComponent(orgId)}/audit/export.csv`}>
                  CSV
                </a>
                <a className="btn-secondary btn-sm" href={`/api/v1/orgs/${encodeURIComponent(orgId)}/audit/export.ocsf`}>
                  OCSF
                </a>
                <a className="btn-secondary btn-sm" href={`/api/v1/orgs/${encodeURIComponent(orgId)}/audit/export.cef`}>
                  CEF
                </a>
              </>
            )}
          </div>
        </div>

        {/* Filters */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void fetchAuditPage(false);
          }}
          style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: 8, marginTop: 12, alignItems: 'center' }}
        >
          <input
            type="search"
            placeholder="Search summary or action…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select value={filterActorId} onChange={(e) => setFilterActorId(e.target.value)}>
            <option value="">All Users</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.displayName}
              </option>
            ))}
          </select>
          <select value={filterBotId} onChange={(e) => setFilterBotId(e.target.value)}>
            <option value="">All Coworkers</option>
            {bots.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
          <select value={filterDecision} onChange={(e) => setFilterDecision(e.target.value)}>
            <option value="">All Outcomes</option>
            <option value="allowed">Allowed</option>
            <option value="approved">Approved</option>
            <option value="pending_approval">Waiting Approval</option>
            <option value="denied">Denied</option>
            <option value="killed">Stopped / Killed</option>
            <option value="reversed">Undone / Reversed</option>
          </select>
          <select value={filterInitiator} onChange={(e) => setFilterInitiator(e.target.value)}>
            <option value="">All Triggers</option>
            <option value="person">Person</option>
            <option value="routine">Scheduled Routine</option>
            <option value="webhook">Webhook</option>
            <option value="handoff">Coworker Handoff</option>
            <option value="directory_scim">SCIM Directory</option>
          </select>
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              checked={guardrailOnly}
              onChange={(e) => setGuardrailOnly(e.target.checked)}
            />
            Guardrail only
          </label>
          <button type="submit" className="btn-primary btn-sm" disabled={loading}>
            {loading ? 'Searching…' : 'Apply Filters'}
          </button>
        </form>

        <div style={{ overflowX: 'auto', marginTop: 12 }}>
          <table className="data-table" style={{ width: '100%', fontSize: 12 }}>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Actor / Trigger</th>
                <th>Coworker &amp; Action</th>
                <th>Outcome</th>
                <th>Summary</th>
                <th>Undo</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: '#64748b', padding: 18 }}>
                    {loading ? 'Loading audit trail…' : 'No matching audit events.'}
                  </td>
                </tr>
              ) : (
                events.map((ev) => {
                  const actor = userById.get(ev.actorId);
                  const bot = ev.botId ? botById.get(ev.botId) : undefined;
                  const decLabel = formatDecision(ev.decision);
                  const decTone =
                    ev.decision === 'denied' || ev.decision === 'killed'
                      ? 'red'
                      : ev.decision === 'pending_approval'
                        ? 'amber'
                        : ev.decision === 'reversed'
                          ? 'blue'
                          : 'green';
                  const cp = ev.checkpointId ? cpById.get(ev.checkpointId) : undefined;
                  return (
                    <tr key={ev.id}>
                      <td style={{ color: '#64748b' }}>#{ev.seq}</td>
                      <td style={{ whiteSpace: 'nowrap', color: '#64748b' }}>
                        {new Date(ev.createdAt).toLocaleString()}
                      </td>
                      <td>
                        <div>{actor?.displayName ?? ev.actorId}</div>
                        <div style={{ fontSize: 11, color: '#64748b' }}>{formatInitiator(ev.initiatorKind)}</div>
                      </td>
                      <td>
                        <div>{bot?.name ?? 'System'}</div>
                        <div style={{ fontSize: 11, color: '#64748b' }}>{getCapabilityMeta(ev.capability).shortLabel}</div>
                      </td>
                      <td>
                        <span className={`pill pill-${decTone}`} style={{ fontSize: 11 }}>
                          {decLabel}
                        </span>
                        {ev.guardrailTriggered && (
                          <div style={{ fontSize: 10, color: '#b45309', marginTop: 2 }}>Guardrail active</div>
                        )}
                      </td>
                      <td style={{ maxWidth: 320 }}>
                        <div>{ev.summary}</div>
                        <code style={{ fontSize: 10, color: '#94a3b8' }}>{ev.eventHash.slice(0, 14)}…</code>
                      </td>
                      <td>
                        {ev.checkpointId && cp && !cp.revertedAt ? (
                          <button
                            type="button"
                            className="btn-secondary btn-sm"
                            onClick={() => void onRevertCheckpoint(ev.checkpointId!)}
                          >
                            Undo
                          </button>
                        ) : ev.checkpointId && cp?.revertedAt ? (
                          <span style={{ fontSize: 11, color: '#64748b' }}>Reverted</span>
                        ) : (
                          '—'
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {hasMore && nextBeforeSeq && (
          <div style={{ marginTop: 12, textAlign: 'center' }}>
            <button
              type="button"
              className="btn-secondary btn-sm"
              disabled={loading}
              onClick={() => void fetchAuditPage(true, nextBeforeSeq)}
            >
              {loading ? 'Loading…' : 'Load Older Audit Events'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
