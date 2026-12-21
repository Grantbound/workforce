import { useEffect, useState } from 'react';
import { orgApiPath } from '../api';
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
  receiptId?: string;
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
  canWriteWorkspace?: boolean;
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
    canWriteWorkspace = true,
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
  const [filterCapability, setFilterCapability] = useState('');
  const [filterFrom, setFilterFrom] = useState('');
  const [filterTo, setFilterTo] = useState('');
  const [guardrailOnly, setGuardrailOnly] = useState(false);

  const [chainResult, setChainResult] = useState<{ valid: boolean; checked: number }>(auditChainSummary);
  const [verifying, setVerifying] = useState(false);
  const [archivingS3, setArchivingS3] = useState(false);
  const [reversingReceiptId, setReversingReceiptId] = useState<string | null>(null);

  useEffect(() => {
    setChainResult(auditChainSummary);
  }, [auditChainSummary]);

  function buildFilterParams(extra?: Record<string, string>): URLSearchParams {
    const qs = new URLSearchParams(extra);
    if (q.trim()) qs.set('q', q.trim());
    if (filterActorId) qs.set('actorId', filterActorId);
    if (filterBotId) qs.set('botId', filterBotId);
    if (filterDecision) qs.set('decision', filterDecision);
    if (filterInitiator) qs.set('initiatorKind', filterInitiator);
    if (filterCapability.trim()) qs.set('capability', filterCapability.trim());
    if (filterFrom) qs.set('from', `${filterFrom}T00:00:00.000Z`);
    if (filterTo) qs.set('to', `${filterTo}T23:59:59.999Z`);
    if (guardrailOnly) qs.set('guardrailOnly', '1');
    return qs;
  }

  function exportHref(ext: 'csv' | 'ocsf' | 'cef' | 'json'): string {
    const qs = buildFilterParams().toString();
    return `${orgApiPath(`/audit/export.${ext}`, orgId)}${qs ? `?${qs}` : ''}`;
  }

  async function fetchAuditPage(append: boolean, beforeSeq?: number) {
    setLoading(true);
    try {
      const qs = buildFilterParams({ limit: '50' });
      if (beforeSeq) qs.set('beforeSeq', String(beforeSeq));

      const res = await fetch(orgApiPath(`/audit?${qs.toString()}`, orgId));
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
  }, [filterActorId, filterBotId, filterDecision, filterInitiator, filterCapability, filterFrom, filterTo, guardrailOnly]);

  async function handleVerifyChain() {
    setVerifying(true);
    try {
      const res = await fetch(orgApiPath('/audit/verify', orgId));
      if (res.ok) {
        const data = (await res.json()) as { auditChain: { valid: boolean; checked: number } };
        setChainResult(data.auditChain);
        onNotify(
          data.auditChain.valid
            ? `Verified SHA-256 hash chain across ${data.auditChain.checked} audit events.`
            : 'WARNING: Audit hash chain integrity check failed!',
        );
      } else {
        onNotify('Could not verify audit hash chain.');
      }
    } finally {
      setVerifying(false);
    }
  }

  async function handleArchiveS3() {
    setArchivingS3(true);
    try {
      const res = await fetch(orgApiPath('/audit/archive-s3', orgId), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ limit: 5000 }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        archived?: { bucket?: string; key?: string; eventCount?: number };
        detail?: string;
        error?: string;
      };
      if (res.ok) {
        const info = data.archived;
        onNotify(
          info?.key
            ? `Archived ${info.eventCount ?? 0} audit event(s) to S3 WORM (${info.bucket ?? 's3'}/${info.key}).`
            : 'Archived audit log to S3 WORM storage.',
        );
      } else {
        onNotify(`Could not archive to S3 WORM: ${data.detail ?? data.error ?? 'S3 archiver not configured'}`);
      }
    } finally {
      setArchivingS3(false);
    }
  }

  async function handleUndo(checkpointId: string) {
    await onRevertCheckpoint(checkpointId);
    await fetchAuditPage(false);
  }

  async function handleReverseReceipt(receiptId: string) {
    if (!window.confirm(`Reverse Grantbound receipt ${receiptId}?`)) return;
    setReversingReceiptId(receiptId);
    try {
      const res = await fetch(orgApiPath(`/receipts/${encodeURIComponent(receiptId)}/reverse`, orgId), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = (await res.json().catch(() => ({}))) as { detail?: string; error?: string };
      if (res.ok) {
        onNotify(`Reversed receipt ${receiptId}.`);
        await fetchAuditPage(false);
      } else {
        onNotify(`Could not reverse receipt: ${data.detail ?? data.error ?? 'Not reversible or permission denied'}`);
      }
    } finally {
      setReversingReceiptId(null);
    }
  }

  const userById = new Map(users.map((u) => [u.id, u]));
  const botById = new Map(bots.map((b) => [b.id, b]));
  const cpById = new Map(checkpoints.map((c) => [c.id, c]));
  const hasActiveFilters = Boolean(
    q.trim() || filterActorId || filterBotId || filterDecision || filterInitiator || filterCapability || filterFrom || filterTo || guardrailOnly,
  );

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

        <div className="table-scroll" style={{ marginTop: 10 }}>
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
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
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
                      <div style={{ height: 6, background: 'var(--border-subtle)', borderRadius: 999, marginTop: 4, overflow: 'hidden' }}>
                        <div
                          style={{
                            height: '100%',
                            width: `${pct}%`,
                            background: pct >= 85 ? '#dc2626' : pct >= 60 ? '#d97706' : '#16a34a',
                          }}
                        />
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                        {totalTokens.toLocaleString()} / {b.dailyBudgetTokens.toLocaleString()} tokens
                      </div>
                    </td>
                    <td>
                      <div>{formatWebAccess(b.egressPolicy)}</div>
                      {b.egressAllowlist && b.egressAllowlist.length > 0 && (
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {b.egressAllowlist.slice(0, 3).join(', ')}
                          {b.egressAllowlist.length > 3 ? ` +${b.egressAllowlist.length - 3}` : ''}
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {grantedConns.length === 0 ? (
                          <span style={{ color: 'var(--text-muted)' }}>No apps</span>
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
              Search, filter, and stream full tamper-evident Grantbound audit logs (zero truncation, with SHA-256 hash chain).
              {hasActiveFilters ? ' Export buttons below include your active filters.' : ''}
            </p>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <span className={`pill ${chainResult.valid ? 'pill-green' : 'pill-red'}`}>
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
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={archivingS3}
                  onClick={() => void handleArchiveS3()}
                  title="Archive tamper-evident audit ledger to S3 / MinIO WORM Object Lock"
                >
                  {archivingS3 ? 'Archiving…' : 'Archive Audit to S3 WORM'}
                </button>
                <a className="btn-secondary btn-sm" href={exportHref('csv')} download={`grantbound-audit-${orgId}.csv`}>
                  CSV
                </a>
                <a className="btn-secondary btn-sm" href={exportHref('ocsf')} download={`grantbound-audit-${orgId}.ocsf.ndjson`}>
                  OCSF
                </a>
                <a className="btn-secondary btn-sm" href={exportHref('cef')} download={`grantbound-audit-${orgId}.cef.log`}>
                  CEF
                </a>
                <a className="btn-secondary btn-sm" href={exportHref('json')} download={`grantbound-audit-${orgId}.json`}>
                  JSON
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
            aria-label="Search audit events"
            placeholder="Search summary or action…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select aria-label="Filter by user" value={filterActorId} onChange={(e) => setFilterActorId(e.target.value)}>
            <option value="">All Users</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.displayName}
              </option>
            ))}
          </select>
          <select aria-label="Filter by coworker" value={filterBotId} onChange={(e) => setFilterBotId(e.target.value)}>
            <option value="">All Coworkers</option>
            {bots.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
          <select aria-label="Filter by action" value={filterCapability} onChange={(e) => setFilterCapability(e.target.value)}>
            <option value="">All Actions</option>
            <option value="workspace_read">Read Files</option>
            <option value="workspace_write">Write Files</option>
            <option value="workspace_delete">Delete Files</option>
            <option value="mail_send">Send Email</option>
            <option value="computer_navigate">Browse Web</option>
            <option value="computer_shell">Run Commands</option>
            <option value="connector_invoke">Connected App</option>
            <option value="bot_handoff">Coworker Handoff</option>
            <option value="audit.export">Audit Exports</option>
          </select>
          <select aria-label="Filter by outcome" value={filterDecision} onChange={(e) => setFilterDecision(e.target.value)}>
            <option value="">All Outcomes</option>
            <option value="allowed">Allowed</option>
            <option value="approved">Approved</option>
            <option value="pending_approval">Waiting Approval</option>
            <option value="denied">Denied</option>
            <option value="killed">Stopped / Killed</option>
            <option value="reversed">Undone / Reversed</option>
          </select>
          <select aria-label="Filter by trigger" value={filterInitiator} onChange={(e) => setFilterInitiator(e.target.value)}>
            <option value="">All Triggers</option>
            <option value="person">Person</option>
            <option value="routine">Scheduled Routine</option>
            <option value="webhook">Webhook</option>
            <option value="handoff">Coworker Handoff</option>
            <option value="directory_scim">SCIM Directory</option>
          </select>
          <input
            type="date"
            aria-label="From date"
            title="Start date (UTC)"
            value={filterFrom}
            onChange={(e) => setFilterFrom(e.target.value)}
          />
          <input
            type="date"
            aria-label="To date"
            title="End date (UTC)"
            value={filterTo}
            onChange={(e) => setFilterTo(e.target.value)}
          />
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              checked={guardrailOnly}
              onChange={(e) => setGuardrailOnly(e.target.checked)}
            />
            Guardrail only
          </label>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="submit" className="btn-primary btn-sm" disabled={loading}>
              {loading ? 'Searching…' : 'Apply Filters'}
            </button>
            {hasActiveFilters && (
              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={() => {
                  setQ('');
                  setFilterActorId('');
                  setFilterBotId('');
                  setFilterDecision('');
                  setFilterInitiator('');
                  setFilterCapability('');
                  setFilterFrom('');
                  setFilterTo('');
                  setGuardrailOnly(false);
                }}
              >
                Reset
              </button>
            )}
          </div>
        </form>

        <div className="table-scroll" style={{ marginTop: 12 }}>
          <table className="data-table" style={{ width: '100%', fontSize: 12 }}>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Actor / Trigger</th>
                <th>Coworker &amp; Action</th>
                <th>Outcome</th>
                <th>Summary</th>
                <th>Undo / Reverse</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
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
                  const canReverseReceipt = Boolean(
                    canWriteWorkspace &&
                      ev.receiptId &&
                      ev.decision !== 'reversed' &&
                      ev.decision !== 'denied' &&
                      ev.decision !== 'killed' &&
                      ev.decision !== 'pending_approval',
                  );
                  return (
                    <tr key={ev.id}>
                      <td style={{ color: 'var(--text-muted)' }}>#{ev.seq}</td>
                      <td style={{ whiteSpace: 'nowrap', color: 'var(--text-muted)' }}>
                        {new Date(ev.createdAt).toLocaleString()}
                      </td>
                      <td>
                        <div>{actor?.displayName ?? ev.actorId}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{formatInitiator(ev.initiatorKind)}</div>
                      </td>
                      <td>
                        <div>{bot?.name ?? 'System'}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{getCapabilityMeta(ev.capability).shortLabel}</div>
                      </td>
                      <td>
                        <span className={`pill pill-${decTone}`} style={{ fontSize: 11 }}>
                          {decLabel}
                        </span>
                        {ev.guardrailTriggered && (
                          <div style={{ fontSize: 10, color: 'var(--accent-amber)', marginTop: 2 }}>Guardrail active</div>
                        )}
                      </td>
                      <td style={{ maxWidth: 320 }}>
                        <div>{ev.summary}</div>
                        <code style={{ fontSize: 10, color: 'var(--text-muted)' }}>{ev.eventHash.slice(0, 14)}…</code>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                          {canWriteWorkspace && ev.checkpointId && cp && !cp.revertedAt ? (
                            <button
                              type="button"
                              className="btn-secondary btn-sm"
                              onClick={() => void handleUndo(ev.checkpointId!)}
                            >
                              Undo
                            </button>
                          ) : ev.checkpointId && cp?.revertedAt ? (
                            <span style={{ fontSize: 11, color: 'var(--accent-emerald)', fontWeight: 600 }}>Reverted</span>
                          ) : null}
                          {canReverseReceipt && ev.receiptId ? (
                            <button
                              type="button"
                              className="btn-secondary btn-sm"
                              disabled={reversingReceiptId === ev.receiptId}
                              onClick={() => void handleReverseReceipt(ev.receiptId!)}
                            >
                              {reversingReceiptId === ev.receiptId ? 'Reversing…' : 'Reverse Receipt'}
                            </button>
                          ) : !ev.checkpointId ? (
                            '—'
                          ) : null}
                        </div>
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
