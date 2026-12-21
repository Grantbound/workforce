import { lazy, Suspense, useEffect, useState } from 'react';
import { orgApiPath } from '../api';
import { formatDecision, formatInitiator, formatPolicyMode, getCapabilityMeta } from '../friendly';
import type { Checkpoint, ModelEndpoint, PolicySimulation, WorkspaceState } from '../types';

const AuditAndSpendView = lazy(() =>
  import('./AuditAndSpendView').then((m) => ({ default: m.AuditAndSpendView })),
);

export interface SecurityPanelProps {
  state: WorkspaceState;
  userId: string;
  activeModel?: ModelEndpoint;
  checkpointById: Map<string, Checkpoint>;
  unattendedBlocked: number;
  canReadOrgAudit: boolean;
  canWriteWorkspace: boolean;
  onRevertCheckpoint: (checkpointId: string) => Promise<void>;
  onNotify: (msg: string) => void;
}

export function SecurityPanel(props: SecurityPanelProps) {
  const {
    state,
    userId,
    activeModel,
    checkpointById,
    unattendedBlocked,
    canReadOrgAudit,
    canWriteWorkspace,
    onRevertCheckpoint,
    onNotify,
  } = props;

  const [policySearch, setPolicySearch] = useState('');
  const [showAllMatrix, setShowAllMatrix] = useState(false);
  const [showAllRecentAudit, setShowAllRecentAudit] = useState(false);
  const [automaticOnly, setAutomaticOnly] = useState(false);

  const [simBotId, setSimBotId] = useState(() => state.bots[0]?.id ?? '');
  const [simCapability, setSimCapability] = useState('workspace_write');
  const [simInitiator, setSimInitiator] = useState<'person' | 'routine' | 'handoff'>('routine');
  const [simGuardrail, setSimGuardrail] = useState(true);
  const [simResult, setSimResult] = useState<PolicySimulation | null>(null);

  useEffect(() => {
    if (state.bots.length > 0 && (!simBotId || !state.bots.some((b) => b.id === simBotId))) {
      setSimBotId(state.bots[0]!.id);
    }
  }, [state.bots, simBotId]);

  const filteredMatrix = state.policyMatrix.filter((row) => {
    const meta = getCapabilityMeta(row.capability);
    return `${row.botName} ${meta.shortLabel} ${meta.category} ${row.capability}`
      .toLowerCase()
      .includes(policySearch.toLowerCase());
  });

  const filteredAudit = automaticOnly
    ? state.auditEvents.filter((e) => e.initiatorKind !== 'person')
    : state.auditEvents;

  async function runSimulation() {
    const res = await fetch(orgApiPath('/policies/simulate', state.orgId), {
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
      onNotify(`Could not test safety rule: ${err.detail ?? 'Request failed'}`);
    }
  }

  return (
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
              href={orgApiPath('/audit/export.csv', state.orgId)}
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
                  {[
                    'workspace_list',
                    'workspace_grep',
                    'workspace_read',
                    'workspace_write',
                    'workspace_edit',
                    'workspace_delete',
                    'mail_send',
                    'computer_navigate',
                    'computer_shell',
                    'connector_invoke',
                    'bot_handoff',
                    'propose_memory',
                    'workforce_admin_read',
                    'workforce_admin_routine',
                    'workforce_admin_high_risk',
                  ].map((c) => (
                    <option key={c} value={c}>
                      {getCapabilityMeta(c).shortLabel}
                    </option>
                  ))}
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
                          <button className="btn btn-secondary btn-sm" onClick={() => void onRevertCheckpoint(cp.id)}>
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
            onRevertCheckpoint={onRevertCheckpoint}
            onNotify={onNotify}
          />
        </Suspense>
      </div>
    </div>
  );
}
