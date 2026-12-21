import { orgApiPath } from '../api';
import type { Bot, Memory, Routine, WorkspaceState } from '../types';

export interface AutomationsPanelProps {
  state: WorkspaceState;
  userId: string;
  botById: Map<string, Bot>;
  pendingMemories: Memory[];
  isAdmin: boolean;
  isSecurityAdmin: boolean;
  canWriteWorkspace: boolean;
  onOpenNewRoutine: () => void;
  onOpenEditRoutine: (r: Routine) => void;
  onRunRoutineNow: (routineId: string) => void;
  onToggleRoutine: (r: Routine) => void;
  onDeleteRoutine: (r: Routine) => void;
  onReviewMemory: (id: string, status: 'approved' | 'paused') => void;
  onDeleteMemory: (m: Memory) => void;
}

export function AutomationsPanel(props: AutomationsPanelProps) {
  const {
    state,
    userId,
    botById,
    pendingMemories,
    isAdmin,
    isSecurityAdmin,
    canWriteWorkspace,
    onOpenNewRoutine,
    onOpenEditRoutine,
    onRunRoutineNow,
    onToggleRoutine,
    onDeleteRoutine,
    onReviewMemory,
    onDeleteMemory,
  } = props;

  return (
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
            onClick={onOpenNewRoutine}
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
                        ? `Webhook: POST ${origin}${orgApiPath(`/webhooks/routines/${encodeURIComponent(r.id)}`, state.orgId)}`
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
                        {(r.mode === 'notify_only' || r.onlyIf || r.untilCriteria) && (
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 3 }}>
                            {r.mode === 'notify_only' ? 'Notify only' : 'Act'}
                            {r.onlyIf ? ` · Only if ${r.onlyIf.field} ${r.onlyIf.operator} "${r.onlyIf.value}"` : ''}
                            {r.untilCriteria ? ` · Until: ${r.untilCriteria}` : ''}
                          </div>
                        )}
                        {r.lastError && (
                          <div style={{ fontSize: 11, color: 'var(--accent-red)', marginTop: 2 }}>{r.lastError}</div>
                        )}
                      </td>
                      <td>${r.maxDailyUsd.toFixed(2)}/day</td>
                      <td>
                        <span className={`pill ${r.goalCompletedAt ? 'pill-blue' : r.enabled ? 'pill-green' : 'pill-slate'}`}>
                          {r.goalCompletedAt ? 'Goal Met' : r.enabled ? 'Active' : 'Paused'}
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
                            <button className="btn btn-primary btn-sm" onClick={() => onRunRoutineNow(r.id)}>
                              Run Now
                            </button>
                            <button className="btn btn-secondary btn-sm" onClick={() => onOpenEditRoutine(r)}>
                              Edit
                            </button>
                            <button className="btn btn-secondary btn-sm" onClick={() => onToggleRoutine(r)}>
                              {r.enabled ? 'Pause' : 'Resume'}
                            </button>
                            <button className="btn btn-danger-outline btn-sm" onClick={() => onDeleteRoutine(r)}>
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
              Review, pause, re-approve, or permanently delete facts coworkers have saved (GDPR erasure supported).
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
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {state.memories.map((m) => {
                  const canManageMemory =
                    isSecurityAdmin || (canWriteWorkspace && m.scope === 'personal' && m.ownerUserId === userId);
                  return (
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
                        {canManageMemory ? (
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                            {m.status !== 'approved' && (
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                onClick={() => onReviewMemory(m.id, 'approved')}
                              >
                                Approve
                              </button>
                            )}
                            {m.status !== 'paused' && (
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => onReviewMemory(m.id, 'paused')}
                              >
                                Pause
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-sm"
                              onClick={() => onDeleteMemory(m)}
                              title="Permanently delete this saved knowledge item"
                            >
                              Delete
                            </button>
                          </div>
                        ) : (
                          <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {m.status === 'pending_review' ? 'Awaiting admin/owner review' : 'Managed by admin/owner'}
                          </span>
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
    </div>
  );
}
