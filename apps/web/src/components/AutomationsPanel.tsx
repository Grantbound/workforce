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
                            <button className="btn btn-primary btn-sm" onClick={() => onReviewMemory(m.id, 'approved')}>
                              Approve
                            </button>
                            <button className="btn btn-secondary btn-sm" onClick={() => onReviewMemory(m.id, 'paused')}>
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
  );
}
