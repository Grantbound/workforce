import { useEffect, useState } from 'react';
import { workforceApi } from '../api';
import type { Bot, SubagentLimitsConfig, SubagentRunRecord } from '../types';

export interface SubagentInspectorProps {
  subagents: SubagentRunRecord[];
  selectedSubagentId?: string;
  leadBot?: Bot;
  canWriteWorkspace: boolean;
  canManageLeadBot: boolean;
  onSelectSubagent: (id: string) => void;
  onStopSubagent: (id: string) => Promise<void>;
  onClose: () => void;
  onRefreshState: () => Promise<void>;
  onNotify: (msg: string) => void;
}

function statusPillClass(status: SubagentRunRecord['status']): string {
  if (status === 'completed') return 'pill-green';
  if (status === 'running' || status === 'revising') return 'pill-blue';
  if (status === 'stopped') return 'pill-amber';
  return 'pill-red';
}

function statusLabel(sa: SubagentRunRecord): string {
  if (sa.status === 'running') return 'Running';
  if (sa.status === 'revising') return 'Revising';
  if (sa.status === 'completed') return sa.reviewVerdict ? `Done · ${sa.reviewVerdict}` : 'Done';
  if (sa.status === 'stopped') return 'Stopped';
  return 'Failed';
}

export function SubagentInspector(props: SubagentInspectorProps) {
  const {
    subagents,
    selectedSubagentId,
    leadBot,
    canWriteWorkspace,
    canManageLeadBot,
    onSelectSubagent,
    onStopSubagent,
    onClose,
    onRefreshState,
    onNotify,
  } = props;

  const [stoppingId, setStoppingId] = useState<string | null>(null);
  const [limitsOpen, setLimitsOpen] = useState(false);

  const active =
    subagents.find((s) => s.id === selectedSubagentId) ??
    subagents[0];

  const [limitsDraft, setLimitsDraft] = useState<SubagentLimitsConfig>(() => ({
    enabled: leadBot?.subagentLimits?.enabled ?? true,
    maxParallel: leadBot?.subagentLimits?.maxParallel ?? 4,
    maxDepth: 0,
    maxTurnsPerSubagent: leadBot?.subagentLimits?.maxTurnsPerSubagent ?? 6,
    allowReviewerLoop: leadBot?.subagentLimits?.allowReviewerLoop ?? true,
    maxReviewerRevisions: leadBot?.subagentLimits?.maxReviewerRevisions ?? 2,
  }));
  const [savingLimits, setSavingLimits] = useState(false);

  useEffect(() => {
    if (leadBot?.subagentLimits) {
      setLimitsDraft({
        enabled: leadBot.subagentLimits.enabled,
        maxParallel: leadBot.subagentLimits.maxParallel,
        maxDepth: 0,
        maxTurnsPerSubagent: leadBot.subagentLimits.maxTurnsPerSubagent,
        allowReviewerLoop: leadBot.subagentLimits.allowReviewerLoop,
        maxReviewerRevisions: leadBot.subagentLimits.maxReviewerRevisions,
      });
    }
  }, [leadBot?.id, leadBot?.subagentLimits]);

  async function handleSaveLimits() {
    if (!leadBot) return;
    setSavingLimits(true);
    try {
      const { ok, data } = await workforceApi.updateBotSubagentLimits(leadBot.id, limitsDraft);
      if (ok) {
        onNotify(`Updated subagent limits for ${leadBot.name}.`);
        setLimitsOpen(false);
        await onRefreshState();
      } else {
        onNotify(data.detail ?? 'Could not save subagent limits.');
      }
    } finally {
      setSavingLimits(false);
    }
  }

  return (
    <aside className="w5-subagent-pane" aria-label="Subagent Inspector">
      <div className="w5-pane-head">
        <div>
          <strong style={{ fontSize: 13.5 }}>Subagents ({subagents.length})</strong>
          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
            Attenuated non-redelegable helpers (max depth 0)
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          {leadBot && canManageLeadBot && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setLimitsOpen(true)}>
              Limits
            </button>
          )}
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      {subagents.length === 0 ? (
        <div style={{ padding: 20, fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>
          No subagent helpers have run in this thread yet. When a Task plan runs parallel steps, each helper appears here with its isolated workspace, attenuated permissions, and activity log.
        </div>
      ) : (
        <>
          <div className="w5-subagent-tabs" role="tablist">
            {subagents.map((sa) => (
              <button
                key={sa.id}
                type="button"
                role="tab"
                aria-selected={active?.id === sa.id}
                className={`w5-subagent-tab ${active?.id === sa.id ? 'active' : ''}`}
                onClick={() => onSelectSubagent(sa.id)}
              >
                <span className={`w5-dot ${sa.status}`} />
                <span>{sa.name}</span>
              </button>
            ))}
          </div>

          {active && (
            <div className="w5-subagent-body">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                <div>
                  <div style={{ fontSize: 14, fontWeight: 600 }}>{active.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                    Role: {active.role === 'reviewer' ? 'Read-only Reviewer' : 'Worker Helper'}
                  </div>
                </div>
                <span className={`pill ${statusPillClass(active.status)}`}>{statusLabel(active)}</span>
              </div>

              <div className="w5-detail-block">
                <div className="w5-section-label">Objective</div>
                <div style={{ fontSize: 12.5, lineHeight: 1.5 }}>{active.objective}</div>
              </div>

              <div className="w5-detail-block">
                <div className="w5-section-label">Isolated Workspace</div>
                <div className="w5-mono-box">
                  {active.workspacePath} · {active.isolationMode === 'git_worktree' ? 'Git Worktree' : 'Isolated Sandbox Dir'}
                </div>
              </div>

              <div className="w5-detail-block">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div className="w5-section-label" style={{ marginBottom: 0 }}>Grantbound Permissions</div>
                  <span style={{ fontSize: 11, color: active.grantsRevoked ? '#15803d' : 'var(--text-muted)' }}>
                    {active.grantsRevoked ? 'Grants revoked on exit' : 'Scoped grants active'}
                  </span>
                </div>
                <div style={{ marginTop: 8 }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Allowed ({active.allowedCapabilities.length})</div>
                  <div className="w5-cap-list">
                    {active.allowedCapabilities.length === 0 ? (
                      <span className="pill pill-slate">Analysis only</span>
                    ) : (
                      active.allowedCapabilities.map((c) => (
                        <span key={c} className="pill pill-green">{c}</span>
                      ))
                    )}
                  </div>
                </div>
                <div style={{ marginTop: 8 }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>Blocked ({active.blockedCapabilities.length})</div>
                  <div className="w5-cap-list">
                    {active.blockedCapabilities.slice(0, 8).map((c) => (
                      <span key={c} className="pill pill-slate">{c}</span>
                    ))}
                  </div>
                </div>
                {active.guardrailTriggered && (
                  <div style={{ marginTop: 8, fontSize: 11.5, color: '#b45309' }}>
                    Priority-50 External-Input Guardrail active (propagated bidirectionally with parent thread).
                  </div>
                )}
              </div>

              {active.outputSummary && (
                <div className="w5-detail-block">
                  <div className="w5-section-label">Output Summary</div>
                  <div style={{ fontSize: 12.5, lineHeight: 1.5, whiteSpace: 'pre-wrap' }}>{active.outputSummary}</div>
                </div>
              )}

              <div className="w5-detail-block">
                <div className="w5-section-label">Activity Log</div>
                <div className="w5-log-list">
                  {active.logs.map((entry, idx) => (
                    <div key={`${entry.at}_${idx}`} className="w5-log-row">
                      <span className="w5-log-time">
                        {new Date(entry.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                      </span>
                      <span className="w5-log-text">{entry.summary}</span>
                    </div>
                  ))}
                </div>
              </div>

              {canWriteWorkspace && (active.status === 'running' || active.status === 'revising') && (
                <div style={{ paddingTop: 8, borderTop: '1px solid var(--border)' }}>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={stoppingId === active.id}
                    onClick={async () => {
                      setStoppingId(active.id);
                      try {
                        await onStopSubagent(active.id);
                      } finally {
                        setStoppingId(null);
                      }
                    }}
                  >
                    {stoppingId === active.id ? 'Stopping…' : 'Stop This Subagent'}
                  </button>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {limitsOpen && leadBot && (
        <div className="modal-backdrop" onClick={() => setLimitsOpen(false)} role="dialog" aria-modal="true">
          <div className="modal-sheet" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 460 }}>
            <h2 style={{ margin: '0 0 6px', fontSize: 16 }}>Subagent Permissions &amp; Limits — {leadBot.name}</h2>
            <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--text-muted)' }}>
              Subagents always inherit a strict subset of {leadBot.name}&apos;s capabilities and can never spawn nested subagents (max depth 0).
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={limitsDraft.enabled}
                  onChange={(e) => setLimitsDraft((p) => ({ ...p, enabled: e.target.checked }))}
                />
                <span>Allow {leadBot.name} to spawn parallel subagent helpers</span>
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
                <span>Max parallel subagents (1–8)</span>
                <input
                  type="number"
                  min={1}
                  max={8}
                  value={limitsDraft.maxParallel}
                  onChange={(e) => setLimitsDraft((p) => ({ ...p, maxParallel: Number(e.target.value) || 1 }))}
                />
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
                <span>Max turns per subagent (1–12)</span>
                <input
                  type="number"
                  min={1}
                  max={12}
                  value={limitsDraft.maxTurnsPerSubagent}
                  onChange={(e) => setLimitsDraft((p) => ({ ...p, maxTurnsPerSubagent: Number(e.target.value) || 4 }))}
                />
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={limitsDraft.allowReviewerLoop}
                  onChange={(e) => setLimitsDraft((p) => ({ ...p, allowReviewerLoop: e.target.checked }))}
                />
                <span>Enable read-only Reviewer check (up to {limitsDraft.maxReviewerRevisions} revision passes)</span>
              </label>

              <div className="w5-mono-box">
                Fixed Grantbound Invariant: maxDepth = 0 (non-redelegable) · Grants auto-revoked on exit
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setLimitsOpen(false)}>
                  Cancel
                </button>
                <button type="button" className="btn btn-primary" disabled={savingLimits} onClick={() => void handleSaveLimits()}>
                  {savingLimits ? 'Saving…' : 'Save Limits'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </aside>
  );
}
