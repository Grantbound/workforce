import { useMemo, useState } from 'react';
import { formatApprovalTitle } from '../friendly';
import type {
  Approval,
  HumanDecision,
  WatchtowerNeedsYouItem,
  WatchtowerOtherWorkItem,
  WatchtowerRunningItem,
  WatchtowerSnapshot,
} from '../types';
import { BotAvatar } from './BotAvatar';

type WatchtowerTab = 'needs_you' | 'running' | 'others';

export interface WatchtowerViewProps {
  watchtower?: WatchtowerSnapshot;
  canWriteWorkspace: boolean;
  resolvingId: string | null;
  canApproveItem: (ap: Approval) => { ok: boolean; reason?: string };
  onOpenVisibility: () => void;
  onOpenThread: (channelId: string) => void;
  onOpenComputer: (channelId: string) => void;
  onResolveApproval: (ap: Approval, decision: 'approve' | 'deny') => void;
  onApproveTaskPlan: (taskId: string) => Promise<void>;
  onResolveDecision: (decisionId: string, payload: { selectedOptionId?: string; freeformText?: string }) => Promise<void>;
  onResolveTakeover: (takeoverId: string) => Promise<void>;
  onStopRun: (runId: string) => Promise<void>;
  onStopTask: (taskId: string) => Promise<void>;
}

function visibilityLabel(v: string): string {
  if (v === 'none') return 'Private';
  if (v === 'metadata') return 'Status only';
  if (v === 'read') return 'Read only';
  return 'Read & reply';
}

export function WatchtowerView(props: WatchtowerViewProps) {
  const {
    watchtower,
    canWriteWorkspace,
    resolvingId,
    canApproveItem,
    onOpenVisibility,
    onOpenThread,
    onOpenComputer,
    onResolveApproval,
    onApproveTaskPlan,
    onResolveDecision,
    onResolveTakeover,
    onStopRun,
    onStopTask,
  } = props;

  const [subTab, setSubTab] = useState<WatchtowerTab>('needs_you');
  const [selectedId, setSelectedId] = useState<string>('');
  const [freeformReply, setFreeformReply] = useState('');
  const [actionBusy, setActionBusy] = useState(false);

  const needsYou = watchtower?.needsYou ?? [];
  const runningNow = watchtower?.runningNow ?? [];
  const workingForOthers = watchtower?.workingForOthers ?? [];

  const activeList = useMemo(() => {
    if (subTab === 'needs_you') return needsYou;
    if (subTab === 'running') return runningNow;
    return workingForOthers;
  }, [subTab, needsYou, runningNow, workingForOthers]);

  const effectiveSelectedId = activeList.some((x) => x.id === selectedId) ? selectedId : activeList[0]?.id ?? '';

  const selectedNeedsItem = subTab === 'needs_you' ? (needsYou.find((x) => x.id === effectiveSelectedId) as WatchtowerNeedsYouItem | undefined) : undefined;
  const selectedRunningItem = subTab === 'running' ? (runningNow.find((x) => x.id === effectiveSelectedId) as WatchtowerRunningItem | undefined) : undefined;
  const selectedOtherItem = subTab === 'others' ? (workingForOthers.find((x) => x.id === effectiveSelectedId) as WatchtowerOtherWorkItem | undefined) : undefined;

  async function handleDecisionSubmit(dec: HumanDecision, optId?: string) {
    setActionBusy(true);
    try {
      await onResolveDecision(dec.id, {
        selectedOptionId: optId,
        freeformText: freeformReply.trim() || undefined,
      });
      setFreeformReply('');
    } finally {
      setActionBusy(false);
    }
  }

  return (
    <div className="w5-page">
      <header className="w5-page-header">
        <div>
          <h1 className="pane-title">Watchtower</h1>
          <div className="pane-subtitle">
            Monitor what needs your input, active coworker runs, and work shared with you.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenVisibility}>
            Visibility: {visibilityLabel(watchtower?.globalVisibility ?? 'none')}
          </button>
        </div>
      </header>

      <div className="w5-tab-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'needs_you'}
          className={`w5-tab-btn ${subTab === 'needs_you' ? 'active' : ''}`}
          onClick={() => setSubTab('needs_you')}
        >
          Needs You
          {needsYou.length > 0 && <span className="w5-tab-count">{needsYou.length}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'running'}
          className={`w5-tab-btn ${subTab === 'running' ? 'active' : ''}`}
          onClick={() => setSubTab('running')}
        >
          Running Now
          {runningNow.length > 0 && <span className="w5-tab-count">{runningNow.length}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === 'others'}
          className={`w5-tab-btn ${subTab === 'others' ? 'active' : ''}`}
          onClick={() => setSubTab('others')}
        >
          Working for Others
          {workingForOthers.length > 0 && <span className="w5-tab-count">{workingForOthers.length}</span>}
        </button>
      </div>

      <div className="w5-master-detail">
        {/* Left Master List */}
        <div className="w5-master-list">
          {activeList.length === 0 && (
            <div className="w5-empty">
              {subTab === 'needs_you' && 'Nothing waiting on you right now.'}
              {subTab === 'running' && 'No coworkers are actively running.'}
              {subTab === 'others' &&
                'No teammates have shared coworker activity with you. Threads set to Private (Off) never appear here.'}
            </div>
          )}

          {subTab === 'needs_you' &&
            needsYou.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`w5-row ${effectiveSelectedId === item.id ? 'active' : ''}`}
                onClick={() => setSelectedId(item.id)}
              >
                <BotAvatar slug={item.botSlug} name={item.botName} />
                <div className="w5-row-main">
                  <div className="w5-row-title">
                    {item.approval ? formatApprovalTitle(item.approval.capability, item.approval.input) : item.title}
                  </div>
                  <div className="w5-row-sub">
                    {item.botName} · {item.channelName}
                  </div>
                </div>
                <span className={`pill ${item.guardrailTriggered || item.kind === 'computer_takeover' ? 'pill-amber' : 'pill-blue'}`}>
                  {item.kind === 'approval'
                    ? 'Approval'
                    : item.kind === 'plan_approval'
                      ? 'Plan'
                      : item.kind === 'computer_takeover'
                        ? 'Screen'
                        : 'Decision'}
                </span>
              </button>
            ))}

          {subTab === 'running' &&
            runningNow.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`w5-row ${effectiveSelectedId === item.id ? 'active' : ''}`}
                onClick={() => setSelectedId(item.id)}
              >
                <BotAvatar slug={item.botSlug} name={item.botName} pulse />
                <div className="w5-row-main">
                  <div className="w5-row-title">{item.title}</div>
                  <div className="w5-row-sub">
                    Lead: {item.botName} · {item.currentStep}
                    {item.subagentsTotal > 0 ? ` · ${item.subagentsActive}/${item.subagentsTotal} subagents` : ''}
                  </div>
                </div>
                <span className="pill pill-blue">Running</span>
              </button>
            ))}

          {subTab === 'others' &&
            workingForOthers.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`w5-row ${effectiveSelectedId === item.id ? 'active' : ''}`}
                onClick={() => setSelectedId(item.id)}
              >
                <BotAvatar slug={item.botSlug} name={item.botName} />
                <div className="w5-row-main">
                  <div className="w5-row-title">
                    {item.botName} · {item.requesterName}
                  </div>
                  <div className="w5-row-sub">
                    {item.visibility === 'metadata'
                      ? 'Status only — messages hidden'
                      : item.summary || item.channelName}
                  </div>
                </div>
                <span className={`pill ${item.visibility === 'metadata' ? 'pill-amber' : 'pill-slate'}`}>
                  {visibilityLabel(item.visibility)}
                </span>
              </button>
            ))}
        </div>

        {/* Right Detail Panel */}
        <div className="w5-detail-pane">
          {!selectedNeedsItem && !selectedRunningItem && !selectedOtherItem && (
            <div className="w5-empty">Select an item to inspect details and take action.</div>
          )}

          {selectedNeedsItem && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16 }}>
                    {selectedNeedsItem.approval
                      ? formatApprovalTitle(selectedNeedsItem.approval.capability, selectedNeedsItem.approval.input)
                      : selectedNeedsItem.title}
                  </h2>
                  <div className="pane-subtitle" style={{ marginTop: 3 }}>
                    {selectedNeedsItem.botName} · {selectedNeedsItem.channelName}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onOpenThread(selectedNeedsItem.channelId)}
                >
                  Open Thread
                </button>
              </div>

              {selectedNeedsItem.guardrailTriggered && (
                <div className="w5-notice-amber">
                  External-input safety guardrail is active on this thread. Review carefully before approving.
                </div>
              )}

              <div className="w5-detail-block">
                <div className="w5-section-label">Summary</div>
                <div style={{ fontSize: 13, lineHeight: 1.5 }}>{selectedNeedsItem.summary}</div>
              </div>

              {selectedNeedsItem.kind === 'computer_takeover' && selectedNeedsItem.takeover && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {selectedNeedsItem.takeover.url && (
                    <div className="pane-subtitle">Screen URL: {selectedNeedsItem.takeover.url}</div>
                  )}
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => onOpenComputer(selectedNeedsItem.channelId)}
                    >
                      Open Computer
                    </button>
                    {canWriteWorkspace && (
                      <button
                        type="button"
                        className="btn btn-secondary"
                        disabled={actionBusy}
                        onClick={async () => {
                          setActionBusy(true);
                          try {
                            await onResolveTakeover(selectedNeedsItem.takeover!.id);
                          } finally {
                            setActionBusy(false);
                          }
                        }}
                      >
                        {actionBusy ? 'Saving…' : 'Mark Done'}
                      </button>
                    )}
                  </div>
                </div>
              )}

              {selectedNeedsItem.kind === 'approval' && selectedNeedsItem.approval && (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  {(() => {
                    const auth = canApproveItem(selectedNeedsItem.approval);
                    if (!auth.ok) {
                      return <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>{auth.reason}</div>;
                    }
                    return (
                      <>
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={resolvingId === selectedNeedsItem.approval.requestId}
                          onClick={() => onResolveApproval(selectedNeedsItem.approval!, 'approve')}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={resolvingId === selectedNeedsItem.approval.requestId}
                          onClick={() => onResolveApproval(selectedNeedsItem.approval!, 'deny')}
                        >
                          Deny
                        </button>
                      </>
                    );
                  })()}
                </div>
              )}

              {selectedNeedsItem.kind === 'plan_approval' && selectedNeedsItem.task && (
                <>
                  <div className="w5-detail-block">
                    <div className="w5-section-label">Proposed Plan ({selectedNeedsItem.task.steps.length} steps)</div>
                    <div className="w5-step-list">
                      {selectedNeedsItem.task.steps.map((st, idx) => (
                        <div key={st.id} className="w5-step-row">
                          <span className="w5-step-num">{idx + 1}</span>
                          <div style={{ flex: 1 }}>
                            <div style={{ fontSize: 13, fontWeight: 500 }}>{st.title}</div>
                            <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                              {st.assigneeType === 'subagent' ? `Subagent: ${st.assigneeLabel}` : `Lead: ${st.assigneeLabel}`}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                  {canWriteWorkspace && (
                    <div>
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={actionBusy}
                        onClick={async () => {
                          setActionBusy(true);
                          try {
                            await onApproveTaskPlan(selectedNeedsItem.task!.id);
                          } finally {
                            setActionBusy(false);
                          }
                        }}
                      >
                        {actionBusy ? 'Starting…' : 'Approve Plan & Start'}
                      </button>
                    </div>
                  )}
                </>
              )}

              {selectedNeedsItem.kind === 'decision' && selectedNeedsItem.decision && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {selectedNeedsItem.decision.options.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {selectedNeedsItem.decision.options.map((opt) => (
                        <button
                          key={opt.id}
                          type="button"
                          className={`w5-decision-opt ${opt.recommended ? 'recommended' : ''}`}
                          disabled={!canWriteWorkspace || actionBusy}
                          onClick={() => void handleDecisionSubmit(selectedNeedsItem.decision!, opt.id)}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <strong style={{ fontSize: 13 }}>{opt.label}</strong>
                            {opt.recommended && <span className="pill pill-green">Recommended</span>}
                          </div>
                          {opt.description && (
                            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>{opt.description}</div>
                          )}
                        </button>
                      ))}
                    </div>
                  )}
                  {selectedNeedsItem.decision.allowFreeform && canWriteWorkspace && (
                    <div style={{ display: 'flex', gap: 8 }}>
                      <input
                        type="text"
                        placeholder="Or type a custom answer…"
                        value={freeformReply}
                        onChange={(e) => setFreeformReply(e.target.value)}
                        style={{ flex: 1 }}
                      />
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={actionBusy || !freeformReply.trim()}
                        onClick={() => void handleDecisionSubmit(selectedNeedsItem.decision!)}
                      >
                        Send Answer
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {selectedRunningItem && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16 }}>{selectedRunningItem.title}</h2>
                  <div className="pane-subtitle" style={{ marginTop: 3 }}>
                    Lead: {selectedRunningItem.botName} · Requested by {selectedRunningItem.actorName}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onOpenThread(selectedRunningItem.channelId)}
                >
                  Open Thread
                </button>
              </div>

              <div className="w5-detail-block">
                <div className="w5-section-label">Current Activity</div>
                <div style={{ fontSize: 13 }}>{selectedRunningItem.currentStep}</div>
                {selectedRunningItem.subagentsTotal > 0 && (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 6 }}>
                    Subagents: {selectedRunningItem.subagentsActive} running / {selectedRunningItem.subagentsTotal} total
                  </div>
                )}
              </div>

              {selectedRunningItem.canStop && (
                <div>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={actionBusy}
                    onClick={async () => {
                      setActionBusy(true);
                      try {
                        if (selectedRunningItem.runId) await onStopRun(selectedRunningItem.runId);
                        else if (selectedRunningItem.taskId) await onStopTask(selectedRunningItem.taskId);
                      } finally {
                        setActionBusy(false);
                      }
                    }}
                  >
                    Stop Run (Keep Coworker Active)
                  </button>
                </div>
              )}
            </div>
          )}

          {selectedOtherItem && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16 }}>
                    {selectedOtherItem.botName} working for {selectedOtherItem.requesterName}
                  </h2>
                  <div className="pane-subtitle" style={{ marginTop: 3 }}>
                    Visibility: {visibilityLabel(selectedOtherItem.visibility)} · Status: {selectedOtherItem.status}
                  </div>
                </div>
                {selectedOtherItem.canOpenThread && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => onOpenThread(selectedOtherItem.channelId)}
                  >
                    {selectedOtherItem.canReply ? 'Open Thread' : 'Open Thread (Read Only)'}
                  </button>
                )}
              </div>

              {selectedOtherItem.visibility === 'metadata' ? (
                <div className="w5-preview-box">
                  <div className="w5-section-label">Privacy Protected (Status Only)</div>
                  <div style={{ fontSize: 12.5, lineHeight: 1.5, color: 'var(--text-muted)' }}>
                    {selectedOtherItem.requesterName} shared status metadata only for this thread. Message content, prompts, and workspace files are hidden.
                  </div>
                </div>
              ) : (
                selectedOtherItem.summary && (
                  <div className="w5-detail-block">
                    <div className="w5-section-label">Latest Activity</div>
                    <div style={{ fontSize: 13, lineHeight: 1.5 }}>{selectedOtherItem.summary}</div>
                  </div>
                )
              )}

              <div className="w5-detail-block">
                <div className="w5-section-label">Capabilities Used</div>
                <div className="w5-cap-list">
                  {selectedOtherItem.capabilitiesUsed.length === 0 ? (
                    <span className="pill pill-slate">None recorded yet</span>
                  ) : (
                    selectedOtherItem.capabilitiesUsed.map((c) => (
                      <span key={c} className="pill pill-slate">{c}</span>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
