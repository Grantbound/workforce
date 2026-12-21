import { useMemo, useState } from 'react';
import type { Bot, SubagentRunRecord, WorkforceTask } from '../types';
import { BotAvatar } from './BotAvatar';

type TasksFilter = 'all' | 'awaiting_plan_approval' | 'running' | 'completed';

export interface TasksViewProps {
  tasks: WorkforceTask[];
  subagentRuns: SubagentRunRecord[];
  botById: Map<string, Bot>;
  canWriteWorkspace: boolean;
  onOpenNewTask: () => void;
  onOpenThread: (channelId: string, subagentId?: string) => void;
  onApprovePlan: (taskId: string) => Promise<void>;
  onStopTask: (taskId: string) => Promise<void>;
}

function taskStatusBadge(status: WorkforceTask['status']): { label: string; cls: string } {
  if (status === 'awaiting_plan_approval') return { label: 'Plan Approval', cls: 'pill-amber' };
  if (status === 'running') return { label: 'In Progress', cls: 'pill-blue' };
  if (status === 'needs_input') return { label: 'Needs Input', cls: 'pill-amber' };
  if (status === 'completed') return { label: 'Done', cls: 'pill-green' };
  if (status === 'stopped') return { label: 'Stopped', cls: 'pill-slate' };
  if (status === 'failed') return { label: 'Failed', cls: 'pill-red' };
  return { label: 'Draft', cls: 'pill-slate' };
}

export function TasksView(props: TasksViewProps) {
  const {
    tasks,
    subagentRuns,
    botById,
    canWriteWorkspace,
    onOpenNewTask,
    onOpenThread,
    onApprovePlan,
    onStopTask,
  } = props;

  const [filter, setFilter] = useState<TasksFilter>('all');
  const [selectedTaskId, setSelectedTaskId] = useState<string>('');
  const [busyTaskId, setBusyTaskId] = useState<string | null>(null);

  const filteredTasks = useMemo(() => {
    if (filter === 'all') return tasks;
    if (filter === 'running') return tasks.filter((t) => t.status === 'running' || t.status === 'needs_input');
    return tasks.filter((t) => t.status === filter);
  }, [tasks, filter]);

  const activeTask = filteredTasks.find((t) => t.id === selectedTaskId) ?? filteredTasks[0];
  const activeBot = activeTask ? botById.get(activeTask.leadBotId) : undefined;
  const taskSubagents = useMemo(
    () => (activeTask ? subagentRuns.filter((s) => s.taskId === activeTask.id || s.channelId === activeTask.channelId) : []),
    [activeTask, subagentRuns],
  );

  const planCount = tasks.filter((t) => t.status === 'awaiting_plan_approval').length;
  const activeCount = tasks.filter((t) => t.status === 'running' || t.status === 'needs_input').length;

  return (
    <div className="w5-page">
      <header className="w5-page-header">
        <div>
          <h1 className="pane-title">Tasks</h1>
          <div className="pane-subtitle">
            Multi-step jobs led by a coworker, with inline plan approval and isolated subagent helpers.
          </div>
        </div>
        {canWriteWorkspace && (
          <button type="button" className="btn btn-primary btn-sm" onClick={onOpenNewTask}>
            + New Task
          </button>
        )}
      </header>

      <div className="w5-tab-bar" role="tablist">
        <button
          type="button"
          className={`w5-tab-btn ${filter === 'all' ? 'active' : ''}`}
          onClick={() => setFilter('all')}
        >
          All ({tasks.length})
        </button>
        <button
          type="button"
          className={`w5-tab-btn ${filter === 'awaiting_plan_approval' ? 'active' : ''}`}
          onClick={() => setFilter('awaiting_plan_approval')}
        >
          Needs Plan Approval
          {planCount > 0 && <span className="w5-tab-count">{planCount}</span>}
        </button>
        <button
          type="button"
          className={`w5-tab-btn ${filter === 'running' ? 'active' : ''}`}
          onClick={() => setFilter('running')}
        >
          In Progress
          {activeCount > 0 && <span className="w5-tab-count">{activeCount}</span>}
        </button>
        <button
          type="button"
          className={`w5-tab-btn ${filter === 'completed' ? 'active' : ''}`}
          onClick={() => setFilter('completed')}
        >
          Done
        </button>
      </div>

      <div className="w5-master-detail">
        <div className="w5-master-list">
          {filteredTasks.length === 0 ? (
            <div className="w5-empty">
              No tasks in this view. Click <strong>+ New Task</strong> or ask any coworker in chat to create a plan.
            </div>
          ) : (
            filteredTasks.map((t) => {
              const lead = botById.get(t.leadBotId);
              const badge = taskStatusBadge(t.status);
              const doneSteps = t.steps.filter((s) => s.status === 'completed').length;
              return (
                <button
                  key={t.id}
                  type="button"
                  className={`w5-row ${activeTask?.id === t.id ? 'active' : ''}`}
                  onClick={() => setSelectedTaskId(t.id)}
                >
                  <BotAvatar slug={lead?.slug ?? 'coworker'} name={lead?.name ?? 'Coworker'} pulse={t.status === 'running'} />
                  <div className="w5-row-main">
                    <div className="w5-row-title">{t.title}</div>
                    <div className="w5-row-sub">
                      Lead: {lead?.name ?? 'Coworker'} · {doneSteps}/{t.steps.length} steps
                    </div>
                  </div>
                  <span className={`pill ${badge.cls}`}>{badge.label}</span>
                </button>
              );
            })
          )}
        </div>

        <div className="w5-detail-pane">
          {!activeTask ? (
            <div className="w5-empty">Select a task to view its plan, lead coworker, and subagent helpers.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16 }}>{activeTask.title}</h2>
                  <div className="pane-subtitle" style={{ marginTop: 3 }}>
                    Lead: {activeBot?.name ?? 'Coworker'} · {activeTask.steps.length} steps
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => onOpenThread(activeTask.channelId)}
                  >
                    Open Thread
                  </button>
                  {canWriteWorkspace && activeTask.status === 'awaiting_plan_approval' && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busyTaskId === activeTask.id}
                      onClick={async () => {
                        setBusyTaskId(activeTask.id);
                        try {
                          await onApprovePlan(activeTask.id);
                        } finally {
                          setBusyTaskId(null);
                        }
                      }}
                    >
                      {busyTaskId === activeTask.id ? 'Starting…' : 'Approve Plan & Start'}
                    </button>
                  )}
                  {canWriteWorkspace && activeTask.status === 'running' && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={busyTaskId === activeTask.id}
                      onClick={async () => {
                        setBusyTaskId(activeTask.id);
                        try {
                          await onStopTask(activeTask.id);
                        } finally {
                          setBusyTaskId(null);
                        }
                      }}
                    >
                      Stop Task
                    </button>
                  )}
                </div>
              </div>

              <div className="w5-detail-block">
                <div className="w5-section-label">Goal</div>
                <div style={{ fontSize: 13, lineHeight: 1.5 }}>{activeTask.objective}</div>
              </div>

              <div className="w5-detail-block">
                <div className="w5-section-label">Plan &amp; Steps</div>
                <div className="w5-step-list">
                  {activeTask.steps.map((step, idx) => {
                    const linkedSub = step.subagentRunId
                      ? taskSubagents.find((s) => s.id === step.subagentRunId)
                      : undefined;
                    return (
                      <div
                        key={step.id}
                        className={`w5-step-row ${linkedSub ? 'clickable' : ''}`}
                        onClick={() => {
                          if (linkedSub) onOpenThread(activeTask.channelId, linkedSub.id);
                        }}
                      >
                        <span className={`w5-step-num ${step.status}`}>{step.status === 'completed' ? '✓' : idx + 1}</span>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontSize: 13, fontWeight: 500 }}>{step.title}</div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                            {step.assigneeType === 'subagent' ? `Subagent: ${step.assigneeLabel}` : `Lead: ${step.assigneeLabel}`}
                            {step.workspacePath ? ` · ${step.workspacePath}` : ''}
                          </div>
                          {step.summary && (
                            <div style={{ fontSize: 12, color: 'var(--text)', marginTop: 4 }}>{step.summary}</div>
                          )}
                        </div>
                        {linkedSub && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenThread(activeTask.channelId, linkedSub.id);
                            }}
                          >
                            Inspect
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {taskSubagents.length > 0 && (
                <div className="w5-detail-block">
                  <div className="w5-section-label">Subagent Helpers ({taskSubagents.length})</div>
                  <div className="w5-step-list">
                    {taskSubagents.map((sa) => (
                      <button
                        key={sa.id}
                        type="button"
                        className="w5-step-row clickable"
                        style={{ textAlign: 'left', width: '100%' }}
                        onClick={() => onOpenThread(activeTask.channelId, sa.id)}
                      >
                        <span className={`w5-dot ${sa.status}`} />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontSize: 13, fontWeight: 500 }}>{sa.name}</div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {sa.workspacePath} · {sa.allowedCapabilities.length} allowed · {sa.grantsRevoked ? 'grants revoked' : 'active'}
                          </div>
                        </div>
                        <span className="btn btn-secondary btn-sm">Inspect</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
