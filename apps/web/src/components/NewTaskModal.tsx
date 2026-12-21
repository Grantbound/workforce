import { useState } from 'react';
import type { Bot } from '../types';

export interface NewTaskModalProps {
  bots: Bot[];
  defaultBotId?: string;
  onClose: () => void;
  onCreate: (payload: {
    title: string;
    objective: string;
    leadBotId: string;
    requirePlanApproval: boolean;
    steps: Array<{
      title: string;
      assigneeType: 'lead' | 'subagent';
      assigneeLabel: string;
    }>;
  }) => Promise<void>;
}

export function NewTaskModal(props: NewTaskModalProps) {
  const { bots, defaultBotId, onClose, onCreate } = props;
  const [title, setTitle] = useState('');
  const [objective, setObjective] = useState('');
  const [leadBotId, setLeadBotId] = useState(defaultBotId || bots[0]?.id || '');
  const [requirePlanApproval, setRequirePlanApproval] = useState(true);
  const [stepsText, setStepsText] = useState(
    'Analyze requirements and workspace context\nHelper 1: Implement or research primary deliverable\nReviewer: Verify output quality and safety',
  );
  const [submitting, setSubmitting] = useState(false);

  const selectedBot = bots.find((b) => b.id === leadBotId) ?? bots[0];

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!title.trim() || !leadBotId) return;
    const lines = stepsText
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    const steps = lines.map((line, idx) => {
      const colonIdx = line.indexOf(':');
      if (colonIdx > 0 && colonIdx < 28) {
        const label = line.slice(0, colonIdx).trim();
        const stepTitle = line.slice(colonIdx + 1).trim() || line;
        return {
          title: stepTitle,
          assigneeType: 'subagent' as const,
          assigneeLabel: label,
        };
      }
      return {
        title: line,
        assigneeType: idx === 0 ? ('lead' as const) : ('subagent' as const),
        assigneeLabel: idx === 0 ? (selectedBot?.name ?? 'Lead Coworker') : `Subagent ${idx}`,
      };
    });

    setSubmitting(true);
    try {
      await onCreate({
        title: title.trim(),
        objective: objective.trim() || title.trim(),
        leadBotId,
        requirePlanApproval,
        steps,
      });
      onClose();
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Create new task">
      <div className="modal-sheet" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 520 }}>
        <h2 style={{ margin: '0 0 6px', fontSize: 16 }}>New Task</h2>
        <p style={{ margin: '0 0 14px', fontSize: 12.5, color: 'var(--text-muted)' }}>
          Assign a tracked multi-step job to a lead coworker. A dedicated thread will open under that coworker.
        </p>

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
            <span>Task title</span>
            <input
              type="text"
              required
              placeholder="e.g. Q4 Enterprise Deal Review"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
            <span>Lead coworker</span>
            <select value={leadBotId} onChange={(e) => setLeadBotId(e.target.value)}>
              {bots.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name}
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
            <span>Goal / context</span>
            <textarea
              rows={2}
              placeholder="Describe what finished looks like…"
              value={objective}
              onChange={(e) => setObjective(e.target.value)}
            />
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
            <span>Plan steps (one per line; prefix with &quot;Helper Name:&quot; for parallel subagents)</span>
            <textarea
              rows={4}
              value={stepsText}
              onChange={(e) => setStepsText(e.target.value)}
            />
          </label>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
            <input
              type="checkbox"
              checked={requirePlanApproval}
              onChange={(e) => setRequirePlanApproval(e.target.checked)}
            />
            <span>Wait for my Plan Approval before running subagents</span>
          </label>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 4 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting || !title.trim() || !leadBotId}>
              {submitting ? 'Creating…' : 'Create Task'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
