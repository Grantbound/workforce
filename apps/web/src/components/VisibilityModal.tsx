import { useEffect, useState } from 'react';
import { workforceApi } from '../api';
import type { VisibilityReport, WatchtowerVisibility } from '../types';

const VISIBILITY_OPTIONS: Array<{
  level: WatchtowerVisibility;
  label: string;
  desc: string;
}> = [
  {
    level: 'none',
    label: 'Private (Off)',
    desc: 'Completely hidden from Watchtower. Only you (and channel members in team channels) can see this chat.',
  },
  {
    level: 'metadata',
    label: 'Status only',
    desc: 'Authorized owners and admins see status, tools used, and spend in Watchtower — never your messages or prompts.',
  },
  {
    level: 'read',
    label: 'Read only (cannot reply)',
    desc: 'Authorized owners and admins can open the thread to read messages and subagent progress, with reply disabled.',
  },
  {
    level: 'read_reply',
    label: 'Read & reply',
    desc: 'Authorized owners and admins can open the thread, read full messages, and reply directly.',
  },
];

function formatAccessBadge(access: string): { label: string; cls: string } {
  if (access === 'owner') return { label: 'Owner', cls: 'pill-blue' };
  if (access === 'read_reply') return { label: 'Read & reply', cls: 'pill-green' };
  if (access === 'read') return { label: 'Read only', cls: 'pill-blue' };
  if (access === 'metadata') return { label: 'Status only', cls: 'pill-amber' };
  if (access === 'audit_log_only') return { label: 'Audit log only', cls: 'pill-slate' };
  return { label: 'No access', cls: 'pill-slate' };
}

export interface VisibilityModalProps {
  scope: 'global' | 'channel';
  channelId?: string;
  canWriteWorkspace: boolean;
  onClose: () => void;
  onSaved: (msg: string) => void;
}

export function VisibilityModal(props: VisibilityModalProps) {
  const { scope, channelId, canWriteWorkspace, onClose, onSaved } = props;
  const [report, setReport] = useState<VisibilityReport | null>(null);
  const [selectedLevel, setSelectedLevel] = useState<WatchtowerVisibility>('none');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function loadReport() {
    setLoading(true);
    setLoadError(null);
    try {
      const res =
        scope === 'channel' && channelId
          ? await workforceApi.fetchChannelVisibility(channelId)
          : await workforceApi.fetchGlobalVisibility();
      if (res.ok && res.data.report) {
        setReport(res.data.report);
        setSelectedLevel(res.data.report.level);
      } else {
        setLoadError(res.data.detail ?? res.data.error ?? `Failed to load visibility settings (HTTP ${res.status}).`);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Network error loading visibility settings.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadReport();
  }, [scope, channelId]);

  const previewText = (() => {
    if (!report) return '';
    if (selectedLevel === report.level) return report.examplePreview;
    const subject = report.channelName ?? 'Direct Chat';
    if (selectedLevel === 'none') {
      return `Hidden from Watchtower. Other teammates and admins do not see "${subject}" in Working for Others and cannot open this chat.`;
    }
    if (selectedLevel === 'metadata') {
      return `"Coworker · Working for you · Status: Running · Tools: workspace_read, workspace_write" (No prompts, messages, or file contents shown; thread cannot be opened.)`;
    }
    if (selectedLevel === 'read') {
      return `"Coworker · Working for you — ${subject}" — Can open the thread and read messages, plan steps, and subagent progress, but the reply box is disabled.`;
    }
    return `"Coworker · Working for you — ${subject}" — Can open the thread, read full messages and subagent activity, and reply directly.`;
  })();

  async function handleSave() {
    if (!canWriteWorkspace) return;
    setSaving(true);
    try {
      const res =
        scope === 'channel' && channelId
          ? await workforceApi.updateChannelVisibility(channelId, selectedLevel)
          : await workforceApi.updateGlobalVisibility(selectedLevel);
      if (res.ok && res.data.report) {
        setReport(res.data.report);
        onSaved(
          scope === 'channel'
            ? `Updated visibility for ${res.data.report.channelName ?? 'this thread'}.`
            : 'Updated default Watchtower visibility.',
        );
        onClose();
      } else {
        onSaved(res.data.detail ?? 'Could not update visibility.');
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleBotDefaultChange(botId: string, level: WatchtowerVisibility) {
    try {
      const res = await workforceApi.updateBotVisibility(botId, level);
      if (res.ok) {
        await loadReport();
        onSaved('Updated coworker default visibility.');
      } else {
        onSaved(res.data.detail ?? res.data.error ?? 'Could not update coworker default visibility.');
      }
    } catch (err) {
      onSaved(err instanceof Error ? err.message : 'Could not update coworker default visibility.');
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Visibility settings">
      <div className="modal-sheet w5-modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="w5-modal-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 16 }}>
              {scope === 'channel' ? `Visibility — ${report?.channelName ?? 'Thread'}` : 'Watchtower Visibility'}
            </h2>
            <div className="pane-subtitle" style={{ marginTop: 3 }}>
              {scope === 'channel'
                ? 'Choose who can see this conversation in Watchtower and whether they can reply.'
                : 'Control what coworkers working for you show in other people’s Watchtower by default.'}
            </div>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        {loading ? (
          <div style={{ padding: '24px 0', fontSize: 13, color: 'var(--text-muted)' }}>Loading visibility details…</div>
        ) : loadError || !report ? (
          <div role="alert" style={{ padding: '18px 0', display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontSize: 13, color: 'var(--accent-red, #b91c1c)' }}>{loadError ?? 'Unable to load visibility report.'}</div>
            <div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadReport()}>
                Retry
              </button>
            </div>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 14 }}>
            {/* 4 explicit visibility options */}
            <div className="w5-vis-options">
              {VISIBILITY_OPTIONS.map((opt) => {
                const active = selectedLevel === opt.level;
                return (
                  <button
                    key={opt.level}
                    type="button"
                    className={`w5-vis-option ${active ? 'active' : ''}`}
                    disabled={!canWriteWorkspace}
                    onClick={() => setSelectedLevel(opt.level)}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <strong style={{ fontSize: 13 }}>{opt.label}</strong>
                      <span className={`w5-radio ${active ? 'checked' : ''}`} aria-hidden="true" />
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4, textAlign: 'left', lineHeight: 1.4 }}>
                      {opt.desc}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Live Example Preview */}
            <div className="w5-preview-box">
              <div className="w5-section-label">Example — What they see</div>
              <div style={{ fontSize: 12.5, lineHeight: 1.5, color: 'var(--text)' }}>{previewText}</div>
            </div>

            {/* Named People & Access List (never generic "Leads") */}
            <div>
              <div className="w5-section-label">People with access ({report.people.length})</div>
              <div className="w5-people-list">
                {report.people.map((person) => {
                  const effectiveAccess =
                    person.access === 'owner' || person.access === 'audit_log_only'
                      ? person.access
                      : person.reason === 'Channel member'
                        ? person.access
                        : selectedLevel;
                  const badge = formatAccessBadge(effectiveAccess);
                  return (
                    <div key={person.userId} className="w5-person-row">
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <strong style={{ fontSize: 13 }}>{person.displayName}</strong>
                          <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{person.roleLabel}</span>
                        </div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                          {person.email} · {person.reason}
                        </div>
                      </div>
                      <span className={`pill ${badge.cls}`}>{badge.label}</span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Per-Coworker Defaults (global scope) */}
            {scope === 'global' && report.botDefaults && report.botDefaults.length > 0 && (
              <div>
                <div className="w5-section-label">Per-coworker defaults</div>
                <div className="w5-people-list">
                  {report.botDefaults.map((b) => (
                    <div key={b.botId} className="w5-person-row">
                      <strong style={{ fontSize: 13 }}>{b.botName}</strong>
                      <select
                        className="w5-select-sm"
                        value={b.visibility}
                        disabled={!canWriteWorkspace}
                        onChange={(e) => void handleBotDefaultChange(b.botId, e.target.value as WatchtowerVisibility)}
                      >
                        <option value="none">Private (Off)</option>
                        <option value="metadata">Status only</option>
                        <option value="read">Read only (cannot reply)</option>
                        <option value="read_reply">Read &amp; reply</option>
                      </select>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, paddingTop: 6, borderTop: '1px solid var(--border)' }}>
              <button type="button" className="btn btn-secondary" onClick={onClose}>
                Cancel
              </button>
              {canWriteWorkspace && (
                <button type="button" className="btn btn-primary" disabled={saving} onClick={() => void handleSave()}>
                  {saving ? 'Saving…' : 'Save Visibility'}
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
