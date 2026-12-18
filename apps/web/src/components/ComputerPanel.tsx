import { useState } from 'react';
import { formatNetworkEventKind, formatWebAccess } from '../friendly';
import type { ComputerSnapshot, User } from '../types';

export interface ComputerPanelProps {
  computer?: ComputerSnapshot;
  mobileHidden: boolean;
  userId: string;
  userById: Map<string, User>;
  canWriteWorkspace: boolean;
  isSecurityAdmin: boolean;
  onToggleTakeControl: (comp: ComputerSnapshot) => void;
  onHide: () => void;
}

export function ComputerPanel(props: ComputerPanelProps) {
  const {
    computer,
    mobileHidden,
    userId,
    userById,
    canWriteWorkspace,
    isSecurityAdmin,
    onToggleTakeControl,
    onHide,
  } = props;

  const [computerTab, setComputerTab] = useState<'screen' | 'terminal' | 'network'>('screen');

  return (
    <aside className={`computer-pane ${mobileHidden ? 'mobile-hidden' : ''}`}>
      <header className="pane-header">
        <div>
          <div className="pane-title" style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <span className={`bot-status-dot ${computer?.status === 'running' ? 'online' : 'frozen'}`} />
            <span>Coworker Computer</span>
          </div>
          <div className="pane-subtitle">
            {computer
              ? `Web Access: ${formatWebAccess(computer.egressPolicy.mode)}`
              : 'Starts automatically when needed'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          {computer && (canWriteWorkspace || isSecurityAdmin) && (
            <button
              className={`btn btn-sm ${computer.controlledByUserId ? 'btn-primary' : 'btn-dark'}`}
              onClick={() => onToggleTakeControl(computer)}
              title="Pause this coworker so you can interact with its browser directly (for example to sign in or inspect a page)."
            >
              {computer.controlledByUserId ? 'Hand Back Control' : 'Take Over Screen'}
            </button>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onHide}
            title="Hide Computer Panel"
            aria-label="Hide Computer Panel"
          >
            ✕
          </button>
        </div>
      </header>

      <div className="tab-bar">
        <button className={`tab-btn ${computerTab === 'screen' ? 'active' : ''}`} onClick={() => setComputerTab('screen')}>
          Screen
        </button>
        <button className={`tab-btn ${computerTab === 'terminal' ? 'active' : ''}`} onClick={() => setComputerTab('terminal')}>
          Terminal
        </button>
        <button className={`tab-btn ${computerTab === 'network' ? 'active' : ''}`} onClick={() => setComputerTab('network')}>
          Network Activity
        </button>
      </div>

      <div className="computer-body">
        {computer ? (
          <>
            <div className="helper-banner">
              {computer.controlledByUserId ? (
                computer.controlledByUserId === userId ? (
                  <>
                    <strong>You&apos;re in control.</strong> The coworker is paused while you use its screen. Click{' '}
                    <strong>Hand Back Control</strong> when you&apos;re done.
                  </>
                ) : (
                  <>
                    <strong>
                      {userById.get(computer.controlledByUserId)?.displayName ?? computer.controlledByUserId} is in
                      control.
                    </strong>{' '}
                    The coworker is paused until they release control{isSecurityAdmin ? ' (or an admin overrides).' : '.'}
                  </>
                )
              ) : (
                <>
                  Watch what this coworker is doing in its private computer.
                  {(canWriteWorkspace || isSecurityAdmin) && (
                    <>
                      {' '}
                      Click <strong>Take Over Screen</strong> anytime to pause the coworker and take over yourself.
                    </>
                  )}
                </>
              )}
            </div>

            {computerTab === 'screen' && (
              <div className="browser-frame">
                <div className="browser-chrome">
                  <div className="chrome-dots">
                    <span className="chrome-dot" style={{ background: '#ef4444' }} />
                    <span className="chrome-dot" style={{ background: '#f59e0b' }} />
                    <span className="chrome-dot" style={{ background: '#10b981' }} />
                  </div>
                  <div className="browser-url">{computer.page.url}</div>
                </div>
                <div className="browser-viewport">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 6 }}>
                    <strong style={{ fontSize: 13 }}>{computer.page.title}</strong>
                    <span className={`pill ${computer.page.trust === 'untrusted' ? 'pill-amber' : 'pill-green'}`}>
                      {computer.page.trust === 'untrusted' ? 'External Site' : 'Internal'}
                    </span>
                  </div>
                  <div style={{ fontSize: 12, color: '#334155', display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {(computer.page.previewLines ?? []).length === 0 ? (
                      <div style={{ color: '#64748b' }}>No web page open yet.</div>
                    ) : (
                      (computer.page.previewLines ?? []).map((line, i) => (
                        <div
                          key={i}
                          style={{
                            padding: '6px 8px',
                            background: '#f8fafc',
                            borderRadius: 6,
                            border: '1px solid #e2e8f0',
                            wordBreak: 'break-word',
                          }}
                        >
                          {line}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}

            {computerTab === 'terminal' && (
              <div className="terminal-box">
                <div style={{ color: '#94a3b8', marginBottom: 8 }}># Commands run by this coworker (passwords &amp; keys are never exposed here)</div>
                {computer.terminal.length === 0 ? (
                  <div style={{ color: '#94a3b8' }}>No commands have been run yet.</div>
                ) : (
                  computer.terminal.map((t) => (
                    <div key={t.id} style={{ marginBottom: 10 }}>
                      <div style={{ color: '#38bdf8' }}>$ {t.command}</div>
                      <div style={{ color: '#e2e8f0', whiteSpace: 'pre-wrap' }}>{t.output}</div>
                      <div style={{ color: '#64748b', fontSize: 10.5 }}>Exit code: {t.exitCode}</div>
                    </div>
                  ))
                )}
              </div>
            )}

            {computerTab === 'network' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ fontSize: 12, color: '#e2e8f0' }}>
                  <strong>Allowed websites:</strong>{' '}
                  {computer.egressPolicy.allowlistHosts.length > 0
                    ? computer.egressPolicy.allowlistHosts.join(', ')
                    : formatWebAccess(computer.egressPolicy.mode)}
                </div>
                {computer.activity.length === 0 ? (
                  <div style={{ fontSize: 12, color: '#94a3b8' }}>No network activity recorded yet.</div>
                ) : (
                  computer.activity.map((a, idx) => {
                    const ev = formatNetworkEventKind(a.kind);
                    return (
                      <div
                        key={idx}
                        style={{
                          padding: '8px 10px',
                          borderRadius: 6,
                          fontSize: 12,
                          background: ev.blocked ? '#fef2f2' : '#f8fafc',
                          border: `1px solid ${ev.blocked ? '#fecaca' : '#e2e8f0'}`,
                          color: '#1e293b',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: 11, color: ev.blocked ? '#b91c1c' : '#334155' }}>
                          {ev.label}
                        </div>
                        <div style={{ marginTop: 2, wordBreak: 'break-word' }}>
                          {a.summary
                            .replace(/Egress policy set to allowlist_only/gi, 'Web access set to allowed websites only')
                            .replace(/Egress policy set to internal_only/gi, 'Web access set to internal network only')
                            .replace(/Egress policy set to deny_all/gi, 'Web access set to no internet access')
                            .replace(/\(CLOUD_IMDS_BLOCKED\)/g, '(blocked internal cloud metadata address)')}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </>
        ) : (
          <div style={{ fontSize: 13, color: '#cbd5e1' }}>
            Send a message to this coworker to start its private computer.
          </div>
        )}
      </div>

      <div className="computer-footer">
        <span>Private sandbox</span>
        <span>Auto-pauses when idle</span>
      </div>
    </aside>
  );
}
