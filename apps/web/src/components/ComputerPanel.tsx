import { useCallback, useEffect, useState } from 'react';
import { workforceApi } from '../api';
import { formatNetworkEventKind, formatWebAccess } from '../friendly';
import { MarkdownText } from '../MarkdownText';
import type { BrowserLoginEntry, Checkpoint, ComputerFileEntry, ComputerSnapshot, User } from '../types';

export interface ComputerPanelProps {
  computer?: ComputerSnapshot;
  checkpoints?: Checkpoint[];
  browserLogins?: BrowserLoginEntry[];
  mobileHidden: boolean;
  userId: string;
  userById: Map<string, User>;
  canWriteWorkspace: boolean;
  isSecurityAdmin: boolean;
  onToggleTakeControl: (comp: ComputerSnapshot) => void;
  onRevertCheckpoint?: (cpId: string) => void;
  onRefreshState?: () => Promise<void>;
  onNotify?: (msg: string) => void;
  onHide: () => void;
}

export function ComputerPanel(props: ComputerPanelProps) {
  const {
    computer,
    checkpoints = [],
    browserLogins = [],
    mobileHidden,
    userId,
    userById,
    canWriteWorkspace,
    isSecurityAdmin,
    onToggleTakeControl,
    onRevertCheckpoint,
    onRefreshState,
    onNotify,
    onHide,
  } = props;

  const [computerTab, setComputerTab] = useState<'screen' | 'terminal' | 'network' | 'files'>('screen');
  const [urlInput, setUrlInput] = useState(computer?.page.url ?? '');
  const [clickSelector, setClickSelector] = useState('');
  const [typeSelector, setTypeSelector] = useState('');
  const [typeText, setTypeText] = useState('');
  const [quickKeyText, setQuickKeyText] = useState('');
  const [lastClickPos, setLastClickPos] = useState<{ x: number; y: number } | null>(null);
  const [shellCmd, setShellCmd] = useState('');
  const [screenshotDataUrl, setScreenshotDataUrl] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Computer 2.0 Files tab state
  const [files, setFiles] = useState<ComputerFileEntry[]>([]);
  const [filesLoading, setFilesLoading] = useState(false);
  const [selectedFile, setSelectedFile] = useState<{ path: string; content: string; sizeBytes: number } | null>(null);
  const [fileViewMode, setFileViewMode] = useState<'rendered' | 'raw'>('rendered');
  const [uploadPath, setUploadPath] = useState('');
  const [uploadContent, setUploadContent] = useState('');
  const [showUploadBox, setShowUploadBox] = useState(false);

  const isControlling = Boolean(computer && computer.controlledByUserId === userId);
  const activePageHost = (() => {
    try {
      return computer?.page.url ? new URL(computer.page.url).hostname.toLowerCase() : '';
    } catch {
      return '';
    }
  })();
  const matchingLogins = computer && activePageHost
    ? browserLogins.filter(
        (l) => l.hostname.toLowerCase() === activePageHost && (!l.botId || l.botId === computer.botId),
      )
    : [];

  const scopedCheckpoints = computer
    ? checkpoints.filter((cp) => cp.botId === computer.botId && cp.scopeKey === computer.scopeKey).slice(0, 8)
    : [];

  const refreshFiles = useCallback(async () => {
    if (!computer) return;
    setFilesLoading(true);
    try {
      const { ok, data } = await workforceApi.fetchComputerFiles(computer.botId, computer.scopeKey);
      if (ok) setFiles(data.files ?? []);
    } finally {
      setFilesLoading(false);
    }
  }, [computer?.botId, computer?.scopeKey]);

  useEffect(() => {
    setUrlInput(computer?.page.url ?? '');
  }, [computer?.computerId, computer?.page.url]);

  useEffect(() => {
    setScreenshotDataUrl(null);
    setSelectedFile(null);
    setLastClickPos(null);
  }, [computer?.computerId]);

  useEffect(() => {
    if (computerTab === 'files' && computer) {
      void refreshFiles();
    }
  }, [computerTab, computer?.computerId, refreshFiles]);

  async function handleOpenFile(relPath: string) {
    if (!computer) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.readComputerFile(computer.botId, computer.scopeKey, relPath);
      if (ok) {
        setSelectedFile(data);
        setFileViewMode('rendered');
      } else {
        onNotify?.(`Could not read file "${relPath}".`);
      }
    } finally {
      setActionBusy(false);
    }
  }

  async function handleUploadFile(e: React.FormEvent) {
    e.preventDefault();
    if (!computer || !uploadPath.trim()) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.uploadWorkspaceFile({
        botId: computer.botId,
        scopeKey: computer.scopeKey,
        path: uploadPath.trim(),
        content: uploadContent,
      });
      if (ok) {
        setUploadPath('');
        setUploadContent('');
        setShowUploadBox(false);
        onNotify?.(`Saved "${(data as { path?: string }).path ?? uploadPath.trim()}" in sandbox.`);
        await refreshFiles();
        await onRefreshState?.();
      } else {
        onNotify?.(`Upload failed: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
      }
    } finally {
      setActionBusy(false);
    }
  }

  async function handleViewportPointerClick(e: React.MouseEvent<HTMLElement>) {
    if (!computer || !isControlling || actionBusy) return;
    const containerRect = e.currentTarget.getBoundingClientRect();
    const img = e.currentTarget.querySelector('img');
    const targetRect = img ? img.getBoundingClientRect() : containerRect;
    const displayX = Math.max(0, Math.round(e.clientX - containerRect.left));
    const displayY = Math.max(0, Math.round(e.clientY - containerRect.top));
    const naturalW = img && img.naturalWidth > 0 ? img.naturalWidth : 1280;
    const naturalH = img && img.naturalHeight > 0 ? img.naturalHeight : 800;
    const scaleX = targetRect.width > 0 ? naturalW / targetRect.width : 1;
    const scaleY = targetRect.height > 0 ? naturalH / targetRect.height : 1;
    const x = Math.max(0, Math.round((e.clientX - targetRect.left) * scaleX));
    const y = Math.max(0, Math.round((e.clientY - targetRect.top) * scaleY));
    setLastClickPos({ x: displayX, y: displayY });
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInput(computer.botId, {
        scopeKey: computer.scopeKey,
        inputKind: 'pointer_click',
        x,
        y,
      });
      if (!ok) {
        onNotify?.(`Pointer click failed: ${data.detail ?? data.error ?? 'Take over screen first'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function handleQuickInput(inputKind: 'type_text' | 'key_press' | 'scroll', opts?: { key?: string; deltaY?: number }) {
    if (!computer || !isControlling || actionBusy) return;
    if (inputKind === 'type_text' && !quickKeyText.trim()) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInput(computer.botId, {
        scopeKey: computer.scopeKey,
        inputKind,
        text: inputKind === 'type_text' ? quickKeyText : undefined,
        key: opts?.key,
        deltaY: opts?.deltaY,
      });
      if (ok) {
        if (inputKind === 'type_text') setQuickKeyText('');
      } else {
        onNotify?.(`Input failed: ${data.detail ?? data.error ?? 'Request failed'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function runNavigate(e: React.FormEvent) {
    e.preventDefault();
    if (!computer || !isControlling || !urlInput.trim()) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInteractiveAction(computer.botId, 'navigate', {
        scopeKey: computer.scopeKey,
        url: urlInput.trim(),
      });
      if (!ok) {
        onNotify?.(`Navigation failed: ${data.detail ?? data.error ?? 'Request failed'}`);
      } else if (data.ok === false && data.decision?.reason) {
        onNotify?.(`Blocked by web access policy: ${data.decision.reason}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function runScreenshot() {
    if (!computer || !isControlling) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInteractiveAction(computer.botId, 'screenshot', {
        scopeKey: computer.scopeKey,
      });
      if (ok && data.dataBase64) {
        const mime = data.mimeType || 'image/png';
        setScreenshotDataUrl(`data:${mime};base64,${data.dataBase64}`);
      } else {
        onNotify?.(`Could not capture screenshot: ${data.detail ?? data.error ?? 'Unavailable'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function runClick(e: React.FormEvent) {
    e.preventDefault();
    if (!computer || !isControlling || !clickSelector.trim()) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInteractiveAction(computer.botId, 'click', {
        scopeKey: computer.scopeKey,
        selector: clickSelector.trim(),
      });
      if (ok) {
        setClickSelector('');
        onNotify?.(`Clicked "${clickSelector.trim()}".`);
      } else {
        onNotify?.(`Click failed: ${data.detail ?? data.error ?? 'Request failed'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function runType(e: React.FormEvent) {
    e.preventDefault();
    if (!computer || !isControlling || !typeSelector.trim()) return;
    setActionBusy(true);
    try {
      const { ok, data } = await workforceApi.computerInteractiveAction(computer.botId, 'type', {
        scopeKey: computer.scopeKey,
        selector: typeSelector.trim(),
        text: typeText,
      });
      if (ok) {
        setTypeText('');
        onNotify?.(`Typed into "${typeSelector.trim()}".`);
      } else {
        onNotify?.(`Type failed: ${data.detail ?? data.error ?? 'Request failed'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

  async function runShell(e: React.FormEvent) {
    e.preventDefault();
    if (!computer || !isControlling || !shellCmd.trim()) return;
    setActionBusy(true);
    try {
      const cmd = shellCmd.trim();
      const { ok, data } = await workforceApi.computerInteractiveAction(computer.botId, 'shell', {
        scopeKey: computer.scopeKey,
        command: cmd,
      });
      if (ok) {
        setShellCmd('');
      } else {
        onNotify?.(`Command failed: ${data.detail ?? data.error ?? 'Request failed'}`);
      }
      await onRefreshState?.();
    } finally {
      setActionBusy(false);
    }
  }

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
        <button className={`tab-btn ${computerTab === 'files' ? 'active' : ''}`} onClick={() => setComputerTab('files')}>
          Files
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
                isControlling ? (
                  <>
                    <strong>You&apos;re in control.</strong> The coworker is paused while you operate its browser and terminal directly. Click{' '}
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
                  Read-only preview of what this coworker is doing in its private computer.
                  {(canWriteWorkspace || isSecurityAdmin) && (
                    <>
                      {' '}
                      Click <strong>Take Over Screen</strong> to navigate, click, type, capture screenshots, or run terminal commands.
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
                  {isControlling ? (
                    <form
                      onSubmit={(e) => void runNavigate(e)}
                      style={{ display: 'flex', gap: 5, flex: 1, minWidth: 0, alignItems: 'center' }}
                    >
                      <input
                        type="url"
                        className="field-input"
                        aria-label="Navigate URL"
                        placeholder="https://example.com"
                        value={urlInput}
                        onChange={(e) => setUrlInput(e.target.value)}
                        style={{ flex: 1, minWidth: 0, padding: '3px 8px', fontSize: 11.5 }}
                      />
                      <button
                        type="submit"
                        className="btn btn-primary btn-sm"
                        disabled={actionBusy || !urlInput.trim()}
                        style={{ padding: '3px 8px', fontSize: 11 }}
                      >
                        Go
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={actionBusy}
                        onClick={() => void runScreenshot()}
                        style={{ padding: '3px 8px', fontSize: 11 }}
                        title="Capture live PNG/SVG screenshot"
                      >
                        {actionBusy ? '…' : 'Screenshot'}
                      </button>
                    </form>
                  ) : (
                    <div className="browser-url">{computer.page.url}</div>
                  )}
                </div>

                <div className="browser-viewport">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 6 }}>
                    <strong style={{ fontSize: 13 }}>{computer.page.title}</strong>
                    <span className={`pill ${computer.page.trust === 'untrusted' ? 'pill-amber' : 'pill-green'}`}>
                      {computer.page.trust === 'untrusted' ? 'External Site' : 'Internal'}
                    </span>
                  </div>

                  {screenshotDataUrl && (
                    <div style={{ marginBottom: 10 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                        <span style={{ fontSize: 11, fontWeight: 600, color: '#475569' }}>
                          Live Screenshot{isControlling ? ' — click anywhere to interact' : ''}
                        </span>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          style={{ padding: '1px 6px', fontSize: 10.5 }}
                          onClick={() => setScreenshotDataUrl(null)}
                        >
                          Hide
                        </button>
                      </div>
                      <div
                        className={`w6-screen-canvas ${isControlling ? 'interactive' : ''}`}
                        onClick={(e) => void handleViewportPointerClick(e)}
                        title={isControlling ? 'Click to send pointer click to coworker screen' : undefined}
                      >
                        <img
                          src={screenshotDataUrl}
                          alt={`Screenshot of ${computer.page.title || computer.page.url}`}
                          style={{
                            width: '100%',
                            borderRadius: 6,
                            border: '1px solid #cbd5e1',
                            background: '#ffffff',
                            display: 'block',
                          }}
                        />
                        {lastClickPos && isControlling && (
                          <span
                            className="w6-click-marker"
                            style={{ left: lastClickPos.x, top: lastClickPos.y }}
                            aria-hidden="true"
                          />
                        )}
                      </div>
                    </div>
                  )}

                  {isControlling && (
                    <div
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                        marginBottom: 10,
                        padding: 8,
                        borderRadius: 7,
                        background: '#f1f5f9',
                        border: '1px solid #cbd5e1',
                      }}
                    >
                      {matchingLogins.length > 0 && (
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                          <span style={{ fontSize: 11, fontWeight: 600, color: '#334155' }}>Vault Login:</span>
                          {matchingLogins.map((entry) => (
                            <button
                              key={entry.id}
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={actionBusy}
                              style={{ padding: '3px 8px', fontSize: 11 }}
                              onClick={async () => {
                                setActionBusy(true);
                                try {
                                  const { ok, data } = await workforceApi.fillBrowserLogin(
                                    entry.id,
                                    computer.botId,
                                    computer.scopeKey,
                                  );
                                  onNotify?.(
                                    ok
                                      ? `Zero-exposure autofill completed for "${entry.label}" (${entry.hostname}).`
                                      : `Autofill blocked: ${(data as { detail?: string }).detail ?? 'Host mismatch'}`,
                                  );
                                  await onRefreshState?.();
                                } finally {
                                  setActionBusy(false);
                                }
                              }}
                            >
                              Auto-Fill {entry.label}
                            </button>
                          ))}
                        </div>
                      )}
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handleQuickInput('type_text');
                        }}
                        style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}
                      >
                        <input
                          type="text"
                          className="field-input"
                          aria-label="Send keyboard input"
                          placeholder="Type to focused screen input…"
                          value={quickKeyText}
                          onChange={(e) => setQuickKeyText(e.target.value)}
                          style={{ flex: '1 1 130px', minWidth: 0, padding: '4px 8px', fontSize: 11.5 }}
                        />
                        <button
                          type="submit"
                          className="btn btn-secondary btn-sm"
                          disabled={actionBusy || !quickKeyText.trim()}
                          style={{ padding: '4px 8px', fontSize: 11 }}
                        >
                          Send
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={actionBusy}
                          onClick={() => void handleQuickInput('key_press', { key: 'Enter' })}
                          style={{ padding: '4px 8px', fontSize: 11 }}
                        >
                          Enter
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={actionBusy}
                          onClick={() => void handleQuickInput('scroll', { deltaY: 320 })}
                          style={{ padding: '4px 8px', fontSize: 11 }}
                        >
                          Scroll
                        </button>
                      </form>
                      <form onSubmit={(e) => void runClick(e)} style={{ display: 'flex', gap: 5 }}>
                        <input
                          type="text"
                          className="field-input"
                          aria-label="Click CSS selector"
                          placeholder="Click selector (e.g. button.submit)"
                          value={clickSelector}
                          onChange={(e) => setClickSelector(e.target.value)}
                          style={{ flex: 1, minWidth: 0, padding: '4px 8px', fontSize: 11.5 }}
                        />
                        <button
                          type="submit"
                          className="btn btn-secondary btn-sm"
                          disabled={actionBusy || !clickSelector.trim()}
                          style={{ padding: '4px 9px', fontSize: 11 }}
                        >
                          Click
                        </button>
                      </form>
                      <form onSubmit={(e) => void runType(e)} style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
                        <input
                          type="text"
                          className="field-input"
                          aria-label="Type CSS selector"
                          placeholder="Selector (e.g. input[name=q])"
                          value={typeSelector}
                          onChange={(e) => setTypeSelector(e.target.value)}
                          style={{ flex: '1 1 110px', minWidth: 0, padding: '4px 8px', fontSize: 11.5 }}
                        />
                        <input
                          type="text"
                          className="field-input"
                          aria-label="Text to type"
                          placeholder="Text to type"
                          value={typeText}
                          onChange={(e) => setTypeText(e.target.value)}
                          style={{ flex: '1 1 110px', minWidth: 0, padding: '4px 8px', fontSize: 11.5 }}
                        />
                        <button
                          type="submit"
                          className="btn btn-secondary btn-sm"
                          disabled={actionBusy || !typeSelector.trim()}
                          style={{ padding: '4px 9px', fontSize: 11 }}
                        >
                          Type
                        </button>
                      </form>
                    </div>
                  )}

                  <div
                    className={isControlling ? 'w6-screen-canvas interactive' : undefined}
                    onClick={isControlling ? (e) => void handleViewportPointerClick(e) : undefined}
                    style={{ fontSize: 12, color: '#334155', display: 'flex', flexDirection: 'column', gap: 6 }}
                  >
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
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="terminal-box">
                  <div style={{ color: '#94a3b8', marginBottom: 8 }}>
                    # Commands run inside this isolated sandbox (passwords &amp; keys are never exposed here)
                  </div>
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

                {isControlling ? (
                  <form onSubmit={(e) => void runShell(e)} style={{ display: 'flex', gap: 6 }}>
                    <input
                      type="text"
                      className="field-input"
                      aria-label="Sandbox shell command"
                      placeholder="$ ls -la (runs in isolated workspace)"
                      value={shellCmd}
                      onChange={(e) => setShellCmd(e.target.value)}
                      style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: 12 }}
                    />
                    <button
                      type="submit"
                      className="btn btn-primary btn-sm"
                      disabled={actionBusy || !shellCmd.trim()}
                    >
                      {actionBusy ? 'Running…' : 'Run'}
                    </button>
                  </form>
                ) : (
                  <div style={{ fontSize: 11.5, color: '#94a3b8' }}>
                    Click <strong>Take Over Screen</strong> above to run interactive terminal commands.
                  </div>
                )}
              </div>
            )}

            {computerTab === 'files' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>Isolated Sandbox Files</span>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void refreshFiles()}
                      disabled={filesLoading}
                    >
                      {filesLoading ? 'Loading…' : 'Refresh'}
                    </button>
                    {canWriteWorkspace && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => setShowUploadBox((v) => !v)}
                      >
                        {showUploadBox ? 'Cancel' : '+ Add File'}
                      </button>
                    )}
                  </div>
                </div>

                {showUploadBox && canWriteWorkspace && (
                  <form onSubmit={(e) => void handleUploadFile(e)} className="w6-file-upload-box">
                    <input
                      type="text"
                      className="field-input"
                      placeholder="Relative path (e.g. notes/brief.md)"
                      value={uploadPath}
                      onChange={(e) => setUploadPath(e.target.value)}
                      required
                    />
                    <textarea
                      className="field-input"
                      rows={4}
                      placeholder="File contents…"
                      value={uploadContent}
                      onChange={(e) => setUploadContent(e.target.value)}
                      style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}
                    />
                    <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                      <button type="submit" className="btn btn-primary btn-sm" disabled={actionBusy || !uploadPath.trim()}>
                        Save to Sandbox
                      </button>
                    </div>
                  </form>
                )}

                {files.length === 0 ? (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', padding: '8px 0' }}>
                    {filesLoading ? 'Reading sandbox directory…' : 'No files written to this sandbox yet.'}
                  </div>
                ) : (
                  <div className="w6-file-list">
                    {files.map((f) => (
                      <button
                        key={f.path}
                        type="button"
                        className={`w6-file-row ${selectedFile?.path === f.path ? 'active' : ''}`}
                        onClick={() => void handleOpenFile(f.path)}
                      >
                        <span className="w6-file-path">{f.path}</span>
                        <span className="w6-file-meta">{f.sizeBytes} B</span>
                      </button>
                    ))}
                  </div>
                )}

                {selectedFile && (() => {
                  const isMd = /\.(md|markdown|mdx)$/i.test(selectedFile.path);
                  return (
                    <div className="w6-file-preview">
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
                        <strong style={{ fontSize: 12, fontFamily: 'var(--font-mono)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {selectedFile.path}
                        </strong>
                        <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                          {isMd && (
                            <div className="wf-view-toggle" role="tablist" aria-label="Markdown view mode">
                              <button
                                type="button"
                                role="tab"
                                aria-selected={fileViewMode === 'rendered'}
                                className={fileViewMode === 'rendered' ? 'active' : ''}
                                onClick={() => setFileViewMode('rendered')}
                              >
                                Rendered
                              </button>
                              <button
                                type="button"
                                role="tab"
                                aria-selected={fileViewMode === 'raw'}
                                className={fileViewMode === 'raw' ? 'active' : ''}
                                onClick={() => setFileViewMode('raw')}
                              >
                                Raw
                              </button>
                            </div>
                          )}
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            style={{ padding: '1px 6px', fontSize: 10.5 }}
                            onClick={() => setSelectedFile(null)}
                          >
                            Close
                          </button>
                        </div>
                      </div>
                      {isMd && fileViewMode === 'rendered' ? (
                        <div className="wf-md-file-preview">
                          <MarkdownText content={selectedFile.content} />
                        </div>
                      ) : (
                        <pre className="w6-file-preview-code">{selectedFile.content}</pre>
                      )}
                    </div>
                  );
                })()}

                {scopedCheckpoints.length > 0 && (
                  <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)' }}>
                      Recent Reversible Checkpoints
                    </div>
                    {scopedCheckpoints.map((cp) => (
                      <div key={cp.id} className="w6-checkpoint-row">
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ fontSize: 12, fontFamily: 'var(--font-mono)', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {cp.relPath}
                          </div>
                          <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                            {cp.revertedAt ? 'Restored' : cp.existedBefore ? 'Modified' : 'Created'}
                          </div>
                        </div>
                        {!cp.revertedAt && canWriteWorkspace && onRevertCheckpoint && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => onRevertCheckpoint(cp.id)}
                          >
                            Undo
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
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
