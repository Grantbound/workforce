import { useEffect, useMemo, useState } from 'react';
import { workforceApi } from '../api';
import type {
  ArtifactComment,
  ArtifactKind,
  ArtifactVersion,
  Bot,
  Channel,
  WorkforceArtifact,
} from '../types';

export interface ArtifactsViewProps {
  artifacts: WorkforceArtifact[];
  channels: Channel[];
  bots: Bot[];
  activeChannelId: string;
  canWriteWorkspace: boolean;
  initialArtifactId?: string;
  onOpenThread: (channelId: string) => void;
  onRefreshState: () => Promise<void>;
  onNotify: (msg: string) => void;
}

type KindFilter = 'all' | 'document' | 'slide_deck' | 'spreadsheet' | 'interactive';

function formatArtifactKind(kind: ArtifactKind): string {
  switch (kind) {
    case 'document':
      return 'Document';
    case 'slide_deck':
      return 'Deck';
    case 'spreadsheet':
      return 'Spreadsheet';
    case 'dashboard':
      return 'Dashboard';
    case 'html_app':
      return 'HTML App';
    case 'diagram':
      return 'Diagram';
    case 'code_bundle':
      return 'Code';
  }
}

function exportFormatsForKind(kind: ArtifactKind): Array<{ id: 'md' | 'html' | 'csv' | 'xls' | 'doc' | 'json'; label: string }> {
  if (kind === 'spreadsheet') {
    return [
      { id: 'csv', label: '.csv' },
      { id: 'xls', label: '.xls' },
      { id: 'html', label: '.html' },
      { id: 'json', label: '.json' },
    ];
  }
  if (kind === 'html_app' || kind === 'dashboard') {
    return [
      { id: 'html', label: '.html' },
      { id: 'json', label: '.json' },
    ];
  }
  return [
    { id: 'md', label: '.md' },
    { id: 'html', label: '.html' },
    { id: 'doc', label: '.doc' },
    { id: 'json', label: '.json' },
  ];
}

export function ArtifactsView(props: ArtifactsViewProps) {
  const {
    artifacts,
    channels,
    bots,
    activeChannelId,
    canWriteWorkspace,
    initialArtifactId,
    onOpenThread,
    onRefreshState,
    onNotify,
  } = props;

  const [kindFilter, setKindFilter] = useState<KindFilter>('all');
  const [selectedId, setSelectedId] = useState<string>(initialArtifactId ?? '');
  const [viewMode, setViewMode] = useState<'preview' | 'source' | 'edit'>('preview');
  const [versions, setVersions] = useState<ArtifactVersion[]>([]);
  const [comments, setComments] = useState<ArtifactComment[]>([]);
  const [selectedVersion, setSelectedVersion] = useState<number | undefined>(undefined);
  const [commentDraft, setCommentDraft] = useState('');
  const [editContent, setEditContent] = useState('');
  const [editNote, setEditNote] = useState('');
  const [busy, setBusy] = useState(false);

  // New Artifact Modal state
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newKind, setNewKind] = useState<ArtifactKind>('document');
  const [newChannelId, setNewChannelId] = useState(activeChannelId || channels[0]?.id || '');
  const [newSummary, setNewSummary] = useState('');
  const [newContent, setNewContent] = useState('');

  useEffect(() => {
    if (initialArtifactId) setSelectedId(initialArtifactId);
  }, [initialArtifactId]);

  const botById = useMemo(() => new Map(bots.map((b) => [b.id, b])), [bots]);
  const channelById = useMemo(() => new Map(channels.map((c) => [c.id, c])), [channels]);

  const filtered = useMemo(() => {
    return artifacts.filter((a) => {
      if (kindFilter === 'all') return true;
      if (kindFilter === 'interactive') {
        return a.kind === 'dashboard' || a.kind === 'html_app' || a.kind === 'diagram' || a.kind === 'code_bundle';
      }
      return a.kind === kindFilter;
    });
  }, [artifacts, kindFilter]);

  const activeArtifact = filtered.find((a) => a.id === selectedId) ?? filtered[0];

  useEffect(() => {
    if (!activeArtifact) {
      setVersions([]);
      setComments([]);
      setSelectedVersion(undefined);
      return;
    }
    let cancelled = false;
    setSelectedVersion(activeArtifact.currentVersion);
    setEditContent(activeArtifact.content);
    setEditNote('');
    void workforceApi.fetchArtifactDetail(activeArtifact.id).then(({ ok, data }) => {
      if (cancelled || !ok) return;
      setVersions(data.versions ?? []);
      setComments(data.comments ?? []);
    });
    return () => {
      cancelled = true;
    };
  }, [activeArtifact?.id, activeArtifact?.currentVersion]);

  async function handleSaveVersion(e: React.FormEvent) {
    e.preventDefault();
    if (!activeArtifact || !canWriteWorkspace) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.updateArtifact(activeArtifact.id, {
        content: editContent,
        changeNote: editNote.trim() || undefined,
      });
      if (!ok) {
        onNotify(`Could not save version: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
        return;
      }
      setViewMode('preview');
      setEditNote('');
      onNotify(`Saved v${data.artifact.currentVersion} of "${data.artifact.title}".`);
      await onRefreshState();
    } finally {
      setBusy(false);
    }
  }

  async function handleAddComment(e: React.FormEvent) {
    e.preventDefault();
    if (!activeArtifact || !commentDraft.trim()) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.addArtifactComment(activeArtifact.id, commentDraft.trim());
      if (!ok) {
        onNotify(`Could not post comment: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
        return;
      }
      setComments((prev) => [...prev, data.comment]);
      setCommentDraft('');
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateArtifact(e: React.FormEvent) {
    e.preventDefault();
    const targetChannel = newChannelId || activeChannelId || channels[0]?.id;
    if (!targetChannel || !newTitle.trim()) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.createArtifact({
        channelId: targetChannel,
        title: newTitle.trim(),
        kind: newKind,
        summary: newSummary.trim() || undefined,
        content: newContent || `# ${newTitle.trim()}\n`,
      });
      if (!ok) {
        onNotify(`Could not create artifact: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
        return;
      }
      setShowCreate(false);
      setNewTitle('');
      setNewSummary('');
      setNewContent('');
      setSelectedId(data.artifact.id);
      setKindFilter('all');
      onNotify(`Published "${data.artifact.title}" (v1).`);
      await onRefreshState();
    } finally {
      setBusy(false);
    }
  }

  const displayedContent = useMemo(() => {
    if (!activeArtifact) return '';
    if (selectedVersion && selectedVersion !== activeArtifact.currentVersion) {
      return versions.find((v) => v.version === selectedVersion)?.content ?? activeArtifact.content;
    }
    return activeArtifact.content;
  }, [activeArtifact, selectedVersion, versions]);

  return (
    <div className="w5-page">
      <header className="w5-page-header">
        <div>
          <h1 className="pane-title">Artifacts</h1>
          <div className="pane-subtitle">
            Versioned documents, decks, spreadsheets, and interactive previews rendered in a zero-exfil sandbox.
          </div>
        </div>
        {canWriteWorkspace && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              setNewChannelId(activeChannelId || channels[0]?.id || '');
              setShowCreate(true);
            }}
          >
            + New Artifact
          </button>
        )}
      </header>

      <div className="w5-tab-bar" role="tablist">
        {(
          [
            ['all', 'All'],
            ['document', 'Documents'],
            ['slide_deck', 'Decks'],
            ['spreadsheet', 'Spreadsheets'],
            ['interactive', 'Apps & Diagrams'],
          ] as Array<[KindFilter, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={kindFilter === id}
            className={`w5-tab-btn ${kindFilter === id ? 'active' : ''}`}
            onClick={() => setKindFilter(id)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="w5-master-detail">
        {/* Master list */}
        <div className="w5-master-list">
          {filtered.length === 0 ? (
            <div className="w5-empty">
              No artifacts published yet. Ask a coworker to create a memo, spreadsheet, or deck — or click{' '}
              <strong>+ New Artifact</strong>.
            </div>
          ) : (
            filtered.map((art) => {
              const bot = botById.get(art.botId);
              const ch = channelById.get(art.channelId);
              return (
                <button
                  key={art.id}
                  type="button"
                  className={`w5-row ${activeArtifact?.id === art.id ? 'active' : ''}`}
                  onClick={() => {
                    setSelectedId(art.id);
                    setViewMode('preview');
                  }}
                >
                  <div className="w5-row-main">
                    <div className="w5-row-title">{art.title}</div>
                    <div className="w5-row-sub">
                      {bot?.name ?? 'Workspace'} · {ch?.name ?? 'Channel'} · v{art.currentVersion}
                    </div>
                  </div>
                  <span className="pill pill-slate">{formatArtifactKind(art.kind)}</span>
                </button>
              );
            })
          )}
        </div>

        {/* Detail viewer */}
        <div className="w5-detail-pane">
          {!activeArtifact ? (
            <div className="w5-empty">Select an artifact to preview, inspect versions, or export.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
                <div>
                  <h2 style={{ margin: 0, fontSize: 16 }}>{activeArtifact.title}</h2>
                  <div className="pane-subtitle" style={{ marginTop: 3 }}>
                    {formatArtifactKind(activeArtifact.kind)} · v{selectedVersion ?? activeArtifact.currentVersion} ·{' '}
                    {channelById.get(activeArtifact.channelId)?.name ?? activeArtifact.channelId}
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                  {versions.length > 0 && (
                    <select
                      className="field-input"
                      aria-label="Artifact version"
                      style={{ width: 'auto', padding: '4px 8px', fontSize: 12 }}
                      value={selectedVersion ?? activeArtifact.currentVersion}
                      onChange={(e) => setSelectedVersion(Number(e.target.value))}
                    >
                      {versions.map((v) => (
                        <option key={v.id} value={v.version}>
                          v{v.version} {v.changeNote ? `— ${v.changeNote}` : ''}
                        </option>
                      ))}
                    </select>
                  )}
                  <button
                    type="button"
                    className={`btn btn-sm ${viewMode === 'preview' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setViewMode('preview')}
                  >
                    Preview
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${viewMode === 'source' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setViewMode('source')}
                  >
                    Source
                  </button>
                  {canWriteWorkspace && (
                    <button
                      type="button"
                      className={`btn btn-sm ${viewMode === 'edit' ? 'btn-primary' : 'btn-secondary'}`}
                      onClick={() => {
                        setEditContent(activeArtifact.content);
                        setViewMode('edit');
                      }}
                    >
                      New Version
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => onOpenThread(activeArtifact.channelId)}
                  >
                    Open Thread
                  </button>
                </div>
              </div>

              {activeArtifact.summary && (
                <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{activeArtifact.summary}</div>
              )}

              {activeArtifact.guardrailTriggered && (
                <div className="w5-note-banner">
                  Created during an external-input session. Zero-exfil CSP is enforced inside the preview sandbox.
                </div>
              )}

              {/* Sandboxed Preview / Source / Edit */}
              {viewMode === 'preview' && (
                <iframe
                  key={`${activeArtifact.id}-v${selectedVersion ?? activeArtifact.currentVersion}`}
                  title={activeArtifact.title}
                  src={workforceApi.artifactRenderUrl(activeArtifact.id, selectedVersion)}
                  sandbox="allow-scripts"
                  className="w6-artifact-iframe"
                />
              )}

              {viewMode === 'source' && (
                <pre className="w6-artifact-source">{displayedContent}</pre>
              )}

              {viewMode === 'edit' && (
                <form onSubmit={(e) => void handleSaveVersion(e)} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <textarea
                    className="field-input"
                    rows={12}
                    value={editContent}
                    onChange={(e) => setEditContent(e.target.value)}
                    style={{ fontFamily: 'var(--font-mono)', fontSize: 12.5 }}
                  />
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <input
                      type="text"
                      className="field-input"
                      placeholder="Change note (e.g. Updated Q4 pricing table)"
                      value={editNote}
                      onChange={(e) => setEditNote(e.target.value)}
                      style={{ flex: 1 }}
                    />
                    <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                      {busy ? 'Saving…' : `Save v${activeArtifact.currentVersion + 1}`}
                    </button>
                  </div>
                </form>
              )}

              {/* Export bar */}
              <div className="w6-export-bar">
                <span className="pane-subtitle">Export offline:</span>
                {exportFormatsForKind(activeArtifact.kind).map((fmt) => (
                  <a
                    key={fmt.id}
                    href={workforceApi.artifactExportUrl(activeArtifact.id, fmt.id)}
                    download
                    className="btn btn-secondary btn-sm"
                  >
                    Download {fmt.label}
                  </a>
                ))}
              </div>

              {/* Comments */}
              <div className="w6-comments-box">
                <div className="w5-section-label">Comments ({comments.length})</div>
                {comments.length === 0 ? (
                  <div className="pane-subtitle">No comments yet.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {comments.map((c) => (
                      <div key={c.id} className="w6-comment-item">
                        <div style={{ fontSize: 12, fontWeight: 600 }}>{c.authorName}</div>
                        <div style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 2 }}>{c.content}</div>
                      </div>
                    ))}
                  </div>
                )}
                {canWriteWorkspace && (
                  <form onSubmit={(e) => void handleAddComment(e)} style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                    <input
                      type="text"
                      className="field-input"
                      placeholder="Add a review note…"
                      value={commentDraft}
                      onChange={(e) => setCommentDraft(e.target.value)}
                      style={{ flex: 1 }}
                    />
                    <button type="submit" className="btn btn-secondary btn-sm" disabled={busy || !commentDraft.trim()}>
                      Post
                    </button>
                  </form>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create Artifact Modal */}
      {showCreate && (
        <div className="modal-backdrop" onClick={() => setShowCreate(false)} role="dialog" aria-modal="true" aria-label="New Artifact">
          <div className="modal-sheet modal-sheet-lg" style={{ maxWidth: 560 }} onClick={(e) => e.stopPropagation()}>
            <header className="modal-header-sticky" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>New Artifact</h2>
                <div className="pane-subtitle">Publish a versioned deliverable into a thread.</div>
              </div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowCreate(false)}>
                Close
              </button>
            </header>
            <form onSubmit={(e) => void handleCreateArtifact(e)} className="modal-body-scroll modal-form" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label className="field-label">
                Title
                <input
                  type="text"
                  className="field-input"
                  required
                  placeholder="e.g. Q4 Enterprise Pricing Memo"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                />
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <label className="field-label">
                  Type
                  <select
                    className="field-input"
                    value={newKind}
                    onChange={(e) => setNewKind(e.target.value as ArtifactKind)}
                  >
                    <option value="document">Document (Markdown)</option>
                    <option value="slide_deck">Slide Deck (--- separated)</option>
                    <option value="spreadsheet">Spreadsheet (CSV)</option>
                    <option value="dashboard">Dashboard (HTML)</option>
                    <option value="html_app">HTML App</option>
                    <option value="diagram">Diagram</option>
                    <option value="code_bundle">Code Bundle</option>
                  </select>
                </label>
                <label className="field-label">
                  Channel
                  <select
                    className="field-input"
                    value={newChannelId}
                    onChange={(e) => setNewChannelId(e.target.value)}
                  >
                    {channels.map((ch) => (
                      <option key={ch.id} value={ch.id}>
                        {ch.name}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="field-label">
                Summary (optional)
                <input
                  type="text"
                  className="field-input"
                  placeholder="Short description of this deliverable"
                  value={newSummary}
                  onChange={(e) => setNewSummary(e.target.value)}
                />
              </label>
              <label className="field-label">
                Content
                <textarea
                  className="field-input"
                  rows={8}
                  placeholder="# Heading&#10;&#10;Write Markdown, CSV, or self-contained HTML..."
                  value={newContent}
                  onChange={(e) => setNewContent(e.target.value)}
                  style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowCreate(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !newTitle.trim()}>
                  {busy ? 'Publishing…' : 'Publish Artifact'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
