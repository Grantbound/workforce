import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { formatBytes, workforceApi } from '../api';
import type { MessageAttachment, QueuedChannelMessage, WorkforceSkill } from '../types';

interface ComposerBot {
  id: string;
  name: string;
  slug: string;
}

interface ComposerChannel {
  id: string;
  name: string;
  kind: string;
  botIds: string[];
}

interface PendingAttachment {
  localId: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  kind: MessageAttachment['kind'];
  previewUrl?: string;
  uploading: boolean;
  uploaded?: MessageAttachment;
  error?: string;
}

interface Props {
  activeChannel?: ComposerChannel;
  activeChatTitle: string;
  channelBots: ComposerBot[];
  skills?: WorkforceSkill[];
  canWriteWorkspace: boolean;
  isChannelSending: boolean;
  activeRunId?: string;
  orgFrozen?: boolean;
  queuedMessages?: QueuedChannelMessage[];
  onSend: (text: string, options?: { attachments?: MessageAttachment[] }) => Promise<void>;
  onStopRun?: (runId: string) => Promise<void>;
  onRemoveQueuedMessage?: (queueId: string) => void;
  onSendQueuedNow?: (queueId: string) => Promise<void>;
}

const MAX_ATTACHMENTS_PER_MSG = 8;
const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB

function inferAttachmentKind(mimeType: string, name: string): MessageAttachment['kind'] {
  const lower = mimeType.toLowerCase();
  if (lower.startsWith('image/') && !lower.includes('svg')) return 'image';
  if (
    lower.startsWith('text/') ||
    /\.(md|markdown|mdx|txt|srt|vtt|csv|tsv|json|yaml|yml|toml|py|ts|tsx|js|jsx|go|rs|sh|sql|html|css|xml|log)$/i.test(
      name,
    )
  ) {
    return 'text';
  }
  return 'binary';
}

function revokeUrlSafe(url?: string) {
  if (url && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
    URL.revokeObjectURL(url);
  }
}

function ChatComposerInner(props: Props) {
  const {
    activeChannel,
    activeChatTitle,
    channelBots,
    skills = [],
    canWriteWorkspace,
    isChannelSending,
    activeRunId,
    orgFrozen,
    queuedMessages = [],
    onSend,
    onStopRun,
    onRemoveQueuedMessage,
    onSendQueuedNow,
  } = props;

  const [draft, setDraft] = useState('');
  const [dragging, setDragging] = useState(false);
  const [attachError, setAttachError] = useState<string | null>(null);
  const [pendingAttachments, setPendingAttachments] = useState<PendingAttachment[]>([]);
  const [queueBusyId, setQueueBusyId] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const pendingRef = useRef<PendingAttachment[]>(pendingAttachments);
  pendingRef.current = pendingAttachments;

  const activeSkills = useMemo(() => skills.filter((s) => s.status === 'active'), [skills]);
  const slashQuery = draft.startsWith('/') && !draft.includes(' ') ? draft.slice(1).toLowerCase() : null;
  const matchingSkills = useMemo(() => {
    if (slashQuery === null) return [];
    return activeSkills
      .filter(
        (s) =>
          s.slug.toLowerCase().includes(slashQuery) ||
          s.name.toLowerCase().includes(slashQuery),
      )
      .slice(0, 6);
  }, [activeSkills, slashQuery]);

  // Clear pending attachments and errors when switching channels
  useEffect(() => {
    setAttachError(null);
    for (const item of pendingRef.current) revokeUrlSafe(item.previewUrl);
    setPendingAttachments([]);
  }, [activeChannel?.id]);

  // Cleanup preview object URLs on unmount
  useEffect(() => {
    return () => {
      for (const item of pendingRef.current) revokeUrlSafe(item.previewUrl);
    };
  }, []);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [draft]);

  const hasUploading = pendingAttachments.some((a) => a.uploading);
  const readyAttachments = pendingAttachments
    .map((a) => a.uploaded)
    .filter((a): a is MessageAttachment => Boolean(a));
  const canSubmit =
    Boolean(activeChannel) &&
    canWriteWorkspace &&
    !hasUploading &&
    (Boolean(draft.trim()) || readyAttachments.length > 0);

  async function submit(overrideText?: string) {
    if (!activeChannel || !canWriteWorkspace) return;
    const text = (overrideText ?? draft).trim();
    const attached = overrideText ? [] : readyAttachments;
    if ((!text && attached.length === 0) || (!overrideText && hasUploading)) return;

    const snapshot = overrideText ? [] : pendingAttachments;
    if (!overrideText) {
      setDraft('');
      setPendingAttachments([]);
      setAttachError(null);
      if (textareaRef.current) textareaRef.current.style.height = 'auto';
    }
    try {
      await onSend(text, attached.length > 0 ? { attachments: attached } : undefined);
      for (const item of snapshot) revokeUrlSafe(item.previewUrl);
    } catch {
      if (!overrideText) {
        setDraft(text);
        if (snapshot.length > 0) setPendingAttachments(snapshot);
      }
    }
  }

  async function handleFileList(list: FileList | File[] | null) {
    if (!list || !activeChannel) return;
    const files = Array.from(list);
    if (files.length === 0) return;
    setAttachError(null);

    const existing = pendingRef.current.length;
    const available = Math.max(0, MAX_ATTACHMENTS_PER_MSG - existing);
    if (available === 0) {
      setAttachError(`You can attach up to ${MAX_ATTACHMENTS_PER_MSG} files per message.`);
      return;
    }

    const errors: string[] = [];
    if (files.length > available) {
      errors.push(
        `Only the first ${available} file${available === 1 ? '' : 's'} were added (max ${MAX_ATTACHMENTS_PER_MSG} per message).`,
      );
    }

    const accepted: Array<{ file: File; entry: PendingAttachment }> = [];
    for (const file of files.slice(0, available)) {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        errors.push(`"${file.name}" exceeds the ${formatBytes(MAX_ATTACHMENT_BYTES)} attachment limit.`);
        continue;
      }
      if (file.size === 0) {
        errors.push(`"${file.name}" is empty.`);
        continue;
      }
      const mimeType = file.type || 'application/octet-stream';
      const kind = inferAttachmentKind(mimeType, file.name);
      const previewUrl =
        kind === 'image' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function'
          ? URL.createObjectURL(file)
          : undefined;
      const localId = `wfatt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
      accepted.push({
        file,
        entry: {
          localId,
          name: file.name || 'attachment',
          mimeType,
          sizeBytes: file.size,
          kind,
          previewUrl,
          uploading: true,
        },
      });
    }

    if (errors.length > 0) {
      setAttachError(errors.join(' '));
    }
    if (accepted.length === 0) return;

    const targetChannelId = activeChannel.id;
    setPendingAttachments((prev) => [...prev, ...accepted.map((a) => a.entry)]);

    await Promise.all(
      accepted.map(async ({ file, entry }) => {
        try {
          const { ok, data } = await workforceApi.uploadChannelAttachment(targetChannelId, file);
          if (!ok || !data.attachment) {
            throw new Error(data.detail ?? data.error ?? 'Upload failed');
          }
          const uploaded = data.attachment;
          setPendingAttachments((prev) =>
            prev.map((item) =>
              item.localId === entry.localId
                ? {
                    ...item,
                    uploading: false,
                    uploaded,
                    kind: uploaded.kind,
                    mimeType: uploaded.mimeType,
                    sizeBytes: uploaded.sizeBytes,
                    error: undefined,
                  }
                : item,
            ),
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Upload failed';
          setAttachError((prev) => (prev ? `${prev} ${entry.name}: ${msg}` : `${entry.name}: ${msg}`));
          setPendingAttachments((prev) =>
            prev.map((item) =>
              item.localId === entry.localId ? { ...item, uploading: false, error: msg } : item,
            ),
          );
        }
      }),
    );
  }

  function removePendingAttachment(localId: string) {
    setPendingAttachments((prev) => {
      const target = prev.find((a) => a.localId === localId);
      if (target?.previewUrl) revokeUrlSafe(target.previewUrl);
      return prev.filter((a) => a.localId !== localId);
    });
  }

  function handlePaste(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    const dt = e.clipboardData;
    if (!dt) return;
    const files: File[] = [];
    if (dt.files && dt.files.length > 0) {
      for (const f of Array.from(dt.files)) files.push(f);
    } else if (dt.items) {
      for (const item of Array.from(dt.items)) {
        if (item.kind === 'file') {
          const f = item.getAsFile();
          if (f) files.push(f);
        }
      }
    }
    if (files.length > 0) {
      if (!dt.getData('text/plain')) e.preventDefault();
      void handleFileList(files);
    }
  }

  if (!canWriteWorkspace) {
    return (
      <div className="composer-wrap">
        <div className="readonly-banner" role="status">
          <strong>Read-only access:</strong> Your role can review conversations, approvals, and audit trails but cannot send messages or trigger coworker actions.
        </div>
      </div>
    );
  }

  return (
    <div
      className={`composer-wrap ${dragging ? 'w7-drop-active' : ''}`}
      onDragEnter={(e) => {
        if (activeChannel && e.dataTransfer.types.includes('Files')) {
          dragDepthRef.current += 1;
          setDragging(true);
        }
      }}
      onDragOver={(e) => {
        if (activeChannel && e.dataTransfer.types.includes('Files')) {
          e.preventDefault();
          e.dataTransfer.dropEffect = 'copy';
        }
      }}
      onDragLeave={() => {
        dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
        if (dragDepthRef.current === 0) setDragging(false);
      }}
      onDrop={(e) => {
        if (!activeChannel) return;
        e.preventDefault();
        dragDepthRef.current = 0;
        setDragging(false);
        void handleFileList(e.dataTransfer.files);
      }}
    >
      {orgFrozen && (
        <div className="readonly-banner warn" role="alert">
          <strong>Emergency Pause Active:</strong> All coworkers are paused by an administrator. Resume from Settings → Workspace &amp; Security.
        </div>
      )}
      {attachError && (
        <div className="readonly-banner warn" role="alert" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <span>{attachError}</span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAttachError(null)}>
            Dismiss
          </button>
        </div>
      )}

      {queuedMessages.length > 0 && (
        <div className="wf-queued-tray" role="region" aria-label="Queued messages">
          <div className="wf-queued-head">
            <span>Queued ({queuedMessages.length}) · sends automatically when the current response finishes</span>
          </div>
          <div className="wf-queued-list">
            {queuedMessages.map((q, idx) => {
              const busy = queueBusyId === q.id;
              return (
                <div key={q.id} className="wf-queued-item">
                  <span className="wf-queued-num">{idx + 1}</span>
                  <div className="wf-queued-body">
                    <div className="wf-queued-text">
                      {q.text ||
                        (q.attachments?.length
                          ? `(${q.attachments.length} attachment${q.attachments.length === 1 ? '' : 's'})`
                          : '')}
                    </div>
                    {q.attachments && q.attachments.length > 0 && (
                      <div className="wf-queued-meta">
                        <span className="pill pill-slate">
                          📎 {q.attachments.length} file{q.attachments.length === 1 ? '' : 's'}
                        </span>
                      </div>
                    )}
                  </div>
                  <div className="wf-queued-actions">
                    {onSendQueuedNow && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={busy}
                        title="Stop current response and send this message immediately"
                        onClick={async () => {
                          setQueueBusyId(q.id);
                          try {
                            await onSendQueuedNow(q.id);
                          } finally {
                            setQueueBusyId(null);
                          }
                        }}
                      >
                        Send now
                      </button>
                    )}
                    {onRemoveQueuedMessage && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={busy}
                        aria-label="Remove queued message"
                        title="Remove from queue"
                        onClick={() => onRemoveQueuedMessage(q.id)}
                      >
                        ✕
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {matchingSkills.length > 0 && (
        <div className="w7-skill-picker" role="listbox" aria-label="Skills">
          {matchingSkills.map((sk) => (
            <button
              key={sk.id}
              type="button"
              role="option"
              className="w7-skill-picker-item"
              onClick={() => {
                setDraft(`/${sk.slug} `);
                textareaRef.current?.focus();
              }}
            >
              <code>/{sk.slug}</code>
              <span className="w7-skill-picker-name">{sk.name}</span>
              {sk.description && <span className="w7-skill-picker-desc">{sk.description}</span>}
            </button>
          ))}
        </div>
      )}

      <div className="quick-chips">
        {activeChannel?.name.toLowerCase().includes('setup architect') ? (
          <>
            <button type="button" className="chip" onClick={() => void submit('Create coworker named Deal Desk Bot')}>
              Create a coworker
            </button>
            <button type="button" className="chip" onClick={() => void submit('Create channel #ops-war-room')}>
              Create #ops-war-room
            </button>
            <button type="button" className="chip" onClick={() => void submit('Create routine for daily morning summary')}>
              Create daily summary
            </button>
          </>
        ) : activeChannel?.kind === 'group_multi_bot' && channelBots.length > 0 ? (
          <>
            {channelBots.map((b) => (
              <button
                key={b.id}
                type="button"
                className="chip"
                onClick={() => {
                  setDraft((prev) => `${prev ? `${prev} ` : ''}@${b.slug} `);
                  textareaRef.current?.focus();
                }}
                title={`Address ${b.name} in this channel`}
              >
                @{b.slug}
              </button>
            ))}
            <button type="button" className="chip" onClick={() => void submit('write note Channel status update')}>
              Save a note
            </button>
          </>
        ) : (
          <>
            <button type="button" className="chip" onClick={() => void submit('write note Q4 planning summary')}>
              Save a note
            </button>
            <button type="button" className="chip" onClick={() => void submit('browse https://na142.salesforce.com/opportunity/941')}>
              Open a web page
            </button>
            <button type="button" className="chip" onClick={() => void submit('run shell whoami')}>
              Run a command
            </button>
          </>
        )}
        {activeSkills.length > 0 && (
          <button
            type="button"
            className="chip"
            onClick={() => {
              setDraft('/');
              textareaRef.current?.focus();
            }}
            title="Pick a reusable skill playbook"
          >
            / Skills ({activeSkills.length})
          </button>
        )}
      </div>

      {pendingAttachments.length > 0 && (
        <div className="wf-composer-attachments" aria-label="Pending attachments">
          {pendingAttachments.map((att) => (
            <div
              key={att.localId}
              className={`wf-att-chip ${att.uploading ? 'is-uploading' : ''} ${att.error ? 'has-error' : ''}`}
              title={att.error ? `${att.name}: ${att.error}` : `${att.name} (${formatBytes(att.sizeBytes)})`}
            >
              {att.previewUrl ? (
                <img className="wf-att-thumb" src={att.previewUrl} alt={att.name} />
              ) : (
                <span className="wf-att-icon" aria-hidden="true">📄</span>
              )}
              <div className="wf-att-info">
                <span className="wf-att-name">{att.name}</span>
                <span className="wf-att-meta">
                  {att.uploading ? 'Uploading…' : att.error ? 'Failed' : formatBytes(att.sizeBytes)}
                </span>
              </div>
              <button
                type="button"
                className="wf-att-remove"
                aria-label={`Remove ${att.name}`}
                onClick={() => removePendingAttachment(att.localId)}
              >
                ✕
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="composer-row">
        <input
          ref={fileInputRef}
          type="file"
          multiple
          style={{ display: 'none' }}
          aria-label="Attach files"
          onChange={(e) => {
            void handleFileList(e.target.files);
            e.target.value = '';
          }}
        />
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={!activeChannel}
          onClick={() => fileInputRef.current?.click()}
          title={`Attach files, images, or documents (up to ${MAX_ATTACHMENTS_PER_MSG} files, ${formatBytes(MAX_ATTACHMENT_BYTES)} each)`}
        >
          📎 Attach
        </button>
        <textarea
          ref={textareaRef}
          rows={1}
          className="composer-input"
          aria-label={activeChannel ? `Message ${activeChatTitle}` : 'Message coworker'}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onPaste={handlePaste}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void submit();
            }
          }}
          placeholder={
            isChannelSending
              ? `Queue a follow-up for ${activeChatTitle} while it is working…`
              : activeChannel?.kind === 'group_multi_bot'
                ? `Message ${activeChannel.name} (use @coworker or /skill; drop or paste files)…`
                : `Message ${activeChatTitle} (type / for skills; drop or paste files)…`
          }
        />
        {isChannelSending && activeRunId && !activeRunId.startsWith('pending_') && onStopRun && (
          <button
            type="button"
            className="btn btn-danger btn-sm"
            onClick={() => void onStopRun(activeRunId)}
            title="Stop current response"
          >
            Stop
          </button>
        )}
        <button
          type="button"
          className="btn btn-primary"
          disabled={!canSubmit}
          onClick={() => void submit()}
          title={isChannelSending ? 'Queue message to send next (Enter)' : 'Send message (Enter)'}
        >
          {isChannelSending ? 'Queue' : 'Send'}
        </button>
      </div>
    </div>
  );
}

export const ChatComposer = memo(ChatComposerInner);
