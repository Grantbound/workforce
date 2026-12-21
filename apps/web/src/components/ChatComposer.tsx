import { memo, useEffect, useMemo, useRef, useState } from 'react';
import type { WorkforceSkill } from '../types';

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

interface Props {
  activeChannel?: ComposerChannel;
  activeChatTitle: string;
  channelBots: ComposerBot[];
  skills?: WorkforceSkill[];
  canWriteWorkspace: boolean;
  isChannelSending: boolean;
  orgFrozen?: boolean;
  onSend: (text: string) => Promise<void>;
  onAttachFile?: (file: { name: string; content: string }) => Promise<void>;
}

function ChatComposerInner(props: Props) {
  const {
    activeChannel,
    activeChatTitle,
    channelBots,
    skills = [],
    canWriteWorkspace,
    isChannelSending,
    orgFrozen,
    onSend,
    onAttachFile,
  } = props;

  const [draft, setDraft] = useState('');
  const [dragging, setDragging] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 140)}px`;
  }, [draft]);

  async function submit(overrideText?: string) {
    const text = (overrideText ?? draft).trim();
    if (!text || !activeChannel || isChannelSending || !canWriteWorkspace) return;
    if (!overrideText) {
      setDraft('');
      if (textareaRef.current) textareaRef.current.style.height = 'auto';
    }
    await onSend(text);
  }

  async function handleFileList(list: FileList | null) {
    if (!list || list.length === 0 || !onAttachFile) return;
    const f = list[0]!;
    const content = await f.text();
    await onAttachFile({ name: f.name, content });
    setDraft((prev) => `${prev ? `${prev}\n` : ''}Attached file: \`uploads/${f.name}\` `);
    textareaRef.current?.focus();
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
      onDragOver={(e) => {
        if (!onAttachFile) return;
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        if (!onAttachFile) return;
        e.preventDefault();
        setDragging(false);
        void handleFileList(e.dataTransfer.files);
      }}
    >
      {orgFrozen && (
        <div className="readonly-banner warn" role="alert">
          <strong>Emergency Pause Active:</strong> All coworkers are paused by an administrator. Resume from Settings → Workspace &amp; Security.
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
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('Create coworker named Deal Desk Bot')}>
              Create a coworker
            </button>
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('Create channel #ops-war-room')}>
              Create #ops-war-room
            </button>
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('Create routine for daily morning summary')}>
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
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('write note Channel status update')}>
              Save a note
            </button>
          </>
        ) : (
          <>
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('write note Q4 planning summary')}>
              Save a note
            </button>
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('browse https://na142.salesforce.com/opportunity/941')}>
              Open a web page
            </button>
            <button type="button" className="chip" disabled={isChannelSending} onClick={() => void submit('run shell whoami')}>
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
      <div className="composer-row">
        {onAttachFile && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              style={{ display: 'none' }}
              onChange={(e) => {
                void handleFileList(e.target.files);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={isChannelSending || !activeChannel}
              onClick={() => fileInputRef.current?.click()}
              title="Attach a file to this coworker's isolated sandbox"
            >
              Attach
            </button>
          </>
        )}
        <textarea
          ref={textareaRef}
          rows={1}
          className="composer-input"
          aria-label={activeChannel ? `Message ${activeChatTitle}` : 'Message coworker'}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void submit();
            }
          }}
          placeholder={
            activeChannel?.kind === 'group_multi_bot'
              ? `Message ${activeChannel.name} (use @coworker or /skill; Shift+Enter for newline)…`
              : `Message ${activeChatTitle} (type / for skills; Shift+Enter for newline)…`
          }
        />
        <button
          type="button"
          className="btn btn-primary"
          disabled={isChannelSending || !activeChannel || !draft.trim()}
          onClick={() => void submit()}
        >
          {isChannelSending ? 'Working…' : 'Send'}
        </button>
      </div>
    </div>
  );
}

export const ChatComposer = memo(ChatComposerInner);
