import { memo, useEffect, useRef, useState } from 'react';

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
  canWriteWorkspace: boolean;
  isChannelSending: boolean;
  orgFrozen?: boolean;
  onSend: (text: string) => Promise<void>;
}

function ChatComposerInner(props: Props) {
  const {
    activeChannel,
    activeChatTitle,
    channelBots,
    canWriteWorkspace,
    isChannelSending,
    orgFrozen,
    onSend,
  } = props;

  const [draft, setDraft] = useState('');
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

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
    <div className="composer-wrap">
      {orgFrozen && (
        <div className="readonly-banner warn" role="alert">
          <strong>Emergency Pause Active:</strong> All coworkers are paused by an administrator. Resume from Settings → Workspace &amp; Security.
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
      </div>
      <div className="composer-row">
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
              ? `Message ${activeChannel.name} (use @coworker to address someone; Shift+Enter for newline)…`
              : `Message ${activeChatTitle} (Shift+Enter for newline)…`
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
