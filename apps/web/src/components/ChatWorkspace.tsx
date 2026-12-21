import type { RefObject } from 'react';
import { cleanDirectChannelName } from '../friendly';
import { MarkdownText } from '../MarkdownText';
import type {
  Approval,
  Bot,
  Channel,
  ChannelGuardrail,
  ComputerSnapshot,
  LiveAgUiRun,
  Message,
  NavTab,
  User,
} from '../types';
import { ApprovalCard } from './ApprovalCard';
import { AuthorizedViewCard } from './AuthorizedViewCard';
import { BotAvatar, getInitials } from './BotAvatar';
import { ChatComposer } from './ChatComposer';
import { ComputerPanel } from './ComputerPanel';

export interface ChatWorkspaceProps {
  activeChannel?: Channel;
  activeChatTitle: string;
  activeDirectBot?: Bot;
  activeChannelBots: Bot[];
  activeChannelGuardrail?: ChannelGuardrail;
  activeChannelRun?: LiveAgUiRun;
  activeComputer?: ComputerSnapshot;
  messages: Message[];
  channelPendingApprovals: Approval[];
  botById: Map<string, Bot>;
  userById: Map<string, User>;
  userId: string;
  showComputerPane: boolean;
  mobilePane: 'chat' | 'computer';
  isChannelSending: boolean;
  orgFrozen?: boolean;
  busy: boolean;
  resolvingId: string | null;
  isAdmin: boolean;
  isSecurityAdmin: boolean;
  canWriteWorkspace: boolean;
  canManageBot: (bot: Bot | undefined | null) => boolean;
  canEditChannel: (ch: Channel | undefined | null) => boolean;
  canApproveItem: (ap: Approval) => { ok: boolean; reason?: string };
  messageFeedEndRef: RefObject<HTMLDivElement | null>;
  onSetMobilePane: (pane: 'chat' | 'computer') => void;
  onSetShowComputerPane: (updater: boolean | ((prev: boolean) => boolean)) => void;
  onOpenEditChannel: (ch: Channel) => void;
  onOpenEditBot: (bot: Bot) => void;
  onLaunchSetupArchitect: () => void;
  onOpenCreateBot: () => void;
  onOpenAddModel: () => void;
  onOpenCreateChannel: () => void;
  onSelectTab: (tab: NavTab) => void;
  onSendMessage: (text: string) => Promise<void>;
  onResolveApproval: (ap: Approval, decision: 'approve' | 'deny') => void;
  onToggleTakeControl: (comp: ComputerSnapshot) => void;
  onRefreshState: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function ChatWorkspace(props: ChatWorkspaceProps) {
  const {
    activeChannel,
    activeChatTitle,
    activeDirectBot,
    activeChannelBots,
    activeChannelGuardrail,
    activeChannelRun,
    activeComputer,
    messages,
    channelPendingApprovals,
    botById,
    userById,
    userId,
    showComputerPane,
    mobilePane,
    isChannelSending,
    orgFrozen,
    busy,
    resolvingId,
    isAdmin,
    isSecurityAdmin,
    canWriteWorkspace,
    canManageBot,
    canEditChannel,
    canApproveItem,
    messageFeedEndRef,
    onSetMobilePane,
    onSetShowComputerPane,
    onOpenEditChannel,
    onOpenEditBot,
    onLaunchSetupArchitect,
    onOpenCreateBot,
    onOpenAddModel,
    onOpenCreateChannel,
    onSelectTab,
    onSendMessage,
    onResolveApproval,
    onToggleTakeControl,
    onRefreshState,
    onNotify,
  } = props;

  return (
    <div className={`workspace-split ${showComputerPane ? '' : 'computer-hidden'}`}>
      {/* Mobile-only switcher between Chat and Computer */}
      <div className="mobile-pane-toggle">
        <button className={mobilePane === 'chat' ? 'active' : ''} onClick={() => onSetMobilePane('chat')}>
          Chat ({messages.length})
        </button>
        <button
          className={mobilePane === 'computer' ? 'active' : ''}
          onClick={() => {
            onSetShowComputerPane(true);
            onSetMobilePane('computer');
          }}
        >
          Computer {activeComputer?.controlledByUserId ? '· You Control' : ''}
        </button>
      </div>

      <section className={`chat-pane ${mobilePane === 'computer' ? 'mobile-hidden' : ''}`}>
        <header className="pane-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
            {activeDirectBot && (
              <BotAvatar slug={activeDirectBot.slug} name={activeDirectBot.name} pulse={Boolean(activeChannelRun)} />
            )}
            <div style={{ minWidth: 0 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h1 className="pane-title">{activeChatTitle}</h1>
                {activeChannel && (
                  <span className={`pill ${activeChannel.kind === 'group_multi_bot' ? 'pill-blue' : 'pill-slate'}`}>
                    {activeChannel.kind === 'group_multi_bot' ? 'Team Channel' : 'Direct Message'}
                  </span>
                )}
                {activeChannelRun && (
                  <span className="pill pill-blue">{activeChannelRun.currentStep}…</span>
                )}
                {activeDirectBot?.frozen && <span className="pill pill-red">Paused</span>}
              </div>
              <div className="pane-subtitle">
                {!activeChannel
                  ? 'Choose a coworker or team channel from the sidebar'
                  : activeChannel.kind === 'group_multi_bot'
                    ? `${activeChannel.memberUserIds.length} ${activeChannel.memberUserIds.length === 1 ? 'person' : 'people'} · ${activeChannel.botIds.length} ${activeChannel.botIds.length === 1 ? 'coworker' : 'coworkers'}${activeChannel.description ? ` · ${activeChannel.description}` : ''}${activeChannel.permissions?.approvalPolicy === 'admins_only' ? ' · Admin approvals only' : activeChannel.permissions?.approvalPolicy === 'actor_only' ? ' · Requester approvals only' : ''}`
                    : `Private 1-on-1 chat with ${cleanDirectChannelName(activeChannel.name)}`}
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            {activeChannelGuardrail ? (
              <span
                className="pill pill-amber"
                title="External content was read in this chat. Sensitive actions will ask for your approval first."
              >
                Extra Review Active
              </span>
            ) : (
              <span className="pill pill-green" title="Sensitive actions always ask for your approval before running.">
                Protected
              </span>
            )}
            {activeChannel?.kind === 'group_multi_bot' && canEditChannel(activeChannel) && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onOpenEditChannel(activeChannel)}
                title="Edit channel name, members, coworkers, and permissions"
              >
                Channel Settings
              </button>
            )}
            {activeDirectBot &&
              (canManageBot(activeDirectBot) ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onOpenEditBot(activeDirectBot)}
                  title="Edit coworker instructions, permissions, web access, budget, and team sharing"
                >
                  Coworker Settings
                </button>
              ) : (
                <span className="pill pill-slate" title="This coworker is shared with you by your team">
                  Shared Coworker
                </span>
              ))}
            {activeChannel && (
              <button
                type="button"
                className="btn btn-secondary btn-sm desktop-only-btn"
                onClick={() => onSetShowComputerPane((v) => !v)}
                title="View this coworker's browser, terminal, and network activity"
              >
                {showComputerPane ? 'Hide Computer' : 'Show Computer'}
              </button>
            )}
          </div>
        </header>

        <div className="message-feed">
          {!activeChannel && (
            <div className="empty-state-card">
              <strong style={{ fontSize: 15 }}>Welcome to your workspace</strong>
              <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
                {!canWriteWorkspace
                  ? 'Your account has read-only access. Choose a channel from the sidebar or review Activity & Safety.'
                  : isAdmin
                    ? 'Use the Setup Architect to create coworkers and channels through chat, or add your first coworker manually.'
                    : 'Select a shared coworker or team channel from the sidebar, or create your own personal coworker.'}
              </div>
              {canWriteWorkspace ? (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'center' }}>
                  {isAdmin && (
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={onLaunchSetupArchitect}>
                      ✨ Launch Setup Architect
                    </button>
                  )}
                  <button
                    type="button"
                    className={`btn ${isAdmin ? 'btn-secondary' : 'btn-primary'}`}
                    onClick={onOpenCreateBot}
                  >
                    + New Coworker
                  </button>
                  {isAdmin ? (
                    <button type="button" className="btn btn-secondary" onClick={onOpenAddModel}>
                      Set Up AI Model
                    </button>
                  ) : (
                    <button type="button" className="btn btn-secondary" onClick={onOpenCreateChannel}>
                      + New Channel
                    </button>
                  )}
                </div>
              ) : (
                <button type="button" className="btn btn-primary btn-sm" onClick={() => onSelectTab('activity')}>
                  Open Activity &amp; Safety
                </button>
              )}
            </div>
          )}

          {messages.map((m) => {
            const msgBot = m.authorType === 'bot' ? botById.get(m.authorId) : undefined;
            const slug = msgBot?.slug ?? m.authorName.toLowerCase().replace(/\s+/g, '-');
            const authorRoleLabel =
              m.authorType === 'bot'
                ? 'Coworker'
                : m.authorType === 'human'
                  ? m.authorId === userId
                    ? 'You'
                    : 'Teammate'
                  : 'System';
            return (
              <div key={m.id} className={`msg-card ${m.authorType}`}>
                {m.authorType === 'bot' ? (
                  <BotAvatar slug={slug} name={m.authorName} />
                ) : m.authorType === 'human' ? (
                  <span className="msg-avatar human" aria-hidden="true">
                    {getInitials(m.authorName)}
                  </span>
                ) : (
                  <span className="msg-avatar system" aria-hidden="true">
                    !
                  </span>
                )}
                <div className="msg-content-col">
                  <div className="msg-meta">
                    <span className="msg-author">{m.authorName}</span>
                    <span>
                      {authorRoleLabel} ·{' '}
                      {new Date(m.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                  </div>
                  <div className="msg-body">
                    <MarkdownText content={m.content} />
                    {m.authorizedView && <AuthorizedViewCard view={m.authorizedView} />}
                  </div>
                </div>
              </div>
            );
          })}

          {/* Live AG-UI Working / Streaming Card (strictly scoped to this channel) */}
          {activeChannelRun && (
            <div className="msg-card bot working" role="status" aria-live="polite">
              <BotAvatar slug={activeChannelRun.botSlug} name={activeChannelRun.botName} pulse />
              <div className="msg-content-col">
                <div className="msg-meta">
                  <span className="msg-author">
                    {activeChannelRun.botName}
                    <span className="agui-status-row">
                      <span>{activeChannelRun.currentStep}</span>
                      <span className="agui-dots" aria-hidden="true">
                        <span />
                        <span />
                        <span />
                      </span>
                    </span>
                  </span>
                  <span>Working…</span>
                </div>
                {activeChannelRun.completedSteps.length > 0 && (
                  <div className="agui-step-pills">
                    {activeChannelRun.completedSteps.map((st) => (
                      <span key={st} className="agui-step-pill done">
                        ✓ {st}
                      </span>
                    ))}
                  </div>
                )}
                {activeChannelRun.streamingText && (
                  <div className="msg-body">
                    <MarkdownText content={activeChannelRun.streamingText} />
                  </div>
                )}
              </div>
            </div>
          )}

          {channelPendingApprovals.map((ap) => {
            const apBot = botById.get(ap.botId);
            const auth = canApproveItem(ap);
            return (
              <ApprovalCard
                key={ap.requestId}
                approval={ap}
                botName={apBot?.name}
                botSlug={apBot?.slug}
                busy={resolvingId === ap.requestId}
                canApprove={auth.ok}
                cannotApproveReason={auth.reason}
                onResolve={(decision) => onResolveApproval(ap, decision)}
              />
            );
          })}
          <div ref={messageFeedEndRef} />
        </div>

        <ChatComposer
          activeChannel={activeChannel}
          activeChatTitle={activeChatTitle}
          channelBots={activeChannelBots}
          canWriteWorkspace={canWriteWorkspace}
          isChannelSending={isChannelSending}
          orgFrozen={orgFrozen}
          onSend={onSendMessage}
        />
      </section>

      {/* Right Pane: Collapsible Coworker Computer */}
      {showComputerPane && (
        <ComputerPanel
          computer={activeComputer}
          mobileHidden={mobilePane === 'chat'}
          userId={userId}
          userById={userById}
          canWriteWorkspace={canWriteWorkspace}
          isSecurityAdmin={isSecurityAdmin}
          onToggleTakeControl={onToggleTakeControl}
          onRefreshState={onRefreshState}
          onNotify={onNotify}
          onHide={() => onSetShowComputerPane(false)}
        />
      )}
    </div>
  );
}

export function ApprovalsPanel(props: {
  pendingApprovals: Approval[];
  userPushSubscribed?: boolean;
  botById: Map<string, Bot>;
  channelById: Map<string, Channel>;
  resolvingId: string | null;
  canApproveItem: (ap: Approval) => { ok: boolean; reason?: string };
  onRegisterPush: () => void;
  onResolveApproval: (ap: Approval, decision: 'approve' | 'deny') => void;
}) {
  const {
    pendingApprovals,
    userPushSubscribed,
    botById,
    channelById,
    resolvingId,
    canApproveItem,
    onRegisterPush,
    onResolveApproval,
  } = props;

  return (
    <div className="page-scroll">
      <div className="page-header">
        <div>
          <h1>Approvals</h1>
          <div className="pane-subtitle">
            Review sensitive actions requested by your coworkers before they run.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span className={`pill ${pendingApprovals.length > 0 ? 'pill-amber' : 'pill-green'}`}>
            {pendingApprovals.length} pending
          </span>
          <button className="btn btn-secondary btn-sm" onClick={onRegisterPush}>
            {userPushSubscribed ? 'Alerts Enabled' : 'Enable Browser Alerts'}
          </button>
        </div>
      </div>

      <div className="approvals-list">
        {pendingApprovals.length === 0 ? (
          <div className="panel" style={{ textAlign: 'center', padding: 36 }}>
            <div style={{ fontSize: 15, fontWeight: 700, marginBottom: 6 }}>You&apos;re all caught up</div>
            <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
              When a coworker wants to create something, send an email, or update a connected app, its request will appear here for your approval.
            </div>
          </div>
        ) : (
          pendingApprovals.map((ap) => {
            const bot = botById.get(ap.botId);
            const ch = channelById.get(ap.channelId);
            const auth = canApproveItem(ap);
            return (
              <ApprovalCard
                key={ap.requestId}
                approval={ap}
                botName={bot?.name}
                botSlug={bot?.slug}
                channelName={ch ? cleanDirectChannelName(ch.name) : undefined}
                busy={resolvingId === ap.requestId}
                canApprove={auth.ok}
                cannotApproveReason={auth.reason}
                onResolve={(decision) => onResolveApproval(ap, decision)}
              />
            );
          })
        )}
      </div>
    </div>
  );
}
