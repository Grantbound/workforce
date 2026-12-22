import { useState, type RefObject } from 'react';
import { formatBytes, workforceApi } from '../api';
import { cleanDirectChannelName } from '../friendly';
import { MarkdownText } from '../MarkdownText';
import type {
  Approval,
  Bot,
  BrowserLoginEntry,
  Channel,
  ChannelGuardrail,
  Checkpoint,
  ComputerSnapshot,
  ComputerTakeoverRequest,
  HumanDecision,
  LiveAgUiRun,
  Message,
  MessageAttachment,
  NavTab,
  QueuedChannelMessage,
  SubagentRunRecord,
  User,
  WorkforceArtifact,
  WorkforceSkill,
  WorkforceTask,
} from '../types';
import { ApprovalCard } from './ApprovalCard';
import { ArtifactInspector } from './ArtifactInspector';
import { AuthorizedViewCard } from './AuthorizedViewCard';
import { BotAvatar, getInitials } from './BotAvatar';
import { ChatComposer } from './ChatComposer';
import { ComputerPanel } from './ComputerPanel';
import { SubagentInspector } from './SubagentInspector';

export interface ChatWorkspaceProps {
  activeChannel?: Channel;
  activeChatTitle: string;
  activeDirectBot?: Bot;
  activeChannelBots: Bot[];
  activeChannelGuardrail?: ChannelGuardrail;
  activeChannelRun?: LiveAgUiRun;
  activeChannelTask?: WorkforceTask;
  channelSubagents: SubagentRunRecord[];
  channelPendingDecisions: HumanDecision[];
  channelArtifacts: WorkforceArtifact[];
  channelPendingTakeovers: ComputerTakeoverRequest[];
  checkpoints: Checkpoint[];
  skills: WorkforceSkill[];
  browserLogins: BrowserLoginEntry[];
  activeComputer?: ComputerSnapshot;
  messages: Message[];
  queuedMessages?: QueuedChannelMessage[];
  channelPendingApprovals: Approval[];
  botById: Map<string, Bot>;
  userById: Map<string, User>;
  userId: string;
  showComputerPane: boolean;
  showSubagentsPane: boolean;
  showArtifactsPane: boolean;
  selectedSubagentId?: string;
  selectedArtifactId?: string;
  isChannelReadOnly: boolean;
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
  messageFeedRef?: RefObject<HTMLDivElement | null>;
  messageFeedEndRef: RefObject<HTMLDivElement | null>;
  onSetMobilePane: (pane: 'chat' | 'computer') => void;
  onSetShowComputerPane: (updater: boolean | ((prev: boolean) => boolean)) => void;
  onSetShowSubagentsPane: (updater: boolean | ((prev: boolean) => boolean)) => void;
  onSetShowArtifactsPane: (updater: boolean | ((prev: boolean) => boolean)) => void;
  onSelectSubagentId: (id: string) => void;
  onSelectArtifactId: (id: string) => void;
  onOpenArtifactsLibrary: (artifactId?: string) => void;
  onOpenChannelVisibility: (chId: string) => void;
  onOpenEditChannel: (ch: Channel) => void;
  onOpenEditBot: (bot: Bot) => void;
  onLaunchSetupArchitect: () => void;
  onOpenCreateBot: () => void;
  onOpenAddModel: () => void;
  onOpenCreateChannel: () => void;
  onSelectTab: (tab: NavTab) => void;
  onSendMessage: (text: string, options?: { attachments?: MessageAttachment[] }) => Promise<void>;
  onRemoveQueuedMessage?: (queueId: string) => void;
  onSendQueuedNow?: (queueId: string) => Promise<void>;
  onResolveApproval: (ap: Approval, decision: 'approve' | 'deny') => void;
  onApproveTaskPlan: (taskId: string) => Promise<void>;
  onStopTask: (taskId: string) => Promise<void>;
  onStopRun: (runId: string) => Promise<void>;
  onStopSubagent: (subagentRunId: string) => Promise<void>;
  onResolveDecision: (decisionId: string, payload: { selectedOptionId?: string; freeformText?: string }) => Promise<void>;
  onResolveTakeover: (takeoverId: string) => Promise<void>;
  onRevertCheckpoint: (cpId: string) => void;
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
    activeChannelTask,
    channelSubagents,
    channelPendingDecisions,
    channelArtifacts,
    channelPendingTakeovers,
    checkpoints,
    skills,
    browserLogins,
    activeComputer,
    messages,
    queuedMessages = [],
    channelPendingApprovals,
    botById,
    userById,
    userId,
    showComputerPane,
    showSubagentsPane,
    showArtifactsPane,
    selectedSubagentId,
    selectedArtifactId,
    isChannelReadOnly,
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
    messageFeedRef,
    messageFeedEndRef,
    onSetMobilePane,
    onSetShowComputerPane,
    onSetShowSubagentsPane,
    onSetShowArtifactsPane,
    onSelectSubagentId,
    onSelectArtifactId,
    onOpenArtifactsLibrary,
    onOpenChannelVisibility,
    onOpenEditChannel,
    onOpenEditBot,
    onLaunchSetupArchitect,
    onOpenCreateBot,
    onOpenAddModel,
    onOpenCreateChannel,
    onSelectTab,
    onSendMessage,
    onRemoveQueuedMessage,
    onSendQueuedNow,
    onResolveApproval,
    onApproveTaskPlan,
    onStopTask,
    onStopRun,
    onStopSubagent,
    onResolveDecision,
    onResolveTakeover,
    onRevertCheckpoint,
    onToggleTakeControl,
    onRefreshState,
    onNotify,
  } = props;

  const [planBusy, setPlanBusy] = useState(false);
  const [decisionInputs, setDecisionInputs] = useState<Record<string, string>>({});
  const [decisionBusyId, setDecisionBusyId] = useState<string | null>(null);
  const [takeoverBusyId, setTakeoverBusyId] = useState<string | null>(null);
  const [previewAttachment, setPreviewAttachment] = useState<MessageAttachment | null>(null);
  const [previewMode, setPreviewMode] = useState<'rendered' | 'raw'>('rendered');

  const hasRightPane = showComputerPane || showSubagentsPane || showArtifactsPane;
  const leadBot = activeChannelTask ? botById.get(activeChannelTask.leadBotId) : activeDirectBot ?? activeChannelBots[0];

  return (
    <div className={`workspace-split ${hasRightPane ? '' : 'computer-hidden'}`}>
      {/* Mobile-only switcher between Chat and Computer */}
      <div className="mobile-pane-toggle">
        <button className={mobilePane === 'chat' ? 'active' : ''} onClick={() => onSetMobilePane('chat')}>
          Chat ({messages.length})
        </button>
        <button
          className={mobilePane === 'computer' ? 'active' : ''}
          onClick={() => {
            onSetShowSubagentsPane(false);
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
                    {activeChannel.kind === 'group_multi_bot'
                      ? 'Team Channel'
                      : activeChannel.taskId
                        ? 'Task Thread'
                        : 'Direct Message'}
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
                    : activeChannelTask
                      ? `Lead: ${leadBot?.name ?? 'Coworker'} · ${activeChannelTask.steps.length} plan steps`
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
            {activeChannel && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onOpenChannelVisibility(activeChannel.id)}
                title="See who can view this conversation in Watchtower and change its visibility"
              >
                Visibility
              </button>
            )}
            {(channelSubagents.length > 0 || activeChannelTask) && (
              <button
                type="button"
                className="btn btn-secondary btn-sm desktop-only-btn"
                onClick={() => {
                  onSetShowComputerPane(false);
                  onSetShowArtifactsPane(false);
                  onSetShowSubagentsPane((v) => !v);
                }}
                title="Inspect subagent helpers, isolated workspaces, and attenuated Grantbound permissions"
              >
                {showSubagentsPane ? 'Hide Subagents' : `Subagents (${channelSubagents.length})`}
              </button>
            )}
            {channelArtifacts.length > 0 && (
              <button
                type="button"
                className="btn btn-secondary btn-sm desktop-only-btn"
                onClick={() => {
                  onSetShowComputerPane(false);
                  onSetShowSubagentsPane(false);
                  onSetShowArtifactsPane((v) => !v);
                }}
                title="Preview versioned artifacts published in this conversation"
              >
                {showArtifactsPane ? 'Hide Artifacts' : `Artifacts (${channelArtifacts.length})`}
              </button>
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
                onClick={() => {
                  onSetShowSubagentsPane(false);
                  onSetShowArtifactsPane(false);
                  onSetShowComputerPane((v) => !v);
                }}
                title="View this coworker's browser, terminal, files, and network activity"
              >
                {showComputerPane ? 'Hide Computer' : 'Show Computer'}
              </button>
            )}
          </div>
        </header>

        <div className="message-feed" ref={messageFeedRef}>
          {/* Inline Task Plan & Checklist Card */}
          {activeChannelTask && (
            <div className="w5-inline-plan-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <div>
                  <div style={{ fontSize: 13.5, fontWeight: 600 }}>{activeChannelTask.title}</div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                    Lead: {leadBot?.name ?? 'Coworker'} · {activeChannelTask.steps.filter((s) => s.status === 'completed').length}/
                    {activeChannelTask.steps.length} steps complete
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  {canWriteWorkspace && !isChannelReadOnly && activeChannelTask.status === 'awaiting_plan_approval' && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={planBusy}
                      onClick={async () => {
                        setPlanBusy(true);
                        try {
                          await onApproveTaskPlan(activeChannelTask.id);
                        } finally {
                          setPlanBusy(false);
                        }
                      }}
                    >
                      {planBusy ? 'Starting…' : 'Approve Plan & Start'}
                    </button>
                  )}
                  {canWriteWorkspace && !isChannelReadOnly && activeChannelTask.status === 'running' && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={planBusy}
                      onClick={async () => {
                        setPlanBusy(true);
                        try {
                          await onStopTask(activeChannelTask.id);
                        } finally {
                          setPlanBusy(false);
                        }
                      }}
                    >
                      Stop Task
                    </button>
                  )}
                </div>
              </div>
              <div className="w5-step-list" style={{ marginTop: 10 }}>
                {activeChannelTask.steps.map((st, idx) => {
                  const linkedSub = st.subagentRunId
                    ? channelSubagents.find((s) => s.id === st.subagentRunId)
                    : undefined;
                  return (
                    <div
                      key={st.id}
                      className={`w5-step-row ${linkedSub ? 'clickable' : ''}`}
                      onClick={() => {
                        if (linkedSub) {
                          onSelectSubagentId(linkedSub.id);
                          onSetShowComputerPane(false);
                          onSetShowSubagentsPane(true);
                        }
                      }}
                    >
                      <span className={`w5-step-num ${st.status}`}>{st.status === 'completed' ? '✓' : idx + 1}</span>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: 12.5, fontWeight: 500 }}>{st.title}</div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {st.assigneeType === 'subagent' ? `Subagent: ${st.assigneeLabel}` : `Lead: ${st.assigneeLabel}`}
                        </div>
                      </div>
                      {linkedSub && (
                        <span className="pill pill-slate">Inspect</span>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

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
                    {m.attachments && m.attachments.length > 0 && activeChannel && (
                      <div className="wf-msg-attachments">
                        {m.attachments.map((att) =>
                          att.kind === 'image' ? (
                            <button
                              key={att.id}
                              type="button"
                              className="wf-msg-att-thumb"
                              title={`Preview ${att.name} (${formatBytes(att.sizeBytes)})`}
                              onClick={() => {
                                setPreviewAttachment(att);
                                setPreviewMode('rendered');
                              }}
                            >
                              <img
                                src={workforceApi.channelAttachmentUrl(activeChannel.id, att.id)}
                                alt={att.name}
                                loading="lazy"
                              />
                              <span>{att.name}</span>
                            </button>
                          ) : att.kind === 'text' && att.textPreview !== undefined ? (
                            <button
                              key={att.id}
                              type="button"
                              className="wf-msg-att-chip"
                              title={`Preview ${att.name} (${formatBytes(att.sizeBytes)})`}
                              onClick={() => {
                                setPreviewAttachment(att);
                                setPreviewMode('rendered');
                              }}
                            >
                              <span>📄</span>
                              <span className="wf-msg-att-name">{att.name}</span>
                              <span className="wf-msg-att-size">{formatBytes(att.sizeBytes)}</span>
                            </button>
                          ) : (
                            <a
                              key={att.id}
                              className="wf-msg-att-chip"
                              href={workforceApi.channelAttachmentUrl(activeChannel.id, att.id, { download: true })}
                              download={att.name}
                              title={`Download ${att.name} (${formatBytes(att.sizeBytes)})`}
                            >
                              <span>📎</span>
                              <span className="wf-msg-att-name">{att.name}</span>
                              <span className="wf-msg-att-size">{formatBytes(att.sizeBytes)}</span>
                            </a>
                          ),
                        )}
                      </div>
                    )}
                    {m.content && <MarkdownText content={m.content} />}
                    {m.authorizedView && <AuthorizedViewCard view={m.authorizedView} />}
                  </div>
                </div>
              </div>
            );
          })}

          {/* Live AG-UI Working / Streaming Card with Single-Run Stop */}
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
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span>Working…</span>
                    {canWriteWorkspace && !isChannelReadOnly && !activeChannelRun.runId.startsWith('pending_') && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void onStopRun(activeChannelRun.runId)}
                        title="Stop this run without pausing the coworker"
                      >
                        Stop
                      </button>
                    )}
                  </div>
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

          {/* Inline Structured Decision Cards */}
          {channelPendingDecisions.map((dec) => {
            const decBot = botById.get(dec.botId);
            const draftText = decisionInputs[dec.id] ?? '';
            return (
              <div key={dec.id} className="w5-decision-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong style={{ fontSize: 13.5 }}>{dec.title}</strong>
                  <span className="pill pill-blue">{decBot?.name ?? 'Coworker'} · Decision</span>
                </div>
                <div style={{ fontSize: 13, marginTop: 6, lineHeight: 1.5 }}>{dec.question}</div>
                {dec.reason && (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>{dec.reason}</div>
                )}
                {dec.options.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 10 }}>
                    {dec.options.map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`w5-decision-opt ${opt.recommended ? 'recommended' : ''}`}
                        disabled={!canWriteWorkspace || isChannelReadOnly || decisionBusyId === dec.id}
                        onClick={async () => {
                          setDecisionBusyId(dec.id);
                          try {
                            await onResolveDecision(dec.id, { selectedOptionId: opt.id });
                          } finally {
                            setDecisionBusyId(null);
                          }
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong style={{ fontSize: 12.5 }}>{opt.label}</strong>
                          {opt.recommended && <span className="pill pill-green">Recommended</span>}
                        </div>
                        {opt.description && (
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>{opt.description}</div>
                        )}
                      </button>
                    ))}
                  </div>
                )}
                {dec.allowFreeform && canWriteWorkspace && !isChannelReadOnly && (
                  <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                    <input
                      type="text"
                      placeholder="Or type your answer…"
                      value={draftText}
                      onChange={(e) => setDecisionInputs((prev) => ({ ...prev, [dec.id]: e.target.value }))}
                      style={{ flex: 1 }}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={decisionBusyId === dec.id || !draftText.trim()}
                      onClick={async () => {
                        setDecisionBusyId(dec.id);
                        try {
                          await onResolveDecision(dec.id, { freeformText: draftText.trim() });
                          setDecisionInputs((prev) => ({ ...prev, [dec.id]: '' }));
                        } finally {
                          setDecisionBusyId(null);
                        }
                      }}
                    >
                      Submit
                    </button>
                  </div>
                )}
              </div>
            );
          })}

          {/* Inline Published Artifacts Strip */}
          {channelArtifacts.length > 0 && (
            <div className="w6-inline-artifacts-strip">
              <span className="w5-section-label" style={{ margin: 0 }}>
                Artifacts
              </span>
              {channelArtifacts.map((art) => (
                <button
                  key={art.id}
                  type="button"
                  className="w6-artifact-chip"
                  onClick={() => {
                    onSelectArtifactId(art.id);
                    onSetShowComputerPane(false);
                    onSetShowSubagentsPane(false);
                    onSetShowArtifactsPane(true);
                  }}
                >
                  <span>{art.title}</span>
                  <span className="w6-artifact-chip-ver">v{art.currentVersion}</span>
                </button>
              ))}
            </div>
          )}

          {/* Inline Proactive Computer Takeover Cards */}
          {channelPendingTakeovers.map((tk) => {
            const tkBot = botById.get(tk.botId);
            return (
              <div key={tk.id} className="w6-takeover-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong style={{ fontSize: 13.5 }}>Computer Needs You</strong>
                  <span className="pill pill-amber">{tkBot?.name ?? 'Coworker'} · Screen</span>
                </div>
                <div style={{ fontSize: 13, marginTop: 6, lineHeight: 1.5 }}>{tk.reason}</div>
                {tk.url && (
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>URL: {tk.url}</div>
                )}
                <div style={{ display: 'flex', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      onSetShowSubagentsPane(false);
                      onSetShowArtifactsPane(false);
                      onSetShowComputerPane(true);
                      onSetMobilePane('computer');
                      if (activeComputer && !activeComputer.controlledByUserId && (canWriteWorkspace || isSecurityAdmin)) {
                        onToggleTakeControl(activeComputer);
                      }
                    }}
                  >
                    Open &amp; Take Over Screen
                  </button>
                  {canWriteWorkspace && !isChannelReadOnly && (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={takeoverBusyId === tk.id}
                      onClick={async () => {
                        setTakeoverBusyId(tk.id);
                        try {
                          await onResolveTakeover(tk.id);
                        } finally {
                          setTakeoverBusyId(null);
                        }
                      }}
                    >
                      {takeoverBusyId === tk.id ? 'Completing…' : 'Mark Done'}
                    </button>
                  )}
                </div>
              </div>
            );
          })}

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

        {isChannelReadOnly && (
          <div className="w5-readonly-bar">
            Read-only visibility — you can view messages, plans, and subagent activity in this thread, but cannot reply.
          </div>
        )}

        <ChatComposer
          activeChannel={activeChannel}
          activeChatTitle={activeChatTitle}
          channelBots={activeChannelBots}
          skills={skills}
          canWriteWorkspace={canWriteWorkspace && !isChannelReadOnly}
          isChannelSending={isChannelSending}
          activeRunId={activeChannelRun?.runId}
          orgFrozen={orgFrozen}
          queuedMessages={queuedMessages}
          onSend={onSendMessage}
          onStopRun={onStopRun}
          onRemoveQueuedMessage={onRemoveQueuedMessage}
          onSendQueuedNow={onSendQueuedNow}
        />
      </section>

      {previewAttachment && activeChannel && (() => {
        const isMd = /\.(md|markdown|mdx)$/i.test(previewAttachment.name);
        return (
          <div
            className="modal-backdrop"
            role="dialog"
            aria-modal="true"
            aria-label={`Preview ${previewAttachment.name}`}
            onClick={() => setPreviewAttachment(null)}
          >
            <div className="modal-card wf-att-modal" onClick={(e) => e.stopPropagation()}>
              <div className="wf-att-modal-head">
                <div style={{ minWidth: 0 }}>
                  <strong style={{ fontSize: 14, display: 'block', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {previewAttachment.name}
                  </strong>
                  <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {previewAttachment.mimeType} · {formatBytes(previewAttachment.sizeBytes)}
                    {previewAttachment.sandboxPath ? ` · sandbox: ${previewAttachment.sandboxPath}` : ''}
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexShrink: 0 }}>
                  {previewAttachment.kind === 'text' && isMd && (
                    <div className="wf-view-toggle" role="tablist" aria-label="Markdown view mode">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={previewMode === 'rendered'}
                        className={previewMode === 'rendered' ? 'active' : ''}
                        onClick={() => setPreviewMode('rendered')}
                      >
                        Rendered
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={previewMode === 'raw'}
                        className={previewMode === 'raw' ? 'active' : ''}
                        onClick={() => setPreviewMode('raw')}
                      >
                        Raw
                      </button>
                    </div>
                  )}
                  <a
                    className="btn btn-secondary btn-sm"
                    href={workforceApi.channelAttachmentUrl(activeChannel.id, previewAttachment.id, { download: true })}
                    download={previewAttachment.name}
                  >
                    Download
                  </a>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setPreviewAttachment(null)}
                  >
                    Close
                  </button>
                </div>
              </div>
              <div className="wf-att-modal-body">
                {previewAttachment.kind === 'image' ? (
                  <img
                    className="wf-att-modal-img"
                    src={workforceApi.channelAttachmentUrl(activeChannel.id, previewAttachment.id)}
                    alt={previewAttachment.name}
                  />
                ) : isMd && previewMode === 'rendered' ? (
                  <div className="wf-md-file-preview modal">
                    <MarkdownText content={previewAttachment.textPreview ?? ''} />
                  </div>
                ) : (
                  <pre className="w6-file-preview-code" style={{ maxHeight: '65vh' }}>
                    {previewAttachment.textPreview ?? ''}
                  </pre>
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {/* Right Pane: Collapsible Artifact Viewer OR Subagent Inspector OR Coworker Computer */}
      {showArtifactsPane && !showComputerPane && !showSubagentsPane && (
        <ArtifactInspector
          artifacts={channelArtifacts}
          selectedArtifactId={selectedArtifactId}
          onSelectArtifactId={onSelectArtifactId}
          onOpenLibrary={onOpenArtifactsLibrary}
          onClose={() => onSetShowArtifactsPane(false)}
        />
      )}

      {showSubagentsPane && !showComputerPane && !showArtifactsPane && (
        <SubagentInspector
          subagents={channelSubagents}
          selectedSubagentId={selectedSubagentId}
          leadBot={leadBot}
          canWriteWorkspace={canWriteWorkspace && !isChannelReadOnly}
          canManageLeadBot={canManageBot(leadBot)}
          onSelectSubagent={onSelectSubagentId}
          onStopSubagent={onStopSubagent}
          onClose={() => onSetShowSubagentsPane(false)}
          onRefreshState={onRefreshState}
          onNotify={onNotify}
        />
      )}

      {showComputerPane && (
        <ComputerPanel
          computer={activeComputer}
          checkpoints={checkpoints}
          browserLogins={browserLogins}
          mobileHidden={mobilePane === 'chat'}
          userId={userId}
          userById={userById}
          canWriteWorkspace={canWriteWorkspace && !isChannelReadOnly}
          isSecurityAdmin={isSecurityAdmin}
          onToggleTakeControl={onToggleTakeControl}
          onRevertCheckpoint={onRevertCheckpoint}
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
