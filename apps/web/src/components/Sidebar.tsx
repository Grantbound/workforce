import { useState } from 'react';
import { formatRoleLabel } from '../friendly';
import type { Bot, Channel, LiveAgUiRun, NavTab, SettingsSubTab, User, WorkspaceState } from '../types';
import { getBotAccent, getInitials, renderBotIconSvg } from './BotAvatar';

export function MobileTopBar(props: {
  title: string;
  userDisplayName?: string;
  sseConnected: boolean;
  onOpenDrawer: () => void;
}) {
  const { title, userDisplayName, sseConnected, onOpenDrawer } = props;
  return (
    <header className="mobile-top-bar">
      <button className="mobile-menu-btn" aria-label="Open Workspace Menu" onClick={onOpenDrawer}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round">
          <line x1="3" y1="6" x2="21" y2="6" />
          <line x1="3" y1="12" x2="21" y2="12" />
          <line x1="3" y1="18" x2="21" y2="18" />
        </svg>
      </button>

      <div className="mobile-top-title">
        <strong>{title}</strong>
        <span>
          {userDisplayName} · {sseConnected ? 'Connected' : 'Reconnecting'}
        </span>
      </div>
    </header>
  );
}

export interface SidebarProps {
  state: WorkspaceState;
  activeUser: User;
  tab: NavTab;
  activeChannel?: Channel;
  activeChannelId: string;
  groupChannels: Channel[];
  liveRunsByChannel: Record<string, LiveAgUiRun>;
  sendingChannels: Record<string, boolean>;
  pendingApprovalsCount: number;
  pendingMemoriesCount: number;
  watchtowerNeedsCount: number;
  openTasksCount: number;
  artifactsCount: number;
  drawerOpen: boolean;
  sseConnected: boolean;
  busy: boolean;
  isAdmin: boolean;
  isSecurityAdmin: boolean;
  canWriteWorkspace: boolean;
  canManageBot: (bot: Bot | undefined | null) => boolean;
  canEditChannel: (ch: Channel | undefined | null) => boolean;
  onCloseDrawer: () => void;
  onSelectTab: (next: NavTab) => void;
  onOpenSettingsSubTab: (sub: SettingsSubTab) => void;
  onLogout: () => void;
  onSelectCoworker: (bot: Bot, allowCreateDirect: boolean) => void;
  onTogglePauseBot: (bot: Bot) => void;
  onOpenCreateBot: () => void;
  onLaunchSetupArchitect: () => void;
  onSelectGroupChannel: (chId: string) => void;
  onSelectTaskChannel: (chId: string) => void;
  onOpenEditChannel: (ch: Channel) => void;
  onOpenCreateChannel: () => void;
}

export function Sidebar(props: SidebarProps) {
  const {
    state,
    activeUser,
    tab,
    activeChannel,
    activeChannelId,
    groupChannels,
    liveRunsByChannel,
    sendingChannels,
    pendingApprovalsCount,
    pendingMemoriesCount,
    watchtowerNeedsCount,
    openTasksCount,
    artifactsCount,
    drawerOpen,
    sseConnected,
    busy,
    isAdmin,
    isSecurityAdmin,
    canWriteWorkspace,
    canManageBot,
    canEditChannel,
    onCloseDrawer,
    onSelectTab,
    onOpenSettingsSubTab,
    onLogout,
    onSelectCoworker,
    onTogglePauseBot,
    onOpenCreateBot,
    onLaunchSetupArchitect,
    onSelectGroupChannel,
    onSelectTaskChannel,
    onOpenEditChannel,
    onOpenCreateChannel,
  } = props;

  const [sidebarSearch, setSidebarSearch] = useState('');

  return (
    <aside className={`sidebar ${drawerOpen ? 'drawer-open' : ''}`}>
      <div className="brand-row">
        <div className="brand-mark" aria-hidden="true">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" />
            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
          </svg>
        </div>
        <div>
          <div className="brand-title">Grantbound</div>
          <div className="brand-sub">Workforce</div>
        </div>
        <button className="sidebar-close-btn" aria-label="Close Menu" onClick={onCloseDrawer}>
          ✕
        </button>
      </div>

      <div className="principal-pill" style={{ gap: 8 }}>
        <span
          className="msg-avatar human sm"
          style={{ width: 26, height: 26, fontSize: 10.5, flexShrink: 0 }}
          aria-hidden="true"
        >
          {getInitials(state.activeUser?.displayName ?? 'U')}
        </span>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div
            style={{
              fontSize: 12.5,
              fontWeight: 600,
              color: '#f9fafb',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
            title={state.activeUser?.email}
          >
            {state.activeUser?.displayName}
          </div>
          <div style={{ fontSize: 10.5, color: '#9ca3af' }}>{formatRoleLabel(activeUser?.roles)}</div>
        </div>
        <button
          type="button"
          className="kill-btn"
          style={{ opacity: 1, background: '#374151', color: '#e5e7eb', borderColor: '#4b5563' }}
          onClick={() => onOpenSettingsSubTab('preferences')}
          title="My Preferences"
          aria-label="My Preferences"
        >
          ⚙
        </button>
        <button
          type="button"
          className="kill-btn"
          style={{ opacity: 1, background: '#1f2937', color: '#e5e7eb', borderColor: '#4b5563' }}
          onClick={onLogout}
          disabled={busy}
          title="Log out to switch accounts"
        >
          Log Out
        </button>
      </div>

      <div className="sidebar-search-wrap">
        <input
          type="text"
          className="sidebar-search"
          placeholder="Search coworkers & channels…"
          aria-label="Search coworkers and channels"
          value={sidebarSearch}
          onChange={(e) => setSidebarSearch(e.target.value)}
        />
      </div>

      {/* Coworkers (Direct 1-on-1 Chats + Nested Task Threads) */}
      <div>
        <div className="sidebar-label">Coworkers (Direct Chat)</div>
        {state.bots
          .filter((b) => b.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
          .map((b) => {
            const directCh = state.channels.find(
              (c) => c.kind !== 'group_multi_bot' && !c.taskId && c.botIds.includes(b.id),
            );
            const taskThreads = state.channels.filter(
              (c) => c.kind !== 'group_multi_bot' && Boolean(c.taskId) && (c.parentBotId === b.id || c.botIds[0] === b.id),
            );
            const isSelected =
              tab === 'workspace' &&
              activeChannel?.kind !== 'group_multi_bot' &&
              !activeChannel?.taskId &&
              activeChannel?.botIds[0] === b.id;
            const isWorking = Boolean(
              (directCh && (liveRunsByChannel[directCh.id] || sendingChannels[directCh.id])) ||
                Object.values(liveRunsByChannel).some((r) => r.botId === b.id),
            );
            const canPauseThis = canManageBot(b) || isSecurityAdmin;
            return (
              <div key={b.id}>
                <div className={`coworker-item ${isSelected ? 'active' : ''}`}>
                  <button type="button" className="coworker-select-btn" onClick={() => onSelectCoworker(b, canWriteWorkspace)}>
                    <span className="coworker-ico" style={{ color: getBotAccent(b.slug) }}>
                      {renderBotIconSvg(b.slug, 15)}
                    </span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>
                      {b.name}
                    </span>
                    {isWorking ? (
                      <span className="bot-status-dot working" title="Working in background…" />
                    ) : (
                      <span className={`bot-status-dot ${b.frozen ? 'frozen' : 'online'}`} title={b.frozen ? 'Paused' : 'Active'} />
                    )}
                  </button>
                  {canPauseThis ? (
                    <button
                      type="button"
                      className={`kill-btn ${b.frozen ? 'resume' : ''}`}
                      onClick={() => onTogglePauseBot(b)}
                      title={b.frozen ? `Resume ${b.name}` : `Pause ${b.name}`}
                    >
                      {b.frozen ? 'Resume' : 'Pause'}
                    </button>
                  ) : (
                    <span
                      style={{ fontSize: 10, color: '#94a3b8', padding: '0 6px', fontWeight: 600 }}
                      title="Shared with you"
                    >
                      Shared
                    </span>
                  )}
                </div>
                {taskThreads.length > 0 && (
                  <div className="w5-nested-tasks">
                    {taskThreads.slice(0, 4).map((tc) => {
                      const taskActive = tab === 'workspace' && activeChannelId === tc.id;
                      return (
                        <button
                          key={tc.id}
                          type="button"
                          className={`w5-nested-task-btn ${taskActive ? 'active' : ''}`}
                          onClick={() => onSelectTaskChannel(tc.id)}
                          title={tc.name}
                        >
                          <span className="w5-nested-dot" />
                          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {tc.name}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        {canWriteWorkspace && (
          <button type="button" className="sidebar-add-btn" onClick={onOpenCreateBot}>
            + New Coworker
          </button>
        )}
        {isAdmin && !state.bots.some((b) => b.slug === 'setup-architect') && (
          <button type="button" className="sidebar-add-btn" onClick={onLaunchSetupArchitect}>
            ✨ Launch Setup Architect
          </button>
        )}
      </div>

      {/* Team Channels ONLY (never Direct channels) */}
      <div>
        <div className="sidebar-label">Team Channels</div>
        {groupChannels
          .filter((ch) => ch.name.toLowerCase().includes(sidebarSearch.trim().toLowerCase()))
          .map((ch) => {
            const isSelected = tab === 'workspace' && activeChannel?.kind === 'group_multi_bot' && ch.id === activeChannelId;
            const guarded = state.channelGuardrails.some((g) => g.channelId === ch.id && g.armed);
            const chWorking = Boolean(liveRunsByChannel[ch.id] || sendingChannels[ch.id]);
            return (
              <div key={ch.id} className={`channel-item ${isSelected ? 'active' : ''}`}>
                <button
                  type="button"
                  className={`channel-btn ${isSelected ? 'active' : ''}`}
                  onClick={() => onSelectGroupChannel(ch.id)}
                >
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ch.name}</span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    {chWorking && <span className="bot-status-dot working" title="Coworker responding…" />}
                    {guarded && (
                      <span style={{ fontSize: 10, color: '#fbbf24', fontWeight: 700 }} title="Extra review active">
                        Review
                      </span>
                    )}
                  </span>
                </button>
                {canEditChannel(ch) && (
                  <button
                    type="button"
                    className="channel-edit-btn"
                    onClick={() => onOpenEditChannel(ch)}
                    title={`Edit ${ch.name} (name, members, coworkers, permissions)`}
                    aria-label={`Edit ${ch.name}`}
                  >
                    Edit
                  </button>
                )}
              </div>
            );
          })}
        {groupChannels.length === 0 && (
          <div style={{ fontSize: 11.5, color: '#9ca3af', padding: '4px 8px' }}>No team channels yet</div>
        )}
        {canWriteWorkspace && (
          <button type="button" className="sidebar-add-btn" onClick={onOpenCreateChannel}>
            + New Channel
          </button>
        )}
      </div>

      {/* Primary Workspace Navigation */}
      <nav className="nav-stack" aria-label="Primary Navigation">
        <div className="sidebar-label">Workspace</div>
        <button className={`nav-item ${tab === 'watchtower' ? 'active' : ''}`} onClick={() => onSelectTab('watchtower')}>
          <span>Watchtower</span>
          {watchtowerNeedsCount > 0 && <span className="nav-badge">{watchtowerNeedsCount}</span>}
        </button>
        <button className={`nav-item ${tab === 'tasks' ? 'active' : ''}`} onClick={() => onSelectTab('tasks')}>
          <span>Tasks</span>
          {openTasksCount > 0 && <span className="nav-badge">{openTasksCount}</span>}
        </button>
        <button className={`nav-item ${tab === 'artifacts' ? 'active' : ''}`} onClick={() => onSelectTab('artifacts')}>
          <span>Artifacts</span>
          {artifactsCount > 0 && <span className="nav-badge">{artifactsCount}</span>}
        </button>
        <button className={`nav-item ${tab === 'approvals' ? 'active' : ''}`} onClick={() => onSelectTab('approvals')}>
          <span>Approvals</span>
          {pendingApprovalsCount > 0 && <span className="nav-badge">{pendingApprovalsCount}</span>}
        </button>
        <button className={`nav-item ${tab === 'apps' ? 'active' : ''}`} onClick={() => onSelectTab('apps')}>
          <span>Apps &amp; AI Models</span>
        </button>
        <button className={`nav-item ${tab === 'automations' ? 'active' : ''}`} onClick={() => onSelectTab('automations')}>
          <span>Automations</span>
          {pendingMemoriesCount > 0 && <span className="nav-badge">{pendingMemoriesCount}</span>}
        </button>
        <button className={`nav-item ${tab === 'activity' ? 'active' : ''}`} onClick={() => onSelectTab('activity')}>
          <span>Activity &amp; Safety</span>
        </button>
        <button className={`nav-item ${tab === 'settings' ? 'active' : ''}`} onClick={() => onSelectTab('settings')}>
          <span>Settings</span>
        </button>
      </nav>

      <div className="sidebar-footer">
        <div className="sse-status">
          <span>{sseConnected ? '● Connected' : '○ Reconnecting…'}</span>
          <button
            type="button"
            onClick={() => onOpenSettingsSubTab('team')}
            style={{ background: 'none', border: 'none', color: '#9ca3af', fontSize: 11, cursor: 'pointer', padding: 0 }}
          >
            {state.users.length} {state.users.length === 1 ? 'member' : 'members'}
          </button>
        </div>
      </div>
    </aside>
  );
}

export function MobileBottomNav(props: {
  tab: NavTab;
  pendingApprovalsCount: number;
  pendingMemoriesCount: number;
  onSelectTab: (next: NavTab) => void;
}) {
  const { tab, pendingApprovalsCount, pendingMemoriesCount, onSelectTab } = props;
  return (
    <nav className="mobile-bottom-nav" aria-label="Mobile Navigation">
      <button className={`mobile-tab-btn ${tab === 'workspace' ? 'active' : ''}`} onClick={() => onSelectTab('workspace')}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
        </svg>
        <span>Chat</span>
      </button>
      <button className={`mobile-tab-btn ${tab === 'approvals' ? 'active' : ''}`} onClick={() => onSelectTab('approvals')}>
        {pendingApprovalsCount > 0 && <span className="mobile-tab-badge">{pendingApprovalsCount}</span>}
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>
        <span>Approvals</span>
      </button>
      <button className={`mobile-tab-btn ${tab === 'apps' ? 'active' : ''}`} onClick={() => onSelectTab('apps')}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="3" width="7" height="7" />
          <rect x="14" y="3" width="7" height="7" />
          <rect x="14" y="14" width="7" height="7" />
          <rect x="3" y="14" width="7" height="7" />
        </svg>
        <span>Apps</span>
      </button>
      <button className={`mobile-tab-btn ${tab === 'automations' ? 'active' : ''}`} onClick={() => onSelectTab('automations')}>
        {pendingMemoriesCount > 0 && <span className="mobile-tab-badge">{pendingMemoriesCount}</span>}
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="10" />
          <polyline points="12 6 12 12 16 14" />
        </svg>
        <span>Jobs</span>
      </button>
      <button className={`mobile-tab-btn ${tab === 'activity' ? 'active' : ''}`} onClick={() => onSelectTab('activity')}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
        </svg>
        <span>Activity</span>
      </button>
      <button className={`mobile-tab-btn ${tab === 'settings' ? 'active' : ''}`} onClick={() => onSelectTab('settings')}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </svg>
        <span>Settings</span>
      </button>
    </nav>
  );
}
