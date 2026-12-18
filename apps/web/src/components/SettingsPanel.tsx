import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { formatRoleLabel, formatSecretLabel, getPrimaryRole } from '../friendly';
import type { Bot, SettingsSubTab, ThemeMode, User, WorkspaceArchiveRecord, WorkspaceState } from '../types';

const TeamsAndAccessView = lazy(() =>
  import('./TeamsAndAccessView').then((m) => ({ default: m.TeamsAndAccessView })),
);

export interface SettingsPanelProps {
  state: WorkspaceState;
  activeUser: User;
  userId: string;
  settingsTab: SettingsSubTab;
  themeMode: ThemeMode;
  showComputerDefault: boolean;
  isPwaInstalled: boolean;
  isAdmin: boolean;
  isSecurityAdmin: boolean;
  canManageGroups: boolean;
  canReadOrgAudit: boolean;
  busy: boolean;
  onSetSettingsTab: (sub: SettingsSubTab) => void;
  onUpdateThemeMode: (mode: ThemeMode) => void;
  onUpdateComputerDefault: (next: boolean) => void;
  onRegisterPush: () => void;
  onInstallClick: () => void;
  onLogout: () => void;
  onUpdateUser: (
    targetId: string,
    patch: { displayName?: string; email?: string; roles?: string[]; active?: boolean },
    successMsg: string,
  ) => Promise<void>;
  onOpenCreateUser: () => void;
  onOpenEditBot: (bot: Bot) => void;
  onOpenBackup: () => void;
  onOpenRestore: () => void;
  onOpenAddIdp: () => void;
  onPauseAllCoworkers: () => void;
  onResumeAllCoworkers: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function SettingsPanel(props: SettingsPanelProps) {
  const {
    state,
    activeUser,
    userId,
    settingsTab,
    themeMode,
    showComputerDefault,
    isPwaInstalled,
    isAdmin,
    isSecurityAdmin,
    canManageGroups,
    canReadOrgAudit,
    busy,
    onSetSettingsTab,
    onUpdateThemeMode,
    onUpdateComputerDefault,
    onRegisterPush,
    onInstallClick,
    onLogout,
    onUpdateUser,
    onOpenCreateUser,
    onOpenEditBot,
    onOpenBackup,
    onOpenRestore,
    onOpenAddIdp,
    onPauseAllCoworkers,
    onResumeAllCoworkers,
    onRefresh,
    onNotify,
  } = props;

  const prefDirtyRef = useRef(false);
  const [prefName, setPrefName] = useState(activeUser.displayName);
  const [prefEmail, setPrefEmail] = useState(activeUser.email);
  const [curPassword, setCurPassword] = useState('');
  const [nextPassword, setNextPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);

  const retentionDirtyRef = useRef(false);
  const [retentionEnabled, setRetentionEnabled] = useState(state.workspaceRetention?.enabled ?? true);
  const [retentionDays, setRetentionDays] = useState(state.workspaceRetention?.inactiveDaysBeforeArchive ?? 30);
  const [retentionHours, setRetentionHours] = useState(state.workspaceRetention?.cleanupIntervalHours ?? 24);
  const [retentionBusy, setRetentionBusy] = useState(false);
  const [archiveQuery, setArchiveQuery] = useState('');
  const [archiveResults, setArchiveResults] = useState<WorkspaceArchiveRecord[] | null>(null);
  const [archiveBusyId, setArchiveBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!retentionDirtyRef.current && state.workspaceRetention) {
      setRetentionEnabled(state.workspaceRetention.enabled);
      setRetentionDays(state.workspaceRetention.inactiveDaysBeforeArchive);
      setRetentionHours(state.workspaceRetention.cleanupIntervalHours);
    }
  }, [
    state.workspaceRetention?.enabled,
    state.workspaceRetention?.inactiveDaysBeforeArchive,
    state.workspaceRetention?.cleanupIntervalHours,
  ]);

  useEffect(() => {
    if (!prefDirtyRef.current) {
      setPrefName(activeUser.displayName);
      setPrefEmail(activeUser.email);
    }
  }, [activeUser.displayName, activeUser.email]);

  useEffect(() => {
    prefDirtyRef.current = false;
    setPrefName(activeUser.displayName);
    setPrefEmail(activeUser.email);
  }, [activeUser.id]);

  async function handleSaveRetention(e: React.FormEvent) {
    e.preventDefault();
    setRetentionBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/workspaces/retention', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: retentionEnabled,
          inactiveDaysBeforeArchive: Number(retentionDays),
          cleanupIntervalHours: Number(retentionHours),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { detail?: string };
      if (!res.ok) {
        onNotify(data.detail ?? 'Could not save workspace retention policy.');
      } else {
        retentionDirtyRef.current = false;
        onNotify('Saved workspace cleanup & archival policy.');
        await onRefresh();
      }
    } finally {
      setRetentionBusy(false);
    }
  }

  async function handleRunCleanupNow() {
    setRetentionBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/workspaces/cleanup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: false }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        checked?: number;
        archived?: WorkspaceArchiveRecord[];
        detail?: string;
      };
      if (!res.ok) {
        onNotify(data.detail ?? 'Workspace cleanup failed.');
      } else {
        const count = data.archived?.length ?? 0;
        onNotify(`Checked ${data.checked ?? 0} active workspace(s); archived ${count}.`);
        setArchiveResults(null);
        await onRefresh();
      }
    } finally {
      setRetentionBusy(false);
    }
  }

  async function handleSearchArchives(q: string) {
    setArchiveQuery(q);
    if (!q.trim()) {
      setArchiveResults(null);
      return;
    }
    const res = await fetch(`/api/v1/orgs/default/workspaces/archives?q=${encodeURIComponent(q.trim())}&limit=50`);
    const data = (await res.json().catch(() => ({}))) as { archives?: WorkspaceArchiveRecord[] };
    if (res.ok && Array.isArray(data.archives)) {
      setArchiveResults(data.archives);
    }
  }

  async function handleRestoreArchive(arch: WorkspaceArchiveRecord) {
    setArchiveBusyId(arch.id);
    try {
      const res = await fetch(`/api/v1/orgs/default/workspaces/archives/${encodeURIComponent(arch.id)}/restore`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ overwrite: true }),
      });
      const data = (await res.json().catch(() => ({}))) as { restoredFiles?: number; detail?: string };
      if (!res.ok) {
        onNotify(data.detail ?? 'Could not restore workspace archive.');
      } else {
        onNotify(`Restored ${data.restoredFiles ?? 0} file(s) for ${arch.botName} (${arch.scopeKey}).`);
        setArchiveResults(null);
        await onRefresh();
      }
    } finally {
      setArchiveBusyId(null);
    }
  }

  async function handleDeleteArchive(arch: WorkspaceArchiveRecord) {
    setArchiveBusyId(arch.id);
    try {
      const res = await fetch(`/api/v1/orgs/default/workspaces/archives/${encodeURIComponent(arch.id)}`, {
        method: 'DELETE',
      });
      const data = (await res.json().catch(() => ({}))) as { detail?: string };
      if (!res.ok) {
        onNotify(data.detail ?? 'Could not delete workspace archive.');
      } else {
        onNotify(`Deleted archive ${arch.id}.`);
        setArchiveResults((prev) => (prev ? prev.filter((x) => x.id !== arch.id) : null));
        await onRefresh();
      }
    } finally {
      setArchiveBusyId(null);
    }
  }

  async function handleSavePreferences(e: React.FormEvent) {
    e.preventDefault();
    if (!userId || !prefName.trim()) return;
    const patch: { displayName?: string; email?: string } = { displayName: prefName.trim() };
    if (isAdmin && prefEmail.trim()) {
      patch.email = prefEmail.trim();
    }
    await onUpdateUser(userId, patch, 'Saved your profile preferences.');
    prefDirtyRef.current = false;
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (nextPassword.length < 8) {
      onNotify('New password must be at least 8 characters.');
      return;
    }
    setPasswordBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword: curPassword, newPassword: nextPassword }),
      });
      const data = (await res.json().catch(() => ({}))) as { detail?: string };
      if (res.ok) {
        setCurPassword('');
        setNextPassword('');
        onNotify('Updated your password.');
      } else {
        onNotify(data.detail ?? 'Could not update password.');
      }
    } finally {
      setPasswordBusy(false);
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-header">
        <div>
          <h1>Settings</h1>
          <div className="pane-subtitle">
            {isSecurityAdmin
              ? 'Manage your preferences, team members and roles, and workspace security controls.'
              : 'Manage your profile, password, display preferences, and view your team directory.'}
          </div>
        </div>
      </div>

      <div className="subtab-bar">
        <button
          type="button"
          className={`subtab-btn ${settingsTab === 'preferences' || (!isSecurityAdmin && settingsTab === 'workspace') ? 'active' : ''}`}
          onClick={() => onSetSettingsTab('preferences')}
        >
          My Preferences
        </button>
        <button
          type="button"
          className={`subtab-btn ${settingsTab === 'team' ? 'active' : ''}`}
          onClick={() => onSetSettingsTab('team')}
        >
          {isAdmin ? `Team & Access (${state.users.length})` : `Team Directory (${state.users.length})`}
        </button>
        {isSecurityAdmin && (
          <button
            type="button"
            className={`subtab-btn ${settingsTab === 'workspace' ? 'active' : ''}`}
            onClick={() => onSetSettingsTab('workspace')}
          >
            Workspace &amp; Security
          </button>
        )}
      </div>

      {/* SUB-TAB 1: MY PREFERENCES */}
      {(settingsTab === 'preferences' || (!isSecurityAdmin && settingsTab === 'workspace')) && (
        <div className="settings-stack">
          <section className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Your Profile</h2>
              <span className="pill pill-blue">{formatRoleLabel(activeUser.roles)}</span>
            </div>
            <form className="modal-form" style={{ marginTop: 0 }} onSubmit={(e) => void handleSavePreferences(e)}>
              <label className="field-label">
                Display Name
                <input
                  className="field-input"
                  required
                  value={prefName}
                  onChange={(e) => {
                    prefDirtyRef.current = true;
                    setPrefName(e.target.value);
                  }}
                />
              </label>
              <label className="field-label">
                Email Address {!isAdmin && <span style={{ fontWeight: 400, color: 'var(--text-muted)' }}>(managed by workspace admin)</span>}
                <input
                  className="field-input"
                  type="email"
                  required
                  disabled={!isAdmin}
                  value={prefEmail}
                  onChange={(e) => {
                    prefDirtyRef.current = true;
                    setPrefEmail(e.target.value);
                  }}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onLogout}>
                  Log Out
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                  Save Profile
                </button>
              </div>
            </form>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Change Password</h2>
            </div>
            <form className="modal-form" style={{ marginTop: 0 }} onSubmit={(e) => void handleChangePassword(e)}>
              <div className="form-grid-2">
                <label className="field-label">
                  Current Password
                  <input
                    className="field-input"
                    type="password"
                    autoComplete="current-password"
                    value={curPassword}
                    onChange={(e) => setCurPassword(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  New Password (8+ characters)
                  <input
                    className="field-input"
                    type="password"
                    required
                    minLength={8}
                    autoComplete="new-password"
                    value={nextPassword}
                    onChange={(e) => setNextPassword(e.target.value)}
                  />
                </label>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button type="submit" className="btn btn-secondary btn-sm" disabled={busy || passwordBusy || nextPassword.length < 8}>
                  Update Password
                </button>
              </div>
            </form>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Workspace Display &amp; Alerts</h2>
            </div>
            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>Appearance Theme</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  Switch between Light, Dark, or match your system preference.
                </div>
              </div>
              <select
                className="field-select"
                aria-label="Appearance Theme"
                style={{ width: 'auto' }}
                value={themeMode}
                onChange={(e) => onUpdateThemeMode(e.target.value as ThemeMode)}
              >
                <option value="system">System</option>
                <option value="light">Light</option>
                <option value="dark">Dark</option>
              </select>
            </div>
            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>Show Coworker Computer panel by default</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  Keep the right-hand Screen, Terminal, and Network Activity panel open automatically when chatting.
                </div>
              </div>
              <input
                type="checkbox"
                aria-label="Show Coworker Computer panel by default"
                checked={showComputerDefault}
                onChange={(e) => onUpdateComputerDefault(e.target.checked)}
                style={{ width: 18, height: 18, cursor: 'pointer' }}
              />
            </div>
            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>Browser approval alerts</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  Receive a desktop notification when a coworker is waiting for your approval.
                </div>
              </div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={onRegisterPush}>
                {state.userPushSubscribed ? 'Enabled' : 'Enable Alerts'}
              </button>
            </div>
            {!isPwaInstalled && (
              <div className="toggle-row">
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>Install as Desktop or Mobile App</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    Add Grantbound Workforce to your Dock or Home Screen for quick access.
                  </div>
                </div>
                <button type="button" className="btn btn-secondary btn-sm" onClick={onInstallClick}>
                  Install App
                </button>
              </div>
            )}
          </section>
        </div>
      )}

      {/* SUB-TAB 2: TEAM & ACCESS */}
      {settingsTab === 'team' && (
        <div className="settings-stack">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">{isAdmin ? 'Team Members & Access' : 'Team Directory'}</h2>
                <div className="pane-subtitle">
                  {isAdmin
                    ? 'Assign fine-grained workspace roles (Owner, Admin, Security Admin, Auditor, Team Admin, Member, Viewer) enforced by Grantbound policy.'
                    : 'View workspace members, roles, and teams. Contact a workspace admin to add members or change permissions.'}
                </div>
              </div>
              {isAdmin ? (
                <button type="button" className="btn btn-primary btn-sm" onClick={onOpenCreateUser}>
                  + Add Team Member
                </button>
              ) : (
                <span className="pill pill-slate">Read-Only</span>
              )}
            </div>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Teams</th>
                    <th>Status</th>
                    {isAdmin && <th>Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {state.users.map((u) => {
                    const primaryRole = getPrimaryRole(u.roles);
                    const isElevated = ['owner', 'admin', 'security_admin'].includes(primaryRole);
                    const isSelf = u.id === userId;
                    return (
                      <tr key={u.id}>
                        <td>
                          <strong>{u.displayName}</strong>
                          {isSelf && (
                            <span className="pill pill-slate" style={{ marginLeft: 6 }}>
                              You
                            </span>
                          )}
                        </td>
                        <td>{u.email || <span style={{ color: 'var(--text-muted)' }}>Hidden</span>}</td>
                        <td>
                          {isAdmin ? (
                            <select
                              className="field-select"
                              aria-label={`Role for ${u.displayName}`}
                              style={{ padding: '4px 8px', fontSize: 12 }}
                              value={primaryRole}
                              disabled={busy || isSelf}
                              onChange={(e) => {
                                const picked = e.target.value;
                                const nextRoles = picked === 'owner' || picked === 'admin' ? [picked, 'member'] : [picked];
                                void onUpdateUser(
                                  u.id,
                                  { roles: nextRoles },
                                  `Updated ${u.displayName}'s role to ${picked.replace(/_/g, ' ')}.`,
                                );
                              }}
                            >
                              <option value="owner">Owner</option>
                              <option value="admin">Admin</option>
                              <option value="security_admin">Security Admin</option>
                              <option value="auditor">Auditor (Read-Only)</option>
                              <option value="team_admin">Team Admin</option>
                              <option value="member">Member</option>
                              <option value="viewer">Viewer (Read-Only)</option>
                            </select>
                          ) : (
                            <span className={`pill ${isElevated ? 'pill-blue' : 'pill-slate'}`}>
                              {formatRoleLabel(u.roles)}
                            </span>
                          )}
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            {(u.groups ?? []).length === 0 ? (
                              <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>—</span>
                            ) : (
                              u.groups.map((g) => (
                                <span key={g} className="pill pill-slate" style={{ fontSize: 11 }}>
                                  @{g}
                                </span>
                              ))
                            )}
                          </div>
                        </td>
                        <td>
                          <span className={`pill ${u.active ? 'pill-green' : 'pill-red'}`}>
                            {u.active ? 'Active' : 'Deactivated'}
                          </span>
                        </td>
                        {isAdmin && (
                          <td>
                            {!isSelf ? (
                              <button
                                type="button"
                                className={`btn btn-sm ${u.active ? 'btn-danger-outline' : 'btn-secondary'}`}
                                disabled={busy}
                                onClick={() =>
                                  void onUpdateUser(
                                    u.id,
                                    { active: !u.active },
                                    u.active ? `Deactivated ${u.displayName}.` : `Reactivated ${u.displayName}.`,
                                  )
                                }
                              >
                                {u.active ? 'Deactivate' : 'Reactivate'}
                              </button>
                            ) : (
                              <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Current session</span>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <Suspense fallback={<div className="panel" style={{ padding: 18, color: 'var(--text-muted)' }}>Loading teams, role matrix, and effective permission inspector…</div>}>
            <TeamsAndAccessView
              orgId={state.orgId}
              activeUser={activeUser}
              users={state.users}
              groups={state.groups ?? []}
              bots={state.bots}
              channels={state.channels}
              shares={state.shares ?? []}
              roleDefinitions={state.roleDefinitions ?? []}
              isAdmin={isAdmin}
              canManageGroups={canManageGroups}
              canReadOrgAudit={canReadOrgAudit}
              onEditBot={(botId) => {
                const found = state.bots.find((b) => b.id === botId);
                if (found) onOpenEditBot(found);
              }}
              onRefresh={onRefresh}
              onNotify={onNotify}
            />
          </Suspense>
        </div>
      )}

      {/* SUB-TAB 3: WORKSPACE & SECURITY (Admin + Security Admin) */}
      {isSecurityAdmin && settingsTab === 'workspace' && (
        <div className="settings-stack">
          <section className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Workspace Overview</h2>
              <span className={`pill ${state.auditChain.valid ? 'pill-green' : 'pill-red'}`}>
                {state.auditChain.valid
                  ? `Activity Log Verified (${state.auditChain.checked} entries)`
                  : 'Activity Log Integrity Warning'}
              </span>
            </div>
            <div className="toggle-row">
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>Export Activity Logs</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  Stream a complete tamper-evident record of all coworker actions with SHA-256 hash chain for compliance or SIEM ingestion.
                </div>
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.csv" download="grantbound-audit.csv">
                  CSV
                </a>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.ocsf" download="grantbound-audit.ocsf.ndjson">
                  OCSF
                </a>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.cef" download="grantbound-audit.cef.log">
                  CEF
                </a>
                <a className="btn btn-secondary btn-sm" href="/api/v1/orgs/default/audit/export.json" download="grantbound-audit.json">
                  JSON
                </a>
              </div>
            </div>
            {isAdmin && (
              <div className="toggle-row" style={{ marginTop: 10 }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>Encrypted Workspace Backup &amp; Restore</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    Download or restore a full AES-256-GCM encrypted backup of users, coworkers, channels, routines, models, bridges, and audit history.
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenBackup}>
                    Download Encrypted Backup
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenRestore}>
                    Restore Backup
                  </button>
                </div>
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">Workspace Lifecycle &amp; Archives</h2>
                <div className="pane-subtitle">
                  Automatically archive inactive coworker workspaces into searchable, recoverable compressed bundles so active storage stays clean.
                </div>
              </div>
              <span className={`pill ${retentionEnabled ? 'pill-green' : 'pill-muted'}`}>
                {retentionEnabled ? `Auto-archive after ${retentionDays}d` : 'Auto-archive paused'}
              </span>
            </div>

            <form onSubmit={(e) => void handleSaveRetention(e)} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label className="toggle-row" style={{ cursor: 'pointer' }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>Automatic Workspace Cleanup</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    Periodically move inactive coworker sandboxes to compressed archives and remove them from active workspaces.
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={retentionEnabled}
                  onChange={(e) => {
                    retentionDirtyRef.current = true;
                    setRetentionEnabled(e.target.checked);
                  }}
                />
              </label>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
                  <span style={{ fontWeight: 600 }}>Archive inactive workspaces after (days)</span>
                  <input
                    className="input"
                    type="number"
                    min={1}
                    max={3650}
                    value={retentionDays}
                    onChange={(e) => {
                      retentionDirtyRef.current = true;
                      setRetentionDays(Number(e.target.value));
                    }}
                  />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12.5 }}>
                  <span style={{ fontWeight: 600 }}>Cleanup check interval (hours)</span>
                  <input
                    className="input"
                    type="number"
                    min={1}
                    max={720}
                    value={retentionHours}
                    onChange={(e) => {
                      retentionDirtyRef.current = true;
                      setRetentionHours(Number(e.target.value));
                    }}
                  />
                </label>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  {state.workspaceRetention?.lastCleanupAt
                    ? `Last sweep: ${new Date(state.workspaceRetention.lastCleanupAt).toLocaleString()} (${state.workspaceRetention.lastArchivedCount ?? 0} archived)`
                    : 'No cleanup sweep has run yet.'}
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={retentionBusy || busy}
                    onClick={() => void handleRunCleanupNow()}
                  >
                    Run Cleanup Now
                  </button>
                  <button type="submit" className="btn btn-primary btn-sm" disabled={retentionBusy || busy}>
                    Save Retention Settings
                  </button>
                </div>
              </div>
            </form>

            <div style={{ marginTop: 16, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
                <div style={{ fontWeight: 600, fontSize: 13 }}>Archived Workspaces</div>
                <input
                  className="input"
                  style={{ maxWidth: 280 }}
                  type="search"
                  placeholder="Search archives by file, text, or coworker..."
                  value={archiveQuery}
                  onChange={(e) => void handleSearchArchives(e.target.value)}
                />
              </div>

              {(() => {
                const items = archiveResults ?? state.workspaceArchives ?? [];
                if (items.length === 0) {
                  return (
                    <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                      {archiveQuery.trim()
                        ? `No archived workspaces matched "${archiveQuery.trim()}".`
                        : 'No archived workspaces yet.'}
                    </div>
                  );
                }
                return (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {items.map((arch) => (
                      <div
                        key={arch.id}
                        className="perm-box"
                        style={{
                          flexDirection: 'row',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          flexWrap: 'wrap',
                          gap: 8,
                          padding: '8px 12px',
                          fontSize: 12.5,
                        }}
                      >
                        <div style={{ minWidth: 200 }}>
                          <strong>{arch.botName}</strong>{' '}
                          <span style={{ color: 'var(--text-muted)' }}>({arch.scopeKey})</span>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {arch.fileCount} file(s) · {(arch.compressedBytes / 1024).toFixed(1)} KB gzip · archived{' '}
                            {new Date(arch.archivedAt).toLocaleDateString()}
                            {arch.restoredAt ? ` · restored ${new Date(arch.restoredAt).toLocaleDateString()}` : ''}
                          </div>
                          {arch.files.length > 0 && (
                            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                              {arch.files
                                .slice(0, 4)
                                .map((f) => f.path)
                                .join(', ')}
                              {arch.files.length > 4 ? ` +${arch.files.length - 4} more` : ''}
                            </div>
                          )}
                        </div>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={archiveBusyId === arch.id || busy}
                            onClick={() => void handleRestoreArchive(arch)}
                          >
                            Restore Workspace
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={archiveBusyId === arch.id || busy}
                            onClick={() => void handleDeleteArchive(arch)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                );
              })()}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">Encrypted API Keys</h2>
                <div className="pane-subtitle">
                  API keys are encrypted on your machine. Coworkers can never read your raw keys.
                </div>
              </div>
            </div>
            {state.secrets.length === 0 ? (
              <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>No API keys stored yet.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {state.secrets.map((s) => {
                  const info = formatSecretLabel(s.name, s.allowTargets);
                  return (
                    <div
                      key={s.name}
                      className="perm-box"
                      style={{
                        flexDirection: 'row',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: 8,
                        padding: '8px 12px',
                        fontSize: 12.5,
                      }}
                    >
                      <div>
                        <strong>{info.title}</strong>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{info.scope}</div>
                      </div>
                      <span className="pill pill-green">Encrypted locally</span>
                    </div>
                  );
                })}
              </div>
            )}

            <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <div style={{ fontWeight: 600, fontSize: 12.5 }}>Single Sign-On (SSO)</div>
                {isAdmin && (
                  <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenAddIdp}>
                    + Configure SSO
                  </button>
                )}
              </div>
              {state.idpProviders.length === 0 ? (
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                  No enterprise SSO provider configured yet (Okta, Microsoft Entra ID, Google Workspace, OIDC, or SAML).
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {state.idpProviders.map((idp) => (
                    <div
                      key={idp.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        padding: '8px 12px',
                        background: 'var(--bg-elevated)',
                        borderRadius: 8,
                        border: '1px solid var(--border-strong)',
                        fontSize: 12.5,
                      }}
                    >
                      <span>
                        <strong>{idp.name}</strong>
                        {!idp.name.toUpperCase().includes(idp.protocol.toUpperCase())
                          ? ` (${idp.protocol.toUpperCase()})`
                          : ''}
                      </span>
                      <span>{idp.emailDomains.join(', ')}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>

          {/* Danger Zone (available to Admins & Security Admins) */}
          <section className="danger-panel">
            <h2>Emergency Controls</h2>
            <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--accent-red)' }}>
              Pause every coworker immediately and stop all running coworker computers. You can resume them whenever you&apos;re ready.
            </p>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-danger btn-sm" onClick={onPauseAllCoworkers}>
                Pause All Coworkers
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={onResumeAllCoworkers}>
                Resume All Coworkers
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
