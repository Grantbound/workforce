import { useEffect, useState } from 'react';
import { orgApiPath } from '../api';
import { getCapabilityMeta } from '../friendly';

export interface RoleDefinitionView {
  id: string;
  label: string;
  description: string;
  scope: 'org' | 'team' | 'personal';
  canManageUsers: boolean;
  canManageGroups: boolean;
  canManageSecurity: boolean;
  canReadOrgAudit: boolean;
  canWriteWorkspace: boolean;
  canApproveAllChannels: boolean;
}

export interface GroupView {
  id: string;
  name: string;
  slug: string;
  description?: string;
  memberUserIds: string[];
  adminUserIds: string[];
  createdAt: string;
}

export interface UserSessionView {
  tokenHashPrefix: string;
  userId: string;
  createdAt: string;
  expiresAt: string;
  current?: boolean;
}

export interface EffectivePermissionReportView {
  userId: string;
  userRoles: string[];
  userGroups: string[];
  botId?: string;
  channelId?: string;
  guardrailArmed: boolean;
  botAccess: { allowed: boolean; reason: string };
  channelAccess: { allowed: boolean; reason: string };
  canApproveInChannel: { allowed: boolean; reason: string };
  controlPlane: Record<string, { allowed: boolean; reasonCode: string }>;
  capabilities: Array<{
    capability: string;
    resource: string;
    risk: string;
    effect: 'allow' | 'prepare_confirm' | 'human_review' | 'denied';
    reasonCode: string;
    blockedByChannelCeiling: boolean;
    guardrailEscalated: boolean;
  }>;
}

interface SimpleUser {
  id: string;
  displayName: string;
  email: string;
  roles: string[];
  groups: string[];
  active: boolean;
}

interface SimpleBot {
  id: string;
  name: string;
  kind: 'personal' | 'specialist';
  ownerUserId: string;
  allowedCapabilities?: string[];
  egressPolicy?: string;
  dailyBudgetUsd?: number;
}

interface SimpleChannel {
  id: string;
  name: string;
  kind: string;
}

interface SimpleShare {
  id: string;
  botId: string;
  targetType: 'user' | 'group' | 'org';
  targetId: string;
}

interface Props {
  orgId?: string;
  activeUser: SimpleUser;
  users: SimpleUser[];
  groups: GroupView[];
  bots: SimpleBot[];
  channels: SimpleChannel[];
  shares: SimpleShare[];
  roleDefinitions: RoleDefinitionView[];
  isAdmin: boolean;
  canManageGroups: boolean;
  canReadOrgAudit: boolean;
  onEditBot?: (botId: string) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function TeamsAndAccessView(props: Props) {
  const {
    orgId = 'default',
    activeUser,
    users,
    groups,
    bots,
    channels,
    shares,
    roleDefinitions,
    isAdmin,
    canManageGroups,
    canReadOrgAudit,
    onEditBot,
    onRefresh,
    onNotify,
  } = props;
  const orgUrl = (suffix: string) => orgApiPath(suffix, orgId);

  // Create/Edit team state
  const [teamName, setTeamName] = useState('');
  const [teamDesc, setTeamDesc] = useState('');
  const [teamMembers, setTeamMembers] = useState<string[]>([activeUser.id]);
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [editGroupName, setEditGroupName] = useState('');
  const [editGroupDesc, setEditGroupDesc] = useState('');
  const [editMemberIds, setEditMemberIds] = useState<string[]>([]);
  const [editAdminIds, setEditAdminIds] = useState<string[]>([]);
  const [savingGroup, setSavingGroup] = useState(false);

  // Effective permissions inspector state
  const [inspectUserId, setInspectUserId] = useState<string>(activeUser.id);
  const [inspectBotId, setInspectBotId] = useState<string>(bots[0]?.id ?? '');
  const [inspectChannelId, setInspectChannelId] = useState<string>(channels[0]?.id ?? '');
  const [inspectGuardrail, setInspectGuardrail] = useState<boolean>(false);
  const [report, setReport] = useState<EffectivePermissionReportView | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);

  // Sessions & password reset state
  const [sessionTargetUserId, setSessionTargetUserId] = useState<string>(activeUser.id);
  const [sessions, setSessions] = useState<UserSessionView[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [resetPwdUserId, setResetPwdUserId] = useState<string | null>(null);
  const [resetPwdValue, setResetPwdValue] = useState('');

  useEffect(() => {
    if (!inspectBotId && bots[0]) setInspectBotId(bots[0].id);
  }, [bots, inspectBotId]);

  useEffect(() => {
    if (!inspectChannelId && channels[0]) setInspectChannelId(channels[0].id);
  }, [channels, inspectChannelId]);

  async function runEffectivePermissionsCheck() {
    setLoadingReport(true);
    try {
      const qs = new URLSearchParams({
        userId: inspectUserId || activeUser.id,
        guardrail: inspectGuardrail ? '1' : '0',
      });
      if (inspectBotId) qs.set('botId', inspectBotId);
      if (inspectChannelId) qs.set('channelId', inspectChannelId);
      const res = await fetch(orgUrl(`/permissions/effective?${qs.toString()}`));
      if (res.ok) {
        const data = (await res.json()) as { report: EffectivePermissionReportView };
        setReport(data.report);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(err.detail ?? 'Could not inspect effective permissions.');
      }
    } finally {
      setLoadingReport(false);
    }
  }

  async function loadUserSessions(targetUid: string) {
    setSessionTargetUserId(targetUid);
    setLoadingSessions(true);
    try {
      const res = await fetch(orgUrl(`/users/${encodeURIComponent(targetUid)}/sessions`));
      if (res.ok) {
        const data = (await res.json()) as { sessions: UserSessionView[] };
        setSessions(data.sessions);
      }
    } finally {
      setLoadingSessions(false);
    }
  }

  useEffect(() => {
    void loadUserSessions(activeUser.id);
  }, [activeUser.id]);

  async function revokeSession(uid: string, prefix?: string) {
    if (!prefix && uid !== activeUser.id) {
      if (!window.confirm('Revoke all active sessions for this user? They will need to sign in again.')) return;
    }
    const qs = prefix ? `?prefix=${encodeURIComponent(prefix)}` : uid === activeUser.id ? '?keepCurrent=1' : '';
    const res = await fetch(orgUrl(`/users/${encodeURIComponent(uid)}/sessions${qs}`), {
      method: 'DELETE',
    });
    if (res.ok) {
      onNotify(prefix ? 'Session revoked.' : 'Active sessions revoked.');
      await loadUserSessions(uid);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      onNotify(err.detail ?? 'Could not revoke sessions.');
    }
  }

  async function handleCreateTeam(e: React.FormEvent) {
    e.preventDefault();
    if (!teamName.trim()) return;
    setSavingGroup(true);
    try {
      const res = await fetch(orgUrl('/groups'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: teamName.trim(),
          description: teamDesc.trim() || undefined,
          memberUserIds: teamMembers.length > 0 ? teamMembers : [activeUser.id],
          adminUserIds: [activeUser.id],
        }),
      });
      if (res.ok) {
        const createdName = teamName.trim();
        setTeamName('');
        setTeamDesc('');
        setTeamMembers([activeUser.id]);
        await onRefresh();
        onNotify(`Created team "${createdName}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(err.detail ?? 'Could not create team.');
      }
    } finally {
      setSavingGroup(false);
    }
  }

  async function handleSaveGroupEdit(groupId: string) {
    setSavingGroup(true);
    try {
      const res = await fetch(orgUrl(`/groups/${encodeURIComponent(groupId)}`), {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: editGroupName.trim() || undefined,
          description: editGroupDesc.trim(),
          memberUserIds: editMemberIds,
          adminUserIds: editAdminIds,
        }),
      });
      if (res.ok) {
        setEditingGroupId(null);
        await onRefresh();
        onNotify('Updated team settings and membership.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(err.detail ?? 'Could not update team.');
      }
    } finally {
      setSavingGroup(false);
    }
  }

  async function handleDeleteGroup(g: GroupView) {
    if (!confirm(`Delete team "${g.name}" (@${g.slug})?`)) return;
    const res = await fetch(orgUrl(`/groups/${encodeURIComponent(g.id)}`), {
      method: 'DELETE',
    });
    if (res.ok) {
      await onRefresh();
      onNotify(`Deleted team "${g.name}".`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      onNotify(err.detail ?? 'Could not delete team.');
    }
  }

  async function handleAdminPasswordReset(e: React.FormEvent) {
    e.preventDefault();
    if (!resetPwdUserId || resetPwdValue.length < 8) {
      onNotify('Password must be at least 8 characters.');
      return;
    }
    const res = await fetch(orgUrl('/auth/password'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUserId: resetPwdUserId, newPassword: resetPwdValue }),
    });
    if (res.ok) {
      setResetPwdUserId(null);
      setResetPwdValue('');
      onNotify('Password reset and existing sessions revoked.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      onNotify(err.detail ?? 'Could not reset password.');
    }
  }

  async function handleOffboardUser(u: SimpleUser) {
    if (!confirm(`Offboard ${u.displayName}? This deactivates the account, revokes sessions & OAuth apps, pauses routines, and freezes personal coworkers.`)) {
      return;
    }
    const res = await fetch(orgUrl(`/users/${encodeURIComponent(u.id)}/offboard`), {
      method: 'POST',
    });
    if (res.ok) {
      await onRefresh();
      onNotify(`Offboarded ${u.displayName}.`);
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      onNotify(err.detail ?? 'Could not offboard user.');
    }
  }

  const userById = new Map(users.map((u) => [u.id, u]));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* 0. Coworker Permissions & Sharing */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Coworker Permissions &amp; Sharing</h3>
            <p className="panel-desc">
              Configure what actions each AI coworker is allowed to take, which websites it can visit, its daily budget, and which teammates or teams can access it.
            </p>
          </div>
          <span className="pill">{bots.length} coworkers</span>
        </div>

        <div className="table-scroll" style={{ marginTop: 10 }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Coworker</th>
                <th>Allowed Actions</th>
                <th>Web Access &amp; Budget</th>
                <th>Shared With</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {bots.map((b) => {
                const botShares = shares.filter((s) => s.botId === b.id);
                const caps = b.allowedCapabilities ?? [];
                const canEdit = Boolean(onEditBot) && (isAdmin || b.ownerUserId === activeUser.id);
                return (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.name}</strong>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                        {b.kind === 'specialist' ? 'Shared Specialist' : 'Personal'}
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {caps.slice(0, 4).map((c) => (
                          <span key={c} className="pill" style={{ fontSize: 10.5 }}>
                            {getCapabilityMeta(c).shortLabel}
                          </span>
                        ))}
                        {caps.length > 4 && (
                          <span className="pill pill-blue" style={{ fontSize: 10.5 }}>
                            +{caps.length - 4} more
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div style={{ fontSize: 12 }}>
                        {b.egressPolicy === 'deny_all'
                          ? 'No internet'
                          : b.egressPolicy === 'internal_only'
                            ? 'Internal only'
                            : 'Allowlist only'}
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        ${(b.dailyBudgetUsd ?? 5).toFixed(2)}/day cap
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {botShares.length === 0 ? (
                          <span className="pill" style={{ fontSize: 10.5 }}>Private</span>
                        ) : (
                          botShares.map((s) => (
                            <span key={s.id} className="pill pill-blue" style={{ fontSize: 10.5 }}>
                              {s.targetType === 'org'
                                ? 'Everyone'
                                : s.targetType === 'group'
                                  ? `@${s.targetId}`
                                  : userById.get(s.targetId)?.displayName ?? s.targetId}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td>
                      {canEdit ? (
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          onClick={() => onEditBot?.(b.id)}
                        >
                          Edit Permissions
                        </button>
                      ) : (
                        <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Owner / Admin</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* 1. Teams & Groups Management */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Teams &amp; Groups</h3>
            <p className="panel-desc">
              Organize teammates into groups for coworker sharing, channel approval routing, and scoped access.
            </p>
          </div>
          <span className="pill">{groups.length} teams</span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 10 }}>
          {groups.map((g) => {
            const sharedBotCount = shares.filter((s) => s.targetType === 'group' && s.targetId === g.slug).length;
            const canEditThis = isAdmin || g.adminUserIds.includes(activeUser.id);
            const isEditing = editingGroupId === g.id;
            return (
              <div key={g.id} className="perm-box">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <div>
                    <strong style={{ fontSize: 14 }}>{g.name}</strong>{' '}
                    <code style={{ fontSize: 12, color: 'var(--text-muted)' }}>@{g.slug}</code>
                    {sharedBotCount > 0 && (
                      <span className="pill" style={{ marginLeft: 8, fontSize: 11 }}>
                        {sharedBotCount} shared coworker{sharedBotCount === 1 ? '' : 's'}
                      </span>
                    )}
                    {g.description && <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>{g.description}</div>}
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{g.memberUserIds.length} member(s)</span>
                    {canEditThis && !isEditing && (
                      <button
                        type="button"
                        className="btn-secondary btn-sm"
                        onClick={() => {
                          setEditingGroupId(g.id);
                          setEditGroupName(g.name);
                          setEditGroupDesc(g.description ?? '');
                          setEditMemberIds([...g.memberUserIds]);
                          setEditAdminIds([...g.adminUserIds]);
                        }}
                      >
                        Manage Members
                      </button>
                    )}
                    {isAdmin && g.slug !== 'all-employees' && (
                      <button type="button" className="btn-danger-outline btn-sm" onClick={() => void handleDeleteGroup(g)}>
                        Delete
                      </button>
                    )}
                  </div>
                </div>

                {!isEditing && g.memberUserIds.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 4 }}>
                    {g.memberUserIds.map((uid) => {
                      const u = userById.get(uid);
                      const isLead = g.adminUserIds.includes(uid);
                      return (
                        <span key={uid} className="pill" style={{ fontSize: 11 }}>
                          {u?.displayName ?? uid}
                          {isLead ? ' · Lead' : ''}
                        </span>
                      );
                    })}
                  </div>
                )}

                {isEditing && (
                  <div style={{ marginTop: 6, paddingTop: 10, borderTop: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <div className="form-grid-2">
                      <label className="field-label">
                        Team Name
                        <input
                          type="text"
                          value={editGroupName}
                          onChange={(e) => setEditGroupName(e.target.value)}
                          placeholder="Team name"
                        />
                      </label>
                      <label className="field-label">
                        Description
                        <input
                          type="text"
                          value={editGroupDesc}
                          onChange={(e) => setEditGroupDesc(e.target.value)}
                          placeholder="Team description"
                        />
                      </label>
                    </div>
                    <div style={{ fontSize: 12, fontWeight: 600 }}>Select team members &amp; team leads</div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 6 }}>
                      {users.map((u) => {
                        const checked = editMemberIds.includes(u.id);
                        const isLead = editAdminIds.includes(u.id);
                        return (
                          <div
                            key={u.id}
                            className="check-picker-row"
                            style={{ justifyContent: 'space-between', fontSize: 12 }}
                          >
                            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) => {
                                  if (e.target.checked) setEditMemberIds([...editMemberIds, u.id]);
                                  else {
                                    setEditMemberIds(editMemberIds.filter((id) => id !== u.id));
                                    setEditAdminIds(editAdminIds.filter((id) => id !== u.id));
                                  }
                                }}
                              />
                              <span>{u.displayName}</span>
                            </label>
                            {checked && (
                              <label style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11, color: 'var(--text-secondary)', cursor: 'pointer' }}>
                                <input
                                  type="checkbox"
                                  checked={isLead}
                                  onChange={(e) => {
                                    if (e.target.checked) setEditAdminIds([...editAdminIds, u.id]);
                                    else setEditAdminIds(editAdminIds.filter((id) => id !== u.id));
                                  }}
                                />
                                Lead
                              </label>
                            )}
                          </div>
                        );
                      })}
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        type="button"
                        className="btn-primary btn-sm"
                        disabled={savingGroup}
                        onClick={() => void handleSaveGroupEdit(g.id)}
                      >
                        Save Team
                      </button>
                      <button type="button" className="btn-secondary btn-sm" onClick={() => setEditingGroupId(null)}>
                        Cancel
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {canManageGroups && (
          <form onSubmit={handleCreateTeam} style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontSize: 13, fontWeight: 600 }}>Create a new team</div>
            <div className="form-grid-team">
              <input
                type="text"
                placeholder="Team name (e.g. Finance Approvers)"
                value={teamName}
                onChange={(e) => setTeamName(e.target.value)}
                required
              />
              <input
                type="text"
                placeholder="Description (optional)"
                value={teamDesc}
                onChange={(e) => setTeamDesc(e.target.value)}
              />
              <button type="submit" className="btn-primary btn-sm" disabled={savingGroup || !teamName.trim()}>
                + Create Team
              </button>
            </div>
            {users.length > 1 && (
              <div>
                <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 4 }}>
                  Initial Members ({teamMembers.length} selected)
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {users.map((u) => {
                    const selected = teamMembers.includes(u.id);
                    return (
                      <button
                        key={u.id}
                        type="button"
                        className={`bot-grant-chip ${selected ? 'granted' : ''}`}
                        onClick={() =>
                          setTeamMembers((prev) =>
                            prev.includes(u.id) ? prev.filter((id) => id !== u.id) : [...prev, u.id],
                          )
                        }
                      >
                        {selected ? '✓ ' : '+ '}
                        {u.displayName}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </form>
        )}
      </div>

      {/* 2. Role Taxonomy Matrix */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Workspace Roles &amp; Permission Scopes</h3>
            <p className="panel-desc">
              Every control-plane action is enforced deterministically through Grantbound deny-by-default policies.
            </p>
          </div>
          <span className="pill">{roleDefinitions.length} roles</span>
        </div>
        <div style={{ overflowX: 'auto', marginTop: 10 }}>
          <table className="data-table" style={{ width: '100%', fontSize: 12 }}>
            <thead>
              <tr>
                <th>Role</th>
                <th>Scope</th>
                <th>Users</th>
                <th>Teams</th>
                <th>Security / Kill Switch</th>
                <th>Org Audit &amp; SIEM</th>
                <th>Workspace Write</th>
                <th>Cross-Channel Approve</th>
              </tr>
            </thead>
            <tbody>
              {roleDefinitions.map((r) => (
                <tr key={r.id}>
                  <td>
                    <strong>{r.label}</strong>
                    <div style={{ fontSize: 11, color: '#64748b' }}>{r.description}</div>
                  </td>
                  <td>
                    <span className="pill">{r.scope}</span>
                  </td>
                  <td>{r.canManageUsers ? 'Yes' : '—'}</td>
                  <td>{r.canManageGroups ? 'Yes' : '—'}</td>
                  <td>{r.canManageSecurity ? 'Yes' : '—'}</td>
                  <td>{r.canReadOrgAudit ? 'Yes' : '—'}</td>
                  <td>{r.canWriteWorkspace ? 'Yes' : 'Read-only'}</td>
                  <td>{r.canApproveAllChannels ? 'Yes' : 'Scoped'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3. Interactive Effective Permissions Inspector */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Effective Permissions Inspector</h3>
            <p className="panel-desc">
              Evaluate exactly what a person can access, approve, or run across any coworker and channel under Grantbound.
            </p>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 10, marginTop: 10, alignItems: 'end' }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
            <span>User</span>
            <select
              value={inspectUserId}
              onChange={(e) => setInspectUserId(e.target.value)}
              disabled={!canReadOrgAudit && !canManageGroups}
            >
              {(canReadOrgAudit || canManageGroups ? users : [activeUser]).map((u) => (
                <option key={u.id} value={u.id}>
                  {u.displayName} ({u.roles.join(', ')})
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
            <span>Coworker</span>
            <select value={inspectBotId} onChange={(e) => setInspectBotId(e.target.value)}>
              <option value="">(None selected)</option>
              {bots.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name} ({b.kind})
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
            <span>Channel</span>
            <select value={inspectChannelId} onChange={(e) => setInspectChannelId(e.target.value)}>
              <option value="">(None selected)</option>
              {channels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, paddingBottom: 8 }}>
            <input
              type="checkbox"
              checked={inspectGuardrail}
              onChange={(e) => setInspectGuardrail(e.target.checked)}
            />
            Simulate untrusted external input
          </label>

          <button
            type="button"
            className="btn-primary btn-sm"
            disabled={loadingReport}
            onClick={() => void runEffectivePermissionsCheck()}
          >
            {loadingReport ? 'Evaluating…' : 'Inspect Effective Access'}
          </button>
        </div>

        {report && (
          <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 }}>
              <div style={{ border: '1px solid #e2e8f0', borderRadius: 8, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#64748b' }}>Coworker Access</div>
                <strong style={{ color: report.botAccess.allowed ? '#15803d' : '#b91c1c' }}>
                  {report.botAccess.allowed ? 'Allowed' : 'Denied'}
                </strong>
                <div style={{ fontSize: 11, color: '#475569' }}>{report.botAccess.reason}</div>
              </div>
              <div style={{ border: '1px solid #e2e8f0', borderRadius: 8, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#64748b' }}>Channel Access</div>
                <strong style={{ color: report.channelAccess.allowed ? '#15803d' : '#b91c1c' }}>
                  {report.channelAccess.allowed ? 'Allowed' : 'Denied'}
                </strong>
                <div style={{ fontSize: 11, color: '#475569' }}>{report.channelAccess.reason}</div>
              </div>
              <div style={{ border: '1px solid #e2e8f0', borderRadius: 8, padding: 10 }}>
                <div style={{ fontSize: 11, color: '#64748b' }}>Can Approve In Channel</div>
                <strong style={{ color: report.canApproveInChannel.allowed ? '#15803d' : '#b91c1c' }}>
                  {report.canApproveInChannel.allowed ? 'Yes' : 'No'}
                </strong>
                <div style={{ fontSize: 11, color: '#475569' }}>{report.canApproveInChannel.reason}</div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>Control-Plane Policies</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {Object.entries(report.controlPlane).map(([resId, dec]) => (
                  <span
                    key={resId}
                    className="pill"
                    style={{
                      fontSize: 11,
                      background: dec.allowed ? '#dcfce7' : '#fee2e2',
                      color: dec.allowed ? '#166534' : '#991b1b',
                    }}
                  >
                    {resId}: {dec.allowed ? 'ALLOW' : 'DENY'}
                  </span>
                ))}
              </div>
            </div>

            {report.capabilities.length > 0 && (
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table" style={{ width: '100%', fontSize: 12 }}>
                  <thead>
                    <tr>
                      <th>Action</th>
                      <th>Category</th>
                      <th>Effective Policy</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.capabilities.map((cap) => {
                      const meta = getCapabilityMeta(cap.capability);
                      const badgeBg =
                        cap.effect === 'allow'
                          ? '#dcfce7'
                          : cap.effect === 'prepare_confirm'
                            ? '#fef3c7'
                            : cap.effect === 'human_review'
                              ? '#ffedd5'
                              : '#fee2e2';
                      const badgeFg =
                        cap.effect === 'allow'
                          ? '#166534'
                          : cap.effect === 'prepare_confirm'
                            ? '#92400e'
                            : cap.effect === 'human_review'
                              ? '#9a3412'
                              : '#991b1b';
                      return (
                        <tr key={cap.capability}>
                          <td>
                            <strong>{meta.shortLabel}</strong>{' '}
                            <code style={{ fontSize: 11, color: '#64748b' }}>{cap.capability}</code>
                          </td>
                          <td>{cap.resource}</td>
                          <td>
                            <span className="pill" style={{ background: badgeBg, color: badgeFg, fontSize: 11 }}>
                              {cap.effect === 'allow'
                                ? 'Allowed'
                                : cap.effect === 'prepare_confirm'
                                  ? 'Requires approval'
                                  : cap.effect === 'human_review'
                                    ? 'Guardrail review'
                                    : 'Denied'}
                            </span>
                          </td>
                          <td style={{ fontSize: 11, color: '#475569' }}>{cap.reasonCode}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* 4. Active Sessions, Password Reset & Offboarding */}
      <div className="panel-card">
        <div className="panel-title-row">
          <div>
            <h3>Active Sessions &amp; Account Lifecycle</h3>
            <p className="panel-desc">
              Inspect active browser sessions, revoke compromised tokens, reset passwords, or offboard departed teammates.
            </p>
          </div>
          {isAdmin && (
            <select
              value={sessionTargetUserId}
              onChange={(e) => void loadUserSessions(e.target.value)}
              style={{ maxWidth: 240 }}
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.displayName} {!u.active ? '(Inactive)' : ''}
                </option>
              ))}
            </select>
          )}
        </div>

        <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
          {loadingSessions ? (
            <div style={{ fontSize: 12, color: '#64748b' }}>Loading sessions…</div>
          ) : sessions.length === 0 ? (
            <div style={{ fontSize: 12, color: '#64748b' }}>No active sessions found for this user.</div>
          ) : (
            sessions.map((s) => (
              <div
                key={s.tokenHashPrefix}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  border: '1px solid #e2e8f0',
                  borderRadius: 8,
                  padding: '8px 12px',
                  fontSize: 12,
                }}
              >
                <div>
                  <code>{s.tokenHashPrefix}…</code>
                  {s.current && (
                    <span className="pill" style={{ marginLeft: 8, background: '#dbeafe', color: '#1e40af', fontSize: 11 }}>
                      Current session
                    </span>
                  )}
                  <div style={{ fontSize: 11, color: '#64748b' }}>
                    Created {new Date(s.createdAt).toLocaleString()} · Expires {new Date(s.expiresAt).toLocaleString()}
                  </div>
                </div>
                {!s.current && (
                  <button
                    type="button"
                    className="btn-secondary btn-sm"
                    onClick={() => void revokeSession(s.userId, s.tokenHashPrefix)}
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))
          )}

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 6 }}>
            <button
              type="button"
              className="btn-secondary btn-sm"
              onClick={() => void revokeSession(sessionTargetUserId)}
            >
              {sessionTargetUserId === activeUser.id ? 'Sign Out Other Devices' : 'Revoke All Sessions'}
            </button>
            {isAdmin && sessionTargetUserId !== activeUser.id && (
              <>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  onClick={() => {
                    setResetPwdUserId(sessionTargetUserId);
                    setResetPwdValue('');
                  }}
                >
                  Reset Password
                </button>
                {(() => {
                  const target = userById.get(sessionTargetUserId);
                  if (!target || !target.active) return null;
                  return (
                    <button
                      type="button"
                      className="btn-danger btn-sm"
                      onClick={() => void handleOffboardUser(target)}
                    >
                      Offboard User
                    </button>
                  );
                })()}
              </>
            )}
          </div>

          {resetPwdUserId && (
            <form
              onSubmit={handleAdminPasswordReset}
              style={{
                marginTop: 8,
                padding: 10,
                border: '1px solid #cbd5e1',
                borderRadius: 8,
                display: 'flex',
                gap: 8,
                alignItems: 'center',
                flexWrap: 'wrap',
              }}
            >
              <span style={{ fontSize: 12, fontWeight: 600 }}>
                New password for {userById.get(resetPwdUserId)?.displayName ?? resetPwdUserId}:
              </span>
              <input
                type="password"
                minLength={8}
                placeholder="At least 8 characters"
                value={resetPwdValue}
                onChange={(e) => setResetPwdValue(e.target.value)}
                required
              />
              <button type="submit" className="btn-primary btn-sm" disabled={resetPwdValue.length < 8}>
                Save &amp; Revoke Sessions
              </button>
              <button type="button" className="btn-ghost btn-sm" onClick={() => setResetPwdUserId(null)}>
                Cancel
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
