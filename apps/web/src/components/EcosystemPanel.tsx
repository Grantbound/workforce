import { useState } from 'react';
import { workforceApi } from '../api';
import type { Bot, BrowserLoginEntry, WorkforceSkill } from '../types';

export interface EcosystemPanelProps {
  skills: WorkforceSkill[];
  browserLogins: BrowserLoginEntry[];
  bots: Bot[];
  userId: string;
  isAdmin: boolean;
  canWriteWorkspace: boolean;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function EcosystemPanel(props: EcosystemPanelProps) {
  const { skills, browserLogins, bots, userId, isAdmin, canWriteWorkspace, onRefresh, onNotify } = props;

  // Skills modal state
  const [showSkillModal, setShowSkillModal] = useState(false);
  const [skillSlug, setSkillSlug] = useState('');
  const [skillName, setSkillName] = useState('');
  const [skillDesc, setSkillDesc] = useState('');
  const [skillScope, setSkillScope] = useState<'personal' | 'bot' | 'org'>('personal');
  const [skillBotId, setSkillBotId] = useState(bots[0]?.id ?? '');
  const [skillBody, setSkillBody] = useState('');

  // External AG-UI modal state
  const [showRemoteModal, setShowRemoteModal] = useState(false);
  const [remoteName, setRemoteName] = useState('');
  const [remoteFramework, setRemoteFramework] = useState('LangGraph');
  const [remoteUrl, setRemoteUrl] = useState('');
  const [remotePrompt, setRemotePrompt] = useState('External AG-UI specialist governed by Grantbound Tool Proxy.');
  const [remoteAllowPrivate, setRemoteAllowPrivate] = useState(false);
  const [preflightStatus, setPreflightStatus] = useState<string | null>(null);

  // Browser Login Vault modal state
  const [showLoginModal, setShowLoginModal] = useState(false);
  const [loginLabel, setLoginLabel] = useState('');
  const [loginHost, setLoginHost] = useState('');
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [loginBotId, setLoginBotId] = useState('');

  const [busy, setBusy] = useState(false);
  const remoteBots = bots.filter((b) => b.runtimeKind === 'remote_agui');

  async function handleCreateSkill(e: React.FormEvent) {
    e.preventDefault();
    if (!skillName.trim() || !skillBody.trim()) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.createSkill({
        slug: skillSlug.trim() || skillName.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        name: skillName.trim(),
        description: skillDesc.trim() || undefined,
        instructions: skillBody.trim(),
        scope: skillScope,
        botId: skillScope === 'bot' ? skillBotId || undefined : undefined,
      });
      if (!ok) {
        onNotify(`Could not save skill: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
        return;
      }
      setShowSkillModal(false);
      setSkillSlug('');
      setSkillName('');
      setSkillDesc('');
      setSkillBody('');
      onNotify(`Saved skill /${data.skill.slug}. Use it in any chat composer with /${data.skill.slug}.`);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleTestRemoteUrl() {
    if (!remoteUrl.trim()) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.testRemoteAgui(remoteUrl.trim(), remoteAllowPrivate);
      setPreflightStatus(ok && data.allowed ? `Allowed (${data.hostname})` : `Blocked: ${data.reason ?? 'Invalid URL'}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterRemoteAgent(e: React.FormEvent) {
    e.preventDefault();
    if (!remoteName.trim() || !remoteUrl.trim()) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.registerRemoteAguiBot({
        name: remoteName.trim(),
        rolePrompt: remotePrompt.trim() || 'External AG-UI coworker.',
        endpointUrl: remoteUrl.trim(),
        frameworkLabel: remoteFramework.trim() || 'External AG-UI',
        allowPrivateLoopback: remoteAllowPrivate,
      });
      if (!ok) {
        onNotify(`Could not register external agent: ${(data as { detail?: string }).detail ?? 'SSRF or permission error'}`);
        return;
      }
      setShowRemoteModal(false);
      setRemoteName('');
      setRemoteUrl('');
      setPreflightStatus(null);
      onNotify(`Registered external AG-UI coworker "${data.bot.name}" with Grantbound Tool Proxy.`);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!loginHost.trim() || !loginUser.trim() || !loginPass) return;
    setBusy(true);
    try {
      const { ok, data } = await workforceApi.createBrowserLogin({
        label: loginLabel.trim() || `${loginHost.trim()} (${loginUser.trim()})`,
        hostname: loginHost.trim(),
        username: loginUser.trim(),
        password: loginPass,
        botId: loginBotId || undefined,
      });
      if (!ok) {
        onNotify(`Could not store login: ${(data as { detail?: string }).detail ?? 'Request failed'}`);
        return;
      }
      setShowLoginModal(false);
      setLoginLabel('');
      setLoginHost('');
      setLoginUser('');
      setLoginPass('');
      setLoginBotId('');
      onNotify(`Stored zero-exposure login "${data.login.label}" in KMS vault.`);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18, marginTop: 18 }}>
      {/* 1. Skills Registry */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">Skills Registry (SKILL.md)</h2>
            <div className="pane-subtitle">
              Reusable playbooks invoked in any chat with <code>/skill-slug</code>. Bot-proposed skills require review before activating.
            </div>
          </div>
          {canWriteWorkspace && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowSkillModal(true)}>
              + New Skill
            </button>
          )}
        </div>
        {skills.length === 0 ? (
          <div style={{ padding: '14px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
            No skills created yet. Click <strong>+ New Skill</strong> to add a slash-command workflow.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Command</th>
                  <th>Scope</th>
                  <th>Description</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {skills.map((s) => {
                  const canEdit = canWriteWorkspace && (isAdmin || s.ownerUserId === userId);
                  return (
                    <tr key={s.id}>
                      <td>
                        <code>/{s.slug}</code>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{s.name}</div>
                      </td>
                      <td>{s.scope}</td>
                      <td style={{ maxWidth: 300 }}>{s.description || s.instructions.slice(0, 90)}</td>
                      <td>
                        <span className={`pill ${s.status === 'active' ? 'pill-green' : s.status === 'pending_review' ? 'pill-amber' : 'pill-slate'}`}>
                          {s.status === 'pending_review' ? 'Needs Review' : s.status === 'active' ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          {s.status === 'pending_review' && canEdit && (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  const { ok, data } = await workforceApi.approveSkill(s.id);
                                  if (ok) {
                                    onNotify(`Approved /${s.slug}.`);
                                    await onRefresh();
                                  } else {
                                    onNotify(`Could not approve /${s.slug}: ${data.detail ?? data.error ?? 'Permission denied'}`);
                                  }
                                } finally {
                                  setBusy(false);
                                }
                              }}
                            >
                              Approve
                            </button>
                          )}
                          {canEdit && (
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-sm"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  const { ok, data } = await workforceApi.deleteSkill(s.id);
                                  if (ok) {
                                    onNotify(`Deleted skill /${s.slug}.`);
                                    await onRefresh();
                                  } else {
                                    onNotify(`Could not delete /${s.slug}: ${data.detail ?? data.error ?? 'Permission denied'}`);
                                  }
                                } finally {
                                  setBusy(false);
                                }
                              }}
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 2. External AG-UI Agents */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">External AG-UI Agents</h2>
            <div className="pane-subtitle">
              Connect LangGraph, Google ADK, CrewAI, Mastra, or Bedrock AgentCore endpoints behind Grantbound&apos;s SSRF preflight and Tool Proxy.
            </div>
          </div>
          {canWriteWorkspace && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowRemoteModal(true)}>
              + Register External Agent
            </button>
          )}
        </div>
        {remoteBots.length === 0 ? (
          <div style={{ padding: '14px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
            No external AG-UI agents registered yet.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Coworker</th>
                  <th>Framework</th>
                  <th>Endpoint</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {remoteBots.map((b) => (
                  <tr key={b.id}>
                    <td>
                      <strong>{b.name}</strong>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>@{b.slug}</div>
                    </td>
                    <td>{b.remoteAguiConfig?.frameworkLabel ?? 'External AG-UI'}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                      {b.remoteAguiConfig?.endpointUrl}
                    </td>
                    <td>
                      <span className={`pill ${b.frozen ? 'pill-red' : 'pill-green'}`}>
                        {b.frozen ? 'Paused' : 'Tool Proxy Active'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. Zero-Exposure Browser Login Vault */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">Zero-Exposure Browser Login Vault</h2>
            <div className="pane-subtitle">
              Passwords stay encrypted in the KMS broker and are injected strictly on matching hostnames — never exposed to prompts, screenshots, or memory.
            </div>
          </div>
          {canWriteWorkspace && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowLoginModal(true)}>
              + Add Website Login
            </button>
          )}
        </div>
        {browserLogins.length === 0 ? (
          <div style={{ padding: '14px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
            No vaulted website logins configured yet.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Hostname</th>
                  <th>Username</th>
                  <th>Password</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {browserLogins.map((entry) => (
                  <tr key={entry.id}>
                    <td><strong>{entry.label}</strong></td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>{entry.hostname}</td>
                    <td>{entry.username}</td>
                    <td>
                      <span className="pill pill-slate">KMS Encrypted</span>
                    </td>
                    <td>
                      {canWriteWorkspace && (
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              const { ok, data } = await workforceApi.deleteBrowserLogin(entry.id);
                              if (ok) {
                                onNotify(`Deleted vaulted login "${entry.label}".`);
                                await onRefresh();
                              } else {
                                onNotify(`Could not delete login: ${data.detail ?? data.error ?? 'Permission denied'}`);
                              }
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Create Skill Modal */}
      {showSkillModal && (
        <div className="modal-backdrop" onClick={() => setShowSkillModal(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="New Skill" onClick={(e) => e.stopPropagation()}>
            <h2>New Skill (SKILL.md)</h2>
            <form className="modal-form" onSubmit={(e) => void handleCreateSkill(e)}>
              <div className="form-grid-2">
                <label className="field-label">
                  Skill Name
                  <input className="field-input" required placeholder="e.g. Deal Risk Checklist" value={skillName} onChange={(e) => setSkillName(e.target.value)} />
                </label>
                <label className="field-label">
                  Slash Command Slug
                  <input className="field-input" placeholder="deal-risk" value={skillSlug} onChange={(e) => setSkillSlug(e.target.value)} />
                </label>
              </div>
              <div className="form-grid-2">
                <label className="field-label">
                  Scope
                  <select className="field-select" value={skillScope} onChange={(e) => setSkillScope(e.target.value as 'personal' | 'bot' | 'org')}>
                    <option value="personal">Personal (Only me)</option>
                    <option value="bot">Coworker-specific</option>
                    {isAdmin && <option value="org">Organization-wide</option>}
                  </select>
                </label>
                {skillScope === 'bot' && (
                  <label className="field-label">
                    Coworker
                    <select className="field-select" value={skillBotId} onChange={(e) => setSkillBotId(e.target.value)}>
                      {bots.map((b) => (
                        <option key={b.id} value={b.id}>{b.name}</option>
                      ))}
                    </select>
                  </label>
                )}
              </div>
              <label className="field-label">
                Short Description
                <input className="field-input" placeholder="What this skill guides the coworker to do" value={skillDesc} onChange={(e) => setSkillDesc(e.target.value)} />
              </label>
              <label className="field-label">
                SKILL.md Instructions
                <textarea className="field-textarea" rows={6} required placeholder="1. Verify contract terms&#10;2. Flag non-standard liability caps&#10;3. Draft an Artifact summary" value={skillBody} onChange={(e) => setSkillBody(e.target.value)} />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setShowSkillModal(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Save Skill</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Register External AG-UI Agent Modal */}
      {showRemoteModal && (
        <div className="modal-backdrop" onClick={() => setShowRemoteModal(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Register External AG-UI Agent" onClick={(e) => e.stopPropagation()}>
            <h2>Register External AG-UI Agent</h2>
            <form className="modal-form" onSubmit={(e) => void handleRegisterRemoteAgent(e)}>
              <div className="form-grid-2">
                <label className="field-label">
                  Coworker Name
                  <input className="field-input" required placeholder="e.g. LangGraph SQL Analyst" value={remoteName} onChange={(e) => setRemoteName(e.target.value)} />
                </label>
                <label className="field-label">
                  Framework
                  <select className="field-select" value={remoteFramework} onChange={(e) => setRemoteFramework(e.target.value)}>
                    <option value="LangGraph">LangGraph</option>
                    <option value="Google ADK">Google ADK</option>
                    <option value="CrewAI">CrewAI</option>
                    <option value="Claude Agent SDK">Claude Agent SDK</option>
                    <option value="Mastra">Mastra</option>
                    <option value="Bedrock AgentCore">Bedrock AgentCore</option>
                  </select>
                </label>
              </div>
              <label className="field-label">
                AG-UI Endpoint URL
                <div style={{ display: 'flex', gap: 6 }}>
                  <input className="field-input" type="url" required placeholder="https://agents.internal.acme.com/agui" value={remoteUrl} onChange={(e) => setRemoteUrl(e.target.value)} style={{ flex: 1 }} />
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => void handleTestRemoteUrl()} disabled={busy || !remoteUrl.trim()}>
                    Test SSRF
                  </button>
                </div>
                {preflightStatus && <span className="pane-subtitle" style={{ marginTop: 4 }}>{preflightStatus}</span>}
              </label>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
                <input type="checkbox" checked={remoteAllowPrivate} onChange={(e) => setRemoteAllowPrivate(e.target.checked)} />
                Allow private VPC / loopback endpoint (cloud metadata IPs remain permanently blocked)
              </label>
              <label className="field-label">
                Role Description
                <textarea className="field-textarea" rows={3} value={remotePrompt} onChange={(e) => setRemotePrompt(e.target.value)} />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setShowRemoteModal(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Register Agent</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Browser Login Vault Modal */}
      {showLoginModal && (
        <div className="modal-backdrop" onClick={() => setShowLoginModal(false)}>
          <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Add Website Login" onClick={(e) => e.stopPropagation()}>
            <h2>Add Zero-Exposure Website Login</h2>
            <form className="modal-form" onSubmit={(e) => void handleCreateLogin(e)}>
              <label className="field-label">
                Label
                <input className="field-input" required placeholder="e.g. Acme Billing Portal" value={loginLabel} onChange={(e) => setLoginLabel(e.target.value)} />
              </label>
              <div className="form-grid-2">
                <label className="field-label">
                  Exact Hostname
                  <input className="field-input" required placeholder="billing.acme.internal" value={loginHost} onChange={(e) => setLoginHost(e.target.value)} />
                </label>
                <label className="field-label">
                  Coworker Scope (optional)
                  <select className="field-select" value={loginBotId} onChange={(e) => setLoginBotId(e.target.value)}>
                    <option value="">Any accessible coworker</option>
                    {bots.map((b) => (
                      <option key={b.id} value={b.id}>{b.name}</option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="form-grid-2">
                <label className="field-label">
                  Username / Email
                  <input className="field-input" required placeholder="ops@acme.com" value={loginUser} onChange={(e) => setLoginUser(e.target.value)} />
                </label>
                <label className="field-label">
                  Password (encrypted in KMS)
                  <input className="field-input" type="password" required value={loginPass} onChange={(e) => setLoginPass(e.target.value)} />
                </label>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setShowLoginModal(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary" disabled={busy}>Store in KMS Vault</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
