import { useState } from 'react';
import { orgApiPath } from '../api';
import { formatRoleLabel, getCapabilityMeta, getPrimaryRole } from '../friendly';
import {
  ALL_COWORKER_CAPABILITIES,
  SETUP_COWORKER_CAPABILITIES,
  toggleListItem,
  type Bot,
  type Channel,
  type ChannelPermissions,
  type WorkspaceState,
} from '../types';
import { BotAvatar } from './BotAvatar';

export function ImportBotYamlModal(props: {
  onClose: () => void;
  onImported: (bot: Bot) => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { onClose, onImported, onNotify } = props;
  const [yamlText, setYamlText] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleImport(e: React.FormEvent) {
    e.preventDefault();
    if (!yamlText.trim()) return;
    setBusy(true);
    try {
      const res = await fetch(orgApiPath('/bots/import-yaml'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ yaml: yamlText }),
      });
      const data = (await res.json().catch(() => ({}))) as { bot?: Bot; detail?: string; error?: string };
      if (res.ok && data.bot) {
        onClose();
        await onImported(data.bot);
      } else {
        onNotify(`Could not import coworker YAML: ${data.detail ?? data.error ?? 'Invalid YAML format'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-sheet modal-sheet-lg"
        style={{ maxWidth: 580 }}
        role="dialog"
        aria-modal="true"
        aria-label="Import Coworker YAML"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header-sticky">
          <div>
            <h2 style={{ margin: 0 }}>Import Coworker YAML</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Paste or load a portable <code>.gb-bot.yaml</code> coworker definition.
            </div>
          </div>
          <button type="button" className="modal-close-btn" aria-label="Close" onClick={onClose}>
            ✕
          </button>
        </div>
        <form id="import-bot-yaml-form" className="modal-body-scroll" onSubmit={(e) => void handleImport(e)}>
          <label className="field-label">
            Load .gb-bot.yaml file (optional)
            <input
              className="field-input"
              type="file"
              accept=".yaml,.yml,.gb-bot.yaml,text/yaml,text/plain"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                void file.text().then((txt) => setYamlText(txt));
              }}
            />
          </label>
          <label className="field-label">
            Coworker YAML Content
            <textarea
              className="field-textarea"
              rows={10}
              required
              style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
              placeholder={'name: Deal Desk Bot\nkind: specialist\negressPolicy: allowlist_only\nrolePrompt: |\n  You help review enterprise quotes...'}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
            />
          </label>
        </form>
        <div className="modal-footer-sticky" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="import-bot-yaml-form" className="btn btn-primary" disabled={busy || !yamlText.trim()}>
            {busy ? 'Importing…' : 'Import Coworker'}
          </button>
        </div>
      </div>
    </div>
  );
}

export function CreateBotModal(props: {
  userId: string;
  isAdmin: boolean;
  onClose: () => void;
  onCreated: (bot: Bot, channel?: Channel) => Promise<void>;
  onOpenImportYaml?: () => void;
  onNotify: (msg: string) => void;
}) {
  const { userId, isAdmin, onClose, onCreated, onOpenImportYaml, onNotify } = props;
  const [name, setName] = useState('');
  const [kind, setKind] = useState<'personal' | 'specialist'>(isAdmin ? 'specialist' : 'personal');
  const [prompt, setPrompt] = useState('You are a helpful AI coworker that asks for approval before sensitive actions.');
  const [egress, setEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');
  const [allowlist, setAllowlist] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !userId) return;
    setBusy(true);
    try {
      const parsedAllowlist = allowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch(orgApiPath('/bots'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim(),
          kind: isAdmin ? kind : 'personal',
          ownerUserId: userId,
          rolePrompt: prompt.trim(),
          egressPolicy: egress,
          egressAllowlist: parsedAllowlist.length > 0 ? parsedAllowlist : undefined,
          createDirectChannel: true,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { bot: Bot; channel?: Channel };
        await onCreated(data.bot, data.channel);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not create coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet modal-sheet-lg" style={{ maxWidth: 580 }} role="dialog" aria-modal="true" aria-label="New Coworker" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header-sticky">
          <div>
            <h2 style={{ margin: 0 }}>New Coworker</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Create an AI coworker with its own private chat, instructions, and safety rules.
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {onOpenImportYaml && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={onOpenImportYaml}
              >
                Import Coworker YAML
              </button>
            )}
            <button type="button" className="modal-close-btn" aria-label="Close" onClick={onClose}>
              ✕
            </button>
          </div>
        </div>
        <form id="create-coworker-form" className="modal-body-scroll" onSubmit={(e) => void handleSubmit(e)}>
          <div className={isAdmin ? 'form-grid-2' : undefined}>
            <label className="field-label">
              Coworker Name
              <input
                className="field-input"
                required
                placeholder="e.g. Deal Desk Bot"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            {isAdmin && (
              <label className="field-label">
                Coworker Type
                <select
                  className="field-select"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as 'personal' | 'specialist')}
                >
                  <option value="specialist">Shared Specialist (multiplayer-ready)</option>
                  <option value="personal">Personal Coworker</option>
                </select>
              </label>
            )}
          </div>
          <label className="field-label">
            <span className="field-label-row">
              <span>Instructions</span>
              <span className="field-meta-hint">{prompt.length.toLocaleString()} chars</span>
            </span>
            <textarea
              className="field-textarea"
              rows={5}
              placeholder="Describe this coworker's role, tone, workflows, and boundaries..."
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
          </label>
          <div className={egress === 'allowlist_only' ? 'form-grid-2' : undefined}>
            <label className="field-label">
              Web Access
              <select
                className="field-select"
                value={egress}
                onChange={(e) => setEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
              >
                <option value="allowlist_only">Allowed websites only</option>
                <option value="internal_only">Internal network only</option>
                <option value="deny_all">No internet access</option>
              </select>
            </label>
            {egress === 'allowlist_only' && (
              <label className="field-label">
                Allowed Websites (comma-separated, optional)
                <input
                  className="field-input"
                  placeholder="salesforce.com, github.com"
                  value={allowlist}
                  onChange={(e) => setAllowlist(e.target.value)}
                />
              </label>
            )}
          </div>
        </form>
        <div className="modal-footer-sticky" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="create-coworker-form" className="btn btn-primary" disabled={busy}>
            Create Coworker
          </button>
        </div>
      </div>
    </div>
  );
}

export function EditBotModal(props: {
  bot: Bot;
  state: WorkspaceState;
  userId: string;
  isAdmin: boolean;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onDeleted: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { bot, state, userId, isAdmin, onClose, onRefresh, onDeleted, onNotify } = props;

  const [name, setName] = useState(bot.name);
  const [prompt, setPrompt] = useState(bot.rolePrompt ?? '');
  const [kind, setKind] = useState<'personal' | 'specialist'>(bot.kind === 'personal' ? 'personal' : 'specialist');
  const [modelId, setModelId] = useState(bot.modelEndpointId ?? '');
  const [budget, setBudget] = useState(String(bot.dailyBudgetUsd ?? 10));
  const [egress, setEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>(bot.egressPolicy ?? 'allowlist_only');
  const [allowlist, setAllowlist] = useState((bot.egressAllowlist ?? []).join(', '));
  const [caps, setCaps] = useState<string[]>([...bot.allowedCapabilities]);
  const [shareTargetType, setShareTargetType] = useState<'org' | 'user' | 'group'>('org');
  const [shareTargetId, setShareTargetId] = useState('default');
  const [busy, setBusy] = useState(false);

  const botShares = (state.shares ?? []).filter((s) => s.botId === bot.id);

  async function handleSaveBot(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !userId) return;
    setBusy(true);
    try {
      const parsedAllowlist = allowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch(orgApiPath(`/bots/${encodeURIComponent(bot.id)}`), {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actorUserId: userId,
          name: name.trim(),
          rolePrompt: prompt.trim(),
          kind,
          modelEndpointId: modelId || null,
          egressPolicy: egress,
          egressAllowlist: parsedAllowlist,
          allowedCapabilities: caps,
          dailyBudgetUsd: Math.max(0.5, Number(budget) || 5),
        }),
      });
      if (res.ok) {
        onClose();
        await onRefresh();
        onNotify(`Saved settings for ${name.trim()}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not update coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleShareBot(e: React.FormEvent) {
    e.preventDefault();
    if (!userId) return;
    const tid = shareTargetType === 'org' ? state.orgId || 'default' : shareTargetId.trim();
    if (!tid) return;
    setBusy(true);
    try {
      const res = await fetch(orgApiPath(`/bots/${encodeURIComponent(bot.id)}/share`), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantedByUserId: userId,
          targetType: shareTargetType,
          targetId: tid,
        }),
      });
      if (res.ok) {
        await onRefresh();
        onNotify('Updated coworker sharing access.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not share coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeBotShare(shareId: string) {
    if (!userId) return;
    const res = await fetch(
      orgApiPath(`/bots/${encodeURIComponent(bot.id)}/shares/${encodeURIComponent(shareId)}?actorUserId=${encodeURIComponent(userId)}`),
      { method: 'DELETE' },
    );
    if (res.ok) {
      await onRefresh();
      onNotify('Revoked coworker sharing access.');
    } else {
      const err = (await res.json().catch(() => ({}))) as { detail?: string };
      onNotify(`Could not revoke access: ${err.detail ?? 'Permission denied'}`);
    }
  }

  async function handleDeleteBot() {
    if (!userId) return;
    if (!window.confirm(`Delete coworker "${bot.name}" and stop its computer?`)) return;
    setBusy(true);
    try {
      const res = await fetch(
        orgApiPath(`/bots/${encodeURIComponent(bot.id)}?actorUserId=${encodeURIComponent(userId)}`),
        { method: 'DELETE' },
      );
      if (res.ok) {
        onClose();
        await onDeleted();
        onNotify(`Deleted coworker ${bot.name}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not delete coworker: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  const extraCaps = caps.filter(
    (cap) => !ALL_COWORKER_CAPABILITIES.includes(cap) && cap !== 'workforce_manage',
  );
  const setupCapsToShow = Array.from(
    new Set([
      ...extraCaps,
      ...(bot.slug === 'setup-architect' || extraCaps.some((c) => SETUP_COWORKER_CAPABILITIES.includes(c))
        ? SETUP_COWORKER_CAPABILITIES
        : []),
    ]),
  );
  const hasWorkforceManage = caps.includes('workforce_manage');

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-sheet modal-sheet-lg"
        role="dialog"
        aria-modal="true"
        aria-label="Coworker Settings"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Sticky Header */}
        <div className="modal-header-sticky">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
            <BotAvatar slug={bot.slug} name={bot.name} />
            <div style={{ minWidth: 0 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h2 style={{ margin: 0 }}>Coworker Settings</h2>
                <span className="pill pill-slate" style={{ fontSize: 11 }}>
                  @{bot.slug}
                </span>
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                Configure instructions, AI model, daily budget, web access, permissions, and team sharing for {bot.name}.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
            <a
              className="btn btn-secondary btn-sm"
              href={orgApiPath(`/bots/${encodeURIComponent(bot.id)}/yaml`)}
              download={`${bot.slug}.gb-bot.yaml`}
            >
              Export YAML
            </a>
            <button
              type="button"
              className="modal-close-btn"
              aria-label="Close Coworker Settings"
              onClick={onClose}
            >
              ✕
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="modal-body-scroll">
          <form id="edit-coworker-form" style={{ display: 'flex', flexDirection: 'column', gap: 16 }} onSubmit={(e) => void handleSaveBot(e)}>
            {/* Section 1: Identity & Instructions */}
            <div className="modal-section">
              <div className="modal-section-header">
                <span className="modal-section-title">Identity &amp; Instructions</span>
              </div>
              <div className="form-grid-2">
                <label className="field-label">
                  Coworker Name
                  <input
                    className="field-input"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Coworker Type
                  <select
                    className="field-select"
                    value={kind}
                    disabled={!isAdmin}
                    onChange={(e) => setKind(e.target.value as 'personal' | 'specialist')}
                  >
                    <option value="specialist">Shared Specialist (multiplayer-ready)</option>
                    <option value="personal">Personal Coworker</option>
                  </select>
                </label>
              </div>

              <label className="field-label">
                <span className="field-label-row">
                  <span>Role &amp; Instructions</span>
                  <span className="field-meta-hint">{prompt.length.toLocaleString()} chars · resizable</span>
                </span>
                <textarea
                  className="field-textarea"
                  rows={7}
                  placeholder="Describe this coworker's responsibilities, tone, workflows, and escalation rules..."
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                />
              </label>
            </div>

            {/* Section 2: AI Model, Budget & Web Access */}
            <div className="modal-section">
              <div className="modal-section-header">
                <span className="modal-section-title">AI Model, Spend Limit &amp; Web Access</span>
              </div>
              <div className="form-grid-2">
                <label className="field-label">
                  AI Model
                  <select
                    className="field-select"
                    value={modelId}
                    onChange={(e) => setModelId(e.target.value)}
                  >
                    <option value="">Workspace Default</option>
                    {state.modelEndpoints.map((ep) => (
                      <option key={ep.id} value={ep.id}>
                        {ep.label} ({ep.model})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field-label">
                  Daily Spend Limit (USD)
                  <input
                    className="field-input"
                    type="number"
                    min="0.5"
                    step="0.5"
                    value={budget}
                    onChange={(e) => setBudget(e.target.value)}
                  />
                </label>
              </div>

              <div className={egress === 'allowlist_only' ? 'form-grid-2' : undefined}>
                <label className="field-label">
                  Web Access
                  <select
                    className="field-select"
                    value={egress}
                    onChange={(e) => setEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
                  >
                    <option value="allowlist_only">Allowed websites only</option>
                    <option value="internal_only">Internal network only</option>
                    <option value="deny_all">No internet access</option>
                  </select>
                </label>
                {egress === 'allowlist_only' && (
                  <label className="field-label">
                    Allowed Websites (comma-separated)
                    <input
                      className="field-input"
                      placeholder="salesforce.com, api.github.com"
                      value={allowlist}
                      onChange={(e) => setAllowlist(e.target.value)}
                    />
                  </label>
                )}
              </div>
            </div>

            {/* Section 3: Allowed Actions */}
            <div className="modal-section">
              <div className="modal-section-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="modal-section-title">Allowed Actions (Enforced by Grantbound)</span>
                  <span className="pill pill-slate" style={{ fontSize: 11 }}>
                    {caps.length} granted
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    style={{ padding: '2px 8px', fontSize: 11 }}
                    onClick={() =>
                      setCaps((prev) =>
                        Array.from(
                          new Set([
                            ...ALL_COWORKER_CAPABILITIES,
                            ...prev.filter((c) => !ALL_COWORKER_CAPABILITIES.includes(c)),
                          ]),
                        ),
                      )
                    }
                  >
                    All Standard
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    style={{ padding: '2px 8px', fontSize: 11 }}
                    onClick={() =>
                      setCaps((prev) =>
                        Array.from(
                          new Set([
                            'workspace_read',
                            'connector_search_tools',
                            'human_ask',
                            ...prev.filter((c) => !ALL_COWORKER_CAPABILITIES.includes(c)),
                          ]),
                        ),
                      )
                    }
                  >
                    Read-Only
                  </button>
                </div>
              </div>
              <div className="modal-section-hint">
                Toggle what this coworker is allowed to do. Every turn receives these exact Grantbound rules; high-risk actions and untrusted external inputs still require 1-click human approval.
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                {ALL_COWORKER_CAPABILITIES.map((cap) => {
                  const active = caps.includes(cap);
                  return (
                    <button
                      key={cap}
                      type="button"
                      className={`bot-grant-chip ${active ? 'granted' : ''}`}
                      title={getCapabilityMeta(cap).description}
                      onClick={() => setCaps((prev) => toggleListItem(prev, cap))}
                    >
                      {active ? '✓ ' : '+ '}
                      {getCapabilityMeta(cap).shortLabel}
                    </button>
                  );
                })}
              </div>

              {setupCapsToShow.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
                  <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)' }}>
                    Workspace Setup &amp; Special Actions
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                    {setupCapsToShow.map((cap) => {
                      const active = caps.includes(cap);
                      const locked = !isAdmin && !bot.allowedCapabilities.includes(cap);
                      return (
                        <button
                          key={cap}
                          type="button"
                          disabled={locked}
                          className={`bot-grant-chip ${active ? 'granted' : ''}`}
                          title={getCapabilityMeta(cap).description}
                          onClick={() => setCaps((prev) => toggleListItem(prev, cap))}
                        >
                          {active ? '✓ ' : '+ '}
                          {getCapabilityMeta(cap).shortLabel}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className={`admin-cap-card ${hasWorkforceManage ? 'enabled' : ''}`}>
                <div className="admin-cap-card-head">
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 12.5, fontWeight: 700, color: 'var(--text-primary)' }}>
                      Manage Grantbound (Admin)
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2, lineHeight: 1.45 }}>
                      Allows this coworker to inspect and manage users, roles, teams, coworkers, channels, routines, apps, and bridges strictly within the messaging user&apos;s workspace role.
                    </div>
                  </div>
                  {isAdmin ? (
                    <button
                      type="button"
                      className={`bot-grant-chip ${hasWorkforceManage ? 'granted' : ''}`}
                      style={{ flexShrink: 0 }}
                      title={getCapabilityMeta('workforce_manage').description}
                      onClick={() => setCaps((prev) => toggleListItem(prev, 'workforce_manage'))}
                    >
                      {hasWorkforceManage ? '✓ Enabled' : '+ Opt In'}
                    </button>
                  ) : (
                    <span
                      className={`pill ${hasWorkforceManage ? 'pill-blue' : 'pill-slate'}`}
                      style={{ fontSize: 11, flexShrink: 0 }}
                    >
                      {hasWorkforceManage ? 'Enabled (Admin)' : 'Owner / Admin only'}
                    </span>
                  )}
                </div>
                <div className="admin-cap-card-note">
                  High-risk role, security, and deletion changes always pause for 1-click human approval and are automatically blocked during unattended routines or bot-to-bot handoffs.
                </div>
              </div>
            </div>
          </form>

          {/* Section 4: Share Coworker (Multiplayer Per-User Isolated 1:1 Access) */}
          <div className="modal-section">
            <div className="modal-section-header">
              <span className="modal-section-title">Share With Team</span>
              <span className="pill pill-slate" style={{ fontSize: 11 }}>
                {botShares.length === 0 ? 'Private' : `${botShares.length} share${botShares.length === 1 ? '' : 's'}`}
              </span>
            </div>
            <div className="modal-section-hint">
              Teammates get their own isolated 1-on-1 chat and computer using their own connected apps — never yours.
            </div>
            <form
              onSubmit={(e) => void handleShareBot(e)}
              style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}
            >
              <select
                className="field-select"
                style={{ width: 'auto' }}
                value={shareTargetType}
                onChange={(e) => {
                  const next = e.target.value as 'org' | 'user' | 'group';
                  setShareTargetType(next);
                  if (next === 'org') setShareTargetId('default');
                  else if (next === 'user') setShareTargetId(state.users.find((u) => u.id !== userId)?.id ?? userId);
                  else setShareTargetId(state.groups?.[0]?.slug ?? 'all-employees');
                }}
              >
                <option value="org">Everyone in Workspace</option>
                <option value="user">Specific Teammate</option>
                <option value="group">Team Group</option>
              </select>
              {shareTargetType === 'user' && (
                <select
                  className="field-select"
                  style={{ flex: 1 }}
                  value={shareTargetId}
                  onChange={(e) => setShareTargetId(e.target.value)}
                >
                  {state.users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.displayName} ({u.email})
                    </option>
                  ))}
                </select>
              )}
              {shareTargetType === 'group' &&
                ((state.groups ?? []).length > 0 ? (
                  <select
                    className="field-select"
                    style={{ flex: 1 }}
                    value={shareTargetId}
                    onChange={(e) => setShareTargetId(e.target.value)}
                  >
                    {(state.groups ?? []).map((g) => (
                      <option key={g.id} value={g.slug}>
                        {g.name} (@{g.slug})
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    className="field-input"
                    style={{ flex: 1 }}
                    placeholder="e.g. revops, approvers"
                    value={shareTargetId}
                    onChange={(e) => setShareTargetId(e.target.value)}
                  />
                ))}
              <button type="submit" className="btn btn-secondary btn-sm" disabled={busy}>
                + Share
              </button>
            </form>

            {botShares.length === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Private to owner and workspace admins.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {botShares.map((sh) => {
                  const targetLabel =
                    sh.targetType === 'org'
                      ? 'Everyone in Workspace'
                      : sh.targetType === 'user'
                        ? state.users.find((u) => u.id === sh.targetId)?.displayName ?? sh.targetId
                        : `Group: ${(state.groups ?? []).find((g) => g.slug === sh.targetId || g.id === sh.targetId)?.name ?? sh.targetId}`;
                  return (
                    <div
                      key={sh.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        padding: '7px 11px',
                        background: 'var(--bg-surface)',
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 8,
                        fontSize: 12.5,
                      }}
                    >
                      <span>
                        <strong>{targetLabel}</strong>
                      </span>
                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        style={{ padding: '2px 8px', fontSize: 11 }}
                        onClick={() => void handleRevokeBotShare(sh.id)}
                      >
                        Revoke
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Sticky Footer */}
        <div className="modal-footer-sticky">
          <button
            type="button"
            className="btn btn-danger-outline btn-sm"
            disabled={busy}
            onClick={() => void handleDeleteBot()}
          >
            Delete Coworker
          </button>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" form="edit-coworker-form" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : 'Save Coworker'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ChannelModal(props: {
  mode: 'create' | 'edit';
  channel?: Channel;
  state: WorkspaceState;
  userId: string;
  onClose: () => void;
  onCreated: (channel: Channel) => Promise<void>;
  onSaved: () => Promise<void>;
  onDeleted: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { mode, channel, state, userId, onClose, onCreated, onSaved, onDeleted, onNotify } = props;

  const [name, setName] = useState(mode === 'edit' && channel ? channel.name : '');
  const [desc, setDesc] = useState(mode === 'edit' && channel ? channel.description ?? '' : '');
  const [memberIds, setMemberIds] = useState<string[]>(
    mode === 'edit' && channel ? [...channel.memberUserIds] : state.users.filter((u) => u.active).map((u) => u.id),
  );
  const [botIds, setBotIds] = useState<string[]>(
    mode === 'edit' && channel ? [...channel.botIds] : state.bots.map((b) => b.id),
  );
  const [approvalPolicy, setApprovalPolicy] = useState<'any_member' | 'admins_only' | 'actor_only' | 'group_only'>(
    mode === 'edit' && channel ? channel.permissions?.approvalPolicy ?? 'any_member' : 'any_member',
  );
  const [approverGroupId, setApproverGroupId] = useState(
    mode === 'edit' && channel
      ? channel.permissions?.approverGroupId ?? state.groups?.[0]?.slug ?? ''
      : state.groups?.[0]?.slug ?? '',
  );
  const [memoryScope, setMemoryScope] = useState<'channel' | 'none'>(
    mode === 'edit' && channel ? channel.permissions?.memoryScope ?? 'channel' : 'channel',
  );
  const [allowHandoffs, setAllowHandoffs] = useState(
    mode === 'edit' && channel ? channel.permissions?.allowBotHandoffs !== false : true,
  );
  const [requireWriteApproval, setRequireWriteApproval] = useState(
    mode === 'edit' && channel ? Boolean(channel.permissions?.requireApprovalForAllWrites) : false,
  );
  const [allowedCaps, setAllowedCaps] = useState<string[]>(
    mode === 'edit' && channel?.permissions?.allowedCapabilities ? [...channel.permissions.allowedCapabilities] : [],
  );
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !userId) return;
    if (memberIds.length === 0) {
      onNotify('Select at least one team member for this channel.');
      return;
    }
    setBusy(true);
    try {
      const cleanName = name.trim().startsWith('#') ? name.trim() : `#${name.trim()}`;
      const permissions: ChannelPermissions = {
        approvalPolicy,
        approverGroupId: approvalPolicy === 'group_only' ? approverGroupId.trim() || undefined : undefined,
        memoryScope,
        allowBotHandoffs: allowHandoffs,
        requireApprovalForAllWrites: requireWriteApproval,
        allowedCapabilities: allowedCaps.length > 0 ? allowedCaps : undefined,
      };
      if (mode === 'edit' && channel) {
        const res = await fetch(orgApiPath(`/channels/${encodeURIComponent(channel.id)}`), {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            actorUserId: userId,
            name: cleanName,
            description: desc.trim() || null,
            memberUserIds: memberIds,
            botIds,
            permissions,
          }),
        });
        if (res.ok) {
          onClose();
          await onSaved();
          onNotify(`Saved settings for ${cleanName}.`);
        } else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          onNotify(`Could not update channel: ${err.detail ?? 'Permission denied'}`);
        }
      } else {
        const res = await fetch(orgApiPath('/channels'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: cleanName,
            description: desc.trim() || undefined,
            kind: 'group_multi_bot',
            createdByUserId: userId,
            memberUserIds: memberIds,
            botIds,
            permissions,
          }),
        });
        if (res.ok) {
          const { channel: created } = (await res.json()) as { channel: Channel };
          onClose();
          await onCreated(created);
          onNotify(`Created channel ${created.name}.`);
        } else {
          const err = (await res.json().catch(() => ({}))) as { detail?: string };
          onNotify(`Could not create channel: ${err.detail ?? 'Request failed'}`);
        }
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (!userId || !channel) return;
    if (!window.confirm(`Delete team channel "${name}" and its message history?`)) return;
    setBusy(true);
    try {
      const res = await fetch(
        orgApiPath(`/channels/${encodeURIComponent(channel.id)}?actorUserId=${encodeURIComponent(userId)}`),
        { method: 'DELETE' },
      );
      if (res.ok) {
        onClose();
        await onDeleted();
        onNotify(`Deleted channel ${name}.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not delete channel: ${err.detail ?? 'Permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-sheet"
        style={{ maxWidth: 600 }}
        role="dialog"
        aria-modal="true"
        aria-label={mode === 'edit' ? 'Channel Settings' : 'New Team Channel'}
        onClick={(e) => e.stopPropagation()}
      >
        <h2>{mode === 'edit' ? 'Channel Settings' : 'New Team Channel'}</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Choose who participates in this channel, which coworkers can join, and what permissions apply inside the room.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="form-grid-2">
            <label className="field-label">
              Channel Name
              <input
                className="field-input"
                required
                placeholder="e.g. #ops-war-room"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label className="field-label">
              Topic / Description (optional)
              <input
                className="field-input"
                placeholder="e.g. Incident triage & deal desk"
                value={desc}
                onChange={(e) => setDesc(e.target.value)}
              />
            </label>
          </div>

          {/* Team Members Picker */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
              <span className="field-label" style={{ margin: 0 }}>
                Team Members ({memberIds.length} selected)
              </span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setMemberIds(state.users.filter((u) => u.active).map((u) => u.id))}
                >
                  Select All
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setMemberIds(userId ? [userId] : [])}
                >
                  Only Me
                </button>
              </div>
            </div>
            <div className="check-picker-list">
              {state.users.map((u) => {
                const checked = memberIds.includes(u.id);
                const primaryRole = getPrimaryRole(u.roles);
                return (
                  <label key={u.id} className="check-picker-row">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => setMemberIds((prev) => toggleListItem(prev, u.id))}
                    />
                    <span style={{ fontWeight: 600 }}>{u.displayName}</span>
                    <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{u.email}</span>
                    {primaryRole !== 'member' && (
                      <span className="pill pill-blue" style={{ marginLeft: 'auto', fontSize: 10 }}>
                        {formatRoleLabel(u.roles)}
                      </span>
                    )}
                  </label>
                );
              })}
            </div>
          </div>

          {/* AI Coworkers Picker */}
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
              <span className="field-label" style={{ margin: 0 }}>
                AI Coworkers in Channel ({botIds.length} selected)
              </span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setBotIds(state.bots.map((b) => b.id))}
                >
                  All Coworkers
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11 }}
                  onClick={() => setBotIds([])}
                >
                  None
                </button>
              </div>
            </div>
            {state.bots.length === 0 ? (
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No coworkers created yet — you can add coworkers later.</div>
            ) : (
              <div className="check-picker-list">
                {state.bots.map((b) => {
                  const checked = botIds.includes(b.id);
                  return (
                    <label key={b.id} className="check-picker-row">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => setBotIds((prev) => toggleListItem(prev, b.id))}
                      />
                      <BotAvatar slug={b.slug} name={b.name} size="sm" />
                      <span style={{ fontWeight: 600 }}>{b.name}</span>
                      <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>@{b.slug}</span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          {/* Channel Permissions */}
          <div className="perm-box">
            <div style={{ fontWeight: 700, fontSize: 12.5 }}>Channel Permissions &amp; Safety</div>
            <div className="form-grid-2">
              <label className="field-label">
                Who Can Approve Actions
                <select
                  className="field-select"
                  value={approvalPolicy}
                  onChange={(e) => setApprovalPolicy(e.target.value as 'any_member' | 'admins_only' | 'actor_only' | 'group_only')}
                >
                  <option value="any_member">Any channel member</option>
                  <option value="admins_only">Workspace / security admins only</option>
                  <option value="actor_only">Only the person who asked</option>
                  <option value="group_only">Designated approver team only</option>
                </select>
              </label>
              <label className="field-label">
                Channel Memory
                <select
                  className="field-select"
                  value={memoryScope}
                  onChange={(e) => setMemoryScope(e.target.value as 'channel' | 'none')}
                >
                  <option value="channel">Channel-only (no personal memory bleed)</option>
                  <option value="none">Disabled (ephemeral room)</option>
                </select>
              </label>
            </div>

            {approvalPolicy === 'group_only' && (
              <label className="field-label">
                Approver Team
                {(state.groups ?? []).length > 0 ? (
                  <select
                    className="field-select"
                    value={approverGroupId}
                    onChange={(e) => setApproverGroupId(e.target.value)}
                  >
                    {(state.groups ?? []).map((g) => (
                      <option key={g.id} value={g.slug}>
                        {g.name} (@{g.slug})
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    className="field-input"
                    placeholder="e.g. engineering or ops-approvers"
                    value={approverGroupId}
                    onChange={(e) => setApproverGroupId(e.target.value)}
                  />
                )}
              </label>
            )}

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={allowHandoffs}
                onChange={(e) => setAllowHandoffs(e.target.checked)}
              />
              Allow coworkers to hand off tasks to each other (@mentions)
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={requireWriteApproval}
                onChange={(e) => setRequireWriteApproval(e.target.checked)}
              />
              Require human approval for every file or app write in this channel
            </label>

            <div>
              <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
                Restrict Coworker Actions in This Channel (optional)
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 6 }}>
                {allowedCaps.length === 0
                  ? 'Unchecked = coworkers keep their default permissions. Check specific actions to limit this channel to only those actions.'
                  : `Limited to ${allowedCaps.length} selected action(s); all other actions will be blocked in this channel.`}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {ALL_COWORKER_CAPABILITIES.map((cap) => {
                  const active = allowedCaps.includes(cap);
                  return (
                    <button
                      key={cap}
                      type="button"
                      className={`bot-grant-chip ${active ? 'granted' : ''}`}
                      onClick={() => setAllowedCaps((prev) => toggleListItem(prev, cap))}
                    >
                      {active ? '✓ ' : '+ '}
                      {getCapabilityMeta(cap).shortLabel}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            {mode === 'edit' && channel ? (
              <button
                type="button"
                className="btn btn-danger-outline btn-sm"
                disabled={busy}
                onClick={() => void handleDelete()}
              >
                Delete Channel
              </button>
            ) : (
              <span />
            )}
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
                {busy ? 'Saving…' : mode === 'edit' ? 'Save Channel Settings' : 'Create Channel'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
