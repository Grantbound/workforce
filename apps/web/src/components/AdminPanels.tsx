import { useState } from 'react';
import { cleanDirectChannelName } from '../friendly';
import { ModelProviderForm, type ProviderDraft } from '../SetupWizard';
import type { Bot, Channel, MessagingBridgeSnapshot, Routine, User } from '../types';

export function InstallGuideModal(props: { isIosInstallable: boolean; onClose: () => void }) {
  const { isIosInstallable, onClose } = props;
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Install Grantbound Workforce" onClick={(e) => e.stopPropagation()}>
        <h2>Install Grantbound Workforce</h2>
        <div style={{ fontSize: 12.5, color: '#64748b' }}>Add to your Desktop Dock or Home Screen</div>
        {isIosInstallable ? (
          <ol className="modal-steps">
            <li>Tap the <strong>Share</strong> button in Safari.</li>
            <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
            <li>Tap <strong>Add</strong>.</li>
          </ol>
        ) : (
          <ol className="modal-steps">
            <li><strong>Desktop (Chrome / Edge / Safari):</strong> Click the <strong>Install</strong> icon in your address bar (or <em>File → Add to Dock</em> on macOS Safari).</li>
            <li><strong>iPhone / iPad (Safari):</strong> Tap <strong>Share → Add to Home Screen</strong>.</li>
            <li><strong>Android (Chrome):</strong> Tap <strong>⋮ → Install app</strong>.</li>
          </ol>
        )}
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
          <button className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

export function AddIdpModal(props: {
  userId: string;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { userId, onClose, onSaved, onNotify } = props;
  const [name, setName] = useState('');
  const [protocol, setProtocol] = useState<'oidc' | 'saml'>('oidc');
  const [domains, setDomains] = useState('');
  const [issuerUrl, setIssuerUrl] = useState('');
  const [clientId, setClientId] = useState('');
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !issuerUrl.trim() || !domains.trim() || !userId) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/idp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actorUserId: userId,
          name: name.trim(),
          protocol,
          emailDomains: domains
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          issuerUrl: issuerUrl.trim(),
          clientId: clientId.trim() || undefined,
          clientSecretOrCert: secret.trim() || undefined,
        }),
      });
      if (res.ok) {
        onClose();
        await onSaved();
        onNotify(`Configured SSO provider "${name.trim()}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not save SSO provider: ${err.detail ?? 'Admin role required'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Configure Single Sign-On" onClick={(e) => e.stopPropagation()}>
        <h2>Configure Single Sign-On (SSO)</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Connect Okta, Microsoft Entra ID, Google Workspace, or any OIDC / SAML 2.0 identity provider.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <div className="form-grid-2">
            <label className="field-label">
              Provider Name
              <input
                className="field-input"
                required
                placeholder="e.g. Okta Workforce"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label className="field-label">
              Protocol
              <select className="field-select" value={protocol} onChange={(e) => setProtocol(e.target.value as 'oidc' | 'saml')}>
                <option value="oidc">OIDC</option>
                <option value="saml">SAML 2.0</option>
              </select>
            </label>
          </div>
          <label className="field-label">
            Company Email Domains (comma-separated)
            <input
              className="field-input"
              required
              placeholder="acme.com, acme.io"
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
            />
          </label>
          <label className="field-label">
            Issuer / Metadata URL
            <input
              className="field-input"
              type="url"
              required
              placeholder="https://acme.okta.com/oauth2/default"
              value={issuerUrl}
              onChange={(e) => setIssuerUrl(e.target.value)}
            />
          </label>
          <label className="field-label">
            Client ID (optional)
            <input className="field-input" value={clientId} onChange={(e) => setClientId(e.target.value)} />
          </label>
          <label className="field-label">
            Client Secret or SAML Certificate (optional)
            <input
              className="field-input"
              type="password"
              autoComplete="off"
              placeholder="Stored encrypted locally"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              Save SSO Provider
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function BackupModal(props: { onClose: () => void; onNotify: (msg: string) => void }) {
  const { onClose, onNotify } = props;
  const [passphrase, setPassphrase] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleExport(e: React.FormEvent) {
    e.preventDefault();
    if (passphrase.trim().length < 8) {
      onNotify('Enter a backup passphrase of at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/backup/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passphrase: passphrase.trim() }),
      });
      if (res.ok) {
        const { backup } = (await res.json()) as { backup: unknown };
        const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
        const dlUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = dlUrl;
        a.download = `grantbound-workforce-backup-${new Date().toISOString().slice(0, 10)}.enc.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(dlUrl);
        onClose();
        onNotify('Downloaded encrypted workspace backup.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not export backup: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Download Encrypted Backup" onClick={(e) => e.stopPropagation()}>
        <h2>Download Encrypted Backup</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Your workspace backup is encrypted with AES-256-GCM using your passphrase. Keep this passphrase safe — it is required to restore.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleExport(e)}>
          <label className="field-label">
            Backup Passphrase (minimum 8 characters)
            <input
              className="field-input"
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              placeholder="Enter a strong passphrase"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || passphrase.trim().length < 8}>
              {busy ? 'Encrypting…' : 'Download Backup'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function RestoreModal(props: {
  onClose: () => void;
  onRestored: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { onClose, onRestored, onNotify } = props;
  const [passphrase, setPassphrase] = useState('');
  const [payload, setPayload] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleRestore(e: React.FormEvent) {
    e.preventDefault();
    if (!payload.trim() || passphrase.trim().length < 8) {
      onNotify('Select an encrypted backup file and enter your passphrase (8+ characters).');
      return;
    }
    if (!window.confirm('Restore workspace from this encrypted backup? Current workspace records will be overwritten.')) {
      return;
    }
    setBusy(true);
    try {
      let parsedBackup: unknown;
      try {
        parsedBackup = JSON.parse(payload);
      } catch {
        onNotify('Invalid backup JSON file.');
        return;
      }
      const res = await fetch('/api/v1/orgs/default/backup/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ backup: parsedBackup, passphrase: passphrase.trim() }),
      });
      if (res.ok) {
        onClose();
        await onRestored();
        onNotify('Restored workspace from encrypted backup.');
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not restore backup: ${err.detail ?? 'Invalid passphrase or corrupted file'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Restore Encrypted Backup" onClick={(e) => e.stopPropagation()}>
        <h2>Restore Encrypted Backup</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Select a <code>.enc.json</code> backup file and enter its passphrase to restore workspace users, coworkers, audit chain, models, routines, and bridges.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleRestore(e)}>
          <label className="field-label">
            Encrypted Backup File (.enc.json)
            <input
              className="field-input"
              type="file"
              accept=".json,.enc.json,application/json"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) {
                  setPayload('');
                  return;
                }
                void file.text().then((text) => setPayload(text));
              }}
            />
          </label>
          <label className="field-label">
            Backup Passphrase (minimum 8 characters)
            <input
              className="field-input"
              type="password"
              required
              minLength={8}
              autoComplete="off"
              placeholder="Enter the passphrase used when exporting"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
            />
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy || !payload.trim() || passphrase.trim().length < 8}
            >
              {busy ? 'Restoring…' : 'Restore Backup'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function CreateUserModal(props: {
  onClose: () => void;
  onCreated: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { onClose, onCreated, onNotify } = props;
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('member');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !email.trim()) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          displayName: name.trim(),
          email: email.trim(),
          password: password || undefined,
          roles: role === 'admin' || role === 'owner' ? [role, 'member'] : [role],
          groups:
            role === 'admin' || role === 'owner' || role === 'security_admin'
              ? ['all-employees', 'approvers']
              : ['all-employees'],
        }),
      });
      if (res.ok) {
        const { user } = (await res.json()) as { user: User };
        onClose();
        await onCreated();
        onNotify(`Added ${user.displayName} to your team.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not add team member: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Add Team Member" onClick={(e) => e.stopPropagation()}>
        <h2>Add Team Member</h2>
        <div style={{ fontSize: 12.5, color: '#6b7280' }}>
          Each team member gets their own private coworker chats and approval permissions.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="field-label">
            Full Name
            <input
              className="field-input"
              required
              placeholder="e.g. Jordan Lee"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="field-label">
            Email
            <input
              className="field-input"
              type="email"
              required
              placeholder="jordan@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </label>
          <label className="field-label">
            Initial Password (required, 8+ characters)
            <input
              className="field-input"
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              placeholder="Minimum 8 characters"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <label className="field-label">
            Role
            <select
              className="field-select"
              value={role}
              onChange={(e) => setRole(e.target.value)}
            >
              <option value="member">Member (chat, create personal coworkers, approve own requests)</option>
              <option value="team_admin">Team Admin (manage teams/groups &amp; share coworkers)</option>
              <option value="security_admin">Security Admin (policies, kill switches, approvals, audit)</option>
              <option value="auditor">Auditor (read-only org-wide audit logs &amp; SIEM exports)</option>
              <option value="viewer">Viewer (read-only access to assigned channels)</option>
              <option value="admin">Admin (full workspace management)</option>
              <option value="owner">Owner (full workspace &amp; billing/ownership authority)</option>
            </select>
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || password.trim().length < 8}>
              Add Team Member
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function AddModelModal(props: {
  onClose: () => void;
  onSaved: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { onClose, onSaved, onNotify } = props;
  const [draft, setDraft] = useState<ProviderDraft>({
    provider: 'openai-compat',
    label: 'OpenAI / OpenAI-Compatible',
    model: 'gpt-4.1-mini',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    sovereignVpcOnly: false,
  });
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!draft.model.trim()) return;
    setBusy(true);
    try {
      const res = await fetch('/api/v1/orgs/default/models', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label: draft.label,
          provider: draft.provider,
          model: draft.model.trim(),
          baseUrl: draft.baseUrl.trim() || undefined,
          apiKey: draft.apiKey.trim() || undefined,
          sovereignVpcOnly: draft.sovereignVpcOnly,
          makeDefault: true,
        }),
      });
      if (res.ok) {
        onClose();
        await onSaved();
        onNotify(`Saved AI model "${draft.model}" and set as active.`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not save AI model: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" style={{ maxWidth: 560 }} role="dialog" aria-modal="true" aria-label="Add AI Model" onClick={(e) => e.stopPropagation()}>
        <h2>Add AI Model</h2>
        <div style={{ fontSize: 12.5, color: '#6b7280' }}>
          Connect OpenAI, Anthropic, Google Gemini, local Ollama / MLX, AWS Bedrock, or Google Vertex AI.
        </div>
        <form onSubmit={(e) => void handleSubmit(e)}>
          <ModelProviderForm draft={draft} onChange={setDraft} />
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 14 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || !draft.model.trim()}>
              {busy ? 'Saving…' : 'Save & Set Active'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function AddMcpModal(props: {
  userId: string;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { userId, onClose, onSaved, onNotify } = props;
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [grantAll, setGrantAll] = useState(true);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setBusy(true);
    try {
      const slugId =
        name
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '') || `mcp-${Date.now()}`;
      const res = await fetch('/api/v1/orgs/default/connectors/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: slugId,
          name: name.trim(),
          url: url.trim(),
          apiKey: apiKey.trim() || undefined,
          grantAllBots: grantAll,
          tools: [{ name: 'run_tool', description: `Run tools provided by ${name.trim()}`, effect: 'write' }],
        }),
      });
      if (res.ok) {
        if (userId) {
          await fetch('/api/v1/orgs/default/connectors/connect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ userId, connectorId: `mcp:${slugId}`, grantAllBots: grantAll }),
          });
        }
        const savedName = name.trim();
        onClose();
        await onSaved();
        onNotify(`Connected MCP server "${savedName}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not connect MCP server: ${err.detail ?? 'Invalid URL or permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-sheet" role="dialog" aria-modal="true" aria-label="Connect MCP Server" onClick={(e) => e.stopPropagation()}>
        <h2>Connect MCP Server</h2>
        <div style={{ fontSize: 12.5, color: '#6b7280' }}>
          Add any Model Context Protocol (MCP) tool server so your coworkers can use its tools.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="field-label">
            Server Name
            <input
              className="field-input"
              required
              placeholder="e.g. Linear, Notion, or Internal Docs"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="field-label">
            Server URL
            <input
              className="field-input"
              required
              type="url"
              placeholder="https://mcp.example.com/sse"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </label>
          <label className="field-label">
            API Key / Token (optional)
            <input
              className="field-input"
              type="password"
              autoComplete="off"
              placeholder="Saved encrypted locally; coworkers cannot read it"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </label>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
            <input type="checkbox" checked={grantAll} onChange={(e) => setGrantAll(e.target.checked)} />
            Allow all current coworkers to use this server
          </label>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Connecting…' : 'Connect Server'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function RoutineModal(props: {
  routine?: Routine;
  bots: Bot[];
  channels: Channel[];
  userId: string;
  onClose: () => void;
  onSaved: () => Promise<void>;
  onNotify: (msg: string) => void;
}) {
  const { routine, bots, channels, userId, onClose, onSaved, onNotify } = props;
  const editingId = routine?.id ?? null;

  const [name, setName] = useState(routine?.name ?? '');
  const [botId, setBotId] = useState(routine?.botId ?? bots[0]?.id ?? '');
  const [channelId, setChannelId] = useState(routine?.channelId ?? channels[0]?.id ?? '');
  const [triggerKind, setTriggerKind] = useState<'interval' | 'cron' | 'webhook'>(
    routine?.triggerKind === 'cron' ? 'cron' : routine?.triggerKind === 'webhook' ? 'webhook' : 'interval',
  );
  const [intervalMin, setIntervalMin] = useState(
    routine ? String(Math.max(1, Math.round((routine.intervalMs ?? 3_600_000) / 60_000))) : '60',
  );
  const [cron, setCron] = useState(routine?.cronExpression ?? '0 9 * * 1-5');
  const [timezone, setTimezone] = useState(() => {
    if (routine?.timezone) return routine.timezone;
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    } catch {
      return 'UTC';
    }
  });
  const [prompt, setPrompt] = useState(routine?.prompt ?? '');
  const [budget, setBudget] = useState(routine ? String(routine.maxDailyUsd) : '2.00');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !botId || !channelId || !prompt.trim() || !userId) return;
    setBusy(true);
    try {
      const intervalMs = Math.max(1, Number(intervalMin) || 60) * 60_000;
      const maxDailyUsd = Math.max(0.5, Number(budget) || 2.0);
      const payload = {
        name: name.trim(),
        botId,
        channelId,
        ownerUserId: userId,
        triggerKind,
        intervalMs: triggerKind === 'interval' ? intervalMs : undefined,
        cronExpression: triggerKind === 'cron' ? cron.trim() : undefined,
        timezone: triggerKind === 'cron' ? timezone.trim() || 'UTC' : undefined,
        prompt: prompt.trim(),
        maxDailyUsd,
      };
      const res = editingId
        ? await fetch(`/api/v1/orgs/default/routines/${encodeURIComponent(editingId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          })
        : await fetch('/api/v1/orgs/default/routines', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
      if (res.ok) {
        const savedName = name.trim();
        onClose();
        await onSaved();
        onNotify(editingId ? `Updated automation "${savedName}".` : `Created automation "${savedName}".`);
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not save automation: ${err.detail ?? 'Invalid schedule or permission denied'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-sheet"
        role="dialog"
        aria-modal="true"
        aria-label={editingId ? 'Edit Automation' : 'New Automation'}
        onClick={(e) => e.stopPropagation()}
      >
        <h2>{editingId ? 'Edit Automation' : 'New Automation'}</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Schedule a coworker to run automatically on a timer, cron calendar schedule, or signed webhook trigger.
        </div>
        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="field-label">
            Automation Name
            <input
              className="field-input"
              required
              placeholder="e.g. Morning Pipeline Summary"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <div className="form-grid-2">
            <label className="field-label">
              Coworker
              <select className="field-select" value={botId} onChange={(e) => setBotId(e.target.value)}>
                {bots.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field-label">
              Post Results In
              <select className="field-select" value={channelId} onChange={(e) => setChannelId(e.target.value)}>
                {channels.map((c) => (
                  <option key={c.id} value={c.id}>
                    {cleanDirectChannelName(c.name)} {c.kind === 'group_multi_bot' ? '(Channel)' : '(Direct)'}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field-label">
            <span className="field-label-row">
              <span>Task Instructions</span>
              <span className="field-meta-hint">{prompt.length.toLocaleString()} chars</span>
            </span>
            <textarea
              className="field-textarea"
              rows={4}
              required
              placeholder="e.g. Summarize open deals and flag any blockers"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
          </label>
          <div className="form-grid-2">
            <label className="field-label">
              Schedule Type
              <select
                className="field-select"
                value={triggerKind}
                onChange={(e) => setTriggerKind(e.target.value as 'interval' | 'cron' | 'webhook')}
              >
                <option value="interval">Repeating Interval (every N minutes)</option>
                <option value="cron">Cron Calendar Schedule (with timezone)</option>
                <option value="webhook">Signed Webhook Trigger (on demand)</option>
              </select>
            </label>
            <label className="field-label">
              Daily Budget (USD)
              <input
                className="field-input"
                type="number"
                step="0.5"
                min="0.5"
                value={budget}
                onChange={(e) => setBudget(e.target.value)}
              />
            </label>
          </div>
          {triggerKind === 'interval' && (
            <label className="field-label">
              Run Every (minutes)
              <input
                className="field-input"
                type="number"
                min={1}
                value={intervalMin}
                onChange={(e) => setIntervalMin(e.target.value)}
              />
            </label>
          )}
          {triggerKind === 'cron' && (
            <>
              <div className="form-grid-2">
                <label className="field-label">
                  Cron Expression (5-field)
                  <input
                    className="field-input"
                    required
                    placeholder="0 9 * * 1-5"
                    value={cron}
                    onChange={(e) => setCron(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  IANA Timezone
                  <input
                    className="field-input"
                    required
                    placeholder="America/New_York or UTC"
                    value={timezone}
                    onChange={(e) => setTimezone(e.target.value)}
                  />
                </label>
              </div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {[
                  { label: 'Weekdays 9am', expr: '0 9 * * 1-5' },
                  { label: 'Daily 8am', expr: '0 8 * * *' },
                  { label: 'Hourly', expr: '0 * * * *' },
                  { label: 'Mondays 9am', expr: '0 9 * * 1' },
                ].map((preset) => (
                  <button
                    key={preset.expr}
                    type="button"
                    className="btn btn-secondary btn-sm"
                    style={{ padding: '2px 8px', fontSize: 11 }}
                    onClick={() => setCron(preset.expr)}
                  >
                    {preset.label} (<code>{preset.expr}</code>)
                  </button>
                ))}
              </div>
            </>
          )}
          {triggerKind === 'webhook' && (
            <div style={{ fontSize: 12, color: 'var(--text-muted)', background: 'var(--bg-subtle)', border: '1px solid var(--border)', borderRadius: 8, padding: '8px 10px' }}>
              After saving, trigger this automation via <code>POST /api/v1/orgs/default/webhooks/routines/:id</code> with the signed HMAC header <code>x-grantbound-signature</code>. Untrusted webhook payloads automatically arm Priority-50 review guardrails.
            </div>
          )}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving…' : editingId ? 'Save Automation' : 'Create Automation'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function BridgeModal(props: {
  bridge?: MessagingBridgeSnapshot;
  defaultBotId?: string;
  manageableBots: Bot[];
  onClose: () => void;
  onSaved: () => Promise<void>;
  onCopyManifest: (provider: 'slack' | 'teams', botId?: string) => void;
  onNotify: (msg: string) => void;
}) {
  const { bridge, defaultBotId, manageableBots, onClose, onSaved, onCopyManifest, onNotify } = props;
  const editingId = bridge?.id ?? null;

  const [provider, setProvider] = useState<'slack' | 'teams'>(bridge?.provider ?? 'slack');
  const [mode, setMode] = useState<'socket_mode' | 'events_api' | 'bot_framework'>(bridge?.mode ?? 'socket_mode');
  const [botId, setBotId] = useState(bridge?.botId ?? defaultBotId ?? manageableBots[0]?.id ?? '');
  const [name, setName] = useState(bridge?.name ?? '');
  const [botToken, setBotToken] = useState('');
  const [appToken, setAppToken] = useState('');
  const [signingSecret, setSigningSecret] = useState('');
  const [appId, setAppId] = useState(bridge?.appId ?? '');
  const [tenantId, setTenantId] = useState(bridge?.tenantId ?? '');
  const [allowlist, setAllowlist] = useState((bridge?.externalChannelAllowlist ?? []).join(', '));
  const [externalPolicy, setExternalPolicy] = useState<'deny' | 'guardrail_p50'>(bridge?.externalSenderPolicy ?? 'deny');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!botId) return;
    setBusy(true);
    try {
      const parsedAllowlist = allowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const bodyPayload = {
        provider,
        botId,
        name: name.trim() || undefined,
        mode: provider === 'teams' ? 'bot_framework' : mode,
        externalSenderPolicy: externalPolicy,
        externalChannelAllowlist: parsedAllowlist,
        appId: appId.trim() || undefined,
        tenantId: tenantId.trim() || undefined,
        botToken: botToken.trim() || undefined,
        appToken: appToken.trim() || undefined,
        signingSecret: signingSecret.trim() || undefined,
      };
      const res = editingId
        ? await fetch(`/api/v1/orgs/default/bridges/${encodeURIComponent(editingId)}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyPayload),
          })
        : await fetch('/api/v1/orgs/default/bridges', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(bodyPayload),
          });
      if (res.ok) {
        onClose();
        await onSaved();
        onNotify(
          editingId
            ? 'Updated messaging bridge settings.'
            : provider === 'slack'
              ? 'Connected coworker to Slack.'
              : 'Connected coworker to Microsoft Teams.',
        );
      } else {
        const err = (await res.json().catch(() => ({}))) as { detail?: string };
        onNotify(`Could not save bridge: ${err.detail ?? 'Request failed'}`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-sheet"
        style={{ maxWidth: 560 }}
        role="dialog"
        aria-modal="true"
        aria-label={editingId ? 'Edit Messaging Connection' : 'Add Coworker to Slack or Microsoft Teams'}
        onClick={(e) => e.stopPropagation()}
      >
        <h2>{editingId ? 'Edit Messaging Connection' : 'Add Coworker to Slack or Microsoft Teams'}</h2>
        <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
          Connect a coworker so team members can DM or @mention them directly in Slack or Microsoft Teams. All credentials are stored encrypted locally and never shared with sandboxes.
        </div>

        <div style={{ display: 'flex', gap: 8, marginTop: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            disabled={Boolean(editingId)}
            className={`btn btn-sm ${provider === 'slack' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setProvider('slack');
              if (mode === 'bot_framework') setMode('socket_mode');
            }}
          >
            Slack
          </button>
          <button
            type="button"
            disabled={Boolean(editingId)}
            className={`btn btn-sm ${provider === 'teams' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setProvider('teams');
              setMode('bot_framework');
            }}
          >
            Microsoft Teams
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ marginLeft: 'auto' }}
            onClick={() => onCopyManifest(provider, botId || undefined)}
          >
            Copy {provider === 'slack' ? 'Slack Manifest YAML' : 'Teams Manifest JSON'}
          </button>
        </div>

        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="field-label">
            Coworker
            <select
              className="field-select"
              value={botId}
              onChange={(e) => setBotId(e.target.value)}
              required
            >
              {manageableBots.map((b) => (
                <option key={b.id} value={b.id}>
                  {b.name}
                </option>
              ))}
            </select>
          </label>

          <label className="field-label">
            Connection Name (optional)
            <input
              className="field-input"
              placeholder={provider === 'slack' ? 'e.g. Ops Helper in #it-helpdesk' : 'e.g. Ops Helper in Teams'}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>

          {provider === 'slack' ? (
            <>
              <label className="field-label">
                Connection Mode
                <select
                  className="field-select"
                  value={mode === 'events_api' ? 'events_api' : 'socket_mode'}
                  onChange={(e) => setMode(e.target.value as 'socket_mode' | 'events_api')}
                >
                  <option value="socket_mode">Socket Mode (Recommended — works behind firewalls, no public URL needed)</option>
                  <option value="events_api">Events API Webhook (Cloud / VPC HTTPS URL)</option>
                </select>
              </label>
              <label className="field-label">
                Slack Bot Token (<code>xoxb-...</code>)
                <input
                  className="field-input"
                  type="password"
                  autoComplete="off"
                  placeholder={editingId ? 'Leave blank to keep existing token' : 'xoxb-...'}
                  value={botToken}
                  onChange={(e) => setBotToken(e.target.value)}
                />
              </label>
              {mode !== 'events_api' ? (
                <label className="field-label">
                  Slack App-Level Token (<code>xapp-...</code>)
                  <input
                    className="field-input"
                    type="password"
                    autoComplete="off"
                    placeholder={editingId ? 'Leave blank to keep existing app token' : 'xapp-1-...'}
                    value={appToken}
                    onChange={(e) => setAppToken(e.target.value)}
                  />
                </label>
              ) : (
                <label className="field-label">
                  Slack Signing Secret
                  <input
                    className="field-input"
                    type="password"
                    autoComplete="off"
                    placeholder={editingId ? 'Leave blank to keep existing signing secret' : 'Used to verify incoming Slack webhook requests'}
                    value={signingSecret}
                    onChange={(e) => setSigningSecret(e.target.value)}
                  />
                </label>
              )}
            </>
          ) : (
            <>
              <div className="form-grid-2">
                <label className="field-label">
                  Azure Bot App ID
                  <input
                    className="field-input"
                    placeholder="00000000-0000-0000-0000-000000000000"
                    value={appId}
                    onChange={(e) => setAppId(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Entra Tenant ID (optional)
                  <input
                    className="field-input"
                    placeholder="Single-tenant directory ID"
                    value={tenantId}
                    onChange={(e) => setTenantId(e.target.value)}
                  />
                </label>
              </div>
              <label className="field-label">
                Azure Bot Client Secret
                <input
                  className="field-input"
                  type="password"
                  autoComplete="off"
                  placeholder={editingId ? 'Leave blank to keep existing client secret' : 'Saved encrypted locally'}
                  value={botToken}
                  onChange={(e) => setBotToken(e.target.value)}
                />
              </label>
              <label className="field-label">
                Webhook Shared Secret (optional)
                <input
                  className="field-input"
                  type="password"
                  autoComplete="off"
                  placeholder={editingId ? 'Leave blank to keep existing webhook secret' : 'Optional extra secret checked on incoming Teams webhooks'}
                  value={signingSecret}
                  onChange={(e) => setSigningSecret(e.target.value)}
                />
              </label>
            </>
          )}

          <label className="field-label">
            Allowed Channel IDs (optional, comma-separated)
            <input
              className="field-input"
              placeholder={provider === 'slack' ? 'Leave blank for all channels, or e.g. C0123456, D0987654' : 'Leave blank for all Teams conversations'}
              value={allowlist}
              onChange={(e) => setAllowlist(e.target.value)}
            />
          </label>

          <label className="field-label">
            Who Can Message This Coworker
            <select
              className="field-select"
              value={externalPolicy}
              onChange={(e) => setExternalPolicy(e.target.value as 'deny' | 'guardrail_p50')}
            >
              <option value="deny">Workspace members only (Recommended)</option>
              <option value="guardrail_p50">Allow external senders with Extra Review</option>
            </select>
          </label>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || !botId}>
              {busy
                ? editingId
                  ? 'Saving…'
                  : 'Connecting…'
                : editingId
                  ? 'Save Changes'
                  : provider === 'slack'
                    ? 'Connect to Slack'
                    : 'Connect to Teams'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
