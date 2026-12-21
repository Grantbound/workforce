import { useState } from 'react';
import { workforceApi } from '../api';
import { formatModelLocation } from '../friendly';
import type {
  Bot,
  ConnectorItem,
  MessagingBridgeSnapshot,
  ModelEndpoint,
  WorkspaceState,
} from '../types';
import { BotAvatar } from './BotAvatar';
import { EcosystemPanel } from './EcosystemPanel';

export interface ConnectorsPanelProps {
  state: WorkspaceState;
  userId: string;
  botById: Map<string, Bot>;
  manageableBots: Bot[];
  isAdmin: boolean;
  canWriteWorkspace: boolean;
  canManageBot: (bot: Bot | undefined | null) => boolean;
  busy: boolean;
  onCopyBridgeManifest: (provider: 'slack' | 'teams', botId?: string) => void;
  onOpenNewBridge: (defaultBotId?: string) => void;
  onTestBridge: (bridge: MessagingBridgeSnapshot) => void;
  onOpenEditBridge: (bridge: MessagingBridgeSnapshot) => void;
  onToggleBridge: (bridge: MessagingBridgeSnapshot) => void;
  onDeleteBridge: (bridge: MessagingBridgeSnapshot) => void;
  onOpenAddMcp: () => void;
  onToggleConnectorConnection: (connector: ConnectorItem) => void;
  onToggleBotConnectorGrant: (botId: string, connectorId: string, currentlyGranted: boolean) => void;
  onRequestConnectorAccess: (botId: string, connectorId: string, connectorName: string) => void;
  onApproveAccessReq: (reqId: string) => void;
  onDenyAccessReq: (reqId: string) => void;
  onOpenAddModel: () => void;
  onSetDefaultModel: (ep: ModelEndpoint) => void;
  onDeleteModel: (ep: ModelEndpoint) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

function formatBridgeProviderLabel(b: MessagingBridgeSnapshot): string {
  switch (b.provider) {
    case 'teams':
      return 'Microsoft Teams';
    case 'email':
      return 'Email · SMTP/Webhook';
    case 'telegram':
      return 'Telegram Bot';
    case 'whatsapp':
      return 'WhatsApp Cloud';
    default:
      return b.mode === 'socket_mode' ? 'Slack · Socket Mode' : 'Slack · Events Webhook';
  }
}

export function ConnectorsPanel(props: ConnectorsPanelProps) {
  const {
    state,
    userId,
    botById,
    manageableBots,
    isAdmin,
    canWriteWorkspace,
    canManageBot,
    busy,
    onCopyBridgeManifest,
    onOpenNewBridge,
    onTestBridge,
    onOpenEditBridge,
    onToggleBridge,
    onDeleteBridge,
    onOpenAddMcp,
    onToggleConnectorConnection,
    onToggleBotConnectorGrant,
    onRequestConnectorAccess,
    onApproveAccessReq,
    onDenyAccessReq,
    onOpenAddModel,
    onSetDefaultModel,
    onDeleteModel,
    onRefresh,
    onNotify,
  } = props;

  const [connectingItem, setConnectingItem] = useState<ConnectorItem | null>(null);
  const [connectMode, setConnectMode] = useState<'token' | 'oauth'>('token');
  const [accessToken, setAccessToken] = useState('');
  const [instanceUrl, setInstanceUrl] = useState('');
  const [oauthClientId, setOauthClientId] = useState('');
  const [oauthAuthUrl, setOauthAuthUrl] = useState('');
  const [oauthTokenUrl, setOauthTokenUrl] = useState('');
  const [oauthScope, setOauthScope] = useState('');
  const [connectBusy, setConnectBusy] = useState(false);

  function openConnectModal(c: ConnectorItem) {
    setConnectingItem(c);
    setConnectMode('token');
    setAccessToken('');
    setInstanceUrl('');
    setOauthClientId('');
    setOauthAuthUrl('');
    setOauthTokenUrl('');
    setOauthScope('');
  }

  async function handleTokenConnect(e: React.FormEvent) {
    e.preventDefault();
    if (!connectingItem || !userId) return;
    setConnectBusy(true);
    try {
      const { ok, data } = await workforceApi.connectConnector({
        userId,
        connectorId: connectingItem.id,
        grantAllBots: true,
        accessToken: accessToken.trim() || undefined,
        instanceUrl: instanceUrl.trim() || undefined,
      });
      if (ok) {
        const name = connectingItem.name;
        setConnectingItem(null);
        await onRefresh();
        onNotify(`Connected ${name}.`);
      } else {
        onNotify(`Could not connect ${connectingItem.name}: ${data.detail ?? data.error ?? 'Request failed'}`);
      }
    } finally {
      setConnectBusy(false);
    }
  }

  async function handleOAuthStart(e: React.FormEvent) {
    e.preventDefault();
    if (!connectingItem) return;
    setConnectBusy(true);
    try {
      const { ok, data } = await workforceApi.startConnectorOAuth(connectingItem.id, {
        clientId: oauthClientId.trim(),
        authorizationEndpoint: oauthAuthUrl.trim(),
        tokenEndpoint: oauthTokenUrl.trim(),
        scope: oauthScope.trim() || undefined,
      });
      if (ok && data.authorizeUrl) {
        setConnectingItem(null);
        window.location.assign(data.authorizeUrl);
      } else {
        onNotify(`Could not start OAuth2 flow: ${data.detail ?? data.error ?? 'Missing OAuth2 parameters'}`);
      }
    } finally {
      setConnectBusy(false);
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-header">
        <div>
          <h1>Apps &amp; AI Models</h1>
          <div className="pane-subtitle">
            {isAdmin
              ? 'Connect tools, omnichannel bridges, and MCP servers your coworkers can use, and choose which AI model powers them.'
              : 'Connect your personal apps for your coworkers to use. Workspace AI models and custom MCP servers are managed by admins.'}
          </div>
        </div>
        {!isAdmin && <span className="pill pill-slate">Personal Connections</span>}
      </div>

      {/* Omnichannel Messaging Bridges (Admin-managed) */}
      {isAdmin && (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">Messaging Channels (Slack, Teams, Email, Telegram, WhatsApp)</h2>
              <div className="pane-subtitle">
                Add any coworker you manage to Slack, Microsoft Teams, Email, Telegram, or WhatsApp so your team can message them directly and approve actions with one click.
              </div>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onCopyBridgeManifest('slack', manageableBots[0]?.id)}
                title="Copy ready-to-import Slack App Manifest YAML"
              >
                Copy Slack Manifest
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onCopyBridgeManifest('teams', manageableBots[0]?.id)}
                title="Copy ready-to-import Microsoft Teams App Manifest JSON"
              >
                Copy Teams Manifest
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={manageableBots.length === 0}
                onClick={() => onOpenNewBridge(manageableBots[0]?.id)}
              >
                + Add Messaging Bridge
              </button>
            </div>
          </div>

          {(state.bridges ?? []).length === 0 ? (
            <div style={{ padding: '18px 4px', fontSize: 13, color: 'var(--text-muted)' }}>
              No external messaging bridges connected yet.
              {manageableBots.length > 0 && (
                <>
                  {' '}
                  Click <strong>+ Add Messaging Bridge</strong> to connect a coworker to Slack, Teams, Email, Telegram, or WhatsApp.
                </>
              )}
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Coworker</th>
                    <th>Platform</th>
                    <th>Endpoint &amp; Access</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(state.bridges ?? []).map((b) => {
                    const bot = botById.get(b.botId);
                    const canEditBridge = canManageBot(bot);
                    const origin = typeof window !== 'undefined' ? window.location.origin : '';
                    const modeLabel = formatBridgeProviderLabel(b);
                    return (
                      <tr key={b.id}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <BotAvatar slug={b.botSlug ?? bot?.slug ?? 'coworker'} name={b.botName ?? bot?.name} size="sm" />
                            <div>
                              <strong>{b.name}</strong>
                              <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                                Coworker: {b.botName ?? bot?.name ?? b.botId}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span className={`pill ${b.provider === 'slack' ? 'pill-blue' : b.provider === 'whatsapp' || b.provider === 'telegram' ? 'pill-green' : 'pill-slate'}`}>
                            {modeLabel}
                          </span>
                        </td>
                        <td style={{ fontSize: 11.5 }}>
                          {b.mode === 'socket_mode' ? (
                            <div style={{ color: 'var(--text-secondary)' }}>Outbound WebSocket (no public URL needed)</div>
                          ) : (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                              <div>
                                <span style={{ color: 'var(--text-muted)' }}>Events: </span>
                                <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{origin}{b.webhookPath}</code>
                              </div>
                              {b.interactivePath && (
                                <div>
                                  <span style={{ color: 'var(--text-muted)' }}>Interactivity: </span>
                                  <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{origin}{b.interactivePath}</code>
                                </div>
                              )}
                            </div>
                          )}
                          <div style={{ color: 'var(--text-muted)', marginTop: 2 }}>
                            {b.externalSenderPolicy === 'guardrail_p50'
                              ? 'External senders allowed (Extra Review)'
                              : 'Workspace members only'}
                            {b.externalChannelAllowlist.length > 0
                              ? ` · ${b.externalChannelAllowlist.length} allowed channel(s)`
                              : ''}
                          </div>
                          {b.lastError && (
                            <div style={{ color: 'var(--accent-red)', marginTop: 2 }}>{b.lastError}</div>
                          )}
                        </td>
                        <td>
                          <span className={`pill ${b.enabled ? 'pill-green' : 'pill-slate'}`}>
                            {b.enabled ? 'Active' : 'Paused'}
                          </span>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 3 }}>
                            {b.eventsProcessed} {b.eventsProcessed === 1 ? 'message' : 'messages'}
                          </div>
                        </td>
                        <td>
                          {canEditBridge ? (
                            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                disabled={busy}
                                onClick={() => onTestBridge(b)}
                              >
                                Test
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => onOpenEditBridge(b)}
                              >
                                Edit
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => onToggleBridge(b)}
                              >
                                {b.enabled ? 'Pause' : 'Enable'}
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger-outline btn-sm"
                                onClick={() => onDeleteBridge(b)}
                              >
                                Remove
                              </button>
                            </div>
                          ) : (
                            <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Managed by owner</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Connected Apps & MCP Servers */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">Connected Apps &amp; MCP Servers</h2>
            <div className="pane-subtitle">
              Connect your own accounts via API token or OAuth2. Coworkers only act using your connected credentials and only for apps you grant them.
            </div>
          </div>
          {isAdmin && (
            <button type="button" className="btn btn-primary btn-sm" onClick={onOpenAddMcp}>
              + Connect MCP Server
            </button>
          )}
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>App / Server</th>
                <th>Your Connection</th>
                <th>Coworker Access</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {state.connectors.map((c) => {
                const connected = Boolean(c.userConnected);
                return (
                  <tr key={c.id}>
                    <td>
                      <strong>{c.name}</strong>
                      <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                        {c.category === 'custom_mcp' || c.category === 'mcp_custom' ? 'Custom MCP Server' : c.category} · {c.tools.length}{' '}
                        {c.tools.length === 1 ? 'tool' : 'tools'}
                      </div>
                    </td>
                    <td>
                      <span className={`pill ${connected ? 'pill-green' : 'pill-slate'}`}>
                        {connected ? 'Connected' : 'Not Connected'}
                      </span>
                    </td>
                    <td>
                      {state.bots.length === 0 ? (
                        <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>No coworkers yet</span>
                      ) : (
                        <div className="bot-grant-list">
                          {state.bots.map((b) => {
                            const st = c.accessByBot[b.id] ?? 'not_granted';
                            const granted = st === 'ready' || st === 'not_connected';
                            const editable = canManageBot(b);
                            if (!editable) {
                              if (!granted && canWriteWorkspace) {
                                return (
                                  <button
                                    key={b.id}
                                    type="button"
                                    className="bot-grant-chip"
                                    onClick={() => onRequestConnectorAccess(b.id, c.id, c.name)}
                                    title={`Request admin approval for ${b.name} to use ${c.name}`}
                                  >
                                    Request: {b.name}
                                  </button>
                                );
                              }
                              return (
                                <span
                                  key={b.id}
                                  className={`bot-grant-chip ${granted ? 'granted' : ''}`}
                                  style={{ opacity: 0.75, cursor: 'default' }}
                                  title={`Managed by coworker owner (${granted ? 'allowed' : 'not allowed'})`}
                                >
                                  {granted ? '✓ ' : ''}
                                  {b.name}
                                </span>
                              );
                            }
                            return (
                              <button
                                key={b.id}
                                type="button"
                                className={`bot-grant-chip ${granted ? 'granted' : ''}`}
                                onClick={() => onToggleBotConnectorGrant(b.id, c.id, granted)}
                                title={granted ? `Revoke ${c.name} access from ${b.name}` : `Allow ${b.name} to use ${c.name}`}
                              >
                                {granted ? '✓ ' : '+ '}
                                {b.name}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </td>
                    <td>
                      {canWriteWorkspace ? (
                        connected ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-secondary"
                            disabled={busy}
                            onClick={() => onToggleConnectorConnection(c)}
                          >
                            Disconnect
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            disabled={busy}
                            onClick={() => openConnectModal(c)}
                          >
                            Connect
                          </button>
                        )
                      ) : (
                        <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>Read-only</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {state.accessRequests.length > 0 && (
          <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
            <strong style={{ fontSize: 12.5 }}>App Access Requests</strong>
            {state.accessRequests.map((req) => (
              <div
                key={req.id}
                className="perm-box"
                style={{
                  flexDirection: 'row',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginTop: 8,
                  padding: '8px 10px',
                  fontSize: 12,
                }}
              >
                <div>
                  <strong>{req.connectorId}</strong> ({botById.get(req.botId)?.name ?? req.botId}) — {req.reason}
                </div>
                {req.status === 'pending' ? (
                  isAdmin ? (
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn btn-primary btn-sm" onClick={() => onApproveAccessReq(req.id)}>
                        Approve
                      </button>
                      <button className="btn btn-danger-outline btn-sm" onClick={() => onDenyAccessReq(req.id)}>
                        Deny
                      </button>
                    </div>
                  ) : (
                    <span className="pill pill-amber">Waiting for Admin</span>
                  )
                ) : (
                  <span className={`pill ${req.status === 'denied' ? 'pill-red' : 'pill-green'}`}>
                    {req.status === 'denied' ? 'Denied' : 'Approved'}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* AI Models */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">AI Models</h2>
            <div className="pane-subtitle">
              {isAdmin
                ? 'Choose which AI model your coworkers use to think and respond. API keys are stored encrypted in Settings.'
                : 'Active AI models powering your workspace. Contact a workspace admin to add or switch providers.'}
            </div>
          </div>
          {isAdmin ? (
            <button type="button" className="btn btn-primary btn-sm" onClick={onOpenAddModel}>
              + Add AI Model
            </button>
          ) : (
            <span className="pill pill-slate">Managed by Admins</span>
          )}
        </div>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Provider</th>
                <th>Model</th>
                <th>Where It Runs</th>
                {isAdmin && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {state.modelEndpoints.map((ep) => {
                const loc = formatModelLocation(ep.provider, ep.sovereignVpcOnly);
                return (
                  <tr key={ep.id}>
                    <td>
                      <strong>{ep.label}</strong>
                      {ep.isDefault && (
                        <span className="pill pill-blue" style={{ marginLeft: 6 }}>
                          Active
                        </span>
                      )}
                      {isAdmin && ep.hasApiKey && (
                        <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 8 }}>Key saved</span>
                      )}
                    </td>
                    <td>
                      <code>{ep.model}</code>
                    </td>
                    <td>
                      <span className={`pill ${loc.pillClass}`}>{loc.label}</span>
                    </td>
                    {isAdmin && (
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          {!ep.isDefault && (
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => onSetDefaultModel(ep)}>
                              Use as Default
                            </button>
                          )}
                          {ep.provider !== 'local-sim' && (
                            <button type="button" className="btn btn-danger-outline btn-sm" onClick={() => onDeleteModel(ep)}>
                              Remove
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <EcosystemPanel
        skills={state.skills ?? []}
        browserLogins={state.browserLogins ?? []}
        bots={state.bots}
        userId={userId}
        isAdmin={isAdmin}
        canWriteWorkspace={canWriteWorkspace}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

      {/* Connector Connect Modal (Optional API Token / Instance URL or OAuth2 Start) */}
      {connectingItem && (
        <div className="modal-backdrop" onClick={() => setConnectingItem(null)}>
          <div
            className="modal-sheet"
            style={{ maxWidth: 500 }}
            role="dialog"
            aria-modal="true"
            aria-label={`Connect ${connectingItem.name}`}
            onClick={(e) => e.stopPropagation()}
          >
            <h2>Connect {connectingItem.name}</h2>
            <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
              Connect with an API token / instance URL (or leave blank for local sandbox mode), or start an OAuth 2.0 authorization flow.
            </div>
            <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
              <button
                type="button"
                className={`btn btn-sm ${connectMode === 'token' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setConnectMode('token')}
              >
                Token / Quick Connect
              </button>
              <button
                type="button"
                className={`btn btn-sm ${connectMode === 'oauth' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setConnectMode('oauth')}
              >
                OAuth 2.0 Flow
              </button>
            </div>

            {connectMode === 'token' ? (
              <form className="modal-form" onSubmit={(e) => void handleTokenConnect(e)}>
                <label className="field-label">
                  API Token / Access Token (optional)
                  <input
                    className="field-input"
                    type="password"
                    autoComplete="off"
                    placeholder="Leave blank for quick/simulated connect, or paste bearer/PAT token"
                    value={accessToken}
                    onChange={(e) => setAccessToken(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Instance URL (optional)
                  <input
                    className="field-input"
                    type="url"
                    placeholder="e.g. https://acme.my.salesforce.com or https://acme.atlassian.net"
                    value={instanceUrl}
                    onChange={(e) => setInstanceUrl(e.target.value)}
                  />
                </label>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                  <button type="button" className="btn btn-secondary" onClick={() => setConnectingItem(null)}>
                    Cancel
                  </button>
                  <button type="submit" className="btn btn-primary" disabled={connectBusy}>
                    {connectBusy ? 'Connecting…' : `Connect ${connectingItem.name}`}
                  </button>
                </div>
              </form>
            ) : (
              <form className="modal-form" onSubmit={(e) => void handleOAuthStart(e)}>
                <label className="field-label">
                  OAuth Client ID
                  <input
                    className="field-input"
                    required
                    placeholder="Your OAuth 2.0 App Client ID"
                    value={oauthClientId}
                    onChange={(e) => setOauthClientId(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Authorization Endpoint URL
                  <input
                    className="field-input"
                    type="url"
                    required
                    placeholder="https://provider.example.com/oauth/authorize"
                    value={oauthAuthUrl}
                    onChange={(e) => setOauthAuthUrl(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Token Endpoint URL
                  <input
                    className="field-input"
                    type="url"
                    required
                    placeholder="https://provider.example.com/oauth/token"
                    value={oauthTokenUrl}
                    onChange={(e) => setOauthTokenUrl(e.target.value)}
                  />
                </label>
                <label className="field-label">
                  Scopes (optional)
                  <input
                    className="field-input"
                    placeholder="read write offline_access"
                    value={oauthScope}
                    onChange={(e) => setOauthScope(e.target.value)}
                  />
                </label>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                  <button type="button" className="btn btn-secondary" onClick={() => setConnectingItem(null)}>
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={connectBusy || !oauthClientId.trim() || !oauthAuthUrl.trim() || !oauthTokenUrl.trim()}
                  >
                    {connectBusy ? 'Starting OAuth…' : 'Start OAuth 2.0 Sign-In'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
