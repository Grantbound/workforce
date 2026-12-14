import { randomUUID } from 'node:crypto';
export * from './vault.js';

export type ConnectorAuthMode = 'user_oauth_obo' | 'shared_service_account';
export type ConnectorAccessState =
  | 'ready'
  | 'not_connected'
  | 'disabled'
  | 'not_granted'
  | 'pending_admin_approval';

export interface EnterpriseConnectorDef {
  id: string;
  name: string;
  category: 'collaboration' | 'engineering' | 'crm' | 'it_hr' | 'data' | 'custom_mcp';
  authMode: ConnectorAuthMode;
  enabled: boolean;
  tools: Array<{ name: string; description: string; effect: 'read' | 'write' }>;
}

export interface AccessRequest {
  id: string;
  orgId: string;
  userId: string;
  botId: string;
  connectorId: string;
  reason: string;
  status: 'pending' | 'approved' | 'denied';
  createdAt: string;
}

export interface OmnichannelInboundEvent {
  channelProvider: 'slack' | 'teams' | 'email' | 'telegram' | 'whatsapp';
  externalThreadId: string;
  senderEmailOrHandle: string;
  text: string;
  receivedAt: string;
}

export const BUILTIN_ENTERPRISE_CONNECTORS: readonly EnterpriseConnectorDef[] = [
  {
    id: 'm365',
    name: 'Microsoft 365 (Graph)',
    category: 'collaboration',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'm365.mail.read', description: 'Read messages in user mailbox', effect: 'read' },
      { name: 'm365.mail.send', description: 'Send email via Microsoft Graph', effect: 'write' },
      { name: 'm365.sharepoint.search', description: 'Search SharePoint documents', effect: 'read' },
    ],
  },
  {
    id: 'google_workspace',
    name: 'Google Workspace',
    category: 'collaboration',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'gws.drive.search', description: 'Search Google Drive files', effect: 'read' },
      { name: 'gws.gmail.send', description: 'Send Gmail message', effect: 'write' },
    ],
  },
  {
    id: 'slack',
    name: 'Slack Enterprise Grid',
    category: 'collaboration',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'slack.channel.read', description: 'Read Slack channel history', effect: 'read' },
      { name: 'slack.message.post', description: 'Post message to Slack channel', effect: 'write' },
    ],
  },
  {
    id: 'salesforce',
    name: 'Salesforce CRM',
    category: 'crm',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'salesforce.opportunity.read', description: 'Read CRM opportunity', effect: 'read' },
      { name: 'salesforce.opportunity.update', description: 'Update CRM opportunity fields', effect: 'write' },
    ],
  },
  {
    id: 'jira',
    name: 'Jira & Confluence',
    category: 'engineering',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'jira.issue.search', description: 'Search Jira issues', effect: 'read' },
      { name: 'jira.issue.create', description: 'Create Jira issue', effect: 'write' },
    ],
  },
  {
    id: 'github',
    name: 'GitHub Enterprise',
    category: 'engineering',
    authMode: 'user_oauth_obo',
    enabled: true,
    tools: [
      { name: 'github.pr.list', description: 'List pull requests', effect: 'read' },
      { name: 'github.pr.merge', description: 'Merge pull request', effect: 'write' },
    ],
  },
  {
    id: 'snowflake',
    name: 'Snowflake Data Cloud',
    category: 'data',
    authMode: 'shared_service_account',
    enabled: false,
    tools: [{ name: 'snowflake.sql.query', description: 'Run read-only SQL query with row limits', effect: 'read' }],
  },
];

/**
 * Enterprise Connector Registry, Governed MCP Gateway & Dynamic Tool Narrower (`searchTools`).
 */
export class ConnectorRegistry {
  private readonly connectors = new Map<string, EnterpriseConnectorDef>();
  private readonly userConnections = new Set<string>(); // `${userId}:${connectorId}`
  private readonly botGrants = new Set<string>(); // `${botId}:${connectorId}`
  private readonly accessRequests = new Map<string, AccessRequest>();

  constructor(initial: readonly EnterpriseConnectorDef[] = BUILTIN_ENTERPRISE_CONNECTORS) {
    for (const c of initial) this.connectors.set(c.id, { ...c, tools: [...c.tools] });
  }

  listConnectors(): EnterpriseConnectorDef[] {
    return [...this.connectors.values()];
  }

  registerCustomMcpServer(input: { id: string; name: string; url: string; tools: EnterpriseConnectorDef['tools'] }): EnterpriseConnectorDef {
    let parsed: URL;
    try {
      parsed = new URL(input.url);
    } catch {
      throw new Error('MCP_INVALID_URL: Invalid custom MCP server URL.');
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error(`MCP_PROTOCOL_DENIED: Unsupported MCP protocol "${parsed.protocol}".`);
    }
    if (parsed.username || parsed.password) {
      throw new Error('MCP_CREDENTIALS_DENIED: Embedded credentials in MCP URLs are forbidden.');
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host.startsWith('127.');
    if (parsed.protocol !== 'https:' && !isLoopback) {
      throw new Error('MCP_HTTPS_REQUIRED: Custom MCP servers must use HTTPS outside localhost.');
    }
    const mappedV4 = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)?.[1]
      ?? (() => {
        const m = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
        if (!m?.[1] || !m?.[2]) return undefined;
        const hi = parseInt(m[1], 16);
        const lo = parseInt(m[2], 16);
        return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      })();
    const checkHost = mappedV4 ?? host;
    const isImds =
      checkHost === '169.254.169.254' ||
      checkHost === '169.254.170.2' ||
      checkHost === '100.100.100.200' ||
      checkHost.startsWith('169.254.') ||
      host === 'fd00:ec2::254' ||
      host === 'metadata.google.internal' ||
      host === 'metadata.goog' ||
      host === 'metadata.azure.internal' ||
      host === 'instance-data';
    if (isImds) {
      throw new Error('MCP_SSRF_IMDS_BLOCKED: Cloud metadata URLs are forbidden.');
    }
    const isPrivateNonLoopback =
      !isLoopback &&
      (checkHost === '0.0.0.0' ||
        checkHost === '::' ||
        /^10\./.test(checkHost) ||
        /^192\.168\./.test(checkHost) ||
        /^172\.(?:1[6-9]|2\d|3[01])\./.test(checkHost) ||
        /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(checkHost) ||
        (host.includes(':') && (/^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host))));
    if (isPrivateNonLoopback) {
      throw new Error('MCP_SSRF_PRIVATE_BLOCKED: Private network addresses are not permitted for custom MCP servers.');
    }
    // Fail-safe: unknown custom MCP tools default to 'write' unless positively classified as 'read'
    const normalizedTools = input.tools.map((t) => ({
      ...t,
      effect: t.effect === 'read' ? ('read' as const) : ('write' as const),
    }));
    const def: EnterpriseConnectorDef = {
      id: `mcp:${input.id}`,
      name: input.name,
      category: 'custom_mcp',
      authMode: 'shared_service_account',
      enabled: true,
      tools: normalizedTools,
    };
    this.connectors.set(def.id, def);
    return def;
  }

  connectUserOAuth(userId: string, connectorId: string): void {
    this.userConnections.add(`${userId}:${connectorId}`);
  }

  disconnectUserOAuth(userId: string, connectorId: string): void {
    this.userConnections.delete(`${userId}:${connectorId}`);
  }

  isUserConnected(userId: string, connectorId: string): boolean {
    return this.userConnections.has(`${userId}:${connectorId}`);
  }

  revokeAllUserConnections(userId: string): number {
    let removed = 0;
    for (const key of [...this.userConnections]) {
      if (key.startsWith(`${userId}:`)) {
        this.userConnections.delete(key);
        removed++;
      }
    }
    return removed;
  }

  grantConnectorToBot(botId: string, connectorId: string, options?: { enableIfDisabled?: boolean }): void {
    const def = this.connectors.get(connectorId);
    if (!def) throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    if (!def.enabled) {
      if (options?.enableIfDisabled) {
        def.enabled = true;
      } else {
        throw new Error(
          `CONNECTOR_DISABLED: Connector "${def.name}" is disabled by workspace policy. Request admin approval via Access Requests.`,
        );
      }
    }
    this.botGrants.add(`${botId}:${connectorId}`);
  }

  setConnectorEnabled(connectorId: string, enabled: boolean): EnterpriseConnectorDef {
    const def = this.connectors.get(connectorId);
    if (!def) throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    def.enabled = enabled;
    return def;
  }

  revokeConnectorFromBot(botId: string, connectorId: string): void {
    this.botGrants.delete(`${botId}:${connectorId}`);
  }

  isBotGranted(botId: string, connectorId: string): boolean {
    return this.botGrants.has(`${botId}:${connectorId}`);
  }

  /**
   * Deterministic access-state resolver for a (user, bot, connector) tuple.
   */
  resolveAccessState(userId: string, botId: string, connectorId: string): ConnectorAccessState {
    const conn = this.connectors.get(connectorId);
    if (!conn || !conn.enabled) return 'disabled';
    if (!this.botGrants.has(`${botId}:${connectorId}`)) return 'not_granted';
    if (conn.authMode === 'user_oauth_obo' && !this.userConnections.has(`${userId}:${connectorId}`)) {
      return 'not_connected';
    }
    return 'ready';
  }

  fileAccessRequest(orgId: string, userId: string, botId: string, connectorId: string, reason: string): AccessRequest {
    const req: AccessRequest = {
      id: `acr_${randomUUID()}`,
      orgId,
      userId,
      botId,
      connectorId,
      reason,
      status: 'pending',
      createdAt: new Date().toISOString(),
    };
    this.accessRequests.set(req.id, req);
    return req;
  }

  approveAccessRequest(requestId: string): AccessRequest {
    const req = this.accessRequests.get(requestId);
    if (!req) throw new Error(`ACCESS_REQUEST_NOT_FOUND: ${requestId}`);
    const conn = this.connectors.get(req.connectorId);
    if (conn) conn.enabled = true;
    this.grantConnectorToBot(req.botId, req.connectorId, { enableIfDisabled: true });
    req.status = 'approved';
    return req;
  }

  denyAccessRequest(requestId: string): AccessRequest {
    const req = this.accessRequests.get(requestId);
    if (!req) throw new Error(`ACCESS_REQUEST_NOT_FOUND: ${requestId}`);
    req.status = 'denied';
    return req;
  }

  exportState(): {
    customConnectors: EnterpriseConnectorDef[];
    enabledOverrides: Record<string, boolean>;
    userConnections: string[];
    botGrants: string[];
    accessRequests: AccessRequest[];
  } {
    const builtinIds = new Set(BUILTIN_ENTERPRISE_CONNECTORS.map((c) => c.id));
    const customConnectors: EnterpriseConnectorDef[] = [];
    const enabledOverrides: Record<string, boolean> = {};
    for (const c of this.connectors.values()) {
      if (!builtinIds.has(c.id)) {
        customConnectors.push({ ...c, tools: [...c.tools] });
      } else {
        enabledOverrides[c.id] = c.enabled;
      }
    }
    return {
      customConnectors,
      enabledOverrides,
      userConnections: [...this.userConnections],
      botGrants: [...this.botGrants],
      accessRequests: [...this.accessRequests.values()],
    };
  }

  importState(state: {
    customConnectors?: EnterpriseConnectorDef[];
    enabledOverrides?: Record<string, boolean>;
    userConnections?: string[];
    botGrants?: string[];
    accessRequests?: AccessRequest[];
  }): void {
    for (const c of state.customConnectors ?? []) {
      this.connectors.set(c.id, { ...c, tools: [...c.tools] });
    }
    for (const [id, enabled] of Object.entries(state.enabledOverrides ?? {})) {
      const existing = this.connectors.get(id);
      if (existing) existing.enabled = Boolean(enabled);
    }
    for (const key of state.userConnections ?? []) this.userConnections.add(key);
    for (const key of state.botGrants ?? []) this.botGrants.add(key);
    for (const req of state.accessRequests ?? []) this.accessRequests.set(req.id, { ...req });
  }

  listAccessRequests(orgId?: string): AccessRequest[] {
    return [...this.accessRequests.values()].filter((r) => !orgId || r.orgId === orgId);
  }

  /**
   * Dynamic Tool Narrowing (`search_tools`):
   * Ranks ONLY tools from connectors actually granted to `botId` so bots connected to 500+
   * enterprise tools keep LLM tool-selection accuracy high without ever leaking ungranted tools.
   */
  searchTools(botId: string, query: string, limit = 10): Array<{ connectorId: string; name: string; description: string; effect: 'read' | 'write' }> {
    const tokens = query
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    const results: Array<{ score: number; connectorId: string; name: string; description: string; effect: 'read' | 'write' }> = [];

    for (const conn of this.connectors.values()) {
      if (!conn.enabled || !this.botGrants.has(`${botId}:${conn.id}`)) continue;
      for (const tool of conn.tools) {
        const hay = `${conn.name} ${tool.name} ${tool.description}`.toLowerCase();
        const score = tokens.reduce((acc, tok) => acc + (hay.includes(tok) ? 1 : 0), 0);
        if (tokens.length === 0 || score > 0) {
          results.push({ score, connectorId: conn.id, ...tool });
        }
      }
    }

    return results
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
      .map(({ score: _s, ...rest }) => rest);
  }
}
