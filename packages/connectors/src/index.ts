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
    const parsed = new URL(input.url);
    if (parsed.protocol !== 'https:' && parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
      throw new Error('MCP_HTTPS_REQUIRED: Custom MCP servers must use HTTPS outside localhost.');
    }
    if (parsed.hostname === '169.254.169.254' || parsed.hostname.startsWith('169.254.')) {
      throw new Error('MCP_SSRF_IMDS_BLOCKED: Cloud metadata URLs are forbidden.');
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

  grantConnectorToBot(botId: string, connectorId: string): void {
    const def = this.connectors.get(connectorId);
    if (def && !def.enabled) def.enabled = true;
    this.botGrants.add(`${botId}:${connectorId}`);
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
      id: `acr_${randomUUID().slice(0, 8)}`,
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
    this.grantConnectorToBot(req.botId, req.connectorId);
    req.status = 'approved';
    return req;
  }

  denyAccessRequest(requestId: string): AccessRequest {
    const req = this.accessRequests.get(requestId);
    if (!req) throw new Error(`ACCESS_REQUEST_NOT_FOUND: ${requestId}`);
    req.status = 'denied';
    return req;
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
