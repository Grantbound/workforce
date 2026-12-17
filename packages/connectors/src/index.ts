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
  /** Upstream HTTPS/localhost JSON-RPC URL for custom MCP servers */
  url?: string;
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

export function assertSafeMcpUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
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
  return parsed;
}

/**
 * Discovers tools from a live remote MCP JSON-RPC 2.0 server (`tools/list`).
 */
export async function discoverCustomMcpTools(
  rawUrl: string,
  bearerToken?: string,
): Promise<Array<{ name: string; description: string; effect: 'read' | 'write' }>> {
  const parsed = assertSafeMcpUrl(rawUrl);
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (bearerToken) headers['Authorization'] = `Bearer ${bearerToken}`;
  const res = await fetch(parsed.toString(), {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`MCP_DISCOVER_HTTP_${res.status}`);
  }
  const json = (await res.json()) as {
    result?: { tools?: Array<{ name?: string; description?: string; annotations?: { readOnlyHint?: boolean } }> };
    error?: { message?: string };
  };
  if (json.error) throw new Error(`MCP_DISCOVER_ERROR: ${json.error.message ?? 'unknown'}`);
  return (json.result?.tools ?? [])
    .filter((t): t is { name: string; description?: string; annotations?: { readOnlyHint?: boolean } } => Boolean(t.name))
    .map((t) => ({
      name: t.name,
      description: t.description ?? t.name,
      effect: t.annotations?.readOnlyHint === true ? ('read' as const) : ('write' as const),
    }));
}

/**
 * Executes a live JSON-RPC 2.0 `tools/call` against a registered custom MCP server.
 */
export async function invokeCustomMcpTool(params: {
  url: string;
  toolName: string;
  args?: Record<string, unknown>;
  bearerToken?: string;
}): Promise<Record<string, unknown>> {
  const parsed = assertSafeMcpUrl(params.url);
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (params.bearerToken) headers['Authorization'] = `Bearer ${params.bearerToken}`;
  const res = await fetch(parsed.toString(), {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: `call_${Date.now()}`,
      method: 'tools/call',
      params: { name: params.toolName, arguments: params.args ?? {} },
    }),
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    throw new Error(`MCP_TOOL_HTTP_${res.status}`);
  }
  const json = (await res.json()) as { result?: Record<string, unknown>; error?: { message?: string } };
  if (json.error) throw new Error(`MCP_TOOL_ERROR: ${json.error.message ?? 'unknown'}`);
  return json.result ?? { ok: true };
}

/**
 * Enterprise Connector Registry, Governed MCP Gateway & Dynamic Tool Narrower (`searchTools`).
 */
export class ConnectorRegistry {
  private readonly connectors = new Map<string, EnterpriseConnectorDef>();
  private readonly userConnections = new Set<string>(); // `${userId}:${connectorId}`
  private readonly botGrants = new Set<string>(); // `${botId}:${connectorId}`
  private readonly botToolScopes = new Map<string, Set<string>>(); // `${botId}:${connectorId}` -> optional narrow tool allowlist
  private readonly accessRequests = new Map<string, AccessRequest>();

  constructor(initial: readonly EnterpriseConnectorDef[] = BUILTIN_ENTERPRISE_CONNECTORS) {
    for (const c of initial) this.connectors.set(c.id, { ...c, tools: [...c.tools] });
  }

  listConnectors(): EnterpriseConnectorDef[] {
    return [...this.connectors.values()];
  }

  getConnector(connectorId: string): EnterpriseConnectorDef | undefined {
    return this.connectors.get(connectorId);
  }

  registerCustomMcpServer(input: { id: string; name: string; url: string; tools: EnterpriseConnectorDef['tools'] }): EnterpriseConnectorDef {
    const parsed = assertSafeMcpUrl(input.url);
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
      url: parsed.toString(),
      tools: normalizedTools,
    };
    this.connectors.set(def.id, def);
    return def;
  }

  connectUserOAuth(userId: string, connectorId: string): void {
    if (!this.connectors.has(connectorId)) {
      throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    }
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

  grantConnectorToBot(
    botId: string,
    connectorId: string,
    options?: { enableIfDisabled?: boolean; allowedTools?: string[] },
  ): void {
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
    const key = `${botId}:${connectorId}`;
    this.botGrants.add(key);
    if (options?.allowedTools && options.allowedTools.length > 0) {
      this.botToolScopes.set(key, new Set(options.allowedTools));
    } else if (options && 'allowedTools' in options) {
      this.botToolScopes.delete(key);
    }
  }

  setConnectorEnabled(connectorId: string, enabled: boolean): EnterpriseConnectorDef {
    const def = this.connectors.get(connectorId);
    if (!def) throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    def.enabled = enabled;
    return def;
  }

  revokeConnectorFromBot(botId: string, connectorId: string): void {
    const key = `${botId}:${connectorId}`;
    this.botGrants.delete(key);
    this.botToolScopes.delete(key);
  }

  isBotGranted(botId: string, connectorId: string): boolean {
    return this.botGrants.has(`${botId}:${connectorId}`);
  }

  isToolAllowedForBot(botId: string, connectorId: string, toolName: string): boolean {
    const key = `${botId}:${connectorId}`;
    if (!this.botGrants.has(key)) return false;
    const scope = this.botToolScopes.get(key);
    if (!scope || scope.size === 0) return true;
    return scope.has(toolName);
  }

  getBotToolScopes(botId: string, connectorId: string): string[] | undefined {
    const scope = this.botToolScopes.get(`${botId}:${connectorId}`);
    return scope ? [...scope] : undefined;
  }

  /**
   * Deterministic access-state resolver for a (user, bot, connector) tuple.
   */
  resolveAccessState(userId: string, botId: string, connectorId: string, toolName?: string): ConnectorAccessState {
    const conn = this.connectors.get(connectorId);
    if (!conn || !conn.enabled) return 'disabled';
    if (!this.botGrants.has(`${botId}:${connectorId}`)) return 'not_granted';
    if (toolName && !this.isToolAllowedForBot(botId, connectorId, toolName)) return 'not_granted';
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
    botToolScopes: Record<string, string[]>;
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
    const botToolScopes: Record<string, string[]> = {};
    for (const [k, s] of this.botToolScopes.entries()) {
      botToolScopes[k] = [...s];
    }
    return {
      customConnectors,
      enabledOverrides,
      userConnections: [...this.userConnections],
      botGrants: [...this.botGrants],
      botToolScopes,
      accessRequests: [...this.accessRequests.values()],
    };
  }

  importState(state: {
    customConnectors?: EnterpriseConnectorDef[];
    enabledOverrides?: Record<string, boolean>;
    userConnections?: string[];
    botGrants?: string[];
    botToolScopes?: Record<string, string[]>;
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
    for (const [k, list] of Object.entries(state.botToolScopes ?? {})) {
      if (Array.isArray(list) && list.length > 0) this.botToolScopes.set(k, new Set(list));
    }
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
      const grantKey = `${botId}:${conn.id}`;
      if (!conn.enabled || !this.botGrants.has(grantKey)) continue;
      const scope = this.botToolScopes.get(grantKey);
      for (const tool of conn.tools) {
        if (scope && scope.size > 0 && !scope.has(tool.name)) continue;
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
