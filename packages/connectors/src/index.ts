import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { lookup as dnsLookupPromises } from 'node:dns/promises';
import { isIP } from 'node:net';
import {
  isCloudMetadataHost,
  isLoopbackHost,
  isMulticastOrReservedHost,
  isPrivateOrLoopbackHost,
  ssrfSafeFetch,
  type OutboundUrlValidationOptions,
} from '@grantbound/workforce-model-router';
import type { KmsSecretBroker } from './vault.js';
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
  /** Optional tenant-specific SaaS base URL (e.g. Jira Cloud/Server URL, Salesforce instanceUrl, Snowflake accountUrl). */
  instanceUrl?: string;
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

export interface ConnectorTokenRecord {
  accessToken: string;
  refreshToken?: string;
  /** Expiration timestamp in epoch milliseconds. */
  expiresAt: number;
  tokenEndpoint?: string;
  clientId?: string;
  clientSecret?: string;
  /** Optional tenant-specific instance/account URL (e.g. Salesforce `instance_url`, Jira base URL, Snowflake account URL). */
  instanceUrl?: string;
  accountUrl?: string;
  scopes: string[];
  updatedAt?: string;
}

export interface SharedCredentialRecord {
  accessToken: string;
  instanceUrl?: string;
  accountUrl?: string;
  apiBaseUrl?: string;
  updatedAt?: string;
}

export interface ConnectorInstanceConfig {
  instanceUrl?: string;
  accountUrl?: string;
  apiBaseUrl?: string;
}

export interface EncryptedTokenBlob {
  alg: 'aes-256-gcm';
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface AssertSafeMcpUrlOptions extends OutboundUrlValidationOptions {
  /** Optional injectable DNS lookup for deterministic SSRF/rebinding unit tests. */
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}

export type ConnectorSecretResolver = (params: {
  orgId: string;
  connectorId: string;
  userId: string;
  botId: string;
}) => Promise<string | { accessToken: string; instanceUrl?: string; accountUrl?: string } | undefined>
  | string
  | { accessToken: string; instanceUrl?: string; accountUrl?: string }
  | undefined;

export interface ConnectorRegistryOptions {
  /** Allow simulated responses for built-in connectors without live OAuth/API credentials. Default: false. */
  allowSimulated?: boolean;
  /** When true, always forbid simulated connector invocations even if per-call allowSimulated is passed. */
  strictCredentials?: boolean;
  /** Injectable fetch implementation for OAuth2 flows, built-in SaaS HTTP executors, and custom MCP calls. */
  fetchImpl?: typeof fetch;
  /** Optional injectable DNS lookup for SSRF checks (useful in deterministic unit tests). */
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
  /** Optional KMS secret broker for resolving shared/brokered connector credentials. */
  vault?: KmsSecretBroker;
  /** Optional custom credential resolver callback for shared/brokered secrets. */
  secretResolver?: ConnectorSecretResolver;
  /** Optional default AES-256-GCM encryption key used when exporting/importing persisted OAuth tokens. */
  tokenEncryptionKey?: string;
}

export interface ConnectorInvokeParams {
  connectorId: string;
  toolName: string;
  userId: string;
  botId: string;
  orgId?: string;
  args?: Record<string, unknown>;
  /** Optional brokered API/OAuth bearer token (e.g. from KmsSecretBroker). */
  bearerToken?: string;
  /** Optional tenant-specific base URL override (Jira/Salesforce instanceUrl or Snowflake accountUrl). */
  instanceUrl?: string;
  accountUrl?: string;
  apiBaseUrl?: string;
  /** Optional per-call vault or secretResolver override. */
  vault?: KmsSecretBroker;
  secretResolver?: ConnectorSecretResolver;
  /** Explicit per-call opt-in for demo-mode simulated built-in connector responses. */
  allowSimulated?: boolean;
  /** Allow private VPC SaaS endpoints (e.g. self-hosted Jira/GitHub Enterprise). IMDS is still unconditionally blocked. */
  allowPrivateVpc?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}

export interface ConnectorInvokeResult {
  ok: boolean;
  simulated: boolean;
  status?: number;
  data?: unknown;
  connectorId: string;
  toolName: string;
  credentialSource: 'user_oauth_token' | 'brokered_bearer' | 'shared_credential' | 'none';
  result?: Record<string, unknown>;
  appliedFields?: Record<string, unknown>;
  executedAt: string;
}

export interface BuiltInConnectorInvokeParams {
  connectorId: string;
  toolName: string;
  args?: Record<string, unknown>;
  accessToken: string;
  instanceUrl?: string;
  accountUrl?: string;
  apiBaseUrl?: string;
  allowPrivateVpc?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}

export interface BuiltInConnectorInvokeResult {
  ok: true;
  simulated: false;
  status: number;
  data: unknown;
}

export interface StartOAuthFlowParams {
  orgId: string;
  userId: string;
  connectorId: string;
  redirectUri: string;
  clientId: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  scope?: string;
  instanceUrl?: string;
  /** Optional expected public origin for the Workforce callback URL (H-11 redirectUri validation). */
  expectedRedirectOrigin?: string;
  /** Optional operator-approved OAuth host allowlist patterns (e.g. self-hosted IdP/SaaS). */
  allowedOAuthHosts?: string[];
  nowMs?: number;
  ttlMs?: number;
}

export interface StartOAuthFlowResult {
  authorizeUrl: string;
  state: string;
  expiresAt: number;
}

export interface CompleteOAuthCallbackParams {
  state: string;
  code: string;
  clientSecret?: string;
  expectedUserId?: string;
  nowMs?: number;
  fetchImpl?: typeof fetch;
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}

export interface CompleteOAuthCallbackResult {
  ok: true;
  orgId: string;
  userId: string;
  connectorId: string;
  scopes: string[];
  expiresAt: number;
  instanceUrl?: string;
}

export interface ExportConnectorStateOptions {
  /** Include persisted OAuth userTokens and sharedCredentials in exported state. Default: false. */
  includeTokens?: boolean;
  /** Optional encryption key to encrypt exported token maps using AES-256-GCM. */
  encryptionKey?: string;
}

export interface ImportConnectorStateOptions {
  /** Optional decryption key for `encryptedUserTokens` / `encryptedSharedCredentials`. */
  encryptionKey?: string;
}

export interface ExportedConnectorState {
  customConnectors: EnterpriseConnectorDef[];
  enabledOverrides: Record<string, boolean>;
  userConnections: string[];
  botGrants: string[];
  botToolScopes: Record<string, string[]>;
  accessRequests: AccessRequest[];
  connectorConfigs?: Record<string, ConnectorInstanceConfig>;
  userTokens?: Record<string, ConnectorTokenRecord>;
  encryptedUserTokens?: EncryptedTokenBlob;
  sharedCredentials?: Record<string, SharedCredentialRecord>;
  encryptedSharedCredentials?: EncryptedTokenBlob;
}

interface PendingOAuthFlow {
  orgId: string;
  userId: string;
  connectorId: string;
  redirectUri: string;
  clientId: string;
  tokenEndpoint: string;
  scope?: string;
  instanceUrl?: string;
  codeVerifier: string;
  createdAt: number;
  expiresAt: number;
}

const DEFAULT_OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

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
      { name: 'm365.calendar.read', description: 'Read calendar events via Microsoft Graph', effect: 'read' },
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
      { name: 'gws.gmail.list', description: 'List Gmail messages', effect: 'read' },
      { name: 'gws.gmail.send', description: 'Send Gmail message', effect: 'write' },
      { name: 'gws.calendar.list', description: 'List Google Calendar events', effect: 'read' },
      { name: 'gws.drive.search', description: 'Search Google Drive files', effect: 'read' },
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
      { name: 'salesforce.account.query', description: 'Query CRM accounts via SOQL', effect: 'read' },
      { name: 'salesforce.opportunity.read', description: 'Read CRM opportunity', effect: 'read' },
      { name: 'salesforce.opportunity.update', description: 'Update CRM opportunity fields', effect: 'write' },
      { name: 'salesforce.case.create', description: 'Create CRM support case', effect: 'write' },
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
      { name: 'jira.issue.transition', description: 'Transition Jira issue workflow status', effect: 'write' },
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
      { name: 'github.issue.create', description: 'Create GitHub issue', effect: 'write' },
      { name: 'github.pr.merge', description: 'Merge pull request', effect: 'write' },
    ],
  },
  {
    id: 'snowflake',
    name: 'Snowflake Data Cloud',
    category: 'data',
    authMode: 'shared_service_account',
    enabled: false,
    tools: [
      { name: 'snowflake.sql.query', description: 'Run read-only SQL query with row limits', effect: 'read' },
      { name: 'snowflake.tables.list', description: 'List tables in Snowflake database or schema', effect: 'read' },
    ],
  },
];

/** Short-name aliases mapped to canonical built-in tool names for ergonomic invocation. */
const BUILTIN_TOOL_ALIASES: Record<string, Record<string, string>> = {
  github: {
    list_prs: 'github.pr.list',
    create_issue: 'github.issue.create',
    merge_pr: 'github.pr.merge',
  },
  slack: {
    read_channel: 'slack.channel.read',
    post_message: 'slack.message.post',
  },
  jira: {
    search_issues: 'jira.issue.search',
    create_issue: 'jira.issue.create',
    transition_issue: 'jira.issue.transition',
  },
  salesforce: {
    query_accounts: 'salesforce.account.query',
    read_opportunity: 'salesforce.opportunity.read',
    update_opportunity: 'salesforce.opportunity.update',
    create_case: 'salesforce.case.create',
  },
  m365: {
    list_messages: 'm365.mail.read',
    send_mail: 'm365.mail.send',
    read_calendar: 'm365.calendar.read',
    search_sharepoint: 'm365.sharepoint.search',
  },
  google_workspace: {
    list_emails: 'gws.gmail.list',
    send_email: 'gws.gmail.send',
    list_events: 'gws.calendar.list',
    search_drive: 'gws.drive.search',
  },
  snowflake: {
    run_query: 'snowflake.sql.query',
    list_tables: 'snowflake.tables.list',
  },
};

const BUILTIN_CONNECTOR_IDS = new Set(BUILTIN_ENTERPRISE_CONNECTORS.map((c) => c.id));

function canonicalizeBuiltInToolName(connectorId: string, toolName: string): string {
  return BUILTIN_TOOL_ALIASES[connectorId]?.[toolName] ?? toolName;
}

function normalizeHost(host: string): string {
  return host.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function encryptTokenMap<T>(data: T, encryptionKey: string, aadLabel: string): EncryptedTokenBlob {
  const key = createHash('sha256').update(encryptionKey, 'utf8').digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aadLabel, 'utf8'));
  const enc = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: enc.toString('base64'),
  };
}

function decryptTokenMap<T>(blob: EncryptedTokenBlob, encryptionKey: string, aadLabel: string): T {
  try {
    const key = createHash('sha256').update(encryptionKey, 'utf8').digest();
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
    decipher.setAAD(Buffer.from(aadLabel, 'utf8'));
    decipher.setAuthTag(Buffer.from(blob.tag, 'base64'));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(blob.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    return JSON.parse(dec) as T;
  } catch {
    throw new Error('CONNECTOR_STATE_DECRYPT_FAILED: Unable to decrypt persisted connector token state.');
  }
}

function isLocalhostMcpAllowed(explicit?: boolean): boolean {
  if (typeof explicit === 'boolean') return explicit;
  return process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP === 'true';
}

const BUILTIN_OAUTH_HOST_PATTERNS: Record<string, readonly string[]> = {
  m365: ['login.microsoftonline.com', 'login.microsoftonline.us', 'login.chinacloudapi.cn', 'login.windows.net'],
  google_workspace: ['accounts.google.com', 'oauth2.googleapis.com', 'www.googleapis.com'],
  slack: ['slack.com', '*.slack.com'],
  salesforce: ['login.salesforce.com', 'test.salesforce.com', '*.salesforce.com', '*.force.com'],
  jira: ['auth.atlassian.com', 'api.atlassian.com', '*.atlassian.com', '*.atlassian.net'],
  github: ['github.com', '*.github.com'],
  snowflake: ['*.snowflakecomputing.com'],
};

function hostMatchesPattern(host: string, pattern: string): boolean {
  const h = normalizeHost(host);
  const p = normalizeHost(pattern);
  if (!h || !p || p === '*') return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // '.example.com'
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === p;
}

export function assertAllowedConnectorOAuthHost(
  connectorId: string,
  hostname: string,
  extraAllowedHosts: string[] = [],
): void {
  const host = normalizeHost(hostname);
  const patterns: string[] = [];
  const builtin = BUILTIN_OAUTH_HOST_PATTERNS[connectorId];
  if (builtin) patterns.push(...builtin);
  for (const extra of extraAllowedHosts) {
    if (extra && extra.trim()) patterns.push(extra.trim());
  }
  const envAllowed = (process.env.GRANTBOUND_OAUTH_ALLOWED_HOSTS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  patterns.push(...envAllowed);

  if (patterns.length === 0) {
    throw new Error(
      `OAUTH_ENDPOINT_HOST_DENIED: No trusted OAuth host allowlist is configured for connector "${connectorId}".`,
    );
  }
  if (!patterns.some((pat) => hostMatchesPattern(host, pat))) {
    throw new Error(
      `OAUTH_ENDPOINT_HOST_DENIED: OAuth endpoint host "${host}" is not permitted for connector "${connectorId}".`,
    );
  }
}

const SNOWFLAKE_FORBIDDEN_SQL_KEYWORDS = new Set([
  'INSERT',
  'UPDATE',
  'DELETE',
  'MERGE',
  'UPSERT',
  'DROP',
  'ALTER',
  'CREATE',
  'TRUNCATE',
  'GRANT',
  'REVOKE',
  'COPY',
  'PUT',
  'CALL',
  'EXEC',
  'EXECUTE',
  'UNDROP',
  'BEGIN',
  'COMMIT',
  'ROLLBACK',
  'REMOVE',
  'RM',
  'UNSET',
]);

const SNOWFLAKE_ALLOWED_LEADING_KEYWORDS = new Set([
  'SELECT',
  'WITH',
  'EXPLAIN',
  'SHOW',
  'DESCRIBE',
  'DESC',
]);

/**
 * Validates that a Snowflake SQL query is strictly a single read-only statement
 * (SELECT/WITH/EXPLAIN/SHOW/DESCRIBE), strips comments safely, blocks statement chaining
 * and DML/DDL/procedure execution, and enforces a bounded row limit.
 */
export function assertReadOnlySnowflakeSql(rawStatement: string, rowLimit = 500): string {
  const trimmed = rawStatement.trim();
  if (!trimmed) {
    throw new Error('SNOWFLAKE_SQL_EMPTY: SQL statement must not be empty.');
  }
  if (trimmed.length > 32_768) {
    throw new Error('SNOWFLAKE_SQL_TOO_LARGE: SQL statement exceeds maximum permitted length.');
  }

  // Lexer pass: strip comments, neutralize string literals, reject dollar-quoting, nested/unterminated comments,
  // unterminated strings, and multi-statement semicolons.
  let cleaned = '';
  let strippedOriginal = '';
  let i = 0;
  const n = trimmed.length;
  let seenSemicolon = false;

  while (i < n) {
    const ch = trimmed[i]!;
    const next = i + 1 < n ? trimmed[i + 1] : '';

    // Line comments: -- ... or // ...
    if ((ch === '-' && next === '-') || (ch === '/' && next === '/')) {
      i += 2;
      while (i < n && trimmed[i] !== '\n') i++;
      cleaned += ' ';
      strippedOriginal += ' ';
      continue;
    }

    // Block comments: /* ... */ (reject nested or unterminated)
    if (ch === '/' && next === '*') {
      i += 2;
      let closed = false;
      while (i < n) {
        if (trimmed[i] === '/' && trimmed[i + 1] === '*') {
          throw new Error('SNOWFLAKE_SQL_FORBIDDEN: Nested block comments are not permitted.');
        }
        if (trimmed[i] === '*' && trimmed[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error('SNOWFLAKE_SQL_FORBIDDEN: Unterminated block comment.');
      }
      cleaned += ' ';
      strippedOriginal += ' ';
      continue;
    }

    // Dollar-quoted strings/blocks (used in stored procedures & anonymous Snowflake Scripting blocks)
    if (ch === '$' && next === '$') {
      throw new Error('SNOWFLAKE_SQL_FORBIDDEN: Dollar-quoted SQL blocks are not permitted in read-only queries.');
    }

    // Single-quoted string literal
    if (ch === "'") {
      if (seenSemicolon) {
        throw new Error('SNOWFLAKE_SQL_MULTI_STATEMENT_DENIED: Multiple SQL statements are forbidden.');
      }
      let literal = "'";
      i++;
      let closed = false;
      while (i < n) {
        const c = trimmed[i]!;
        literal += c;
        if (c === '\\' && i + 1 < n) {
          i++;
          literal += trimmed[i]!;
          i++;
          continue;
        }
        if (c === "'") {
          if (trimmed[i + 1] === "'") {
            literal += "'";
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error('SNOWFLAKE_SQL_FORBIDDEN: Unterminated string literal.');
      }
      cleaned += " '' ";
      strippedOriginal += literal;
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      if (seenSemicolon) {
        throw new Error('SNOWFLAKE_SQL_MULTI_STATEMENT_DENIED: Multiple SQL statements are forbidden.');
      }
      let ident = '"';
      i++;
      let closed = false;
      while (i < n) {
        const c = trimmed[i]!;
        ident += c;
        if (c === '"') {
          if (trimmed[i + 1] === '"') {
            ident += '"';
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new Error('SNOWFLAKE_SQL_FORBIDDEN: Unterminated quoted identifier.');
      }
      cleaned += ' "ident" ';
      strippedOriginal += ident;
      continue;
    }

    if (ch === ';') {
      if (seenSemicolon) {
        throw new Error('SNOWFLAKE_SQL_MULTI_STATEMENT_DENIED: Multiple SQL statements are forbidden.');
      }
      seenSemicolon = true;
      i++;
      continue;
    }

    if (!/\s/.test(ch) && seenSemicolon) {
      throw new Error('SNOWFLAKE_SQL_MULTI_STATEMENT_DENIED: Multiple SQL statements are forbidden.');
    }

    cleaned += ch;
    strippedOriginal += ch;
    i++;
  }

  const normalizedCleaned = cleaned.trim();
  if (!normalizedCleaned) {
    throw new Error('SNOWFLAKE_SQL_EMPTY: SQL statement contains no executable query.');
  }

  // Extract unquoted word tokens (including SYSTEM$ prefixed system functions)
  const leadingStripped = normalizedCleaned.replace(/^\(+\s*/, '');
  const firstWordMatch = leadingStripped.match(/^([A-Za-z_][A-Za-z0-9_$]*)/);
  const leadingKeyword = firstWordMatch?.[1]?.toUpperCase() ?? '';
  if (!SNOWFLAKE_ALLOWED_LEADING_KEYWORDS.has(leadingKeyword)) {
    throw new Error(
      `SNOWFLAKE_SQL_WRITE_DENIED: Only read-only SELECT/WITH/EXPLAIN/SHOW/DESCRIBE statements are permitted (got "${leadingKeyword || 'unknown'}").`,
    );
  }

  // If EXPLAIN, verify the explained statement itself starts with SELECT or WITH
  if (leadingKeyword === 'EXPLAIN') {
    const afterExplain = leadingStripped
      .slice('EXPLAIN'.length)
      .replace(/^\s+USING\s+(?:TEXT|JSON|TABULAR)\b/i, '')
      .trim()
      .replace(/^\(+\s*/, '');
    const innerKeyword = afterExplain.match(/^([A-Za-z_][A-Za-z0-9_$]*)/)?.[1]?.toUpperCase() ?? '';
    if (innerKeyword !== 'SELECT' && innerKeyword !== 'WITH') {
      throw new Error(
        `SNOWFLAKE_SQL_WRITE_DENIED: EXPLAIN is only permitted on SELECT/WITH queries (got "${innerKeyword || 'unknown'}").`,
      );
    }
  }

  const tokens = normalizedCleaned.match(/[A-Za-z_][A-Za-z0-9_$]*/g) ?? [];
  for (const tok of tokens) {
    const upper = tok.toUpperCase();
    if (SNOWFLAKE_FORBIDDEN_SQL_KEYWORDS.has(upper) || upper.startsWith('SYSTEM$')) {
      throw new Error(
        `SNOWFLAKE_SQL_WRITE_DENIED: Forbidden SQL keyword or system function "${upper}" in read-only query.`,
      );
    }
  }

  let safeStatement = strippedOriginal.trim();
  const boundedLimit = Math.max(1, Math.min(Math.floor(rowLimit), 1000));
  if (leadingKeyword === 'SELECT' || leadingKeyword === 'WITH') {
    const limitMatch = safeStatement.match(/\bLIMIT\s+(\d+)\s*$/i);
    if (limitMatch?.[1]) {
      const existingLimit = Number.parseInt(limitMatch[1], 10);
      if (Number.isFinite(existingLimit) && existingLimit > boundedLimit) {
        safeStatement = safeStatement.replace(/\bLIMIT\s+\d+\s*$/i, `LIMIT ${boundedLimit}`);
      }
    } else if (!/\bTOP\s+\d+\b/i.test(normalizedCleaned) && !/\bFETCH\s+(?:FIRST|NEXT)\s+\d+\b/i.test(normalizedCleaned)) {
      safeStatement = `${safeStatement} LIMIT ${boundedLimit}`;
    }
  }

  return safeStatement;
}

export function assertSafeMcpUrl(rawUrl: string, opts: { allowHttpLoopback?: boolean } = {}): URL {
  const allowHttpLoopback = isLocalhostMcpAllowed(opts.allowHttpLoopback);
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
  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error('MCP_INVALID_URL: Missing hostname.');
  }
  if (isCloudMetadataHost(host)) {
    throw new Error('MCP_SSRF_IMDS_BLOCKED: Cloud metadata URLs are forbidden.');
  }
  const loopback = isLoopbackHost(host);
  if (parsed.protocol !== 'https:' && !(allowHttpLoopback && loopback)) {
    throw new Error('MCP_HTTPS_REQUIRED: Outbound endpoints must use HTTPS.');
  }
  if (!allowHttpLoopback && (isPrivateOrLoopbackHost(host) || isMulticastOrReservedHost(host))) {
    throw new Error('MCP_SSRF_PRIVATE_BLOCKED: Private or loopback network addresses are not permitted.');
  }
  if (!loopback && (isPrivateOrLoopbackHost(host) || isMulticastOrReservedHost(host))) {
    throw new Error('MCP_SSRF_PRIVATE_BLOCKED: Private network addresses are not permitted for custom MCP servers.');
  }
  return parsed;
}

/**
 * DNS-pinned SSRF guard for custom MCP servers, OAuth token endpoints, and tenant-specific SaaS URLs.
 * Blocks cloud metadata (IMDS), loopback (unless explicitly allowed), private RFC1918 networks (unless `allowPrivateVpc`),
 * IPv6 special/transition ranges (6to4, Teredo, NAT64, ULA, link-local),
 * and FAILS CLOSED on DNS resolution errors instead of falling open.
 */
export async function assertSafeMcpUrlWithDns(
  rawUrl: string,
  opts: AssertSafeMcpUrlOptions = {},
): Promise<URL> {
  const allowHttpLoopback = isLocalhostMcpAllowed(opts.allowHttpLoopback);
  const allowPrivateVpc = opts.allowPrivateVpc ?? false;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('MCP_INVALID_URL: Invalid outbound URL.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`MCP_PROTOCOL_DENIED: Unsupported protocol "${parsed.protocol}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('MCP_CREDENTIALS_DENIED: Embedded credentials in URLs are forbidden.');
  }
  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error('MCP_INVALID_URL: Missing hostname.');
  }
  if (isCloudMetadataHost(host)) {
    throw new Error('MCP_SSRF_IMDS_BLOCKED: Cloud metadata URLs are forbidden.');
  }
  const loopback = isLoopbackHost(host);
  if (parsed.protocol !== 'https:' && !(allowHttpLoopback && loopback)) {
    throw new Error('MCP_HTTPS_REQUIRED: Outbound endpoints must use HTTPS.');
  }
  if (isMulticastOrReservedHost(host)) {
    throw new Error('MCP_SSRF_PRIVATE_BLOCKED: Reserved or multicast network addresses are not permitted.');
  }
  if (!allowPrivateVpc && isPrivateOrLoopbackHost(host) && !(allowHttpLoopback && loopback)) {
    throw new Error('MCP_SSRF_PRIVATE_BLOCKED: Private or loopback network addresses are not permitted.');
  }

  if (isIP(host) === 0 && !loopback) {
    let records: Array<{ address: string }>;
    try {
      records = opts.dnsLookup
        ? await opts.dnsLookup(host)
        : await dnsLookupPromises(host, { all: true });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`MCP_SSRF_DNS_RESOLUTION_FAILED: Failed to resolve hostname "${host}" (fail-closed): ${msg}`);
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(`MCP_SSRF_DNS_RESOLUTION_FAILED: No DNS records returned for hostname "${host}" (fail-closed).`);
    }
    for (const rec of records) {
      if (isCloudMetadataHost(rec.address)) {
        throw new Error('MCP_SSRF_DNS_IMDS_BLOCKED: Hostname resolved to a cloud metadata address.');
      }
      if (isMulticastOrReservedHost(rec.address)) {
        throw new Error('MCP_SSRF_DNS_PRIVATE_BLOCKED: Hostname resolved to a reserved or multicast IP address.');
      }
      if (!allowPrivateVpc && isPrivateOrLoopbackHost(rec.address)) {
        throw new Error('MCP_SSRF_DNS_PRIVATE_BLOCKED: Hostname resolved to a private or loopback IP address.');
      }
    }
  }

  return parsed;
}

function asString(value: unknown): string | undefined {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  return undefined;
}

function asPositiveInt(value: unknown, fallback: number, max = 500): number {
  const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(Math.floor(n), max);
}

function sanitizeHeaderValue(raw: string): string {
  return raw.replace(/[\r\n]+/g, ' ').trim();
}

function sanitizeUpstreamErrorDetail(raw: string): string {
  return raw.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 200);
}

function assertSafeSqlIdentifier(ident: string, label: string): string {
  const trimmed = ident.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_$]*$/.test(trimmed)) {
    throw new Error(`CONNECTOR_INVALID_ARGS: Invalid Snowflake ${label} identifier "${trimmed}".`);
  }
  return trimmed;
}

function resolveTenantBaseUrl(
  connectorId: string,
  params: BuiltInConnectorInvokeParams,
  _args: Record<string, unknown>,
  label: string,
): string {
  const raw = asString(params.instanceUrl) ?? asString(params.accountUrl);
  if (!raw) {
    throw new Error(
      `CONNECTOR_CONFIG_MISSING: Connector "${connectorId}" requires ${label} (configure via token record or admin connector config).`,
    );
  }
  return raw.replace(/\/+$/, '');
}

async function executePinnedConnectorFetch(
  url: string,
  init: RequestInit,
  opts: {
    allowHttpLoopback?: boolean;
    allowPrivateVpc?: boolean;
    fetchImpl?: typeof fetch;
    dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
  },
): Promise<Response> {
  const validated = await assertSafeMcpUrlWithDns(url, {
    allowHttpLoopback: opts.allowHttpLoopback,
    allowPrivateVpc: opts.allowPrivateVpc,
    dnsLookup: opts.dnsLookup,
  });
  if (opts.fetchImpl) {
    return opts.fetchImpl(validated.toString(), init);
  }
  return ssrfSafeFetch(validated.toString(), init, {
    allowHttpLoopback: isLocalhostMcpAllowed(opts.allowHttpLoopback),
    allowPrivateVpc: opts.allowPrivateVpc ?? false,
    dnsLookup: opts.dnsLookup,
    maxRedirects: 0,
  });
}

async function executeUpstreamJsonRequest(params: {
  connectorId: string;
  toolName: string;
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  headers: Record<string, string>;
  body?: unknown;
  allowPrivateVpc?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}): Promise<BuiltInConnectorInvokeResult> {
  const init: RequestInit = {
    method: params.method,
    headers: params.headers,
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  };
  if (params.body !== undefined) {
    init.body = typeof params.body === 'string' ? params.body : JSON.stringify(params.body);
  }
  const res = await executePinnedConnectorFetch(params.url, init, {
    allowHttpLoopback: false,
    allowPrivateVpc: params.allowPrivateVpc ?? false,
    fetchImpl: params.fetchImpl,
    dnsLookup: params.dnsLookup,
  });
  const contentType = res.headers.get('content-type')?.toLowerCase() ?? '';
  let data: unknown = null;
  if (res.status !== 204) {
    const rawText = await res.text();
    if (rawText.length > 0) {
      if (contentType.includes('json')) {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = rawText;
        }
      } else {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = rawText;
        }
      }
    }
  }
  if (!res.ok) {
    const detail = sanitizeUpstreamErrorDetail(
      typeof data === 'string' ? data : data ? JSON.stringify(data) : res.statusText,
    );
    throw new Error(
      `CONNECTOR_UPSTREAM_HTTP_${res.status}: ${params.connectorId} (${params.toolName}) returned HTTP ${res.status}${detail ? `: ${detail}` : ''}`,
    );
  }
  return {
    ok: true,
    simulated: false,
    status: res.status,
    data,
  };
}

function extractOwnerRepo(args: Record<string, unknown>): { owner?: string; repo?: string } {
  const directOwner = asString(args.owner);
  const directRepo = asString(args.repo);
  if (directOwner && directRepo) return { owner: directOwner, repo: directRepo };
  const combined = asString(args.repository) ?? asString(args.repoFullName);
  if (combined && combined.includes('/')) {
    const [owner, repo] = combined.split('/', 2);
    if (owner && repo) return { owner: owner.trim(), repo: repo.trim() };
  }
  return { owner: directOwner, repo: directRepo };
}

/**
 * Executes a real upstream SaaS REST API call for any of the 7 built-in enterprise connectors:
 * `github`, `slack`, `jira`, `salesforce`, `m365`, `google_workspace`, and `snowflake`.
 * Every outbound URL (including tenant-specific `instanceUrl`/`accountUrl`) is SSRF-validated
 * via `assertSafeMcpUrlWithDns` with `redirect: 'error'`.
 */
export async function invokeBuiltInConnector(
  params: BuiltInConnectorInvokeParams,
): Promise<BuiltInConnectorInvokeResult> {
  if (!params.accessToken || !params.accessToken.trim()) {
    throw new Error(`CONNECTOR_NOT_CONNECTED: Connector "${params.connectorId}" requires a non-empty access token.`);
  }
  const args = params.args ?? {};
  const canonicalTool = canonicalizeBuiltInToolName(params.connectorId, params.toolName);
  const common = {
    connectorId: params.connectorId,
    toolName: params.toolName,
    allowPrivateVpc: params.allowPrivateVpc,
    fetchImpl: params.fetchImpl,
    dnsLookup: params.dnsLookup,
  };

  // 1. GitHub REST API v3
  if (params.connectorId === 'github') {
    const base = (asString(params.apiBaseUrl) ?? 'https://api.github.com').replace(/\/+$/, '');
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Grantbound-Workforce-Connectors/0.2',
    };
    const { owner, repo } = extractOwnerRepo(args);

    if (canonicalTool === 'github.pr.list') {
      if (!owner || !repo) {
        throw new Error('CONNECTOR_INVALID_ARGS: github list_prs requires owner and repo (or repository: "owner/repo").');
      }
      const query = new URLSearchParams();
      query.set('state', asString(args.state) ?? 'open');
      if (args.per_page !== undefined || args.perPage !== undefined) {
        query.set('per_page', String(asPositiveInt(args.per_page ?? args.perPage, 30, 100)));
      }
      if (args.page !== undefined) query.set('page', String(asPositiveInt(args.page, 1, 1000)));
      if (asString(args.head)) query.set('head', asString(args.head)!);
      if (asString(args.base)) query.set('base', asString(args.base)!);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls?${query.toString()}`,
        headers,
      });
    }

    if (canonicalTool === 'github.issue.create') {
      if (!owner || !repo || !asString(args.title)) {
        throw new Error('CONNECTOR_INVALID_ARGS: github create_issue requires owner, repo, and title.');
      }
      const body: Record<string, unknown> = { title: asString(args.title) };
      if (args.body !== undefined) body.body = String(args.body);
      if (Array.isArray(args.labels)) body.labels = args.labels;
      if (Array.isArray(args.assignees)) body.assignees = args.assignees;
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues`,
        headers: { ...headers, 'Content-Type': 'application/json' },
        body,
      });
    }

    if (canonicalTool === 'github.pr.merge') {
      const pullNumber = asString(args.pullNumber ?? args.pull_number ?? args.prNumber ?? args.number);
      if (!owner || !repo || !pullNumber) {
        throw new Error('CONNECTOR_INVALID_ARGS: github merge_pr requires owner, repo, and pullNumber.');
      }
      const body: Record<string, unknown> = {};
      if (asString(args.commitTitle ?? args.commit_title)) body.commit_title = asString(args.commitTitle ?? args.commit_title);
      if (asString(args.commitMessage ?? args.commit_message)) body.commit_message = asString(args.commitMessage ?? args.commit_message);
      if (asString(args.mergeMethod ?? args.merge_method)) body.merge_method = asString(args.mergeMethod ?? args.merge_method);
      if (asString(args.sha)) body.sha = asString(args.sha);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'PUT',
        url: `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${encodeURIComponent(pullNumber)}/merge`,
        headers: { ...headers, 'Content-Type': 'application/json' },
        body,
      });
    }

    // Generic GitHub fallback using owner/repo or relative path
    const relPath = asString(args.path);
    if (relPath) {
      if (!relPath.startsWith('/') || relPath.includes('..') || relPath.includes('://')) {
        throw new Error('CONNECTOR_INVALID_ARGS: GitHub fallback path must be a safe relative path starting with "/".');
      }
      const methodRaw = (asString(args.method) ?? 'GET').toUpperCase();
      const method = (['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(methodRaw) ? methodRaw : 'GET') as
        | 'GET'
        | 'POST'
        | 'PUT'
        | 'PATCH'
        | 'DELETE';
      return executeUpstreamJsonRequest({
        ...common,
        method,
        url: `${base}${relPath}`,
        headers: args.body !== undefined ? { ...headers, 'Content-Type': 'application/json' } : headers,
        body: args.body,
      });
    }
    if (owner && repo) {
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
        headers,
      });
    }
    return executeUpstreamJsonRequest({
      ...common,
      method: 'GET',
      url: `${base}/user`,
      headers,
    });
  }

  // 2. Slack Web API
  if (params.connectorId === 'slack') {
    const base = 'https://slack.com/api';
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
    };
    let result: BuiltInConnectorInvokeResult;

    if (canonicalTool === 'slack.channel.read') {
      const channel = asString(args.channel ?? args.channelId ?? args.channel_id);
      if (!channel) {
        throw new Error('CONNECTOR_INVALID_ARGS: slack read_channel requires channel.');
      }
      const query = new URLSearchParams({
        channel,
        limit: String(asPositiveInt(args.limit, 50, 200)),
      });
      if (asString(args.oldest)) query.set('oldest', asString(args.oldest)!);
      if (asString(args.latest)) query.set('latest', asString(args.latest)!);
      if (asString(args.cursor)) query.set('cursor', asString(args.cursor)!);
      result = await executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/conversations.history?${query.toString()}`,
        headers,
      });
    } else if (canonicalTool === 'slack.message.post') {
      const channel = asString(args.channel ?? args.channelId ?? args.channel_id);
      const text = asString(args.text ?? args.message);
      if (!channel || (!text && !Array.isArray(args.blocks))) {
        throw new Error('CONNECTOR_INVALID_ARGS: slack post_message requires channel and text (or blocks).');
      }
      const body: Record<string, unknown> = { channel };
      if (text) body.text = text;
      if (asString(args.thread_ts ?? args.threadTs)) body.thread_ts = asString(args.thread_ts ?? args.threadTs);
      if (Array.isArray(args.blocks)) body.blocks = args.blocks;
      result = await executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/chat.postMessage`,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' },
        body,
      });
    } else {
      const method = asString(args.apiMethod) ?? 'conversations.list';
      if (!/^[a-zA-Z0-9._-]+$/.test(method)) {
        throw new Error('CONNECTOR_INVALID_ARGS: Invalid Slack API method name.');
      }
      result = await executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/${method}`,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' },
        body: args.payload ?? {},
      });
    }

    if (result.data && typeof result.data === 'object' && (result.data as { ok?: boolean }).ok === false) {
      const errCode = (result.data as { error?: string }).error ?? 'unknown_error';
      throw new Error(`CONNECTOR_UPSTREAM_ERROR: slack (${params.toolName}) returned API error "${errCode}".`);
    }
    return result;
  }

  // 3. Jira Cloud / Server REST API v3
  if (params.connectorId === 'jira') {
    const base = resolveTenantBaseUrl('jira', params, args, 'instanceUrl');
    const authHeader =
      args.authType === 'basic' && asString(args.email)
        ? `Basic ${Buffer.from(`${asString(args.email)}:${params.accessToken}`, 'utf8').toString('base64')}`
        : `Bearer ${params.accessToken}`;
    const headers: Record<string, string> = {
      Authorization: authHeader,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    if (canonicalTool === 'jira.issue.search') {
      const query = new URLSearchParams();
      query.set('jql', asString(args.jql ?? args.query) ?? 'ORDER BY updated DESC');
      query.set('maxResults', String(asPositiveInt(args.maxResults ?? args.limit, 25, 100)));
      if (args.startAt !== undefined) query.set('startAt', String(Math.max(0, Math.floor(Number(args.startAt) || 0))));
      if (Array.isArray(args.fields)) query.set('fields', args.fields.map(String).join(','));
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/rest/api/3/search?${query.toString()}`,
        headers,
      });
    }

    if (canonicalTool === 'jira.issue.create') {
      let fields: Record<string, unknown>;
      if (args.fields && typeof args.fields === 'object' && !Array.isArray(args.fields)) {
        fields = args.fields as Record<string, unknown>;
      } else {
        const projectKey = asString(args.projectKey ?? args.project);
        const summary = asString(args.summary);
        if (!projectKey || !summary) {
          throw new Error('CONNECTOR_INVALID_ARGS: jira create_issue requires fields or (projectKey and summary).');
        }
        fields = {
          project: { key: projectKey },
          summary,
          issuetype: { name: asString(args.issueType ?? args.issuetype) ?? 'Task' },
        };
        if (args.description !== undefined) {
          fields.description =
            typeof args.description === 'string'
              ? {
                  type: 'doc',
                  version: 1,
                  content: [{ type: 'paragraph', content: [{ type: 'text', text: args.description }] }],
                }
              : args.description;
        }
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/rest/api/3/issue`,
        headers,
        body: { fields },
      });
    }

    if (canonicalTool === 'jira.issue.transition') {
      const issueKey = asString(args.issueKey ?? args.issueIdOrKey ?? args.key ?? args.issueId);
      const transitionId =
        asString(args.transitionId) ??
        (args.transition && typeof args.transition === 'object'
          ? asString((args.transition as { id?: unknown }).id)
          : undefined);
      if (!issueKey || !transitionId) {
        throw new Error('CONNECTOR_INVALID_ARGS: jira transition_issue requires issueKey and transitionId.');
      }
      const body: Record<string, unknown> = { transition: { id: transitionId } };
      if (args.fields && typeof args.fields === 'object') body.fields = args.fields;
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/rest/api/3/issue/${encodeURIComponent(issueKey)}/transitions`,
        headers,
        body,
      });
    }

    throw new Error(`CONNECTOR_TOOL_NOT_FOUND: Unsupported Jira tool "${params.toolName}".`);
  }

  // 4. Salesforce REST API v60.0
  if (params.connectorId === 'salesforce') {
    const base = resolveTenantBaseUrl('salesforce', params, args, 'instanceUrl');
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    if (canonicalTool === 'salesforce.account.query') {
      let soql = asString(args.soql ?? args.query);
      if (!soql) {
        const searchName = asString(args.name ?? args.search);
        if (searchName) {
          const escaped = searchName.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
          soql = `SELECT Id, Name, Industry, Type FROM Account WHERE Name LIKE '%${escaped}%' LIMIT 50`;
        } else {
          soql = 'SELECT Id, Name, Industry, Type FROM Account LIMIT 50';
        }
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/services/data/v60.0/query?q=${encodeURIComponent(soql)}`,
        headers,
      });
    }

    if (canonicalTool === 'salesforce.opportunity.read') {
      const oppId = asString(args.opportunityId ?? args.id);
      if (oppId) {
        return executeUpstreamJsonRequest({
          ...common,
          method: 'GET',
          url: `${base}/services/data/v60.0/sobjects/Opportunity/${encodeURIComponent(oppId)}`,
          headers,
        });
      }
      const soql =
        asString(args.soql ?? args.query) ??
        'SELECT Id, Name, StageName, Amount, CloseDate FROM Opportunity LIMIT 50';
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/services/data/v60.0/query?q=${encodeURIComponent(soql)}`,
        headers,
      });
    }

    if (canonicalTool === 'salesforce.opportunity.update') {
      const oppId = asString(args.opportunityId ?? args.id);
      if (!oppId) {
        throw new Error('CONNECTOR_INVALID_ARGS: salesforce update_opportunity requires opportunityId (or id).');
      }
      let fields: Record<string, unknown>;
      if (args.fields && typeof args.fields === 'object' && !Array.isArray(args.fields)) {
        fields = args.fields as Record<string, unknown>;
      } else {
        fields = {};
        for (const [k, v] of Object.entries(args)) {
          if (k === 'opportunityId' || k === 'id' || k === 'instanceUrl') continue;
          fields[k] = v;
        }
      }
      const res = await executeUpstreamJsonRequest({
        ...common,
        method: 'PATCH',
        url: `${base}/services/data/v60.0/sobjects/Opportunity/${encodeURIComponent(oppId)}`,
        headers,
        body: fields,
      });
      return {
        ...res,
        data: res.data ?? { id: oppId, updated: true },
      };
    }

    if (canonicalTool === 'salesforce.case.create') {
      let body: Record<string, unknown>;
      if (args.fields && typeof args.fields === 'object' && !Array.isArray(args.fields)) {
        body = args.fields as Record<string, unknown>;
      } else {
        const subject = asString(args.Subject ?? args.subject);
        if (!subject) {
          throw new Error('CONNECTOR_INVALID_ARGS: salesforce create_case requires Subject (or subject).');
        }
        body = { Subject: subject };
        if (asString(args.Description ?? args.description)) body.Description = asString(args.Description ?? args.description);
        if (asString(args.Priority ?? args.priority)) body.Priority = asString(args.Priority ?? args.priority);
        if (asString(args.Status ?? args.status)) body.Status = asString(args.Status ?? args.status);
        if (asString(args.AccountId ?? args.accountId)) body.AccountId = asString(args.AccountId ?? args.accountId);
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/services/data/v60.0/sobjects/Case`,
        headers,
        body,
      });
    }

    throw new Error(`CONNECTOR_TOOL_NOT_FOUND: Unsupported Salesforce tool "${params.toolName}".`);
  }

  // 5. Microsoft 365 (Microsoft Graph API v1.0)
  if (params.connectorId === 'm365') {
    const base = 'https://graph.microsoft.com/v1.0';
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    if (canonicalTool === 'm365.mail.read') {
      const messageId = asString(args.messageId ?? args.id);
      if (messageId) {
        return executeUpstreamJsonRequest({
          ...common,
          method: 'GET',
          url: `${base}/me/messages/${encodeURIComponent(messageId)}`,
          headers,
        });
      }
      const query = new URLSearchParams({
        $top: String(asPositiveInt(args.top ?? args.limit, 25, 100)),
      });
      if (asString(args.filter)) query.set('$filter', asString(args.filter)!);
      if (asString(args.search)) query.set('$search', `"${asString(args.search)!.replace(/"/g, '')}"`);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/me/messages?${query.toString()}`,
        headers,
      });
    }

    if (canonicalTool === 'm365.mail.send') {
      const subject = asString(args.subject);
      const bodyText = asString(args.body ?? args.content);
      const toRaw = args.to ?? args.toRecipients;
      const toList = Array.isArray(toRaw)
        ? toRaw.map((v) => (typeof v === 'string' ? v.trim() : '')).filter(Boolean)
        : typeof toRaw === 'string' && toRaw.trim()
          ? [toRaw.trim()]
          : [];
      if (!subject || !bodyText || toList.length === 0) {
        throw new Error('CONNECTOR_INVALID_ARGS: m365 send_mail requires to, subject, and body.');
      }
      const res = await executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/me/sendMail`,
        headers,
        body: {
          message: {
            subject,
            body: {
              contentType: asString(args.contentType) ?? 'Text',
              content: bodyText,
            },
            toRecipients: toList.map((address) => ({ emailAddress: { address } })),
          },
          saveToSentItems: args.saveToSentItems !== false,
        },
      });
      return {
        ...res,
        data: res.data ?? { sent: true },
      };
    }

    if (canonicalTool === 'm365.calendar.read') {
      const start = asString(args.startDateTime ?? args.start);
      const end = asString(args.endDateTime ?? args.end);
      const top = String(asPositiveInt(args.top ?? args.limit, 25, 100));
      if (start && end) {
        const query = new URLSearchParams({ startDateTime: start, endDateTime: end, $top: top });
        return executeUpstreamJsonRequest({
          ...common,
          method: 'GET',
          url: `${base}/me/calendarView?${query.toString()}`,
          headers,
        });
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `${base}/me/events?$top=${top}`,
        headers,
      });
    }

    if (canonicalTool === 'm365.sharepoint.search') {
      const queryString = asString(args.query ?? args.q ?? args.queryString);
      if (!queryString) {
        throw new Error('CONNECTOR_INVALID_ARGS: m365 search_sharepoint requires query.');
      }
      const size = asPositiveInt(args.size ?? args.limit, 25, 100);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/search/query`,
        headers,
        body: {
          requests: [
            {
              entityTypes: Array.isArray(args.entityTypes) ? args.entityTypes : ['driveItem', 'listItem', 'site'],
              query: { queryString },
              from: 0,
              size,
            },
          ],
        },
      });
    }

    throw new Error(`CONNECTOR_TOOL_NOT_FOUND: Unsupported M365 tool "${params.toolName}".`);
  }

  // 6. Google Workspace APIs (Gmail, Calendar, Drive)
  if (params.connectorId === 'google_workspace') {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    if (canonicalTool === 'gws.gmail.list') {
      const query = new URLSearchParams({
        maxResults: String(asPositiveInt(args.maxResults ?? args.limit, 25, 100)),
      });
      if (asString(args.q ?? args.query)) query.set('q', asString(args.q ?? args.query)!);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `https://gmail.googleapis.com/gmail/v1/users/me/messages?${query.toString()}`,
        headers,
      });
    }

    if (canonicalTool === 'gws.gmail.send') {
      const to = asString(args.to);
      const subject = asString(args.subject);
      const bodyText = asString(args.body ?? args.text);
      if (!to || !subject || !bodyText) {
        throw new Error('CONNECTOR_INVALID_ARGS: google_workspace send_email requires to, subject, and body.');
      }
      const rfc2822 = [
        `To: ${sanitizeHeaderValue(to)}`,
        `Subject: ${sanitizeHeaderValue(subject)}`,
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset="UTF-8"',
        '',
        bodyText,
      ].join('\r\n');
      const raw = Buffer.from(rfc2822, 'utf8').toString('base64url');
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send',
        headers,
        body: { raw },
      });
    }

    if (canonicalTool === 'gws.calendar.list') {
      const calendarId = asString(args.calendarId) ?? 'primary';
      const query = new URLSearchParams({
        maxResults: String(asPositiveInt(args.maxResults ?? args.limit, 25, 250)),
        singleEvents: 'true',
      });
      if (asString(args.timeMin)) query.set('timeMin', asString(args.timeMin)!);
      if (asString(args.timeMax)) query.set('timeMax', asString(args.timeMax)!);
      if (asString(args.q ?? args.query)) query.set('q', asString(args.q ?? args.query)!);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(calendarId)}/events?${query.toString()}`,
        headers,
      });
    }

    if (canonicalTool === 'gws.drive.search') {
      const query = new URLSearchParams({
        pageSize: String(asPositiveInt(args.pageSize ?? args.limit, 25, 100)),
        fields: 'files(id,name,mimeType,modifiedTime,webViewLink)',
      });
      const rawQ = asString(args.q);
      const plainQuery = asString(args.query);
      if (rawQ) {
        query.set('q', rawQ);
      } else if (plainQuery) {
        const escaped = plainQuery.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
        query.set('q', `name contains '${escaped}' and trashed = false`);
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'GET',
        url: `https://www.googleapis.com/drive/v3/files?${query.toString()}`,
        headers,
      });
    }

    throw new Error(`CONNECTOR_TOOL_NOT_FOUND: Unsupported Google Workspace tool "${params.toolName}".`);
  }

  // 7. Snowflake SQL REST API v2
  if (params.connectorId === 'snowflake') {
    const base = resolveTenantBaseUrl('snowflake', params, args, 'accountUrl');
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Snowflake-Authorization-Token-Type': asString(args.tokenType) ?? 'OAUTH',
      'User-Agent': 'Grantbound-Workforce-Connectors/0.2',
    };

    const rowLimit = asPositiveInt(args.limit ?? args.maxRows ?? args.rowsPerResultSet, 500, 1000);
    const buildStatementBody = (statement: string): Record<string, unknown> => {
      const body: Record<string, unknown> = {
        statement,
        timeout: asPositiveInt(args.timeout, 60, 600),
        parameters: {
          ROWS_PER_RESULTSET: String(rowLimit),
        },
      };
      if (asString(args.database)) body.database = asString(args.database);
      if (asString(args.schema)) body.schema = asString(args.schema);
      if (asString(args.warehouse)) body.warehouse = asString(args.warehouse);
      if (asString(args.role)) body.role = asString(args.role);
      return body;
    };

    if (canonicalTool === 'snowflake.sql.query') {
      const statement = asString(args.statement ?? args.sql ?? args.query);
      if (!statement) {
        throw new Error('CONNECTOR_INVALID_ARGS: snowflake run_query requires statement (or sql).');
      }
      const safeStatement = assertReadOnlySnowflakeSql(statement, rowLimit);
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/api/v2/statements`,
        headers,
        body: buildStatementBody(safeStatement),
      });
    }

    if (canonicalTool === 'snowflake.tables.list') {
      const db = asString(args.database);
      const schema = asString(args.schema);
      let statement = 'SHOW TABLES';
      if (db && schema) {
        statement = `SHOW TABLES IN ${assertSafeSqlIdentifier(db, 'database')}.${assertSafeSqlIdentifier(schema, 'schema')}`;
      } else if (db) {
        statement = `SHOW TABLES IN DATABASE ${assertSafeSqlIdentifier(db, 'database')}`;
      } else if (schema) {
        statement = `SHOW TABLES IN SCHEMA ${assertSafeSqlIdentifier(schema, 'schema')}`;
      }
      return executeUpstreamJsonRequest({
        ...common,
        method: 'POST',
        url: `${base}/api/v2/statements`,
        headers,
        body: buildStatementBody(statement),
      });
    }

    throw new Error(`CONNECTOR_TOOL_NOT_FOUND: Unsupported Snowflake tool "${params.toolName}".`);
  }

  throw new Error(`CONNECTOR_EXECUTOR_NOT_IMPLEMENTED: No built-in SaaS HTTP executor exists for connector "${params.connectorId}".`);
}

/**
 * Discovers tools from a live remote MCP JSON-RPC 2.0 server (`tools/list`).
 */
export async function discoverCustomMcpTools(
  rawUrl: string,
  bearerToken?: string,
  options?: {
    allowHttpLoopback?: boolean;
    fetchImpl?: typeof fetch;
    dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
  },
): Promise<Array<{ name: string; description: string; effect: 'read' | 'write' }>> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (bearerToken) headers['Authorization'] = `Bearer ${bearerToken}`;
  const res = await executePinnedConnectorFetch(
    rawUrl,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    },
    {
      allowHttpLoopback: options?.allowHttpLoopback,
      fetchImpl: options?.fetchImpl,
      dnsLookup: options?.dnsLookup,
    },
  );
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
  allowHttpLoopback?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
}): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (params.bearerToken) headers['Authorization'] = `Bearer ${params.bearerToken}`;
  const res = await executePinnedConnectorFetch(
    params.url,
    {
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
    },
    {
      allowHttpLoopback: params.allowHttpLoopback,
      fetchImpl: params.fetchImpl,
      dnsLookup: params.dnsLookup,
    },
  );
  if (!res.ok) {
    throw new Error(`MCP_TOOL_HTTP_${res.status}`);
  }
  const json = (await res.json()) as { result?: Record<string, unknown>; error?: { message?: string } };
  if (json.error) throw new Error(`MCP_TOOL_ERROR: ${json.error.message ?? 'unknown'}`);
  return json.result ?? { ok: true };
}

/**
 * Enterprise Connector Registry, Governed MCP Gateway, OAuth2/PKCE Token Manager & Dynamic Tool Narrower (`searchTools`).
 */
export class ConnectorRegistry {
  private readonly connectors = new Map<string, EnterpriseConnectorDef>();
  private readonly userConnections = new Set<string>(); // `${userId}:${connectorId}`
  private readonly userTokens = new Map<string, ConnectorTokenRecord>(); // `${userId}:${connectorId}` -> OAuth2/OBO token record
  private readonly sharedCredentials = new Map<string, SharedCredentialRecord>(); // `${connectorId}` -> shared service account credential
  private readonly connectorConfigs = new Map<string, ConnectorInstanceConfig>(); // `${connectorId}` -> tenant instanceUrl/accountUrl
  private readonly pendingOAuthFlows = new Map<string, PendingOAuthFlow>(); // `state` -> PKCE flow state (10m TTL)
  private readonly botGrants = new Set<string>(); // `${botId}:${connectorId}`
  private readonly botToolScopes = new Map<string, Set<string>>(); // `${botId}:${connectorId}` -> optional narrow tool allowlist
  private readonly accessRequests = new Map<string, AccessRequest>();
  private readonly allowSimulated: boolean;
  private readonly strictCredentials: boolean;
  private readonly fetchImpl?: typeof fetch;
  private readonly dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
  private readonly vault?: KmsSecretBroker;
  private readonly secretResolver?: ConnectorSecretResolver;
  private readonly tokenEncryptionKey?: string;

  constructor(
    initial: readonly EnterpriseConnectorDef[] = BUILTIN_ENTERPRISE_CONNECTORS,
    options: ConnectorRegistryOptions = {},
  ) {
    for (const c of initial) this.connectors.set(c.id, { ...c, tools: [...c.tools] });
    this.strictCredentials = Boolean(options.strictCredentials);
    this.allowSimulated = this.strictCredentials ? false : Boolean(options.allowSimulated);
    this.fetchImpl = options.fetchImpl;
    this.dnsLookup = options.dnsLookup;
    this.vault = options.vault;
    this.secretResolver = options.secretResolver;
    this.tokenEncryptionKey = options.tokenEncryptionKey;
  }

  listConnectors(): EnterpriseConnectorDef[] {
    return [...this.connectors.values()];
  }

  getConnector(connectorId: string): EnterpriseConnectorDef | undefined {
    return this.connectors.get(connectorId);
  }

  /**
   * Configures tenant-specific base URLs (e.g. Jira/Salesforce `instanceUrl`, Snowflake `accountUrl`, GitHub Enterprise `apiBaseUrl`).
   */
  setConnectorConfig(connectorId: string, config: ConnectorInstanceConfig): void {
    const def = this.connectors.get(connectorId);
    if (!def) throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    if (config.instanceUrl) assertSafeMcpUrl(config.instanceUrl, { allowHttpLoopback: false });
    if (config.accountUrl) assertSafeMcpUrl(config.accountUrl, { allowHttpLoopback: false });
    if (config.apiBaseUrl) assertSafeMcpUrl(config.apiBaseUrl, { allowHttpLoopback: false });
    this.connectorConfigs.set(connectorId, { ...config });
    if (config.instanceUrl) def.instanceUrl = config.instanceUrl;
  }

  getConnectorConfig(connectorId: string): ConnectorInstanceConfig | undefined {
    const cfg = this.connectorConfigs.get(connectorId);
    return cfg ? { ...cfg } : undefined;
  }

  /**
   * Stores a shared service-account credential (e.g. Snowflake OAuth/JWT token, shared Jira/GitHub PAT) for a connector.
   */
  storeSharedCredential(connectorId: string, credential: SharedCredentialRecord): void {
    if (!this.connectors.has(connectorId)) {
      throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    }
    if (credential.instanceUrl) assertSafeMcpUrl(credential.instanceUrl, { allowHttpLoopback: false });
    if (credential.accountUrl) assertSafeMcpUrl(credential.accountUrl, { allowHttpLoopback: false });
    if (credential.apiBaseUrl) assertSafeMcpUrl(credential.apiBaseUrl, { allowHttpLoopback: false });
    this.sharedCredentials.set(connectorId, {
      ...credential,
      updatedAt: credential.updatedAt ?? new Date().toISOString(),
    });
  }

  deleteSharedCredential(connectorId: string): boolean {
    return this.sharedCredentials.delete(connectorId);
  }

  registerCustomMcpServer(input: {
    id: string;
    name: string;
    url: string;
    tools: EnterpriseConnectorDef['tools'];
    allowHttpLoopback?: boolean;
  }): EnterpriseConnectorDef {
    const parsed = assertSafeMcpUrl(input.url, { allowHttpLoopback: input.allowHttpLoopback });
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

  storeUserToken(userId: string, connectorId: string, token: ConnectorTokenRecord): void {
    if (!this.connectors.has(connectorId)) {
      throw new Error(`CONNECTOR_NOT_FOUND: ${connectorId}`);
    }
    const key = `${userId}:${connectorId}`;
    this.userTokens.set(key, {
      ...token,
      scopes: [...token.scopes],
      updatedAt: token.updatedAt ?? new Date().toISOString(),
    });
    this.userConnections.add(key);
  }

  /** Alias for `storeUserToken`, used by OAuth2 Authorization Code + PKCE callback completion. */
  storeUserOAuthToken(userId: string, connectorId: string, token: ConnectorTokenRecord): void {
    this.storeUserToken(userId, connectorId, token);
  }

  private pruneExpiredOAuthFlows(nowMs: number): void {
    for (const [state, flow] of this.pendingOAuthFlows.entries()) {
      if (flow.expiresAt <= nowMs) {
        this.pendingOAuthFlows.delete(state);
      }
    }
  }

  /**
   * Starts an OAuth2 Authorization Code + PKCE (S256) flow for a user & connector.
   * Generates cryptographically random `codeVerifier`/`codeChallenge` and `state` with a 10-minute TTL.
   */
  startOAuthFlow(params: StartOAuthFlowParams): StartOAuthFlowResult {
    const connDef = this.connectors.get(params.connectorId);
    if (!connDef) {
      throw new Error(`CONNECTOR_NOT_FOUND: ${params.connectorId}`);
    }
    const authUrl = assertSafeMcpUrl(params.authorizationEndpoint, { allowHttpLoopback: false });
    const tokenUrl = assertSafeMcpUrl(params.tokenEndpoint, { allowHttpLoopback: false });

    // H-11: Restrict OAuth authorization & token endpoints to the connector's known vendor hosts
    // or admin-configured tenant hosts (never forward stored client_secret to arbitrary attacker endpoints).
    const extraAllowedHosts: string[] = [...(params.allowedOAuthHosts ?? [])];
    const cfg = this.connectorConfigs.get(params.connectorId);
    for (const tenantUrl of [cfg?.instanceUrl, cfg?.accountUrl, cfg?.apiBaseUrl, connDef.instanceUrl, connDef.url]) {
      if (!tenantUrl) continue;
      try {
        extraAllowedHosts.push(new URL(tenantUrl).hostname);
      } catch {
        // Ignore unparseable config URL
      }
    }
    assertAllowedConnectorOAuthHost(params.connectorId, authUrl.hostname, extraAllowedHosts);
    assertAllowedConnectorOAuthHost(params.connectorId, tokenUrl.hostname, extraAllowedHosts);

    let parsedRedirect: URL;
    try {
      parsedRedirect = new URL(params.redirectUri);
      if (parsedRedirect.protocol !== 'https:' && parsedRedirect.protocol !== 'http:') {
        throw new Error('bad protocol');
      }
      if (parsedRedirect.username || parsedRedirect.password) {
        throw new Error('credentials in redirectUri');
      }
      if (parsedRedirect.protocol === 'http:' && !isLoopbackHost(parsedRedirect.hostname)) {
        throw new Error('non-https redirectUri');
      }
    } catch {
      throw new Error('OAUTH_INVALID_REDIRECT_URI: redirectUri must be a valid HTTPS (or loopback HTTP) URL.');
    }
    if (params.expectedRedirectOrigin) {
      let expectedOrigin: string;
      try {
        expectedOrigin = new URL(params.expectedRedirectOrigin).origin;
      } catch {
        throw new Error('OAUTH_INVALID_REDIRECT_URI: Invalid expectedRedirectOrigin.');
      }
      if (parsedRedirect.origin !== expectedOrigin) {
        throw new Error(
          `OAUTH_REDIRECT_URI_MISMATCH: redirectUri origin "${parsedRedirect.origin}" does not match Workforce origin "${expectedOrigin}".`,
        );
      }
      if (
        !parsedRedirect.pathname.endsWith('/connectors/oauth/callback') &&
        !parsedRedirect.pathname.endsWith('/oauth/callback')
      ) {
        throw new Error(
          `OAUTH_REDIRECT_URI_MISMATCH: redirectUri path "${parsedRedirect.pathname}" is not a valid OAuth callback path.`,
        );
      }
    }
    if (params.instanceUrl) {
      assertSafeMcpUrl(params.instanceUrl, { allowHttpLoopback: false });
    }

    const nowMs = params.nowMs ?? Date.now();
    this.pruneExpiredOAuthFlows(nowMs);
    if (this.pendingOAuthFlows.size >= 2000) {
      const oldest = this.pendingOAuthFlows.keys().next().value;
      if (oldest !== undefined) this.pendingOAuthFlows.delete(oldest);
    }

    const ttlMs = params.ttlMs ?? DEFAULT_OAUTH_STATE_TTL_MS;
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    const state = randomBytes(24).toString('base64url');
    const expiresAt = nowMs + ttlMs;

    this.pendingOAuthFlows.set(state, {
      orgId: params.orgId,
      userId: params.userId,
      connectorId: params.connectorId,
      redirectUri: parsedRedirect.toString(),
      clientId: params.clientId,
      tokenEndpoint: tokenUrl.toString(),
      scope: params.scope,
      instanceUrl: params.instanceUrl,
      codeVerifier,
      createdAt: nowMs,
      expiresAt,
    });

    const authorizeUrl = new URL(authUrl.toString());
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('client_id', params.clientId);
    authorizeUrl.searchParams.set('redirect_uri', parsedRedirect.toString());
    authorizeUrl.searchParams.set('state', state);
    authorizeUrl.searchParams.set('code_challenge', codeChallenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    if (params.scope) {
      authorizeUrl.searchParams.set('scope', params.scope);
    }

    return {
      authorizeUrl: authorizeUrl.toString(),
      state,
      expiresAt,
    };
  }

  /**
   * Completes an OAuth2 Authorization Code + PKCE callback:
   * - Validates and consumes the single-use `state` (enforcing 10-minute TTL).
   * - Exchanges `code` + `code_verifier` at the SSRF-validated `tokenEndpoint`.
   * - Persists the returned tokens via `storeUserOAuthToken` and marks the user connected.
   */
  async completeOAuthCallback(params: CompleteOAuthCallbackParams): Promise<CompleteOAuthCallbackResult> {
    const nowMs = params.nowMs ?? Date.now();
    const pending = this.pendingOAuthFlows.get(params.state);
    if (!pending) {
      throw new Error('OAUTH_STATE_INVALID: Unknown or already consumed OAuth state.');
    }
    if (params.expectedUserId && pending.userId !== params.expectedUserId) {
      throw new Error('OAUTH_USER_MISMATCH_DENIED: OAuth callback session user does not match the initiating user.');
    }
    // Single-use state: delete immediately to prevent replay even on error/expiry
    this.pendingOAuthFlows.delete(params.state);
    this.pruneExpiredOAuthFlows(nowMs);

    if (nowMs > pending.expiresAt) {
      throw new Error('OAUTH_STATE_EXPIRED: OAuth authorization state has expired.');
    }
    if (!params.code || !params.code.trim()) {
      throw new Error('OAUTH_CODE_MISSING: Authorization code is required.');
    }

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: pending.redirectUri,
      client_id: pending.clientId,
      code_verifier: pending.codeVerifier,
    });
    if (params.clientSecret) {
      form.set('client_secret', params.clientSecret);
    }

    const res = await executePinnedConnectorFetch(
      pending.tokenEndpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: form.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      },
      {
        allowHttpLoopback: false,
        allowPrivateVpc: false,
        fetchImpl: params.fetchImpl ?? this.fetchImpl,
        dnsLookup: params.dnsLookup ?? this.dnsLookup,
      },
    );
    if (!res.ok) {
      throw new Error(
        `OAUTH_CALLBACK_FAILED: Token endpoint returned HTTP ${res.status} for "${pending.connectorId}".`,
      );
    }
    const json = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      instance_url?: string;
    };
    if (!json.access_token) {
      throw new Error(
        `OAUTH_CALLBACK_FAILED: Token endpoint response missing access_token for "${pending.connectorId}".`,
      );
    }

    const expiresInSec =
      typeof json.expires_in === 'number' && Number.isFinite(json.expires_in) ? json.expires_in : 3600;
    const expiresAt = nowMs + expiresInSec * 1000;
    const scopes = json.scope
      ? json.scope.split(/[\s,]+/).filter(Boolean)
      : pending.scope
        ? pending.scope.split(/[\s,]+/).filter(Boolean)
        : [];
    let instanceUrl = pending.instanceUrl;
    if (json.instance_url) {
      const validatedInstance = await assertSafeMcpUrlWithDns(json.instance_url, {
        allowHttpLoopback: false,
        allowPrivateVpc: false,
        dnsLookup: params.dnsLookup ?? this.dnsLookup,
      });
      instanceUrl = validatedInstance.toString().replace(/\/+$/, '');
    }

    this.storeUserOAuthToken(pending.userId, pending.connectorId, {
      accessToken: json.access_token,
      refreshToken: json.refresh_token,
      expiresAt,
      tokenEndpoint: pending.tokenEndpoint,
      clientId: pending.clientId,
      clientSecret: params.clientSecret,
      instanceUrl,
      scopes,
      updatedAt: new Date(nowMs).toISOString(),
    });

    return {
      ok: true,
      orgId: pending.orgId,
      userId: pending.userId,
      connectorId: pending.connectorId,
      scopes,
      expiresAt,
      instanceUrl,
    };
  }

  /**
   * Returns a valid non-expired OAuth2/OBO access token for `(userId, connectorId)`.
   * Automatically executes an OAuth2 `refresh_token` grant if expired (or within `skewMs` of expiry).
   */
  async getValidUserToken(
    userId: string,
    connectorId: string,
    options?: {
      nowMs?: number;
      skewMs?: number;
      fetchImpl?: typeof fetch;
      dnsLookup?: (host: string) => Promise<Array<{ address: string }>>;
    },
  ): Promise<string | undefined> {
    const key = `${userId}:${connectorId}`;
    const rec = this.userTokens.get(key);
    if (!rec) return undefined;

    const nowMs = options?.nowMs ?? Date.now();
    const skewMs = options?.skewMs ?? 60_000;
    if (rec.expiresAt > nowMs + skewMs) {
      return rec.accessToken;
    }

    if (!rec.refreshToken || !rec.tokenEndpoint) {
      throw new Error(
        `OAUTH_TOKEN_EXPIRED: Access token for "${connectorId}" has expired and no refresh_token/tokenEndpoint is configured.`,
      );
    }

    const form = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: rec.refreshToken,
    });
    if (rec.clientId) form.set('client_id', rec.clientId);
    if (rec.clientSecret) form.set('client_secret', rec.clientSecret);
    if (rec.scopes.length > 0) form.set('scope', rec.scopes.join(' '));

    const res = await executePinnedConnectorFetch(
      rec.tokenEndpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: form.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      },
      {
        allowHttpLoopback: false,
        allowPrivateVpc: false,
        fetchImpl: options?.fetchImpl ?? this.fetchImpl,
        dnsLookup: options?.dnsLookup ?? this.dnsLookup,
      },
    );
    if (!res.ok) {
      throw new Error(`OAUTH_REFRESH_FAILED: Token endpoint returned HTTP ${res.status} for "${connectorId}".`);
    }
    const json = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
      scope?: string;
      instance_url?: string;
    };
    if (!json.access_token) {
      throw new Error(`OAUTH_REFRESH_FAILED: Token endpoint response missing access_token for "${connectorId}".`);
    }
    let validatedInstanceUrl = rec.instanceUrl;
    if (json.instance_url) {
      const checked = await assertSafeMcpUrlWithDns(json.instance_url, {
        allowHttpLoopback: false,
        allowPrivateVpc: false,
        dnsLookup: options?.dnsLookup ?? this.dnsLookup,
      });
      validatedInstanceUrl = checked.toString().replace(/\/+$/, '');
    }
    const expiresInSec = typeof json.expires_in === 'number' && Number.isFinite(json.expires_in) ? json.expires_in : 3600;
    const updated: ConnectorTokenRecord = {
      ...rec,
      accessToken: json.access_token,
      refreshToken: json.refresh_token ?? rec.refreshToken,
      expiresAt: nowMs + expiresInSec * 1000,
      instanceUrl: validatedInstanceUrl,
      scopes: json.scope ? json.scope.split(/\s+/).filter(Boolean) : [...rec.scopes],
      updatedAt: new Date(nowMs).toISOString(),
    };
    this.userTokens.set(key, updated);
    return updated.accessToken;
  }

  disconnectUserOAuth(userId: string, connectorId: string): void {
    const key = `${userId}:${connectorId}`;
    this.userConnections.delete(key);
    this.userTokens.delete(key);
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
    for (const key of [...this.userTokens.keys()]) {
      if (key.startsWith(`${userId}:`)) {
        this.userTokens.delete(key);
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
    const canonical = canonicalizeBuiltInToolName(connectorId, toolName);
    return scope.has(toolName) || scope.has(canonical);
  }

  getBotToolScopes(botId: string, connectorId: string): string[] | undefined {
    const scope = this.botToolScopes.get(`${botId}:${connectorId}`);
    return scope ? [...scope] : undefined;
  }

  private hasUsableUserToken(userId: string, connectorId: string, nowMs = Date.now()): boolean {
    const rec = this.userTokens.get(`${userId}:${connectorId}`);
    if (!rec || !rec.accessToken) return false;
    if (rec.expiresAt > nowMs) return true;
    return Boolean(rec.refreshToken && rec.tokenEndpoint);
  }

  private hasVaultSecretForConnector(connectorId: string, orgId = 'default', vault = this.vault): boolean {
    if (!vault) return false;
    const targetName = connectorId.startsWith('mcp:') ? connectorId : `mcp:${connectorId}`;
    const meta = vault.listMetadata(orgId);
    return meta.some((s) => s.allowTargets.includes(targetName) || s.allowTargets.includes(connectorId));
  }

  private isRegisteredTool(conn: EnterpriseConnectorDef, toolName: string): boolean {
    if (conn.tools.length === 0) return true;
    const canonical = canonicalizeBuiltInToolName(conn.id, toolName);
    return conn.tools.some((t) => t.name === toolName || t.name === canonical);
  }

  /**
   * Deterministic access-state resolver for a `(user, bot, connector)` tuple.
   * Aligned with `invoke()`:
   * - Returns `'pending_admin_approval'` when a pending `AccessRequest` exists for a disabled or ungranted connector.
   * - Verifies actual token/credential availability (or demo-simulated mode when `allowSimulated` is enabled and not `strictCredentials`).
   */
  resolveAccessState(
    userId: string,
    botId: string,
    connectorId: string,
    toolName?: string,
    options?: {
      allowSimulated?: boolean;
      orgId?: string;
      hasBrokeredCredential?: boolean;
      nowMs?: number;
    },
  ): ConnectorAccessState {
    const conn = this.connectors.get(connectorId);
    if (!conn) return 'disabled';

    const botKey = `${botId}:${connectorId}`;
    const isGranted = this.botGrants.has(botKey);

    if (!conn.enabled || !isGranted) {
      const hasPendingRequest = [...this.accessRequests.values()].some(
        (r) =>
          r.status === 'pending' &&
          r.userId === userId &&
          r.botId === botId &&
          r.connectorId === connectorId,
      );
      if (hasPendingRequest) return 'pending_admin_approval';
    }

    if (!conn.enabled) return 'disabled';
    if (!isGranted) return 'not_granted';
    if (toolName) {
      if (!this.isRegisteredTool(conn, toolName)) return 'not_granted';
      if (!this.isToolAllowedForBot(botId, connectorId, toolName)) return 'not_granted';
    }

    // Custom MCP servers execute directly against conn.url (with optional bearer token)
    if (conn.url) return 'ready';

    const canSimulate = !this.strictCredentials && (options?.allowSimulated ?? this.allowSimulated);
    const hasLiveUserToken = this.hasUsableUserToken(userId, connectorId, options?.nowMs);
    const hasSharedOrBrokered =
      Boolean(options?.hasBrokeredCredential) ||
      this.sharedCredentials.has(connectorId) ||
      Boolean(this.secretResolver) ||
      this.hasVaultSecretForConnector(connectorId, options?.orgId);

    if (conn.authMode === 'user_oauth_obo') {
      // M-9: Never fall back to shared/vault org credentials for user_oauth_obo connectors.
      if (hasLiveUserToken) return 'ready';
      if (canSimulate && this.userConnections.has(`${userId}:${connectorId}`)) return 'ready';
      return 'not_connected';
    }

    // shared_service_account
    if (hasSharedOrBrokered || hasLiveUserToken) return 'ready';
    if (canSimulate) return 'ready';
    return 'not_connected';
  }

  /**
   * Invokes a connector tool through governed access checks, tool allowlist validation,
   * OAuth2/OBO token refresh, KMS/Vault secret brokering, and real upstream HTTP execution.
   * Never returns `simulated: false` for a stub: if no real credential exists, fails closed with
   * `CONNECTOR_NOT_CONNECTED` unless `allowSimulated: true` is permitted (in which case returns `simulated: true`).
   */
  async invoke(params: ConnectorInvokeParams): Promise<ConnectorInvokeResult> {
    const conn = this.connectors.get(params.connectorId);
    if (!conn) {
      throw new Error(`CONNECTOR_NOT_FOUND: ${params.connectorId}`);
    }
    if (!conn.enabled) {
      throw new Error(`CONNECTOR_DISABLED: Connector "${conn.id}" is disabled.`);
    }
    if (conn.tools.length > 0 && !this.isRegisteredTool(conn, params.toolName)) {
      throw new Error(
        `CONNECTOR_TOOL_NOT_FOUND: Tool "${params.toolName}" is not registered on connector "${conn.id}".`,
      );
    }
    if (!this.isToolAllowedForBot(params.botId, conn.id, params.toolName)) {
      throw new Error(
        `CONNECTOR_NOT_GRANTED: Bot "${params.botId}" is not granted tool "${params.toolName}" on "${conn.id}".`,
      );
    }

    const fetchImpl = params.fetchImpl ?? this.fetchImpl;
    const dnsLookup = params.dnsLookup ?? this.dnsLookup;
    const orgId = params.orgId ?? 'default';

    // M-9: For user_oauth_obo connectors, ONLY the acting user's own OAuth2/OBO token may be used.
    // Never fall back to org-wide sharedCredentials, vault secrets, or brokered org tokens.
    let token = conn.authMode === 'user_oauth_obo' ? undefined : params.bearerToken;
    let credentialSource: ConnectorInvokeResult['credentialSource'] = token ? 'brokered_bearer' : 'none';
    let resolvedInstanceUrl = params.instanceUrl;
    let resolvedAccountUrl = params.accountUrl;
    let resolvedApiBaseUrl = params.apiBaseUrl;

    // 1. User OAuth2/OBO token (with automatic refresh)
    if (!token) {
      const userToken = await this.getValidUserToken(params.userId, conn.id, {
        fetchImpl,
        dnsLookup,
      });
      if (userToken) {
        token = userToken;
        credentialSource = 'user_oauth_token';
        const rec = this.userTokens.get(`${params.userId}:${conn.id}`);
        if (rec) {
          resolvedInstanceUrl = resolvedInstanceUrl ?? rec.instanceUrl;
          resolvedAccountUrl = resolvedAccountUrl ?? rec.accountUrl;
        }
      }
    }

    // 2. Shared service account credential stored on registry (never for user_oauth_obo)
    if (!token && conn.authMode !== 'user_oauth_obo') {
      const shared = this.sharedCredentials.get(conn.id);
      if (shared?.accessToken) {
        token = shared.accessToken;
        credentialSource = 'shared_credential';
        resolvedInstanceUrl = resolvedInstanceUrl ?? shared.instanceUrl;
        resolvedAccountUrl = resolvedAccountUrl ?? shared.accountUrl;
        resolvedApiBaseUrl = resolvedApiBaseUrl ?? shared.apiBaseUrl;
      }
    }

    // 3. Pluggable secretResolver callback (never for user_oauth_obo)
    const resolver = params.secretResolver ?? this.secretResolver;
    if (!token && resolver && conn.authMode !== 'user_oauth_obo') {
      const resolved = await resolver({
        orgId,
        connectorId: conn.id,
        userId: params.userId,
        botId: params.botId,
      });
      if (typeof resolved === 'string' && resolved.trim()) {
        token = resolved;
        credentialSource = 'brokered_bearer';
      } else if (resolved && typeof resolved === 'object' && resolved.accessToken) {
        token = resolved.accessToken;
        credentialSource = 'brokered_bearer';
        resolvedInstanceUrl = resolvedInstanceUrl ?? resolved.instanceUrl;
        resolvedAccountUrl = resolvedAccountUrl ?? resolved.accountUrl;
      }
    }

    // 4. Pluggable KmsSecretBroker vault resolution (never for user_oauth_obo)
    const vault = params.vault ?? this.vault;
    if (!token && vault && conn.authMode !== 'user_oauth_obo') {
      const targetName = conn.id.startsWith('mcp:') ? conn.id : `mcp:${conn.id}`;
      const meta = vault.listMetadata(orgId);
      const match = meta.find((s) => s.allowTargets.includes(targetName) || s.allowTargets.includes(conn.id));
      if (match) {
        const matchedTarget = match.allowTargets.includes(targetName) ? targetName : conn.id;
        token = await vault.resolveSecretForTargetAsync(orgId, match.name, matchedTarget);
        credentialSource = 'brokered_bearer';
      }
    }

    // Apply connector-level default instance/account URLs if not already set
    const cfg = this.connectorConfigs.get(conn.id);
    resolvedInstanceUrl = resolvedInstanceUrl ?? cfg?.instanceUrl ?? conn.instanceUrl;
    resolvedAccountUrl = resolvedAccountUrl ?? cfg?.accountUrl;
    resolvedApiBaseUrl = resolvedApiBaseUrl ?? cfg?.apiBaseUrl;

    // Custom MCP JSON-RPC 2.0 server execution
    if (conn.url) {
      const upstream = await invokeCustomMcpTool({
        url: conn.url,
        toolName: params.toolName,
        args: params.args,
        bearerToken: token,
        fetchImpl,
        dnsLookup,
      });
      return {
        ok: true,
        simulated: false,
        status: 200,
        data: upstream,
        connectorId: conn.id,
        toolName: params.toolName,
        credentialSource,
        result: upstream,
        executedAt: new Date().toISOString(),
      };
    }

    // No real credential: fail closed unless simulated demo mode is explicitly allowed
    if (!token) {
      const canSimulate = !this.strictCredentials && (params.allowSimulated ?? this.allowSimulated);
      if (!canSimulate) {
        throw new Error(
          `CONNECTOR_NOT_CONNECTED: Connector "${conn.id}" requires configured OAuth/API credentials (or pass allowSimulated: true for demo mode).`,
        );
      }
      return {
        ok: true,
        simulated: true,
        connectorId: conn.id,
        toolName: params.toolName,
        credentialSource: 'none',
        appliedFields: params.args ?? {},
        executedAt: new Date().toISOString(),
      };
    }

    // Real upstream SaaS HTTP execution for built-in connectors
    const upstream = await invokeBuiltInConnector({
      connectorId: conn.id,
      toolName: params.toolName,
      args: params.args,
      accessToken: token,
      instanceUrl: resolvedInstanceUrl,
      accountUrl: resolvedAccountUrl,
      apiBaseUrl: resolvedApiBaseUrl,
      allowPrivateVpc: params.allowPrivateVpc,
      fetchImpl,
      dnsLookup,
    });

    const resultRecord =
      upstream.data !== null && typeof upstream.data === 'object' && !Array.isArray(upstream.data)
        ? (upstream.data as Record<string, unknown>)
        : { data: upstream.data };

    return {
      ok: true,
      simulated: false,
      status: upstream.status,
      data: upstream.data,
      connectorId: conn.id,
      toolName: params.toolName,
      credentialSource,
      result: resultRecord,
      executedAt: new Date().toISOString(),
    };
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

  exportState(options: ExportConnectorStateOptions = {}): ExportedConnectorState {
    const customConnectors: EnterpriseConnectorDef[] = [];
    const enabledOverrides: Record<string, boolean> = {};
    for (const c of this.connectors.values()) {
      if (!BUILTIN_CONNECTOR_IDS.has(c.id)) {
        customConnectors.push({ ...c, tools: [...c.tools] });
      } else {
        enabledOverrides[c.id] = c.enabled;
      }
    }
    const botToolScopes: Record<string, string[]> = {};
    for (const [k, s] of this.botToolScopes.entries()) {
      botToolScopes[k] = [...s];
    }
    const connectorConfigs: Record<string, ConnectorInstanceConfig> = {};
    for (const [k, v] of this.connectorConfigs.entries()) {
      connectorConfigs[k] = { ...v };
    }

    const out: ExportedConnectorState = {
      customConnectors,
      enabledOverrides,
      userConnections: [...this.userConnections],
      botGrants: [...this.botGrants],
      botToolScopes,
      accessRequests: [...this.accessRequests.values()],
      ...(Object.keys(connectorConfigs).length > 0 ? { connectorConfigs } : {}),
    };

    if (options.includeTokens) {
      const encKey = options.encryptionKey ?? this.tokenEncryptionKey;
      const tokensObj: Record<string, ConnectorTokenRecord> = {};
      for (const [k, v] of this.userTokens.entries()) {
        tokensObj[k] = { ...v, scopes: [...v.scopes] };
      }
      const sharedObj: Record<string, SharedCredentialRecord> = {};
      for (const [k, v] of this.sharedCredentials.entries()) {
        sharedObj[k] = { ...v };
      }

      if (encKey) {
        if (Object.keys(tokensObj).length > 0) {
          out.encryptedUserTokens = encryptTokenMap(tokensObj, encKey, 'grantbound:connectors:userTokens:v1');
        }
        if (Object.keys(sharedObj).length > 0) {
          out.encryptedSharedCredentials = encryptTokenMap(sharedObj, encKey, 'grantbound:connectors:sharedCreds:v1');
        }
      } else {
        out.userTokens = tokensObj;
        if (Object.keys(sharedObj).length > 0) {
          out.sharedCredentials = sharedObj;
        }
      }
    }

    return out;
  }

  importState(
    state: Partial<ExportedConnectorState>,
    options: ImportConnectorStateOptions = {},
  ): void {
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
    for (const [id, cfg] of Object.entries(state.connectorConfigs ?? {})) {
      this.connectorConfigs.set(id, { ...cfg });
      const existing = this.connectors.get(id);
      if (existing && cfg.instanceUrl) existing.instanceUrl = cfg.instanceUrl;
    }

    const encKey = options.encryptionKey ?? this.tokenEncryptionKey;
    if (state.encryptedUserTokens) {
      if (!encKey) {
        throw new Error(
          'CONNECTOR_STATE_DECRYPT_FAILED: State contains encryptedUserTokens but no encryptionKey was provided.',
        );
      }
      const decrypted = decryptTokenMap<Record<string, ConnectorTokenRecord>>(
        state.encryptedUserTokens,
        encKey,
        'grantbound:connectors:userTokens:v1',
      );
      for (const [key, rec] of Object.entries(decrypted)) {
        this.userTokens.set(key, { ...rec, scopes: [...(rec.scopes ?? [])] });
        this.userConnections.add(key);
      }
    } else if (state.userTokens) {
      for (const [key, rec] of Object.entries(state.userTokens)) {
        this.userTokens.set(key, { ...rec, scopes: [...(rec.scopes ?? [])] });
        this.userConnections.add(key);
      }
    }

    if (state.encryptedSharedCredentials) {
      if (!encKey) {
        throw new Error(
          'CONNECTOR_STATE_DECRYPT_FAILED: State contains encryptedSharedCredentials but no encryptionKey was provided.',
        );
      }
      const decrypted = decryptTokenMap<Record<string, SharedCredentialRecord>>(
        state.encryptedSharedCredentials,
        encKey,
        'grantbound:connectors:sharedCreds:v1',
      );
      for (const [id, rec] of Object.entries(decrypted)) {
        this.sharedCredentials.set(id, { ...rec });
      }
    } else if (state.sharedCredentials) {
      for (const [id, rec] of Object.entries(state.sharedCredentials)) {
        this.sharedCredentials.set(id, { ...rec });
      }
    }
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
