/**
 * RFC 7643 / RFC 7644 SCIM 2.0 Resource Builders, Parsers, PATCH Engine & Filter Evaluator.
 * Supports:
 * - Discovery endpoints: ServiceProviderConfig, Schemas, ResourceTypes
 * - Users: GET, POST, PUT, PATCH, DELETE
 * - Groups: GET, POST, PUT, PATCH, DELETE
 */

export const SCIM_SCHEMA_USER = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_SCHEMA_GROUP = 'urn:ietf:params:scim:schemas:core:2.0:Group';
export const SCIM_SCHEMA_LIST_RESPONSE = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
export const SCIM_SCHEMA_PATCH_OP = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
export const SCIM_SCHEMA_ERROR = 'urn:ietf:params:scim:api:messages:2.0:Error';
export const SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG = 'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig';
export const SCIM_SCHEMA_RESOURCE_TYPE = 'urn:ietf:params:scim:schemas:core:2.0:ResourceType';
export const SCIM_SCHEMA_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Schema';

export interface ScimUserResource {
  id: string;
  externalId?: string;
  userName: string;
  displayName: string;
  name?: {
    formatted?: string;
    givenName?: string;
    familyName?: string;
  };
  active: boolean;
  groups: string[];
  createdAt?: string;
  updatedAt?: string;
}

export interface ScimGroupMember {
  value: string;
  display?: string;
  type?: 'User' | 'Group';
}

export interface ScimGroupResource {
  id: string;
  externalId?: string;
  displayName: string;
  members: ScimGroupMember[];
  createdAt?: string;
  updatedAt?: string;
}

export interface ScimPatchOperation {
  op: 'add' | 'replace' | 'remove';
  path?: string;
  value?: unknown;
}

export interface ScimPatchRequest {
  schemas: string[];
  Operations: ScimPatchOperation[];
}

export interface ScimListResponse<T> {
  schemas: [typeof SCIM_SCHEMA_LIST_RESPONSE];
  totalResults: number;
  startIndex: number;
  itemsPerPage: number;
  Resources: T[];
}

export interface ScimErrorResponse {
  schemas: [typeof SCIM_SCHEMA_ERROR];
  status: string;
  scimType?: string;
  detail: string;
}

function normalizeBaseUrl(baseUrl?: string): string {
  return (baseUrl ?? '').replace(/\/$/, '');
}

export function buildScimError(status: number, detail: string, scimType?: string): ScimErrorResponse {
  return {
    schemas: [SCIM_SCHEMA_ERROR],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  };
}

export function buildScimListResponse<T>(
  resources: T[],
  options: { totalResults?: number; startIndex?: number; itemsPerPage?: number } = {},
): ScimListResponse<T> {
  const startIndex = Math.max(1, options.startIndex ?? 1);
  return {
    schemas: [SCIM_SCHEMA_LIST_RESPONSE],
    totalResults: options.totalResults ?? resources.length,
    startIndex,
    itemsPerPage: options.itemsPerPage ?? resources.length,
    Resources: resources,
  };
}

/**
 * RFC 7643 §5: ServiceProviderConfig
 */
export function buildScimServiceProviderConfig(baseUrl?: string): Record<string, unknown> {
  const base = normalizeBaseUrl(baseUrl);
  return {
    schemas: [SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG],
    documentationUri: 'https://grantbound.dev/docs/workforce/scim',
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 200 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [
      {
        type: 'oauthbearertoken',
        name: 'OAuth Bearer Token',
        description: 'Authentication scheme using the OAuth Bearer Token Standard (RFC 6750).',
        specUri: 'https://www.rfc-editor.org/rfc/rfc6750.html',
        primary: true,
      },
    ],
    meta: {
      resourceType: 'ServiceProviderConfig',
      ...(base ? { location: `${base}/ServiceProviderConfig` } : {}),
    },
  };
}

/**
 * RFC 7643 §6: ResourceTypes
 */
export function buildScimResourceTypes(baseUrl?: string): ScimListResponse<Record<string, unknown>> {
  const base = normalizeBaseUrl(baseUrl);
  const resources = [
    {
      schemas: [SCIM_SCHEMA_RESOURCE_TYPE],
      id: 'User',
      name: 'User',
      endpoint: '/Users',
      description: 'Enterprise Workforce User Account',
      schema: SCIM_SCHEMA_USER,
      meta: {
        resourceType: 'ResourceType',
        ...(base ? { location: `${base}/ResourceTypes/User` } : {}),
      },
    },
    {
      schemas: [SCIM_SCHEMA_RESOURCE_TYPE],
      id: 'Group',
      name: 'Group',
      endpoint: '/Groups',
      description: 'Enterprise Workforce Group / RBAC Role Mapping',
      schema: SCIM_SCHEMA_GROUP,
      meta: {
        resourceType: 'ResourceType',
        ...(base ? { location: `${base}/ResourceTypes/Group` } : {}),
      },
    },
  ];
  return buildScimListResponse(resources);
}

/**
 * RFC 7643 §7: Schemas
 */
export function buildScimSchemas(baseUrl?: string): ScimListResponse<Record<string, unknown>> {
  const base = normalizeBaseUrl(baseUrl);
  const schemas = [
    {
      schemas: [SCIM_SCHEMA_SCHEMA],
      id: SCIM_SCHEMA_USER,
      name: 'User',
      description: 'User Account',
      attributes: [
        { name: 'userName', type: 'string', multiValued: false, required: true, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'server' },
        { name: 'displayName', type: 'string', multiValued: false, required: false, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        { name: 'active', type: 'boolean', multiValued: false, required: false, mutability: 'readWrite', returned: 'default' },
        {
          name: 'emails',
          type: 'complex',
          multiValued: true,
          required: false,
          mutability: 'readWrite',
          returned: 'default',
          subAttributes: [
            { name: 'value', type: 'string', multiValued: false, required: false, mutability: 'readWrite', returned: 'default' },
            { name: 'primary', type: 'boolean', multiValued: false, required: false, mutability: 'readWrite', returned: 'default' },
          ],
        },
        {
          name: 'groups',
          type: 'complex',
          multiValued: true,
          required: false,
          mutability: 'readOnly',
          returned: 'default',
          subAttributes: [
            { name: 'value', type: 'string', multiValued: false, required: false, mutability: 'readOnly', returned: 'default' },
            { name: 'display', type: 'string', multiValued: false, required: false, mutability: 'readOnly', returned: 'default' },
          ],
        },
      ],
      meta: {
        resourceType: 'Schema',
        ...(base ? { location: `${base}/Schemas/${encodeURIComponent(SCIM_SCHEMA_USER)}` } : {}),
      },
    },
    {
      schemas: [SCIM_SCHEMA_SCHEMA],
      id: SCIM_SCHEMA_GROUP,
      name: 'Group',
      description: 'Group',
      attributes: [
        { name: 'displayName', type: 'string', multiValued: false, required: true, caseExact: false, mutability: 'readWrite', returned: 'default', uniqueness: 'none' },
        {
          name: 'members',
          type: 'complex',
          multiValued: true,
          required: false,
          mutability: 'readWrite',
          returned: 'default',
          subAttributes: [
            { name: 'value', type: 'string', multiValued: false, required: false, mutability: 'immutable', returned: 'default' },
            { name: '$ref', type: 'reference', referenceTypes: ['User', 'Group'], multiValued: false, required: false, mutability: 'immutable', returned: 'default' },
            { name: 'display', type: 'string', multiValued: false, required: false, mutability: 'immutable', returned: 'default' },
            { name: 'type', type: 'string', multiValued: false, required: false, mutability: 'immutable', returned: 'default' },
          ],
        },
      ],
      meta: {
        resourceType: 'Schema',
        ...(base ? { location: `${base}/Schemas/${encodeURIComponent(SCIM_SCHEMA_GROUP)}` } : {}),
      },
    },
  ];
  return buildScimListResponse(schemas);
}

/**
 * Formats an internal ScimUserResource as an RFC 7643 §4.1 User representation.
 */
export function buildScimUserResource(user: ScimUserResource, baseUrl?: string): Record<string, unknown> {
  const base = normalizeBaseUrl(baseUrl);
  return {
    schemas: [SCIM_SCHEMA_USER],
    id: user.id,
    ...(user.externalId ? { externalId: user.externalId } : {}),
    userName: user.userName,
    displayName: user.displayName,
    name: {
      formatted: user.name?.formatted ?? user.displayName,
      ...(user.name?.givenName ? { givenName: user.name.givenName } : {}),
      ...(user.name?.familyName ? { familyName: user.name.familyName } : {}),
    },
    emails: [{ value: user.userName, primary: true, type: 'work' }],
    active: user.active,
    groups: user.groups.map((g) => ({ value: g, display: g })),
    meta: {
      resourceType: 'User',
      ...(user.createdAt ? { created: user.createdAt } : {}),
      ...(user.updatedAt ? { lastModified: user.updatedAt } : {}),
      ...(base ? { location: `${base}/Users/${encodeURIComponent(user.id)}` } : {}),
    },
  };
}

/**
 * Formats an internal ScimGroupResource as an RFC 7643 §4.2 Group representation.
 */
export function buildScimGroupResource(group: ScimGroupResource, baseUrl?: string): Record<string, unknown> {
  const base = normalizeBaseUrl(baseUrl);
  return {
    schemas: [SCIM_SCHEMA_GROUP],
    id: group.id,
    ...(group.externalId ? { externalId: group.externalId } : {}),
    displayName: group.displayName,
    members: group.members.map((m) => ({
      value: m.value,
      ...(m.display ? { display: m.display } : {}),
      ...(m.type ? { type: m.type } : {}),
      ...(base ? { $ref: `${base}/${m.type === 'Group' ? 'Groups' : 'Users'}/${encodeURIComponent(m.value)}` } : {}),
    })),
    meta: {
      resourceType: 'Group',
      ...(group.createdAt ? { created: group.createdAt } : {}),
      ...(group.updatedAt ? { lastModified: group.updatedAt } : {}),
      ...(base ? { location: `${base}/Groups/${encodeURIComponent(group.id)}` } : {}),
    },
  };
}

/**
 * Parses an incoming SCIM 2.0 User POST/PUT payload into a normalized ScimUserResource.
 */
export function parseScimUserPayload(
  payload: Record<string, unknown>,
  existingId?: string,
): ScimUserResource {
  const emails = Array.isArray(payload.emails)
    ? (payload.emails as Array<{ value?: unknown; primary?: boolean }>)
    : [];
  const primaryEmail = emails.find((e) => e?.primary && typeof e.value === 'string')?.value ?? emails[0]?.value;
  const userName = String(payload.userName ?? primaryEmail ?? '').trim().toLowerCase();
  if (!userName) {
    throw new Error('SCIM_INVALID_VALUE: userName is required for SCIM User.');
  }

  const nameObj =
    payload.name && typeof payload.name === 'object'
      ? (payload.name as { formatted?: unknown; givenName?: unknown; familyName?: unknown })
      : undefined;
  const givenName = typeof nameObj?.givenName === 'string' && nameObj.givenName.trim() ? nameObj.givenName.trim() : undefined;
  const familyName = typeof nameObj?.familyName === 'string' && nameObj.familyName.trim() ? nameObj.familyName.trim() : undefined;
  const formattedName = typeof nameObj?.formatted === 'string' && nameObj.formatted.trim() ? nameObj.formatted.trim() : undefined;
  const composedName = [givenName, familyName].filter((v): v is string => Boolean(v)).join(' ');
  const displayName = String(
    payload.displayName ?? formattedName ?? (composedName || userName.split('@')[0] || userName),
  ).trim();
  const structuredName =
    givenName || familyName || formattedName
      ? {
          ...(formattedName ? { formatted: formattedName } : {}),
          ...(givenName ? { givenName } : {}),
          ...(familyName ? { familyName } : {}),
        }
      : undefined;

  const rawGroups = Array.isArray(payload.groups) ? payload.groups : [];
  const groups = rawGroups
    .map((g) => {
      if (typeof g === 'string') return g.trim();
      if (g && typeof g === 'object') {
        const obj = g as { display?: unknown; value?: unknown };
        return String(obj.display ?? obj.value ?? '').trim();
      }
      return '';
    })
    .filter(Boolean);

  const id = existingId ?? (typeof payload.id === 'string' && payload.id.trim() ? payload.id.trim() : `usr_${userName.replace(/[^a-z0-9]+/g, '_')}`);
  const externalId = typeof payload.externalId === 'string' && payload.externalId.trim() ? payload.externalId.trim() : undefined;
  const active = payload.active === undefined ? true : Boolean(payload.active);

  return {
    id,
    ...(externalId ? { externalId } : {}),
    userName,
    displayName,
    ...(structuredName ? { name: structuredName } : {}),
    active,
    groups: [...new Set(groups)],
  };
}

/**
 * Parses an incoming SCIM 2.0 Group POST/PUT payload into a normalized ScimGroupResource.
 */
export function parseScimGroupPayload(
  payload: Record<string, unknown>,
  existingId?: string,
): ScimGroupResource {
  const displayName = String(payload.displayName ?? '').trim();
  if (!displayName) {
    throw new Error('SCIM_INVALID_VALUE: displayName is required for SCIM Group.');
  }

  const rawMembers = Array.isArray(payload.members) ? payload.members : [];
  const seen = new Set<string>();
  const members: ScimGroupMember[] = [];
  for (const m of rawMembers) {
    if (typeof m === 'string' && m.trim()) {
      const val = m.trim();
      if (!seen.has(val)) {
        seen.add(val);
        members.push({ value: val, type: 'User' });
      }
    } else if (m && typeof m === 'object') {
      const obj = m as { value?: unknown; display?: unknown; type?: unknown };
      const val = String(obj.value ?? '').trim();
      if (!val || seen.has(val)) continue;
      seen.add(val);
      members.push({
        value: val,
        ...(typeof obj.display === 'string' && obj.display.trim() ? { display: obj.display.trim() } : {}),
        type: obj.type === 'Group' ? 'Group' : 'User',
      });
    }
  }

  const id = existingId ?? (typeof payload.id === 'string' && payload.id.trim() ? payload.id.trim() : `grp_${displayName.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`);
  const externalId = typeof payload.externalId === 'string' && payload.externalId.trim() ? payload.externalId.trim() : undefined;

  return {
    id,
    ...(externalId ? { externalId } : {}),
    displayName,
    members,
  };
}

/**
 * Parses and validates an RFC 7644 §3.5.2 SCIM 2.0 PatchOp request.
 */
export function parseScimPatchRequest(payload: Record<string, unknown>): ScimPatchRequest {
  const schemas = Array.isArray(payload.schemas) ? payload.schemas.map(String) : [SCIM_SCHEMA_PATCH_OP];
  if (!schemas.includes(SCIM_SCHEMA_PATCH_OP)) {
    throw new Error(`SCIM_INVALID_SYNTAX: PatchOp requires schema "${SCIM_SCHEMA_PATCH_OP}".`);
  }
  if (!Array.isArray(payload.Operations)) {
    throw new Error('SCIM_INVALID_SYNTAX: PatchOp requires an Operations array.');
  }

  const ops: ScimPatchOperation[] = [];
  for (const rawOp of payload.Operations) {
    if (!rawOp || typeof rawOp !== 'object') {
      throw new Error('SCIM_INVALID_SYNTAX: Each PATCH operation must be an object.');
    }
    const obj = rawOp as { op?: unknown; path?: unknown; value?: unknown };
    const opNorm = String(obj.op ?? '').toLowerCase();
    if (opNorm !== 'add' && opNorm !== 'replace' && opNorm !== 'remove') {
      throw new Error(`SCIM_INVALID_SYNTAX: Unsupported PATCH op "${String(obj.op ?? '')}".`);
    }
    ops.push({
      op: opNorm,
      ...(typeof obj.path === 'string' && obj.path.trim() ? { path: obj.path.trim() } : {}),
      ...(obj.value !== undefined ? { value: obj.value } : {}),
    });
  }
  return { schemas, Operations: ops };
}

function normalizeBoolean(val: unknown): boolean {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'string') return val.toLowerCase() === 'true';
  return Boolean(val);
}

/**
 * Applies RFC 7644 §3.5.2 PATCH operations to a ScimUserResource (returns a new object).
 */
export function applyScimUserPatch(user: ScimUserResource, patch: ScimPatchRequest): ScimUserResource {
  const next: ScimUserResource = {
    ...user,
    groups: [...user.groups],
    updatedAt: new Date().toISOString(),
  };

  for (const op of patch.Operations) {
    const path = op.path?.toLowerCase() ?? '';

    // Pathless object replace/add (commonly sent by Okta and Microsoft Entra ID)
    if (!path && (op.op === 'replace' || op.op === 'add') && op.value && typeof op.value === 'object' && !Array.isArray(op.value)) {
      const obj = op.value as Record<string, unknown>;
      if (obj.active !== undefined) next.active = normalizeBoolean(obj.active);
      if (typeof obj.displayName === 'string') next.displayName = obj.displayName.trim();
      if (typeof obj.userName === 'string' && obj.userName.trim()) next.userName = obj.userName.trim().toLowerCase();
      if (typeof obj.externalId === 'string') next.externalId = obj.externalId.trim() || undefined;
      if (Array.isArray(obj.groups)) {
        next.groups = obj.groups
          .map((g) => (typeof g === 'string' ? g : String((g as { display?: unknown; value?: unknown })?.display ?? (g as { value?: unknown })?.value ?? '')))
          .filter(Boolean);
      }
      continue;
    }

    if (path === 'active') {
      if (op.op === 'remove') next.active = false;
      else next.active = normalizeBoolean(op.value);
    } else if (path === 'displayname' || path === 'name.formatted') {
      if (op.op === 'remove') next.displayName = next.userName;
      else if (typeof op.value === 'string') next.displayName = op.value.trim();
    } else if (path === 'username') {
      if (typeof op.value === 'string' && op.value.trim()) {
        next.userName = op.value.trim().toLowerCase();
      }
    } else if (path === 'externalid') {
      if (op.op === 'remove') delete next.externalId;
      else if (typeof op.value === 'string') next.externalId = op.value.trim() || undefined;
    } else if (path === 'groups') {
      const incoming = Array.isArray(op.value)
        ? op.value.map((g) => (typeof g === 'string' ? g : String((g as { display?: unknown; value?: unknown })?.display ?? (g as { value?: unknown })?.value ?? ''))).filter(Boolean)
        : typeof op.value === 'string' && op.value.trim()
          ? [op.value.trim()]
          : [];
      if (op.op === 'replace') {
        next.groups = [...new Set(incoming)];
      } else if (op.op === 'add') {
        next.groups = [...new Set([...next.groups, ...incoming])];
      } else if (op.op === 'remove') {
        if (incoming.length === 0) next.groups = [];
        else next.groups = next.groups.filter((g) => !incoming.includes(g));
      }
    }
  }

  return next;
}

/**
 * Applies RFC 7644 §3.5.2 PATCH operations to a ScimGroupResource (returns a new object).
 * Supports member filter paths like `members[value eq "usr_1"]` sent by Entra ID and Okta.
 */
export function applyScimGroupPatch(group: ScimGroupResource, patch: ScimPatchRequest): ScimGroupResource {
  const next: ScimGroupResource = {
    ...group,
    members: group.members.map((m) => ({ ...m })),
    updatedAt: new Date().toISOString(),
  };

  const toMembers = (val: unknown): ScimGroupMember[] => {
    const arr = Array.isArray(val) ? val : val !== undefined ? [val] : [];
    const out: ScimGroupMember[] = [];
    for (const item of arr) {
      if (typeof item === 'string' && item.trim()) {
        out.push({ value: item.trim(), type: 'User' });
      } else if (item && typeof item === 'object') {
        const obj = item as { value?: unknown; display?: unknown; type?: unknown };
        const value = String(obj.value ?? '').trim();
        if (!value) continue;
        out.push({
          value,
          ...(typeof obj.display === 'string' && obj.display.trim() ? { display: obj.display.trim() } : {}),
          type: obj.type === 'Group' ? 'Group' : 'User',
        });
      }
    }
    return out;
  };

  for (const op of patch.Operations) {
    const rawPath = op.path?.trim() ?? '';
    const path = rawPath.toLowerCase();

    if (!path && (op.op === 'replace' || op.op === 'add') && op.value && typeof op.value === 'object' && !Array.isArray(op.value)) {
      const obj = op.value as Record<string, unknown>;
      if (typeof obj.displayName === 'string' && obj.displayName.trim()) {
        next.displayName = obj.displayName.trim();
      }
      if (typeof obj.externalId === 'string') {
        next.externalId = obj.externalId.trim() || undefined;
      }
      if (Array.isArray(obj.members)) {
        next.members = toMembers(obj.members);
      }
      continue;
    }

    if (path === 'displayname') {
      if (typeof op.value === 'string' && op.value.trim()) {
        next.displayName = op.value.trim();
      }
    } else if (path === 'externalid') {
      if (op.op === 'remove') delete next.externalId;
      else if (typeof op.value === 'string') next.externalId = op.value.trim() || undefined;
    } else if (path === 'members') {
      if (op.op === 'replace') {
        next.members = toMembers(op.value);
      } else if (op.op === 'add') {
        const existing = new Set(next.members.map((m) => m.value));
        for (const m of toMembers(op.value)) {
          if (!existing.has(m.value)) {
            existing.add(m.value);
            next.members.push(m);
          }
        }
      } else if (op.op === 'remove') {
        const toRemove = new Set(toMembers(op.value).map((m) => m.value));
        if (toRemove.size === 0) {
          next.members = [];
        } else {
          next.members = next.members.filter((m) => !toRemove.has(m.value));
        }
      }
    } else if (path.startsWith('members[')) {
      // Handle e.g. members[value eq "usr_123"]
      const m = rawPath.match(/^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$/i);
      if (m?.[1] && op.op === 'remove') {
        const targetVal = m[1];
        next.members = next.members.filter((mem) => mem.value !== targetVal);
      }
    }
  }

  return next;
}

type ScimFilterToken =
  | { type: 'lparen' }
  | { type: 'rparen' }
  | { type: 'lbracket' }
  | { type: 'rbracket' }
  | { type: 'string'; value: string }
  | { type: 'word'; value: string };

type ScimFilterValue =
  | { kind: 'string'; value: string }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'number'; value: number }
  | { kind: 'null'; value: null };

type ScimComparisonOp = 'eq' | 'ne' | 'co' | 'sw' | 'ew' | 'gt' | 'ge' | 'lt' | 'le';

type ScimFilterAst =
  | { kind: 'and'; left: ScimFilterAst; right: ScimFilterAst }
  | { kind: 'or'; left: ScimFilterAst; right: ScimFilterAst }
  | { kind: 'not'; expr: ScimFilterAst }
  | { kind: 'present'; path: string; valueFilter?: ScimFilterAst; subPath?: string }
  | { kind: 'compare'; path: string; valueFilter?: ScimFilterAst; subPath?: string; op: ScimComparisonOp; value: ScimFilterValue }
  | { kind: 'valuePath'; path: string; filter: ScimFilterAst };

const SCIM_COMPARISON_OPS = new Set<string>(['eq', 'ne', 'co', 'sw', 'ew', 'gt', 'ge', 'lt', 'le']);
const SCIM_RESERVED_KEYWORDS = new Set<string>(['and', 'or', 'not', 'pr', ...SCIM_COMPARISON_OPS]);
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

function tokenizeScimFilter(filter: string): ScimFilterToken[] {
  const tokens: ScimFilterToken[] = [];
  let i = 0;
  const len = filter.length;

  while (i < len) {
    const ch = filter[i]!;
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'lparen' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'rparen' });
      i++;
      continue;
    }
    if (ch === '[') {
      tokens.push({ type: 'lbracket' });
      i++;
      continue;
    }
    if (ch === ']') {
      tokens.push({ type: 'rbracket' });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let val = '';
      let closed = false;
      while (i < len) {
        const c = filter[i]!;
        if (c === '\\' && i + 1 < len) {
          const next = filter[i + 1]!;
          if (next === 'n') val += '\n';
          else if (next === 'r') val += '\r';
          else if (next === 't') val += '\t';
          else val += next;
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i++;
          break;
        }
        val += c;
        i++;
      }
      if (!closed) {
        throw new Error(`SCIM_INVALID_FILTER: Unterminated string literal in filter "${filter}".`);
      }
      tokens.push({ type: 'string', value: val });
      continue;
    }

    const start = i;
    while (i < len && !/[\s()[\]"']/.test(filter[i]!)) {
      i++;
    }
    tokens.push({ type: 'word', value: filter.slice(start, i) });
  }

  return tokens;
}

function parseScimFilterAst(filter: string): ScimFilterAst {
  const tokens = tokenizeScimFilter(filter);
  let pos = 0;
  let depth = 0;
  const MAX_FILTER_DEPTH = 64;

  const enterDepth = () => {
    depth += 1;
    if (depth > MAX_FILTER_DEPTH) {
      throw new Error('SCIM_INVALID_FILTER: Filter nesting depth exceeds maximum allowed limit.');
    }
  };
  const leaveDepth = () => {
    depth -= 1;
  };

  const peek = (): ScimFilterToken | undefined => tokens[pos];
  const consume = (): ScimFilterToken | undefined => tokens[pos++];

  const isKeyword = (tok: ScimFilterToken | undefined, kw: string): boolean =>
    tok?.type === 'word' && tok.value.toLowerCase() === kw;

  function parseOr(): ScimFilterAst {
    let left = parseAnd();
    while (isKeyword(peek(), 'or')) {
      consume();
      const right = parseAnd();
      left = { kind: 'or', left, right };
    }
    return left;
  }

  function parseAnd(): ScimFilterAst {
    let left = parseNot();
    while (isKeyword(peek(), 'and')) {
      consume();
      const right = parseNot();
      left = { kind: 'and', left, right };
    }
    return left;
  }

  function parseNot(): ScimFilterAst {
    if (isKeyword(peek(), 'not')) {
      consume();
      enterDepth();
      try {
        return { kind: 'not', expr: parseNot() };
      } finally {
        leaveDepth();
      }
    }
    return parsePrimary();
  }

  function parseValue(): ScimFilterValue {
    const tok = consume();
    if (!tok) {
      throw new Error(`SCIM_INVALID_FILTER: Missing comparison value in filter "${filter}".`);
    }
    if (tok.type === 'string') {
      return { kind: 'string', value: tok.value };
    }
    if (tok.type === 'word') {
      const lower = tok.value.toLowerCase();
      if (lower === 'true') return { kind: 'boolean', value: true };
      if (lower === 'false') return { kind: 'boolean', value: false };
      if (lower === 'null') return { kind: 'null', value: null };
      if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(tok.value)) {
        return { kind: 'number', value: Number(tok.value) };
      }
    }
    throw new Error(`SCIM_INVALID_FILTER: Invalid comparison value in filter "${filter}".`);
  }

  function parsePrimary(): ScimFilterAst {
    const tok = peek();
    if (!tok) {
      throw new Error(`SCIM_INVALID_FILTER: Unexpected end of filter "${filter}".`);
    }
    if (tok.type === 'lparen') {
      consume();
      enterDepth();
      try {
        const inner = parseOr();
        const close = consume();
        if (close?.type !== 'rparen') {
          throw new Error(`SCIM_INVALID_FILTER: Missing closing parenthesis in filter "${filter}".`);
        }
        return inner;
      } finally {
        leaveDepth();
      }
    }

    if (tok.type !== 'word') {
      throw new Error(`SCIM_INVALID_FILTER: Expected attribute path in filter "${filter}".`);
    }
    const pathTok = consume() as { type: 'word'; value: string };
    const path = pathTok.value;
    if (SCIM_RESERVED_KEYWORDS.has(path.toLowerCase()) || !/^[A-Za-z_$][A-Za-z0-9_.:$-]*$/.test(path)) {
      throw new Error(`SCIM_INVALID_FILTER: Invalid attribute path "${path}" in filter "${filter}".`);
    }

    // Optional RFC 7644 valuePath bracket expression: attr[subFilter] or attr[subFilter].subAttr op val
    let valueFilter: ScimFilterAst | undefined;
    let subPath: string | undefined;
    if (peek()?.type === 'lbracket') {
      consume();
      enterDepth();
      try {
        valueFilter = parseOr();
        const closeBracket = consume();
        if (closeBracket?.type !== 'rbracket') {
          throw new Error(`SCIM_INVALID_FILTER: Missing closing bracket in filter "${filter}".`);
        }
      } finally {
        leaveDepth();
      }
      const afterBracket = peek();
      if (afterBracket?.type === 'word' && afterBracket.value.startsWith('.')) {
        consume();
        subPath = afterBracket.value.slice(1);
        if (!subPath || !/^[A-Za-z_$][A-Za-z0-9_.-]*$/.test(subPath)) {
          throw new Error(`SCIM_INVALID_FILTER: Invalid sub-attribute path "${afterBracket.value}" in filter "${filter}".`);
        }
      } else {
        // Standalone valuePath filter (e.g., emails[type eq "work" and value co "@acme"])
        const maybeOp = peek();
        const isOuterOp =
          maybeOp?.type === 'word' &&
          (maybeOp.value.toLowerCase() === 'pr' || SCIM_COMPARISON_OPS.has(maybeOp.value.toLowerCase()));
        if (!isOuterOp) {
          return { kind: 'valuePath', path, filter: valueFilter };
        }
      }
    }

    const opTok = consume();
    if (!opTok || opTok.type !== 'word') {
      throw new Error(`SCIM_INVALID_FILTER: Missing comparison operator after "${path}" in filter "${filter}".`);
    }
    const opLower = opTok.value.toLowerCase();
    if (opLower === 'pr') {
      return { kind: 'present', path, ...(valueFilter ? { valueFilter } : {}), ...(subPath ? { subPath } : {}) };
    }
    if (!SCIM_COMPARISON_OPS.has(opLower)) {
      throw new Error(`SCIM_INVALID_FILTER: Unsupported SCIM operator "${opTok.value}" in filter "${filter}".`);
    }

    const value = parseValue();
    return {
      kind: 'compare',
      path,
      ...(valueFilter ? { valueFilter } : {}),
      ...(subPath ? { subPath } : {}),
      op: opLower as ScimComparisonOp,
      value,
    };
  }

  const ast = parseOr();
  if (pos < tokens.length) {
    throw new Error(`SCIM_INVALID_FILTER: Unexpected trailing tokens in filter "${filter}".`);
  }
  return ast;
}

function getPropertyCaseInsensitive(obj: Record<string, unknown>, seg: string): { found: boolean; value: unknown } {
  if (Object.prototype.hasOwnProperty.call(obj, seg)) {
    return { found: true, value: obj[seg] };
  }
  const lower = seg.toLowerCase();
  for (const key of Object.keys(obj)) {
    if (key.toLowerCase() === lower) {
      return { found: true, value: obj[key] };
    }
  }
  return { found: false, value: undefined };
}

function resolveAttrPath(root: unknown, rawPath: string): unknown[] {
  let effectivePath = rawPath;
  // Handle optional SCIM schema URN prefix (e.g. urn:ietf:params:scim:schemas:core:2.0:User:userName)
  if (effectivePath.toLowerCase().startsWith('urn:')) {
    const lastColon = effectivePath.lastIndexOf(':');
    if (lastColon !== -1 && root && typeof root === 'object' && !Array.isArray(root)) {
      const fullLookup = getPropertyCaseInsensitive(root as Record<string, unknown>, effectivePath);
      if (fullLookup.found) {
        return Array.isArray(fullLookup.value) ? [...fullLookup.value] : [fullLookup.value];
      }
      effectivePath = effectivePath.slice(lastColon + 1);
    }
  }

  const segments = effectivePath.split('.').filter(Boolean);
  let current: unknown[] = [root];

  for (const seg of segments) {
    const next: unknown[] = [];
    for (const item of current) {
      if (item === null || item === undefined) continue;
      if (Array.isArray(item)) {
        for (const el of item) {
          if (el && typeof el === 'object' && !Array.isArray(el)) {
            const prop = getPropertyCaseInsensitive(el as Record<string, unknown>, seg);
            if (prop.found && prop.value !== undefined) {
              if (Array.isArray(prop.value)) next.push(...prop.value);
              else next.push(prop.value);
            }
          }
        }
      } else if (typeof item === 'object') {
        const prop = getPropertyCaseInsensitive(item as Record<string, unknown>, seg);
        if (prop.found && prop.value !== undefined) {
          if (Array.isArray(prop.value)) next.push(...prop.value);
          else next.push(prop.value);
        }
      }
    }
    current = next;
    if (current.length === 0) break;
  }

  return current;
}

function equalsScimValue(actual: unknown, expected: ScimFilterValue): boolean {
  if (expected.kind === 'null') {
    return actual === null || actual === undefined;
  }
  if (actual === null || actual === undefined) return false;
  if (expected.kind === 'boolean') {
    return typeof actual === 'boolean' && actual === expected.value;
  }
  if (expected.kind === 'number') {
    if (typeof actual === 'number') return actual === expected.value;
    if (typeof actual === 'string' && actual.trim() !== '') {
      const parsed = Number(actual);
      return Number.isFinite(parsed) && parsed === expected.value;
    }
    return false;
  }
  // string comparison (RFC 7644 default: case-insensitive)
  if (typeof actual === 'boolean') {
    return String(actual) === expected.value.toLowerCase();
  }
  if (typeof actual === 'object') return false;
  return String(actual).toLowerCase() === expected.value.toLowerCase();
}

function compareOrderedScimValue(
  actual: unknown,
  expected: ScimFilterValue,
  op: 'gt' | 'ge' | 'lt' | 'le',
): boolean {
  if (actual === null || actual === undefined || typeof actual === 'boolean' || typeof actual === 'object') {
    return false;
  }
  if (expected.kind === 'boolean' || expected.kind === 'null') {
    return false;
  }

  const cmp = (diff: number): boolean => {
    if (op === 'gt') return diff > 0;
    if (op === 'ge') return diff >= 0;
    if (op === 'lt') return diff < 0;
    return diff <= 0;
  };

  if (expected.kind === 'number') {
    const num = typeof actual === 'number' ? actual : typeof actual === 'string' && actual.trim() !== '' ? Number(actual) : NaN;
    if (!Number.isFinite(num)) return false;
    return cmp(num - expected.value);
  }

  // expected.kind === 'string'
  const actualStr = String(actual);
  const expStr = expected.value;
  if (ISO_DATE_RE.test(actualStr) && ISO_DATE_RE.test(expStr)) {
    const aMs = Date.parse(actualStr);
    const bMs = Date.parse(expStr);
    if (Number.isFinite(aMs) && Number.isFinite(bMs)) {
      return cmp(aMs - bMs);
    }
  }
  const aLower = actualStr.toLowerCase();
  const bLower = expStr.toLowerCase();
  return cmp(aLower < bLower ? -1 : aLower > bLower ? 1 : 0);
}

function evaluateScimFilterAst(ast: ScimFilterAst, target: unknown): boolean {
  switch (ast.kind) {
    case 'and':
      return evaluateScimFilterAst(ast.left, target) && evaluateScimFilterAst(ast.right, target);
    case 'or':
      return evaluateScimFilterAst(ast.left, target) || evaluateScimFilterAst(ast.right, target);
    case 'not':
      return !evaluateScimFilterAst(ast.expr, target);
    case 'valuePath': {
      const elements = resolveAttrPath(target, ast.path);
      return elements.some((el) => evaluateScimFilterAst(ast.filter, el));
    }
    case 'present': {
      let values = resolveAttrPath(target, ast.path);
      if (ast.valueFilter) {
        values = values.filter((el) => evaluateScimFilterAst(ast.valueFilter!, el));
      }
      if (ast.subPath) {
        values = values.flatMap((el) => resolveAttrPath(el, ast.subPath!));
      }
      return values.some((v) => v !== null && v !== undefined && (typeof v !== 'string' || v.length > 0));
    }
    case 'compare': {
      let values = resolveAttrPath(target, ast.path);
      if (ast.valueFilter) {
        values = values.filter((el) => evaluateScimFilterAst(ast.valueFilter!, el));
      }
      if (ast.subPath) {
        values = values.flatMap((el) => resolveAttrPath(el, ast.subPath!));
      }
      if (ast.op === 'eq') {
        if (ast.value.kind === 'null') {
          return values.length === 0 || values.some((v) => v === null || v === undefined);
        }
        return values.some((v) => equalsScimValue(v, ast.value));
      }
      if (ast.op === 'ne') {
        if (ast.value.kind === 'null') {
          return values.some((v) => v !== null && v !== undefined);
        }
        return values.length > 0 && values.every((v) => !equalsScimValue(v, ast.value));
      }
      if (ast.op === 'co' || ast.op === 'sw' || ast.op === 'ew') {
        if (ast.value.kind !== 'string') return false;
        const expectedLower = ast.value.value.toLowerCase();
        return values.some((v) => {
          if (v === null || v === undefined || typeof v === 'object' || typeof v === 'boolean') return false;
          const actualLower = String(v).toLowerCase();
          if (ast.op === 'co') return actualLower.includes(expectedLower);
          if (ast.op === 'sw') return actualLower.startsWith(expectedLower);
          return actualLower.endsWith(expectedLower);
        });
      }
      // gt, ge, lt, le
      return values.some((v) => compareOrderedScimValue(v, ast.value, ast.op as 'gt' | 'ge' | 'lt' | 'le'));
    }
  }
}

/**
 * Evaluates RFC 7644 §3.4.2.2 SCIM 2.0 filter expressions.
 * Supports:
 * - Logical operators: `and`, `or`, `not`, and grouping parentheses `(...)`
 * - Comparison operators: `eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`
 * - Nested dotted paths, multi-valued array traversal (e.g. `emails.value eq "a@b.com"`, `name.familyName sw "Smi"`),
 *   and valuePath filters (e.g. `emails[type eq "work" and value co "@acme"]`).
 */
export function filterScimResources<T extends object>(resources: readonly T[], filter?: string): T[] {
  if (!filter?.trim()) return [...resources];
  const ast = parseScimFilterAst(filter.trim());
  return resources.filter((item) => evaluateScimFilterAst(ast, item));
}
