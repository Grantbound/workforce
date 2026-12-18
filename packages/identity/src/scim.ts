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
    name: { formatted: user.displayName },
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
  const composedName = [nameObj?.givenName, nameObj?.familyName]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .join(' ');
  const displayName = String(
    payload.displayName ?? nameObj?.formatted ?? (composedName || userName.split('@')[0] || userName),
  ).trim();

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

/**
 * Evaluates simple RFC 7644 §3.4.2.2 filter expressions (`attr eq "val"`, `co`, `sw`, boolean `eq true|false`).
 */
export function filterScimResources<T extends object>(resources: readonly T[], filter?: string): T[] {
  if (!filter?.trim()) return [...resources];
  const expr = filter.trim();
  const match = expr.match(/^([A-Za-z0-9_.]+)\s+(eq|co|sw)\s+(?:"([^"]*)"|'([^']*)'|(true|false))$/i);
  if (!match) {
    throw new Error(`SCIM_INVALID_FILTER: Unsupported SCIM filter expression "${filter}".`);
  }
  const attr = match[1]!.toLowerCase();
  const operator = match[2]!.toLowerCase();
  const rawVal = match[3] ?? match[4] ?? match[5] ?? '';

  return resources.filter((item) => {
    const rec = item as Record<string, unknown>;
    const key = Object.keys(rec).find((k) => k.toLowerCase() === attr);
    if (!key) return false;
    const actual = rec[key];
    if (typeof actual === 'boolean') {
      return operator === 'eq' && actual === (rawVal.toLowerCase() === 'true');
    }
    const actualStr = String(actual ?? '').toLowerCase();
    const expectedStr = rawVal.toLowerCase();
    if (operator === 'eq') return actualStr === expectedStr;
    if (operator === 'co') return actualStr.includes(expectedStr);
    if (operator === 'sw') return actualStr.startsWith(expectedStr);
    return false;
  });
}
