import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import {
  buildSamlAuthnRequest,
  buildSamlSpMetadata,
  verifySaml2Response,
  signSaml2Xml,
  canonicalizeXmlElement,
  type BuildSamlAuthnRequestOptions,
  type BuildSamlSpMetadataOptions,
  type SamlAuthnRequestResult,
  type SamlVerifiedClaims,
  type VerifySaml2Options,
  type XmlElementNode,
} from './saml.js';
import {
  SCIM_SCHEMA_ERROR,
  SCIM_SCHEMA_GROUP,
  SCIM_SCHEMA_LIST_RESPONSE,
  SCIM_SCHEMA_PATCH_OP,
  SCIM_SCHEMA_RESOURCE_TYPE,
  SCIM_SCHEMA_SCHEMA,
  SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG,
  SCIM_SCHEMA_USER,
  applyScimGroupPatch,
  applyScimUserPatch,
  buildScimError,
  buildScimGroupResource,
  buildScimListResponse,
  buildScimResourceTypes,
  buildScimSchemas,
  buildScimServiceProviderConfig,
  buildScimUserResource,
  filterScimResources,
  parseScimGroupPayload,
  parseScimPatchRequest,
  parseScimUserPayload,
  type ScimErrorResponse,
  type ScimGroupMember,
  type ScimGroupResource,
  type ScimListResponse,
  type ScimPatchOperation,
  type ScimPatchRequest,
  type ScimUserResource,
} from './scim.js';
import {
  assertSafeOidcRedirectUrl,
  assertSafeOidcUrl,
  isBlockedIpAddress,
  oidcPinnedFetch,
  type DnsResolvedAddress,
  type OidcSsrfOptions,
  type SafeOidcUrlResult,
} from './ssrf.js';

export {
  buildSamlAuthnRequest,
  buildSamlSpMetadata,
  verifySaml2Response,
  signSaml2Xml,
  canonicalizeXmlElement,
  type BuildSamlAuthnRequestOptions,
  type BuildSamlSpMetadataOptions,
  type SamlAuthnRequestResult,
  type SamlVerifiedClaims,
  type VerifySaml2Options,
  type XmlElementNode,
};
export {
  SCIM_SCHEMA_ERROR,
  SCIM_SCHEMA_GROUP,
  SCIM_SCHEMA_LIST_RESPONSE,
  SCIM_SCHEMA_PATCH_OP,
  SCIM_SCHEMA_RESOURCE_TYPE,
  SCIM_SCHEMA_SCHEMA,
  SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG,
  SCIM_SCHEMA_USER,
  applyScimGroupPatch,
  applyScimUserPatch,
  buildScimError,
  buildScimGroupResource,
  buildScimListResponse,
  buildScimResourceTypes,
  buildScimSchemas,
  buildScimServiceProviderConfig,
  buildScimUserResource,
  filterScimResources,
  parseScimGroupPayload,
  parseScimPatchRequest,
  parseScimUserPayload,
  type ScimErrorResponse,
  type ScimGroupMember,
  type ScimGroupResource,
  type ScimListResponse,
  type ScimPatchOperation,
  type ScimPatchRequest,
  type ScimUserResource,
};
export {
  assertSafeOidcRedirectUrl,
  assertSafeOidcUrl,
  isBlockedIpAddress,
  oidcPinnedFetch,
  type DnsResolvedAddress,
  type OidcSsrfOptions,
  type SafeOidcUrlResult,
};

export type IdpProtocol = 'oidc' | 'saml2';

export type IdentityAuthorizeDecision = boolean | { allowed: boolean; reason?: string };

/**
 * Policy authorization callback injected by the Control Plane (backed by `@grantbound/core`).
 * Control Plane MUST supply this hook so Grantbound Core remains the sole authorization boundary
 * for identity provider management (`identity.provider.register`, `identity.provider.update`, `identity.provider.delete`).
 */
export type IdentityAuthorizeHook = (
  action: string,
  context: Record<string, unknown>,
) => IdentityAuthorizeDecision;

export interface IdentityProviderRecord {
  id: string;
  orgId: string;
  name: string;
  protocol: IdpProtocol;
  emailDomains: string[];
  issuerUrl: string;
  clientId?: string;
  /** AES-256-GCM encrypted client secret or SAML signing key (never plaintext). */
  encryptedSecret?: { iv: string; tag: string; ciphertext: string };
  /** X.509 PEM certificate of the SAML 2.0 Identity Provider for XMLDSig verification. */
  idpCertificatePem?: string;
  /** Optional SAML 2.0 Single Sign-On endpoint URL (defaults to `issuerUrl` if omitted). */
  samlSsoUrl?: string;
  /** Expected SAML AudienceRestriction URI (SP Entity ID). */
  samlAudience?: string;
  /** Expected SAML Assertion Consumer Service (ACS) Destination URL. */
  samlAcsUrl?: string;
  /** Explicitly opt out of requiring OIDC `email_verified === true` (legacy IdP compatibility only; defaults to false). */
  allowUnverifiedEmail?: boolean;
  /** Explicitly opt in to falling back to mutable `preferred_username` when `email` is absent (defaults to false). */
  allowPreferredUsernameFallback?: boolean;
  createdAt: string;
  updatedAt?: string;
}

export interface SamlReplayStore {
  has(assertionId: string, nowMs: number): boolean;
  markConsumed(assertionId: string, expiresAtMs: number): void;
}

export interface SamlAuthStartResult {
  redirectUrl: string;
  requestId: string;
  samlRequestBase64: string;
  ssoUrl: string;
  relayState?: string;
}

export interface OffboardingHooks {
  onRevokeSessions: (userId: string) => Promise<void> | void;
  onRevokeConnectorTokens: (userId: string) => Promise<void> | void;
  onStopUserBotComputers: (userId: string) => Promise<void> | void;
}

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
}

export interface OidcAuthStartResult {
  authorizationUrl: string;
  state: string;
  nonce: string;
  codeVerifier: string;
}

export interface OidcVerifiedClaims {
  sub: string;
  email: string;
  name: string;
  groups?: string[];
}

export interface EnterpriseIdentityManagerOptions {
  masterKey: string;
  scimBearerToken?: string;
  /**
   * Authorization boundary callback (Control Plane MUST inject Grantbound Core policy evaluation here).
   */
  authorize?: IdentityAuthorizeHook;
  /**
   * When true, all provider mutations require an `authorize` hook and refuse legacy `actorIsAdmin`/`actorRoles` fallbacks.
   * Defaults to false for backwards compatibility with unit tests; production deployments SHOULD inject `authorize` and set `strictAuthorize: true`.
   */
  strictAuthorize?: boolean;
  /**
   * Allow loopback URLs (127.0.0.0/8, ::1, localhost) for OIDC requests (local testing only; default false).
   */
  allowLoopbackForTest?: boolean;
  /**
   * Optional custom DNS resolver for OIDC SSRF verification (defaults to `node:dns/promises` `lookup`).
   */
  resolveDns?: (hostname: string) => Promise<DnsResolvedAddress[]>;
  /**
   * Optional persistent SAML assertion replay store (backed by WorkforceStore in Control Plane).
   */
  samlReplayStore?: SamlReplayStore;
  /**
   * Opt-out flag for legacy IdPs that omit OIDC `email_verified === true`. Defaults to false (strict).
   */
  allowUnverifiedEmail?: boolean;
  /**
   * Opt-in flag for legacy IdPs requiring `preferred_username` fallback when `email` is absent. Defaults to false (strict).
   */
  allowPreferredUsernameFallback?: boolean;
}

interface LegacyAuthCallOptions {
  authorize?: IdentityAuthorizeHook;
  /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook instead of ad-hoc role flags. */
  actorIsAdmin?: boolean;
  /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook instead of inline role checks. */
  actorRoles?: readonly string[];
}

function base64UrlToBuffer(b64u: string): Buffer {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64u.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

function sha256Base64Url(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('base64url');
}

/**
 * Verifies an RS256/ES256 JWT against a JWKS keyset (zero external dependencies).
 */
export function verifyJwtWithJwks(params: {
  token: string;
  jwks: { keys: Array<Record<string, unknown>> };
  expectedIssuer?: string;
  expectedAudience?: string;
  expectedNonce?: string;
  nowSec?: number;
}): Record<string, unknown> {
  const parts = params.token.split('.');
  if (parts.length !== 3) throw new Error('JWT_MALFORMED');
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) throw new Error('JWT_MALFORMED');

  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  try {
    const parsedHeader = JSON.parse(base64UrlToBuffer(headerB64).toString('utf8')) as unknown;
    const parsedPayload = JSON.parse(base64UrlToBuffer(payloadB64).toString('utf8')) as unknown;
    if (!parsedHeader || typeof parsedHeader !== 'object' || Array.isArray(parsedHeader)) {
      throw new Error('JWT_MALFORMED');
    }
    if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
      throw new Error('JWT_MALFORMED');
    }
    header = parsedHeader as { alg?: string; kid?: string };
    payload = parsedPayload as Record<string, unknown>;
  } catch {
    throw new Error('JWT_MALFORMED');
  }

  const alg = header.alg ?? '';
  if (alg !== 'RS256' && alg !== 'RS384' && alg !== 'RS512' && alg !== 'ES256') {
    throw new Error(`JWT_UNSUPPORTED_ALG: ${alg}`);
  }

  const candidateKeys = params.jwks.keys.filter((k) => (!header.kid || k.kid === header.kid) && k.use !== 'enc');
  if (candidateKeys.length === 0) throw new Error('JWT_KEY_NOT_FOUND');

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signature = base64UrlToBuffer(sigB64);
  const hashAlg = alg === 'RS384' ? 'RSA-SHA384' : alg === 'RS512' ? 'RSA-SHA512' : alg === 'ES256' ? 'SHA256' : 'RSA-SHA256';

  let verified = false;
  for (const jwk of candidateKeys) {
    try {
      const pubKey = createPublicKey({ key: jwk as unknown as import('node:crypto').JsonWebKey, format: 'jwk' });
      const ok =
        alg === 'ES256'
          ? cryptoVerify(hashAlg, signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, signature)
          : cryptoVerify(hashAlg, signingInput, pubKey, signature);
      if (ok) {
        verified = true;
        break;
      }
    } catch {
      // try next key
    }
  }
  if (!verified) throw new Error('JWT_INVALID_SIGNATURE');

  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw new Error('JWT_MISSING_EXP');
  }
  if (payload.exp < nowSec - 60) {
    throw new Error('JWT_EXPIRED');
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 60) {
    throw new Error('JWT_NOT_YET_VALID');
  }
  if (params.expectedIssuer) {
    const normIss = String(payload.iss ?? '').replace(/\/$/, '');
    const normExp = params.expectedIssuer.replace(/\/$/, '');
    if (normIss !== normExp) {
      throw new Error(`JWT_ISSUER_MISMATCH: expected ${normExp}`);
    }
  }
  if (params.expectedAudience) {
    const aud = payload.aud;
    const audOk = Array.isArray(aud) ? aud.includes(params.expectedAudience) : aud === params.expectedAudience;
    if (!audOk) {
      throw new Error('JWT_AUDIENCE_MISMATCH');
    }
  }
  if (params.expectedNonce && payload.nonce !== params.expectedNonce) {
    throw new Error('JWT_NONCE_MISMATCH');
  }
  return payload;
}

const JWKS_CACHE_TTL_MS = 10 * 60_000;
const SAML_REQUEST_TTL_MS = 10 * 60_000;

/**
 * Enterprise Identity, OIDC PKCE SSO, SAML 2.0 XMLDSig & SCIM 2.0 Engine.
 * - Domain-based OIDC / SAML 2.0 provider registry with encrypted IdP secrets.
 * - DNS-pinned SSRF protection on all outbound OIDC discovery, token, JWKS, and userinfo requests.
 * - Grantbound Core `authorize` policy hook for all IdP CRUD mutations.
 * - Full SAML 2.0 SP lifecycle (AuthnRequest, SP Metadata, replay cache, XMLDSig RSA-SHA256/384/512 with C14N and XSW defenses).
 * - Full RFC 7643/7644 SCIM 2.0 Users & Groups provisioning, PATCH, and instant deprovisioning.
 * - Fail-closed startup guard: refuses unauthenticated single-user mode on public internet URLs.
 */
export class EnterpriseIdentityManager {
  private readonly encryptionKey: Buffer;
  private readonly providers = new Map<string, IdentityProviderRecord>();
  private readonly scimUsers = new Map<string, ScimUserResource>();
  private readonly scimGroups = new Map<string, ScimGroupResource>();
  private readonly deniedEmails = new Set<string>();
  private readonly scimBearerToken?: string;
  private readonly authorize?: IdentityAuthorizeHook;
  private readonly strictAuthorize: boolean;
  private readonly allowLoopbackForTest: boolean;
  private readonly resolveDns?: (hostname: string) => Promise<DnsResolvedAddress[]>;
  private readonly allowUnverifiedEmailDefault: boolean;
  private readonly allowPreferredUsernameFallbackDefault: boolean;
  private samlReplayStore?: SamlReplayStore;
  private readonly discoveryCache = new Map<string, { doc: OidcDiscoveryDocument; fetchedAt: number }>();
  private readonly jwksCache = new Map<string, { keys: Array<Record<string, unknown>>; fetchedAtMs: number }>();
  private readonly seenSamlAssertions = new Map<string, number>();
  private readonly pendingSamlRequests = new Map<
    string,
    { orgId: string; providerId: string; acsUrl: string; expiresAtMs: number }
  >();

  constructor(options: EnterpriseIdentityManagerOptions) {
    this.encryptionKey = createHash('sha256').update(options.masterKey).digest();
    this.scimBearerToken = options.scimBearerToken;
    this.authorize = options.authorize;
    this.strictAuthorize = Boolean(options.strictAuthorize);
    this.allowLoopbackForTest = Boolean(options.allowLoopbackForTest);
    this.resolveDns = options.resolveDns;
    this.samlReplayStore = options.samlReplayStore;
    this.allowUnverifiedEmailDefault = Boolean(options.allowUnverifiedEmail);
    this.allowPreferredUsernameFallbackDefault = Boolean(options.allowPreferredUsernameFallback);
  }

  /** Attaches a persistent SAML assertion replay store (e.g. backed by WorkforceStore). */
  setSamlReplayStore(store: SamlReplayStore): void {
    this.samlReplayStore = store;
  }

  private getSsrfOptions(override?: OidcSsrfOptions): OidcSsrfOptions {
    return {
      allowLoopbackForTest: override?.allowLoopbackForTest ?? this.allowLoopbackForTest,
      resolveDns: override?.resolveDns ?? this.resolveDns,
    };
  }

  /**
   * Enforces policy authorization for IdP mutations.
   * When an `authorize` hook is supplied (either at constructor or call site), it is the sole
   * authorization boundary. Control Plane MUST inject a Grantbound Core policy hook.
   */
  private assertAuthorized(
    action: string,
    context: Record<string, unknown>,
    callOpts?: LegacyAuthCallOptions,
  ): void {
    const hook = callOpts?.authorize ?? this.authorize;
    if (hook) {
      const decision = hook(action, context);
      const allowed =
        decision === true || (typeof decision === 'object' && decision !== null && decision.allowed === true);
      if (!allowed) {
        const reason =
          typeof decision === 'object' && decision !== null && decision.reason
            ? decision.reason
            : 'Denied by Grantbound identity authorization policy.';
        throw new Error(`IDP_AUTHORIZATION_DENIED: ${action} denied (${reason})`);
      }
      return;
    }

    if (this.strictAuthorize) {
      throw new Error(
        `IDP_AUTHORIZE_HOOK_REQUIRED: Strict authorization mode requires a Grantbound authorize hook for ${action}.`,
      );
    }

    // Backwards-compatible legacy fallback ONLY when no authorize hook is configured and strictAuthorize is false.
    if (callOpts?.actorIsAdmin === true) {
      return;
    }
    if (
      Array.isArray(callOpts?.actorRoles) &&
      callOpts.actorRoles.some((r) => {
        const norm = r.toLowerCase().trim();
        return norm === 'admin' || norm === 'security_admin' || norm === 'owner';
      })
    ) {
      return;
    }

    throw new Error(
      'IDP_ADMIN_ONLY: Registering or modifying an identity provider requires Grantbound authorize policy approval (or legacy admin role).',
    );
  }

  private encryptSecret(orgId: string, providerId: string, plaintext: string): { iv: string; tag: string; ciphertext: string } {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    cipher.setAAD(Buffer.from(`grantbound:idp:v1:${orgId}:${providerId}`, 'utf8'));
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return { iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: enc.toString('base64') };
  }

  decryptProviderSecret(providerId: string): string | undefined {
    const p = this.providers.get(providerId);
    if (!p?.encryptedSecret) return undefined;
    const decipher = createDecipheriv(
      'aes-256-gcm',
      this.encryptionKey,
      Buffer.from(p.encryptedSecret.iv, 'base64'),
    );
    decipher.setAAD(Buffer.from(`grantbound:idp:v1:${p.orgId}:${p.id}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(p.encryptedSecret.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(p.encryptedSecret.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  }

  getProvider(providerId: string, orgId?: string): IdentityProviderRecord | undefined {
    const p = this.providers.get(providerId);
    if (!p) return undefined;
    if (orgId && p.orgId !== orgId) return undefined;
    return p;
  }

  /**
   * Registers an OIDC or SAML 2.0 Identity Provider.
   * Control Plane MUST inject a Grantbound Core `authorize` hook (either in the constructor or on `input.authorize`).
   */
  registerProvider(input: {
    id: string;
    orgId: string;
    name: string;
    protocol: IdpProtocol;
    emailDomains: string[];
    issuerUrl: string;
    clientId?: string;
    clientSecretOrCert?: string;
    idpCertificatePem?: string;
    samlSsoUrl?: string;
    samlAudience?: string;
    samlAcsUrl?: string;
    allowUnverifiedEmail?: boolean;
    allowPreferredUsernameFallback?: boolean;
    authorize?: IdentityAuthorizeHook;
    /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
    actorIsAdmin?: boolean;
    /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
    actorRoles?: readonly string[];
  }): IdentityProviderRecord {
    this.assertAuthorized(
      'identity.provider.register',
      {
        providerId: input.id,
        orgId: input.orgId,
        protocol: input.protocol,
        issuerUrl: input.issuerUrl,
        emailDomains: input.emailDomains,
      },
      {
        authorize: input.authorize,
        actorIsAdmin: input.actorIsAdmin,
        actorRoles: input.actorRoles,
      },
    );

    const rec: IdentityProviderRecord = {
      id: input.id,
      orgId: input.orgId,
      name: input.name,
      protocol: input.protocol,
      emailDomains: input.emailDomains.map((d) => d.toLowerCase().trim()),
      issuerUrl: input.issuerUrl,
      clientId: input.clientId,
      encryptedSecret: input.clientSecretOrCert
        ? this.encryptSecret(input.orgId, input.id, input.clientSecretOrCert)
        : undefined,
      ...(input.idpCertificatePem ? { idpCertificatePem: input.idpCertificatePem } : {}),
      ...(input.samlSsoUrl ? { samlSsoUrl: input.samlSsoUrl } : {}),
      ...(input.samlAudience ? { samlAudience: input.samlAudience } : {}),
      ...(input.samlAcsUrl ? { samlAcsUrl: input.samlAcsUrl } : {}),
      ...(input.allowUnverifiedEmail !== undefined ? { allowUnverifiedEmail: input.allowUnverifiedEmail } : {}),
      ...(input.allowPreferredUsernameFallback !== undefined
        ? { allowPreferredUsernameFallback: input.allowPreferredUsernameFallback }
        : {}),
      createdAt: new Date().toISOString(),
    };
    this.providers.set(rec.id, rec);
    return rec;
  }

  /**
   * Updates an existing Identity Provider record.
   * Control Plane MUST supply a Grantbound Core `authorize` hook.
   */
  updateProvider(
    id: string,
    patch: {
      orgId?: string;
      name?: string;
      emailDomains?: string[];
      issuerUrl?: string;
      clientId?: string;
      clientSecretOrCert?: string;
      idpCertificatePem?: string;
      samlSsoUrl?: string;
      samlAudience?: string;
      samlAcsUrl?: string;
      allowUnverifiedEmail?: boolean;
      allowPreferredUsernameFallback?: boolean;
      authorize?: IdentityAuthorizeHook;
      /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
      actorIsAdmin?: boolean;
      /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
      actorRoles?: readonly string[];
    },
  ): IdentityProviderRecord {
    const existing = this.providers.get(id);
    if (!existing || (patch.orgId && existing.orgId !== patch.orgId)) {
      throw new Error(`IDP_NOT_FOUND: Identity provider "${id}" not found.`);
    }

    this.assertAuthorized(
      'identity.provider.update',
      {
        providerId: id,
        orgId: existing.orgId,
        protocol: existing.protocol,
        issuerUrl: patch.issuerUrl ?? existing.issuerUrl,
      },
      {
        authorize: patch.authorize,
        actorIsAdmin: patch.actorIsAdmin,
        actorRoles: patch.actorRoles,
      },
    );

    const prevIssuerClean = existing.issuerUrl.replace(/\/$/, '');
    const nextIssuerUrl = patch.issuerUrl ?? existing.issuerUrl;
    const prevDoc = this.discoveryCache.get(prevIssuerClean)?.doc;
    const updated: IdentityProviderRecord = {
      ...existing,
      name: patch.name ?? existing.name,
      emailDomains: patch.emailDomains
        ? patch.emailDomains.map((d) => d.toLowerCase().trim())
        : existing.emailDomains,
      issuerUrl: nextIssuerUrl,
      clientId: patch.clientId !== undefined ? patch.clientId : existing.clientId,
      encryptedSecret:
        patch.clientSecretOrCert !== undefined
          ? patch.clientSecretOrCert
            ? this.encryptSecret(existing.orgId, existing.id, patch.clientSecretOrCert)
            : undefined
          : existing.encryptedSecret,
      idpCertificatePem:
        patch.idpCertificatePem !== undefined ? patch.idpCertificatePem : existing.idpCertificatePem,
      samlSsoUrl: patch.samlSsoUrl !== undefined ? patch.samlSsoUrl : existing.samlSsoUrl,
      samlAudience: patch.samlAudience !== undefined ? patch.samlAudience : existing.samlAudience,
      samlAcsUrl: patch.samlAcsUrl !== undefined ? patch.samlAcsUrl : existing.samlAcsUrl,
      allowUnverifiedEmail:
        patch.allowUnverifiedEmail !== undefined ? patch.allowUnverifiedEmail : existing.allowUnverifiedEmail,
      allowPreferredUsernameFallback:
        patch.allowPreferredUsernameFallback !== undefined
          ? patch.allowPreferredUsernameFallback
          : existing.allowPreferredUsernameFallback,
      updatedAt: new Date().toISOString(),
    };

    this.providers.set(id, updated);
    this.discoveryCache.delete(prevIssuerClean);
    this.discoveryCache.delete(nextIssuerUrl.replace(/\/$/, ''));
    if (prevDoc?.jwks_uri) this.jwksCache.delete(prevDoc.jwks_uri);
    return updated;
  }

  /**
   * Deletes an Identity Provider record.
   * Control Plane MUST supply a Grantbound Core `authorize` hook.
   */
  deleteProvider(
    id: string,
    options?: {
      orgId?: string;
      authorize?: IdentityAuthorizeHook;
      /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
      actorIsAdmin?: boolean;
      /** @deprecated Control Plane MUST pass a Grantbound Core `authorize` hook. */
      actorRoles?: readonly string[];
    },
  ): boolean {
    const existing = this.providers.get(id);
    this.assertAuthorized(
      'identity.provider.delete',
      {
        providerId: id,
        orgId: existing?.orgId ?? options?.orgId,
      },
      {
        authorize: options?.authorize,
        actorIsAdmin: options?.actorIsAdmin,
        actorRoles: options?.actorRoles,
      },
    );

    if (!existing) return false;
    if (options?.orgId && existing.orgId !== options.orgId) return false;

    const prevIssuerClean = existing.issuerUrl.replace(/\/$/, '');
    const prevDoc = this.discoveryCache.get(prevIssuerClean)?.doc;
    this.providers.delete(id);
    this.discoveryCache.delete(prevIssuerClean);
    if (prevDoc?.jwks_uri) this.jwksCache.delete(prevDoc.jwks_uri);
    return true;
  }

  exportProviders(orgId: string): IdentityProviderRecord[] {
    return [...this.providers.values()].filter((p) => p.orgId === orgId);
  }

  importProviders(records: readonly IdentityProviderRecord[]): void {
    for (const r of records) {
      this.providers.set(r.id, { ...r, emailDomains: [...r.emailDomains] });
    }
  }

  exportScimState(): { users: ScimUserResource[]; groups: ScimGroupResource[]; deniedEmails: string[] } {
    return {
      users: [...this.scimUsers.values()].map((u) => ({ ...u, groups: [...u.groups] })),
      groups: [...this.scimGroups.values()].map((g) => ({
        ...g,
        members: g.members.map((m) => ({ ...m })),
      })),
      deniedEmails: [...this.deniedEmails],
    };
  }

  importScimState(state: {
    users?: ScimUserResource[];
    groups?: ScimGroupResource[];
    deniedEmails?: string[];
  }): void {
    for (const u of state.users ?? []) {
      this.scimUsers.set(u.id, { ...u, groups: [...(u.groups ?? [])] });
    }
    for (const g of state.groups ?? []) {
      this.scimGroups.set(g.id, {
        ...g,
        members: (g.members ?? []).map((m) => ({ ...m })),
      });
    }
    for (const email of state.deniedEmails ?? []) {
      this.deniedEmails.add(email.toLowerCase().trim());
    }
  }

  isEmailDenied(email: string): boolean {
    return this.deniedEmails.has(email.toLowerCase().trim());
  }

  resolveProviderForEmail(email: string): IdentityProviderRecord | undefined {
    const normalized = email.toLowerCase().trim();
    if (this.deniedEmails.has(normalized)) {
      throw new Error(`USER_DEPROVISIONED: Access denied for ${normalized}`);
    }
    const domain = normalized.split('@')[1];
    if (!domain) return undefined;
    for (const p of this.providers.values()) {
      if (p.emailDomains.includes(domain)) return p;
    }
    return undefined;
  }

  async discoverOidc(issuerUrl: string, ssrfOverride?: OidcSsrfOptions): Promise<OidcDiscoveryDocument> {
    const clean = issuerUrl.replace(/\/$/, '');
    const ssrfOpts = this.getSsrfOptions(ssrfOverride);
    const discoveryUrl = `${clean}/.well-known/openid-configuration`;

    // Always validate SSRF before checking cache or making outbound requests
    await assertSafeOidcUrl(discoveryUrl, ssrfOpts);

    const cached = this.discoveryCache.get(clean);
    if (cached && Date.now() - cached.fetchedAt < 10 * 60_000) {
      return cached.doc;
    }

    const res = await oidcPinnedFetch(
      discoveryUrl,
      {
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      },
      ssrfOpts,
    );
    if (!res.ok) throw new Error(`OIDC_DISCOVERY_FAILED_${res.status}`);
    const doc = (await res.json()) as OidcDiscoveryDocument;
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new Error('OIDC_DISCOVERY_INCOMPLETE');
    }

    // Validate discovered endpoints immediately to block SSRF via tampered discovery documents
    assertSafeOidcRedirectUrl(doc.authorization_endpoint, {
      allowLoopbackForTest: ssrfOpts.allowLoopbackForTest,
    });
    await assertSafeOidcUrl(doc.token_endpoint, ssrfOpts);
    await assertSafeOidcUrl(doc.jwks_uri, ssrfOpts);
    if (doc.userinfo_endpoint) {
      await assertSafeOidcUrl(doc.userinfo_endpoint, ssrfOpts);
    }

    if (this.discoveryCache.size >= 128 && !this.discoveryCache.has(clean)) {
      const oldest = this.discoveryCache.keys().next().value;
      if (oldest !== undefined) this.discoveryCache.delete(oldest);
    }
    this.discoveryCache.set(clean, { doc, fetchedAt: Date.now() });
    return doc;
  }

  async startOidcLogin(
    providerId: string,
    redirectUri: string,
    ssrfOverride?: OidcSsrfOptions,
  ): Promise<OidcAuthStartResult> {
    const provider = this.providers.get(providerId);
    if (!provider || provider.protocol !== 'oidc' || !provider.clientId) {
      throw new Error(`OIDC_PROVIDER_UNAVAILABLE: ${providerId}`);
    }
    const ssrfOpts = this.getSsrfOptions(ssrfOverride);
    const doc = await this.discoverOidc(provider.issuerUrl, ssrfOpts);
    const state = randomBytes(24).toString('base64url');
    const nonce = randomBytes(24).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = sha256Base64Url(codeVerifier);

    const authUrl = assertSafeOidcRedirectUrl(doc.authorization_endpoint, {
      allowLoopbackForTest: ssrfOpts.allowLoopbackForTest,
    });
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', provider.clientId);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('scope', 'openid email profile');
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    return { authorizationUrl: authUrl.toString(), state, nonce, codeVerifier };
  }

  /**
   * Fetches OIDC UserInfo claims from the provider's `userinfo_endpoint` with IP-pinned SSRF protection.
   */
  async fetchOidcUserInfo(
    providerId: string,
    accessToken: string,
    ssrfOverride?: OidcSsrfOptions,
  ): Promise<Record<string, unknown>> {
    const provider = this.providers.get(providerId);
    if (!provider || provider.protocol !== 'oidc') {
      throw new Error(`OIDC_PROVIDER_UNAVAILABLE: ${providerId}`);
    }
    const ssrfOpts = this.getSsrfOptions(ssrfOverride);
    const doc = await this.discoverOidc(provider.issuerUrl, ssrfOpts);
    if (!doc.userinfo_endpoint) {
      throw new Error('OIDC_USERINFO_ENDPOINT_MISSING');
    }

    const res = await oidcPinnedFetch(
      doc.userinfo_endpoint,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${accessToken}` },
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      },
      ssrfOpts,
    );
    if (!res.ok) throw new Error(`OIDC_USERINFO_FAILED_${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  private async fetchJwks(
    jwksUri: string,
    ssrfOpts: OidcSsrfOptions,
    forceRefresh = false,
  ): Promise<{ jwks: { keys: Array<Record<string, unknown>> }; fromCache: boolean }> {
    // Always re-validate jwks_uri before returning cached keys or making outbound requests
    await assertSafeOidcUrl(jwksUri, ssrfOpts);

    if (!forceRefresh) {
      const cached = this.jwksCache.get(jwksUri);
      if (cached && Date.now() - cached.fetchedAtMs < JWKS_CACHE_TTL_MS) {
        return { jwks: { keys: cached.keys }, fromCache: true };
      }
    }

    const jwksRes = await oidcPinnedFetch(
      jwksUri,
      {
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      },
      ssrfOpts,
    );
    if (!jwksRes.ok) throw new Error(`OIDC_JWKS_FETCH_FAILED_${jwksRes.status}`);
    const jwks = (await jwksRes.json()) as { keys?: Array<Record<string, unknown>> };
    if (!jwks || !Array.isArray(jwks.keys)) {
      throw new Error('OIDC_JWKS_INVALID');
    }

    if (this.jwksCache.size >= 128 && !this.jwksCache.has(jwksUri)) {
      const oldest = this.jwksCache.keys().next().value;
      if (oldest !== undefined) this.jwksCache.delete(oldest);
    }
    this.jwksCache.set(jwksUri, { keys: jwks.keys, fetchedAtMs: Date.now() });
    return { jwks: { keys: jwks.keys }, fromCache: false };
  }

  async completeOidcCallback(params: {
    providerId: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
    expectedNonce: string;
    ssrfOptions?: OidcSsrfOptions;
    allowUnverifiedEmail?: boolean;
    allowPreferredUsernameFallback?: boolean;
  }): Promise<OidcVerifiedClaims> {
    const provider = this.providers.get(params.providerId);
    if (!provider || provider.protocol !== 'oidc' || !provider.clientId) {
      throw new Error(`OIDC_PROVIDER_UNAVAILABLE: ${params.providerId}`);
    }
    const ssrfOpts = this.getSsrfOptions(params.ssrfOptions);
    const doc = await this.discoverOidc(provider.issuerUrl, ssrfOpts);
    const clientSecret = this.decryptProviderSecret(provider.id);

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: provider.clientId,
      code_verifier: params.codeVerifier,
    });
    if (clientSecret) form.set('client_secret', clientSecret);

    const tokenRes = await oidcPinnedFetch(
      doc.token_endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      },
      ssrfOpts,
    );
    if (!tokenRes.ok) throw new Error(`OIDC_TOKEN_EXCHANGE_FAILED_${tokenRes.status}`);
    const tokenJson = (await tokenRes.json()) as { id_token?: string; access_token?: string };
    if (!tokenJson.id_token) throw new Error('OIDC_MISSING_ID_TOKEN');

    // Fetch JWKS via 10-minute TTL cache; auto-refresh once on unknown kid (JWT_KEY_NOT_FOUND)
    const { jwks, fromCache } = await this.fetchJwks(doc.jwks_uri, ssrfOpts, false);
    const verifyParams = {
      token: tokenJson.id_token,
      expectedIssuer: doc.issuer || provider.issuerUrl,
      expectedAudience: provider.clientId,
      expectedNonce: params.expectedNonce,
    };

    let claims: Record<string, unknown>;
    try {
      claims = verifyJwtWithJwks({ ...verifyParams, jwks });
    } catch (err) {
      if (fromCache && err instanceof Error && err.message === 'JWT_KEY_NOT_FOUND') {
        const refreshed = await this.fetchJwks(doc.jwks_uri, ssrfOpts, true);
        claims = verifyJwtWithJwks({ ...verifyParams, jwks: refreshed.jwks });
      } else {
        throw err;
      }
    }

    const idTokenSub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
    if (!idTokenSub) {
      throw new Error('OIDC_MISSING_SUB: ID token is missing required sub claim.');
    }

    const allowUnverifiedEmail =
      params.allowUnverifiedEmail ?? provider.allowUnverifiedEmail ?? this.allowUnverifiedEmailDefault;
    const allowPreferredFallback =
      params.allowPreferredUsernameFallback ??
      provider.allowPreferredUsernameFallback ??
      this.allowPreferredUsernameFallbackDefault;

    let mergedClaims = claims;
    const idTokenEmail = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
    const needsUserInfo =
      (!idTokenEmail || !idTokenEmail.includes('@') || (!allowUnverifiedEmail && claims.email_verified !== true)) &&
      Boolean(doc.userinfo_endpoint && tokenJson.access_token);
    if (needsUserInfo && doc.userinfo_endpoint && tokenJson.access_token) {
      const uiRes = await oidcPinnedFetch(
        doc.userinfo_endpoint,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
          redirect: 'error',
          signal: AbortSignal.timeout(10_000),
        },
        ssrfOpts,
      );
      if (uiRes.ok) {
        const uiJson = (await uiRes.json()) as Record<string, unknown>;
        const uiSub = typeof uiJson.sub === 'string' ? uiJson.sub.trim() : '';
        if (!uiSub || uiSub !== idTokenSub) {
          throw new Error('OIDC_USERINFO_SUB_MISMATCH: UserInfo sub claim does not match ID token sub.');
        }
        // Merge UserInfo claims while never allowing UserInfo to override ID token identity anchors
        mergedClaims = { ...uiJson, ...claims, sub: idTokenSub };
        if (claims.email_verified === undefined && uiJson.email_verified === true && (!idTokenEmail || uiJson.email === claims.email)) {
          mergedClaims.email_verified = true;
        }
      }
    }

    const primaryEmail = typeof mergedClaims.email === 'string' ? mergedClaims.email.trim().toLowerCase() : '';
    const fallbackEmail =
      allowPreferredFallback && typeof mergedClaims.preferred_username === 'string'
        ? mergedClaims.preferred_username.trim().toLowerCase()
        : '';
    const email = primaryEmail && primaryEmail.includes('@') ? primaryEmail : fallbackEmail;
    if (!email || !email.includes('@')) throw new Error('OIDC_EMAIL_CLAIM_MISSING');
    if (!allowUnverifiedEmail && mergedClaims.email_verified !== true) {
      throw new Error('OIDC_EMAIL_NOT_VERIFIED: OIDC identity provider did not assert email_verified === true.');
    }
    if (this.deniedEmails.has(email)) throw new Error(`USER_DEPROVISIONED: Access denied for ${email}`);
    const domain = email.split('@')[1] ?? '';
    if (provider.emailDomains.length > 0 && !provider.emailDomains.includes(domain)) {
      throw new Error(`OIDC_DOMAIN_NOT_ALLOWED: ${domain}`);
    }

    return {
      sub: idTokenSub,
      email,
      name: String(mergedClaims.name ?? mergedClaims.given_name ?? email.split('@')[0]),
      groups: Array.isArray(mergedClaims.groups) ? (mergedClaims.groups as string[]).map(String) : undefined,
    };
  }

  private pruneSamlCaches(nowMs: number): void {
    for (const [assertionId, expiresAtMs] of this.seenSamlAssertions.entries()) {
      if (expiresAtMs <= nowMs) {
        this.seenSamlAssertions.delete(assertionId);
      }
    }
    for (const [reqId, pending] of this.pendingSamlRequests.entries()) {
      if (pending.expiresAtMs <= nowMs) {
        this.pendingSamlRequests.delete(reqId);
      }
    }
    while (this.seenSamlAssertions.size > 10_000) {
      const oldest = this.seenSamlAssertions.keys().next().value;
      if (oldest === undefined) break;
      this.seenSamlAssertions.delete(oldest);
    }
    while (this.pendingSamlRequests.size > 5_000) {
      const oldest = this.pendingSamlRequests.keys().next().value;
      if (oldest === undefined) break;
      this.pendingSamlRequests.delete(oldest);
    }
  }

  /**
   * Starts a SAML 2.0 SP-initiated login flow for a registered SAML provider.
   * Tracks the generated `requestId` for `InResponseTo` verification and returns
   * both HTTP-Redirect URL and HTTP-POST Base64 payload.
   */
  startSamlLogin(orgId: string, idpId: string, acsUrl: string, relayState?: string): SamlAuthStartResult {
    const provider = this.getProvider(idpId, orgId);
    if (!provider || provider.protocol !== 'saml2') {
      throw new Error(`SAML_PROVIDER_UNAVAILABLE: ${idpId}`);
    }

    const ssoUrl = provider.samlSsoUrl ?? provider.issuerUrl;
    assertSafeOidcRedirectUrl(ssoUrl, { allowLoopbackForTest: this.allowLoopbackForTest });

    const spEntityId = provider.samlAudience ?? acsUrl;
    const req = buildSamlAuthnRequest({
      issuer: spEntityId,
      ssoUrl,
      acsUrl,
      relayState,
    });

    const nowMs = Date.now();
    this.pruneSamlCaches(nowMs);
    this.pendingSamlRequests.set(req.requestId, {
      orgId,
      providerId: provider.id,
      acsUrl,
      expiresAtMs: nowMs + SAML_REQUEST_TTL_MS,
    });

    return {
      redirectUrl: req.redirectUrl,
      requestId: req.requestId,
      samlRequestBase64: req.samlRequestBase64,
      ssoUrl: req.ssoUrl,
      ...(req.relayState ? { relayState: req.relayState } : {}),
    };
  }

  /**
   * Generates SAML 2.0 Service Provider Metadata XML for a registered SAML provider.
   */
  getSamlSpMetadata(orgId: string, idpId: string, acsUrl: string): string {
    const provider = this.getProvider(idpId, orgId);
    if (!provider || provider.protocol !== 'saml2') {
      throw new Error(`SAML_PROVIDER_UNAVAILABLE: ${idpId}`);
    }
    const effectiveAcsUrl = acsUrl || provider.samlAcsUrl || '';
    const entityId = provider.samlAudience ?? effectiveAcsUrl;
    return buildSamlSpMetadata({
      entityId,
      acsUrl: effectiveAcsUrl,
    });
  }

  /**
   * Cryptographically verifies a SAML 2.0 XML Response/Assertion for a registered SAML provider.
   * Enforces IdP X.509 certificate signature & validity dates, replay prevention (`SAML_ASSERTION_REPLAY`)
   * across both in-memory and persistent `SamlReplayStore`, strict `InResponseTo` pending-request
   * validation (rejecting unknown/forged IDs), domain allowlist, and deprovisioned user denial.
   */
  verifySamlResponse(params: {
    providerId: string;
    samlResponse: string;
    expectedAudience?: string;
    expectedDestination?: string;
    expectedInResponseTo?: string;
    clockSkewSec?: number;
    nowMs?: number;
    skipCertExpiryCheck?: boolean;
  }): SamlVerifiedClaims {
    const provider = this.providers.get(params.providerId);
    if (!provider || provider.protocol !== 'saml2') {
      throw new Error(`SAML_PROVIDER_UNAVAILABLE: ${params.providerId}`);
    }

    const nowMs = params.nowMs ?? Date.now();

    // Snapshot pending AuthnRequest BEFORE pruning so expired requests report SAML_IN_RESPONSE_TO_EXPIRED
    const pendingBeforePrune = params.expectedInResponseTo
      ? this.pendingSamlRequests.get(params.expectedInResponseTo)
      : undefined;

    this.pruneSamlCaches(nowMs);

    const certPem = provider.idpCertificatePem ?? this.decryptProviderSecret(provider.id) ?? '';
    const claims = verifySaml2Response({
      samlResponse: params.samlResponse,
      idpCertificatePem: certPem,
      expectedIssuer: provider.issuerUrl,
      expectedAudience: params.expectedAudience ?? provider.samlAudience,
      expectedDestination: params.expectedDestination ?? provider.samlAcsUrl,
      expectedInResponseTo: params.expectedInResponseTo,
      clockSkewSec: params.clockSkewSec,
      nowMs,
      skipCertExpiryCheck: params.skipCertExpiryCheck,
    });

    // Check assertion replay FIRST (both in-memory and persistent SamlReplayStore)
    const seenExpiry = this.seenSamlAssertions.get(claims.assertionId);
    if ((seenExpiry !== undefined && seenExpiry > nowMs) || this.samlReplayStore?.has(claims.assertionId, nowMs)) {
      throw new Error(`SAML_ASSERTION_REPLAY: SAML assertion "${claims.assertionId}" has already been consumed.`);
    }

    // Fail closed if expectedInResponseTo was supplied (never silently pass unknown/forged IDs)
    if (params.expectedInResponseTo) {
      if (!pendingBeforePrune) {
        throw new Error(
          `SAML_IN_RESPONSE_TO_UNKNOWN: AuthnRequest "${params.expectedInResponseTo}" is unrecognized or already consumed.`,
        );
      }
      if (pendingBeforePrune.providerId !== provider.id || pendingBeforePrune.orgId !== provider.orgId) {
        throw new Error(
          `SAML_IN_RESPONSE_TO_MISMATCH: Pending request "${params.expectedInResponseTo}" does not belong to provider "${provider.id}".`,
        );
      }
      if (pendingBeforePrune.expiresAtMs <= nowMs) {
        this.pendingSamlRequests.delete(params.expectedInResponseTo);
        throw new Error(`SAML_IN_RESPONSE_TO_EXPIRED: AuthnRequest "${params.expectedInResponseTo}" has expired.`);
      }
    }

    if (this.deniedEmails.has(claims.email)) {
      throw new Error(`USER_DEPROVISIONED: Access denied for ${claims.email}`);
    }
    const domain = claims.email.split('@')[1] ?? '';
    if (provider.emailDomains.length > 0 && !provider.emailDomains.includes(domain)) {
      throw new Error(`SAML_DOMAIN_NOT_ALLOWED: ${domain}`);
    }

    const skewMs = (params.clockSkewSec ?? 60) * 1000;
    const parsedNotOnOrAfter = claims.notOnOrAfter ? Date.parse(claims.notOnOrAfter) : NaN;
    const expiresAtMs = Math.max(
      Number.isFinite(parsedNotOnOrAfter) ? parsedNotOnOrAfter + skewMs : nowMs + SAML_REQUEST_TTL_MS,
      nowMs + 1000,
    );
    this.seenSamlAssertions.set(claims.assertionId, expiresAtMs);
    this.samlReplayStore?.markConsumed(claims.assertionId, expiresAtMs);

    const consumedRequestId = params.expectedInResponseTo ?? claims.inResponseTo;
    if (consumedRequestId) {
      const pending = this.pendingSamlRequests.get(consumedRequestId);
      if (pending && (pending.providerId !== provider.id || pending.orgId !== provider.orgId)) {
        throw new Error(
          `SAML_IN_RESPONSE_TO_MISMATCH: Pending request "${consumedRequestId}" does not belong to provider "${provider.id}".`,
        );
      }
      this.pendingSamlRequests.delete(consumedRequestId);
    }

    return claims;
  }

  verifyScimBearer(token: string): boolean {
    if (!this.scimBearerToken || typeof token !== 'string') return false;
    const providedBuf = Buffer.from(token, 'utf8');
    const expectedBuf = Buffer.from(this.scimBearerToken, 'utf8');
    if (providedBuf.byteLength !== expectedBuf.byteLength) return false;
    return timingSafeEqual(providedBuf, expectedBuf);
  }

  listProviders(orgId?: string): Array<Omit<IdentityProviderRecord, 'encryptedSecret'> & { hasSecret: boolean }> {
    return [...this.providers.values()]
      .filter((p) => !orgId || p.orgId === orgId)
      .map(({ encryptedSecret, ...rest }) => ({ ...rest, hasSecret: Boolean(encryptedSecret) }));
  }

  // --- SCIM 2.0 Users (GET / POST / PUT / PATCH / DELETE) ---

  private async runOffboardingHooks(userId: string, hooks: OffboardingHooks): Promise<void> {
    await hooks.onRevokeSessions(userId);
    await hooks.onRevokeConnectorTokens(userId);
    await hooks.onStopUserBotComputers(userId);
  }

  listScimUsers(): ScimUserResource[] {
    return [...this.scimUsers.values()];
  }

  getScimUser(bearerToken: string, userId: string): ScimUserResource | undefined {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const user = this.scimUsers.get(userId);
    return user ? { ...user, groups: [...user.groups] } : undefined;
  }

  queryScimUsers(
    bearerToken: string,
    options: { filter?: string; startIndex?: number; count?: number; baseUrl?: string } = {},
  ): ScimListResponse<Record<string, unknown>> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const formatted = [...this.scimUsers.values()].map((u) => buildScimUserResource(u, options.baseUrl));
    const filtered = filterScimResources(formatted, options.filter);
    const startIndex = Math.max(1, options.startIndex ?? 1);
    const count = options.count !== undefined ? Math.max(0, options.count) : filtered.length;
    const page = filtered.slice(startIndex - 1, startIndex - 1 + count);
    return buildScimListResponse(page, {
      totalResults: filtered.length,
      startIndex,
      itemsPerPage: page.length,
    });
  }

  provisionScimUser(bearerToken: string, user: ScimUserResource): ScimUserResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const now = new Date().toISOString();
    const normalizedEmail = user.userName.toLowerCase().trim();
    const isActive = user.active !== false;
    if (isActive) {
      this.deniedEmails.delete(normalizedEmail);
    } else {
      this.deniedEmails.add(normalizedEmail);
    }
    const stored: ScimUserResource = {
      ...user,
      userName: normalizedEmail,
      groups: [...(user.groups ?? [])],
      active: isActive,
      createdAt: user.createdAt ?? now,
      updatedAt: now,
    };
    this.scimUsers.set(user.id, stored);
    return stored;
  }

  replaceScimUser(bearerToken: string, userId: string, user: ScimUserResource): ScimUserResource;
  replaceScimUser(
    bearerToken: string,
    userId: string,
    user: ScimUserResource,
    hooks: OffboardingHooks,
  ): Promise<ScimUserResource>;
  replaceScimUser(
    bearerToken: string,
    userId: string,
    user: ScimUserResource,
    hooks?: OffboardingHooks,
  ): ScimUserResource | Promise<ScimUserResource>;
  replaceScimUser(
    bearerToken: string,
    userId: string,
    user: ScimUserResource,
    hooks?: OffboardingHooks,
  ): ScimUserResource | Promise<ScimUserResource> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (!existing) throw new Error(`SCIM_USER_NOT_FOUND: ${userId}`);
    const now = new Date().toISOString();
    const normalizedEmail = user.userName.toLowerCase().trim();
    const replaced: ScimUserResource = {
      ...user,
      id: userId,
      userName: normalizedEmail,
      groups: [...(user.groups ?? [])],
      createdAt: existing.createdAt ?? now,
      updatedAt: now,
    };
    if (replaced.active) {
      this.deniedEmails.delete(normalizedEmail);
    } else {
      this.deniedEmails.add(normalizedEmail);
      this.deniedEmails.add(existing.userName.toLowerCase());
    }
    this.scimUsers.set(userId, replaced);
    if (hooks) {
      if (existing.active && !replaced.active) {
        return this.runOffboardingHooks(userId, hooks).then(() => replaced);
      }
      return Promise.resolve(replaced);
    }
    return replaced;
  }

  updateScimUser(
    bearerToken: string,
    userId: string,
    patch: { displayName?: string; groups?: string[]; active?: boolean },
  ): ScimUserResource;
  updateScimUser(
    bearerToken: string,
    userId: string,
    patch: { displayName?: string; groups?: string[]; active?: boolean },
    hooks: OffboardingHooks,
  ): Promise<ScimUserResource>;
  updateScimUser(
    bearerToken: string,
    userId: string,
    patch: { displayName?: string; groups?: string[]; active?: boolean },
    hooks?: OffboardingHooks,
  ): ScimUserResource | Promise<ScimUserResource>;
  updateScimUser(
    bearerToken: string,
    userId: string,
    patch: { displayName?: string; groups?: string[]; active?: boolean },
    hooks?: OffboardingHooks,
  ): ScimUserResource | Promise<ScimUserResource> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (!existing) throw new Error(`SCIM_USER_NOT_FOUND: ${userId}`);
    const updated: ScimUserResource = {
      ...existing,
      displayName: patch.displayName ?? existing.displayName,
      groups: patch.groups ?? existing.groups,
      active: patch.active ?? existing.active,
      updatedAt: new Date().toISOString(),
    };
    if (updated.active) {
      this.deniedEmails.delete(updated.userName.toLowerCase());
    } else {
      this.deniedEmails.add(updated.userName.toLowerCase());
    }
    this.scimUsers.set(userId, updated);
    if (hooks) {
      if (existing.active && !updated.active) {
        return this.runOffboardingHooks(userId, hooks).then(() => updated);
      }
      return Promise.resolve(updated);
    }
    return updated;
  }

  async patchScimUser(
    bearerToken: string,
    userId: string,
    patch: ScimPatchRequest,
    hooks?: OffboardingHooks,
  ): Promise<ScimUserResource> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (!existing) throw new Error(`SCIM_USER_NOT_FOUND: ${userId}`);
    const updated = applyScimUserPatch(existing, patch);
    this.scimUsers.set(userId, updated);
    if (updated.active) {
      this.deniedEmails.delete(updated.userName.toLowerCase());
    } else {
      this.deniedEmails.add(updated.userName.toLowerCase());
      if (existing.active && hooks) {
        await this.runOffboardingHooks(userId, hooks);
      }
    }
    return updated;
  }

  async deleteScimUser(
    bearerToken: string,
    userId: string,
    hooks?: OffboardingHooks,
  ): Promise<{ deleted: boolean; userId: string }> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (!existing) return { deleted: false, userId };
    this.deniedEmails.add(existing.userName.toLowerCase());
    this.scimUsers.delete(userId);
    // Remove user from all SCIM groups
    for (const grp of this.scimGroups.values()) {
      grp.members = grp.members.filter((m) => m.value !== userId);
    }
    if (hooks) {
      await this.runOffboardingHooks(userId, hooks);
    }
    return { deleted: true, userId };
  }

  /**
   * Instant SCIM 2.0 Deprovisioning:
   * Marks user inactive, denies email address (preventing IdP auto-recreation),
   * revokes active sessions, retires OAuth connector tokens, and stops bot computers.
   */
  async deactivateScimUser(
    bearerToken: string,
    userId: string,
    hooks: OffboardingHooks,
  ): Promise<{ deactivated: boolean; userId: string }> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (existing) {
      existing.active = false;
      existing.updatedAt = new Date().toISOString();
      this.deniedEmails.add(existing.userName.toLowerCase());
    }
    await this.runOffboardingHooks(userId, hooks);
    return { deactivated: true, userId };
  }

  // --- SCIM 2.0 Groups (GET / POST / PUT / PATCH / DELETE) ---

  listScimGroups(): ScimGroupResource[] {
    return [...this.scimGroups.values()].map((g) => ({
      ...g,
      members: g.members.map((m) => ({ ...m })),
    }));
  }

  getScimGroup(bearerToken: string, groupId: string): ScimGroupResource | undefined {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const grp = this.scimGroups.get(groupId);
    return grp ? { ...grp, members: grp.members.map((m) => ({ ...m })) } : undefined;
  }

  queryScimGroups(
    bearerToken: string,
    options: { filter?: string; startIndex?: number; count?: number; baseUrl?: string } = {},
  ): ScimListResponse<Record<string, unknown>> {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const formatted = [...this.scimGroups.values()].map((g) => buildScimGroupResource(g, options.baseUrl));
    const filtered = filterScimResources(formatted, options.filter);
    const startIndex = Math.max(1, options.startIndex ?? 1);
    const count = options.count !== undefined ? Math.max(0, options.count) : filtered.length;
    const page = filtered.slice(startIndex - 1, startIndex - 1 + count);
    return buildScimListResponse(page, {
      totalResults: filtered.length,
      startIndex,
      itemsPerPage: page.length,
    });
  }

  createScimGroup(bearerToken: string, group: ScimGroupResource): ScimGroupResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const now = new Date().toISOString();
    const stored: ScimGroupResource = {
      ...group,
      members: group.members.map((m) => ({ ...m })),
      createdAt: group.createdAt ?? now,
      updatedAt: now,
    };
    this.scimGroups.set(stored.id, stored);
    this.syncGroupMembershipToUsers(stored);
    return { ...stored, members: stored.members.map((m) => ({ ...m })) };
  }

  replaceScimGroup(bearerToken: string, groupId: string, group: ScimGroupResource): ScimGroupResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimGroups.get(groupId);
    if (!existing) throw new Error(`SCIM_GROUP_NOT_FOUND: ${groupId}`);
    const now = new Date().toISOString();
    const replaced: ScimGroupResource = {
      ...group,
      id: groupId,
      members: group.members.map((m) => ({ ...m })),
      createdAt: existing.createdAt ?? now,
      updatedAt: now,
    };
    this.scimGroups.set(groupId, replaced);
    this.syncGroupMembershipToUsers(replaced, existing.displayName);
    return { ...replaced, members: replaced.members.map((m) => ({ ...m })) };
  }

  patchScimGroup(bearerToken: string, groupId: string, patch: ScimPatchRequest): ScimGroupResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimGroups.get(groupId);
    if (!existing) throw new Error(`SCIM_GROUP_NOT_FOUND: ${groupId}`);
    const updated = applyScimGroupPatch(existing, patch);
    this.scimGroups.set(groupId, updated);
    this.syncGroupMembershipToUsers(updated, existing.displayName);
    return { ...updated, members: updated.members.map((m) => ({ ...m })) };
  }

  deleteScimGroup(bearerToken: string, groupId: string): { deleted: boolean; groupId: string } {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimGroups.get(groupId);
    if (!existing) return { deleted: false, groupId };
    this.scimGroups.delete(groupId);
    for (const user of this.scimUsers.values()) {
      user.groups = user.groups.filter((g) => g !== existing.displayName && g !== existing.id);
    }
    return { deleted: true, groupId };
  }

  private syncGroupMembershipToUsers(group: ScimGroupResource, previousDisplayName?: string): void {
    const memberIds = new Set(group.members.map((m) => m.value));
    for (const user of this.scimUsers.values()) {
      let groups = user.groups.filter(
        (g) => g !== group.displayName && g !== previousDisplayName,
      );
      if (memberIds.has(user.id)) {
        groups = [...groups, group.displayName];
      }
      user.groups = [...new Set(groups)];
    }
  }

  /**
   * Fail-closed startup guard: unauthenticated single-user mode is allowed ONLY on loopback or private LAN/Tailnet,
   * and refuses binding non-loopback interfaces or public URLs without explicit auth enforcement or an IdP.
   */
  assertSafeAuthBoot(config: { publicUrl?: string; host?: string; singleUserMode: boolean; requireAuth?: boolean }): void {
    if (this.providers.size > 0) return;
    if (config.requireAuth) return;
    if (!config.singleUserMode) {
      throw new Error('AUTH_REQUIRED: No identity provider configured and singleUserMode is false.');
    }
    if (config.host) {
      const bindHost = config.host.toLowerCase().trim().replace(/^\[|\]$/g, '');
      const isLoopbackBind = bindHost === '127.0.0.1' || bindHost === 'localhost' || bindHost === '::1';
      if (!isLoopbackBind) {
        throw new Error(
          `SINGLE_USER_NON_LOOPBACK_FORBIDDEN: Refusing unauthenticated single-user bind on "${bindHost}" without explicit auth.`,
        );
      }
    }
    if (config.publicUrl) {
      const host = new URL(config.publicUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const isPrivate =
        host === 'localhost' ||
        host === '127.0.0.1' ||
        host === '::1' ||
        host.endsWith('.local') ||
        host.endsWith('.ts.net') ||
        /^10\./.test(host) ||
        /^192\.168\./.test(host) ||
        /^172\.(?:1[6-9]|2\d|3[01])\./.test(host);
      if (!isPrivate) {
        throw new Error(`SINGLE_USER_PUBLIC_URL_FORBIDDEN: Refusing unauthenticated single-user mode on public host "${host}".`);
      }
    }
  }
}
