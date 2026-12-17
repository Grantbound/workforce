import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';

export type IdpProtocol = 'oidc' | 'saml2';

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
  createdAt: string;
}

export interface ScimUserResource {
  id: string;
  externalId?: string;
  userName: string;
  displayName: string;
  active: boolean;
  groups: string[];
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
  const header = JSON.parse(base64UrlToBuffer(headerB64).toString('utf8')) as { alg?: string; kid?: string };
  const payload = JSON.parse(base64UrlToBuffer(payloadB64).toString('utf8')) as Record<string, unknown>;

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
  if (typeof payload.exp === 'number' && payload.exp < nowSec - 60) {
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

/**
 * Enterprise Identity, OIDC PKCE SSO & SCIM 2.0 Engine.
 * - Domain-based OIDC / SAML 2.0 provider registry with encrypted IdP secrets.
 * - Full OIDC Authorization Code + PKCE (S256) handshake with JWKS signature verification.
 * - SCIM 2.0 provisioning, PATCH updates, & instant deprovisioning (persisted across restarts).
 * - Fail-closed startup guard: refuses unauthenticated single-user mode on public internet URLs.
 */
export class EnterpriseIdentityManager {
  private readonly encryptionKey: Buffer;
  private readonly providers = new Map<string, IdentityProviderRecord>();
  private readonly scimUsers = new Map<string, ScimUserResource>();
  private readonly deniedEmails = new Set<string>();
  private readonly scimBearerToken?: string;
  private readonly discoveryCache = new Map<string, { doc: OidcDiscoveryDocument; fetchedAt: number }>();

  constructor(options: { masterKey: string; scimBearerToken?: string }) {
    this.encryptionKey = createHash('sha256').update(options.masterKey).digest();
    this.scimBearerToken = options.scimBearerToken;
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

  registerProvider(input: {
    id: string;
    orgId: string;
    name: string;
    protocol: IdpProtocol;
    emailDomains: string[];
    issuerUrl: string;
    clientId?: string;
    clientSecretOrCert?: string;
    actorIsAdmin: boolean;
  }): IdentityProviderRecord {
    if (!input.actorIsAdmin) {
      throw new Error('IDP_ADMIN_ONLY: Registering or modifying an identity provider requires admin role.');
    }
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
      createdAt: new Date().toISOString(),
    };
    this.providers.set(rec.id, rec);
    return rec;
  }

  exportProviders(orgId: string): IdentityProviderRecord[] {
    return [...this.providers.values()].filter((p) => p.orgId === orgId);
  }

  importProviders(records: readonly IdentityProviderRecord[]): void {
    for (const r of records) {
      this.providers.set(r.id, { ...r, emailDomains: [...r.emailDomains] });
    }
  }

  exportScimState(): { users: ScimUserResource[]; deniedEmails: string[] } {
    return {
      users: [...this.scimUsers.values()].map((u) => ({ ...u, groups: [...u.groups] })),
      deniedEmails: [...this.deniedEmails],
    };
  }

  importScimState(state: { users?: ScimUserResource[]; deniedEmails?: string[] }): void {
    for (const u of state.users ?? []) {
      this.scimUsers.set(u.id, { ...u, groups: [...(u.groups ?? [])] });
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

  async discoverOidc(issuerUrl: string): Promise<OidcDiscoveryDocument> {
    const clean = issuerUrl.replace(/\/$/, '');
    const cached = this.discoveryCache.get(clean);
    if (cached && Date.now() - cached.fetchedAt < 10 * 60_000) {
      return cached.doc;
    }
    const parsed = new URL(clean);
    if (parsed.protocol !== 'https:' && parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
      throw new Error('OIDC_HTTPS_REQUIRED: OIDC issuer URL must use HTTPS.');
    }
    const res = await fetch(`${clean}/.well-known/openid-configuration`, {
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`OIDC_DISCOVERY_FAILED_${res.status}`);
    const doc = (await res.json()) as OidcDiscoveryDocument;
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new Error('OIDC_DISCOVERY_INCOMPLETE');
    }
    this.discoveryCache.set(clean, { doc, fetchedAt: Date.now() });
    return doc;
  }

  async startOidcLogin(providerId: string, redirectUri: string): Promise<OidcAuthStartResult> {
    const provider = this.providers.get(providerId);
    if (!provider || provider.protocol !== 'oidc' || !provider.clientId) {
      throw new Error(`OIDC_PROVIDER_UNAVAILABLE: ${providerId}`);
    }
    const doc = await this.discoverOidc(provider.issuerUrl);
    const state = randomBytes(24).toString('base64url');
    const nonce = randomBytes(24).toString('base64url');
    const codeVerifier = randomBytes(32).toString('base64url');
    const codeChallenge = sha256Base64Url(codeVerifier);

    const authUrl = new URL(doc.authorization_endpoint);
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

  async completeOidcCallback(params: {
    providerId: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
    expectedNonce: string;
  }): Promise<OidcVerifiedClaims> {
    const provider = this.providers.get(params.providerId);
    if (!provider || provider.protocol !== 'oidc' || !provider.clientId) {
      throw new Error(`OIDC_PROVIDER_UNAVAILABLE: ${params.providerId}`);
    }
    const doc = await this.discoverOidc(provider.issuerUrl);
    const clientSecret = this.decryptProviderSecret(provider.id);

    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: provider.clientId,
      code_verifier: params.codeVerifier,
    });
    if (clientSecret) form.set('client_secret', clientSecret);

    const tokenRes = await fetch(doc.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!tokenRes.ok) throw new Error(`OIDC_TOKEN_EXCHANGE_FAILED_${tokenRes.status}`);
    const tokenJson = (await tokenRes.json()) as { id_token?: string; access_token?: string };
    if (!tokenJson.id_token) throw new Error('OIDC_MISSING_ID_TOKEN');

    const jwksRes = await fetch(doc.jwks_uri, {
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!jwksRes.ok) throw new Error(`OIDC_JWKS_FETCH_FAILED_${jwksRes.status}`);
    const jwks = (await jwksRes.json()) as { keys: Array<Record<string, unknown>> };

    const claims = verifyJwtWithJwks({
      token: tokenJson.id_token,
      jwks,
      expectedIssuer: doc.issuer || provider.issuerUrl,
      expectedAudience: provider.clientId,
      expectedNonce: params.expectedNonce,
    });

    const email = String(claims.email ?? claims.preferred_username ?? '').trim().toLowerCase();
    if (!email || !email.includes('@')) throw new Error('OIDC_EMAIL_CLAIM_MISSING');
    if (this.deniedEmails.has(email)) throw new Error(`USER_DEPROVISIONED: Access denied for ${email}`);
    const domain = email.split('@')[1] ?? '';
    if (provider.emailDomains.length > 0 && !provider.emailDomains.includes(domain)) {
      throw new Error(`OIDC_DOMAIN_NOT_ALLOWED: ${domain}`);
    }

    return {
      sub: String(claims.sub ?? email),
      email,
      name: String(claims.name ?? claims.given_name ?? email.split('@')[0]),
      groups: Array.isArray(claims.groups) ? (claims.groups as string[]).map(String) : undefined,
    };
  }

  verifyScimBearer(token: string): boolean {
    if (!this.scimBearerToken || token.length !== this.scimBearerToken.length) return false;
    return timingSafeEqual(Buffer.from(token, 'utf8'), Buffer.from(this.scimBearerToken, 'utf8'));
  }

  listProviders(orgId?: string): Array<Omit<IdentityProviderRecord, 'encryptedSecret'> & { hasSecret: boolean }> {
    return [...this.providers.values()]
      .filter((p) => !orgId || p.orgId === orgId)
      .map(({ encryptedSecret, ...rest }) => ({ ...rest, hasSecret: Boolean(encryptedSecret) }));
  }

  listScimUsers(): ScimUserResource[] {
    return [...this.scimUsers.values()];
  }

  provisionScimUser(bearerToken: string, user: ScimUserResource): ScimUserResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    this.deniedEmails.delete(user.userName.toLowerCase());
    this.scimUsers.set(user.id, { ...user, active: true });
    return this.scimUsers.get(user.id)!;
  }

  updateScimUser(
    bearerToken: string,
    userId: string,
    patch: { displayName?: string; groups?: string[]; active?: boolean },
  ): ScimUserResource {
    if (!this.verifyScimBearer(bearerToken)) throw new Error('SCIM_UNAUTHORIZED');
    const existing = this.scimUsers.get(userId);
    if (!existing) throw new Error(`SCIM_USER_NOT_FOUND: ${userId}`);
    const updated: ScimUserResource = {
      ...existing,
      displayName: patch.displayName ?? existing.displayName,
      groups: patch.groups ?? existing.groups,
      active: patch.active ?? existing.active,
    };
    if (updated.active) {
      this.deniedEmails.delete(updated.userName.toLowerCase());
    }
    this.scimUsers.set(userId, updated);
    return updated;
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
      this.deniedEmails.add(existing.userName.toLowerCase());
    }
    await hooks.onRevokeSessions(userId);
    await hooks.onRevokeConnectorTokens(userId);
    await hooks.onStopUserBotComputers(userId);
    return { deactivated: true, userId };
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
