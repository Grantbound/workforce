import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';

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

/**
 * Enterprise Identity & SCIM 2.0 Engine.
 * - Domain-based OIDC / SAML 2.0 provider routing with encrypted IdP secrets.
 * - SCIM 2.0 provisioning & instant deprovisioning (kills sessions, OAuth tokens, and bot microVMs).
 * - Fail-closed startup guard: refuses single-user unauthenticated mode on public internet URLs.
 */
export class EnterpriseIdentityManager {
  private readonly encryptionKey: Buffer;
  private readonly providers = new Map<string, IdentityProviderRecord>();
  private readonly scimUsers = new Map<string, ScimUserResource>();
  private readonly deniedEmails = new Set<string>();
  private readonly scimBearerToken?: string;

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
   * Fail-closed startup guard: single-user mode is allowed ONLY on loopback or private LAN/Tailnet,
   * and refuses binding non-loopback interfaces (like 0.0.0.0) without explicit auth enforcement.
   */
  assertSafeAuthBoot(config: { publicUrl?: string; host?: string; singleUserMode: boolean; requireAuth?: boolean }): void {
    if (this.providers.size > 0) return;
    if (!config.singleUserMode) {
      throw new Error('AUTH_REQUIRED: No identity provider configured and singleUserMode is false.');
    }
    if (config.host && !config.requireAuth) {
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
