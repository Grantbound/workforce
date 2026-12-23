import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  isCloudMetadataHost,
  isLoopbackHost,
  isPrivateOrLoopbackHost,
  resolveAwsCredentials as resolveAwsDefaultCredentials,
} from '@grantbound/workforce-model-router';

export type KmsProviderKind = 'local-aes256' | 'aws-kms' | 'gcp-kms' | 'azure-keyvault' | 'hashicorp-vault';

export interface KmsEnvelope {
  provider: KmsProviderKind;
  keyId: string;
  iv: string;
  tag: string;
  ciphertext: string;
  /** KMS-wrapped 32-byte DEK (base64, base64url, or Vault transit ciphertext) for remote KMS providers. */
  wrappedDek?: string;
  /**
   * HMAC-SHA256 binding of `(provider, keyId, orgId, secretName, wrappedDek)` keyed by the DEK.
   * Enforces AAD/context integrity across ALL KMS providers, including Vault Transit and Azure Key Vault.
   */
  contextMac?: string;
}

export interface SecretRecord {
  name: string;
  orgId: string;
  allowTargets: string[];
  envelope: KmsEnvelope;
  createdAt: string;
}

export interface AwsResolvedCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface ResolvedAccessToken {
  accessToken: string;
  /** Optional expiration timestamp in epoch milliseconds. */
  expiresAt?: number;
}

export type AccessTokenProvider = () => Promise<string | ResolvedAccessToken> | string | ResolvedAccessToken;
export type AwsCredentialsProvider = () => Promise<AwsResolvedCredentials> | AwsResolvedCredentials;

export interface KmsSecretBrokerOptions {
  provider?: KmsProviderKind;
  keyId?: string;
  /** Master key material required for `local-aes256` embedded mode (or migrating legacy local envelopes). */
  masterKey?: string;
  /**
   * Allow private RFC1918/VPC endpoint addresses for custom KMS/Vault endpoints.
   * Defaults to `true` for self-hosted `hashicorp-vault` and `false` for cloud KMS endpoints.
   * Cloud IMDS (e.g. `169.254.169.254`) is ALWAYS unconditionally blocked.
   */
  allowPrivateVpc?: boolean;
  // HashiCorp Vault Transit configuration
  vaultAddr?: string;
  vaultToken?: string;
  vaultTokenProvider?: AccessTokenProvider;
  transitKey?: string;
  vaultNamespace?: string;
  /** Send Vault Transit `context` parameter for derived keys in addition to envelope `contextMac`. */
  vaultTransitDerivedContext?: boolean;
  // AWS KMS configuration
  awsRegion?: string;
  awsAccessKeyId?: string;
  awsSecretAccessKey?: string;
  awsSessionToken?: string;
  awsCredentialsProvider?: AwsCredentialsProvider;
  /** Opt in to resolving AWS credentials and region from standard `AWS_*` environment variables. */
  useAwsEnvCredentials?: boolean;
  awsEndpoint?: string;
  // GCP Cloud KMS configuration
  gcpKeyResourceName?: string;
  gcpAccessToken?: string;
  gcpTokenProvider?: AccessTokenProvider;
  /** Opt in to automatic token acquisition via GCP Compute/GKE Metadata Server (`fetchGcpMetadataToken`). */
  useGcpMetadataToken?: boolean;
  gcpServiceAccount?: string;
  gcpEndpoint?: string;
  // Azure Key Vault configuration
  azureVaultUrl?: string;
  azureKeyName?: string;
  azureKeyVersion?: string;
  azureAccessToken?: string;
  azureTokenProvider?: AccessTokenProvider;
  /** Opt in to automatic token acquisition via Azure Managed Identity IMDS (`fetchAzureManagedIdentityToken`). */
  useAzureManagedIdentity?: boolean;
  azureManagedIdentityClientId?: string;
  /** Injectable fetch implementation for deterministic unit tests. */
  fetchImpl?: typeof fetch;
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function normalizeHost(host: string): string {
  return host.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

/**
 * Validates custom KMS/Vault endpoint URLs against SSRF rules:
 * - Unconditionally blocks cloud metadata endpoints (IMDS `169.254.169.254`, `metadata.google.internal`, etc.).
 * - Blocks embedded URL credentials and non-HTTP(S) schemes.
 * - Requires HTTPS outside localhost.
 * - Blocks private RFC1918/link-local hosts unless `allowPrivateVpc` is enabled (e.g. self-hosted Vault or PrivateLink).
 */
export function validateKmsEndpointUrl(
  raw: string,
  label: string,
  options: { allowPrivateVpc?: boolean } = {},
): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`KMS_CONFIG_INVALID: Invalid ${label} URL.`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`KMS_CONFIG_INVALID: Unsupported protocol "${parsed.protocol}" for ${label}.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`KMS_CONFIG_INVALID: Embedded credentials in ${label} URL are forbidden.`);
  }
  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error(`KMS_CONFIG_INVALID: Missing hostname in ${label} URL.`);
  }
  if (isCloudMetadataHost(host)) {
    throw new Error(`KMS_SSRF_IMDS_BLOCKED: Cloud metadata URLs are unconditionally forbidden for ${label}.`);
  }
  const loopback = isLoopbackHost(host);
  if (parsed.protocol !== 'https:' && !loopback) {
    throw new Error(`KMS_HTTPS_REQUIRED: ${label} must use HTTPS outside localhost.`);
  }
  if (isPrivateOrLoopbackHost(host) && !loopback && !options.allowPrivateVpc) {
    throw new Error(
      `KMS_SSRF_PRIVATE_BLOCKED: Private network address "${host}" is not permitted for ${label} unless allowPrivateVpc is enabled.`,
    );
  }
  return parsed.toString().replace(/\/$/, '');
}

/**
 * Resolves AWS credentials (including optional `AWS_SESSION_TOKEN`) and region from environment variables.
 */
export function resolveAwsCredentialsFromEnv(
  env: Record<string, string | undefined> = process.env,
): (AwsResolvedCredentials & { region?: string }) | undefined {
  const accessKeyId = env.AWS_ACCESS_KEY_ID?.trim();
  const secretAccessKey = env.AWS_SECRET_ACCESS_KEY?.trim();
  if (!accessKeyId || !secretAccessKey) return undefined;
  const sessionToken = env.AWS_SESSION_TOKEN?.trim() || undefined;
  const region = env.AWS_REGION?.trim() || env.AWS_DEFAULT_REGION?.trim() || undefined;
  return { accessKeyId, secretAccessKey, sessionToken, region };
}

/**
 * Fetches an OAuth2 access token from the GCP Compute/GKE Metadata Server for Workload Identity / attached service accounts.
 */
export async function fetchGcpMetadataToken(options?: {
  fetchImpl?: typeof fetch;
  serviceAccount?: string;
}): Promise<{ accessToken: string; expiresAt: number }> {
  const doFetch = options?.fetchImpl ?? fetch;
  const serviceAccount = options?.serviceAccount ?? 'default';
  const url = `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/${encodeURIComponent(serviceAccount)}/token`;
  const res = await doFetch(url, {
    method: 'GET',
    headers: { 'Metadata-Flavor': 'Google' },
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`KMS_AUTH_FAILED: GCP metadata token endpoint returned HTTP ${res.status}.`);
  }
  const json = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!json.access_token) {
    throw new Error('KMS_AUTH_FAILED: GCP metadata token response missing access_token.');
  }
  const expiresInSec = typeof json.expires_in === 'number' && Number.isFinite(json.expires_in) ? json.expires_in : 300;
  return {
    accessToken: json.access_token,
    expiresAt: Date.now() + expiresInSec * 1000,
  };
}

/**
 * Fetches an OAuth2 access token from the Azure Managed Identity IMDS endpoint for Key Vault access.
 */
export async function fetchAzureManagedIdentityToken(options?: {
  fetchImpl?: typeof fetch;
  resource?: string;
  clientId?: string;
}): Promise<{ accessToken: string; expiresAt: number }> {
  const doFetch = options?.fetchImpl ?? fetch;
  const resource = options?.resource ?? 'https://vault.azure.net';

  // AKS Workload Identity (federated OIDC token projection) takes precedence over node IMDS when configured.
  const federatedTokenFile = process.env.AZURE_FEDERATED_TOKEN_FILE?.trim();
  const tenantId = process.env.AZURE_TENANT_ID?.trim();
  const wiClientId = options?.clientId?.trim() || process.env.AZURE_CLIENT_ID?.trim();
  if (federatedTokenFile && tenantId && wiClientId) {
    const assertion = (await readFile(federatedTokenFile, 'utf8')).trim();
    if (!assertion) {
      throw new Error('KMS_AUTH_FAILED: AZURE_FEDERATED_TOKEN_FILE is empty.');
    }
    const rawAuthority = (process.env.AZURE_AUTHORITY_HOST?.trim() || 'https://login.microsoftonline.com').replace(
      /\/+$/,
      '',
    );
    const authority = validateKmsEndpointUrl(rawAuthority, 'AZURE_AUTHORITY_HOST', { allowPrivateVpc: false });
    const tokenUrl = `${authority}/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;
    const scope = `${resource.replace(/\/+$/, '')}/.default`;
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: wiClientId,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion,
      scope,
    });
    const wiRes = await doFetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
    if (!wiRes.ok) {
      throw new Error(`KMS_AUTH_FAILED: Azure Workload Identity token endpoint returned HTTP ${wiRes.status}.`);
    }
    const wiJson = (await wiRes.json()) as { access_token?: string; expires_in?: string | number };
    if (!wiJson.access_token) {
      throw new Error('KMS_AUTH_FAILED: Azure Workload Identity response missing access_token.');
    }
    const expiresInSec = Number(wiJson.expires_in);
    return {
      accessToken: wiJson.access_token,
      expiresAt: Date.now() + (Number.isFinite(expiresInSec) && expiresInSec > 0 ? expiresInSec : 300) * 1000,
    };
  }

  const query = new URLSearchParams({
    'api-version': '2018-02-01',
    resource,
  });
  if (options?.clientId) {
    query.set('client_id', options.clientId);
  }
  const url = `http://169.254.169.254/metadata/identity/oauth2/token?${query.toString()}`;
  const res = await doFetch(url, {
    method: 'GET',
    headers: { Metadata: 'true' },
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`KMS_AUTH_FAILED: Azure Managed Identity endpoint returned HTTP ${res.status}.`);
  }
  const json = (await res.json()) as {
    access_token?: string;
    expires_on?: string | number;
    expires_in?: string | number;
  };
  if (!json.access_token) {
    throw new Error('KMS_AUTH_FAILED: Azure Managed Identity response missing access_token.');
  }
  let expiresAt = Date.now() + 300_000;
  if (json.expires_on !== undefined) {
    const parsedEpochSec = Number(json.expires_on);
    if (Number.isFinite(parsedEpochSec) && parsedEpochSec > 0) {
      expiresAt = parsedEpochSec * 1000;
    }
  } else if (json.expires_in !== undefined) {
    const parsedInSec = Number(json.expires_in);
    if (Number.isFinite(parsedInSec) && parsedInSec > 0) {
      expiresAt = Date.now() + parsedInSec * 1000;
    }
  }
  return {
    accessToken: json.access_token,
    expiresAt,
  };
}

function signAwsKmsSigV4(params: {
  url: string;
  body: string;
  amzTarget: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}): Record<string, string> {
  const parsed = new URL(params.url);
  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.body);
  const contentType = 'application/x-amz-json-1.1';

  const headersToSign: Array<[string, string]> = [
    ['content-type', contentType],
    ['host', parsed.host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
    ['x-amz-target', params.amzTarget],
  ];
  if (params.sessionToken) {
    headersToSign.push(['x-amz-security-token', params.sessionToken]);
  }
  headersToSign.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const canonicalHeaders = headersToSign.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = headersToSign.map(([k]) => k).join(';');
  const canonicalRequest = [
    'POST',
    parsed.pathname || '/',
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/kms/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, 'kms');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  const out: Record<string, string> = {
    'Content-Type': contentType,
    'X-Amz-Target': params.amzTarget,
    'x-amz-date': amzDate,
    'x-amz-content-sha256': payloadHash,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (params.sessionToken) {
    out['x-amz-security-token'] = params.sessionToken;
  }
  return out;
}

interface CachedTokenState {
  token?: string;
  expiresAt?: number;
}

/**
 * Pluggable KMS / Vault CMEK Secret Broker with capability-scoped `--allow` target gating.
 * - Supports synchronous `local-aes256` encryption for embedded/local mode.
 * - Supports real async envelope encryption (`setSecretAsync` / `resolveSecretForTargetAsync`)
 *   for HashiCorp Vault Transit, AWS KMS, GCP Cloud KMS, and Azure Key Vault.
 * - Binds AAD / context across ALL providers (including HMAC `contextMac` binding for Vault Transit
 *   and Azure Key Vault alongside AWS `EncryptionContext` and GCP `additionalAuthenticatedData`).
 * - Dispatches `unwrapDek` using `envelope.provider` so envelopes survive KMS provider migrations.
 * - Validates custom KMS/Vault endpoint URLs against SSRF (unconditionally blocking IMDS).
 * - Supports automatic dynamic token resolution (GCP metadata server, Azure Managed Identity, AWS env/provider).
 * - Never fakes local AES under a cloud KMS provider label; fails closed with `KMS_CONFIG_INVALID`
 *   or `KMS_ASYNC_REQUIRED`.
 * - Never returns raw plaintext from listing APIs.
 * - Fails closed with `SECRET_NOT_AUTHORIZED` if a connector/MCP target is not explicitly allowlisted.
 */
export class KmsSecretBroker {
  private readonly provider: KmsProviderKind;
  private readonly keyId: string;
  private readonly keyMaterial?: Buffer;
  private readonly fetchImpl: typeof fetch;
  private readonly secrets = new Map<string, SecretRecord>();

  // Provider-specific validated configs (multiple may be populated simultaneously to support provider migration)
  private readonly vaultConfig?: {
    addr: string;
    token?: string;
    tokenProvider?: AccessTokenProvider;
    transitKey: string;
    namespace?: string;
    derivedContext?: boolean;
    cache: CachedTokenState;
  };
  private readonly awsConfig?: {
    region: string;
    accessKeyId?: string;
    secretAccessKey?: string;
    sessionToken?: string;
    credentialsProvider?: AwsCredentialsProvider;
    useEnvCredentials?: boolean;
    endpoint: string;
  };
  private readonly gcpConfig?: {
    keyResourceName: string;
    accessToken?: string;
    tokenProvider?: AccessTokenProvider;
    useMetadataToken?: boolean;
    serviceAccount?: string;
    endpoint: string;
    cache: CachedTokenState;
  };
  private readonly azureConfig?: {
    vaultUrl: string;
    keyName: string;
    keyVersion?: string;
    accessToken?: string;
    tokenProvider?: AccessTokenProvider;
    useManagedIdentity?: boolean;
    managedIdentityClientId?: string;
    cache: CachedTokenState;
  };

  constructor(options: KmsSecretBrokerOptions) {
    const provider = options.provider ?? 'local-aes256';
    const validProviders: readonly KmsProviderKind[] = [
      'local-aes256',
      'hashicorp-vault',
      'aws-kms',
      'gcp-kms',
      'azure-keyvault',
    ];
    if (!validProviders.includes(provider)) {
      throw new Error(`KMS_CONFIG_INVALID: Unsupported KMS provider "${String(provider)}".`);
    }

    this.provider = provider;
    this.fetchImpl = options.fetchImpl ?? fetch;

    // 1. Optional or primary local-aes256 key material
    if (options.masterKey) {
      this.keyMaterial = createHash('sha256').update(options.masterKey).digest();
    }

    // 2. Optional or primary HashiCorp Vault Transit config
    const hasVaultPartial =
      provider === 'hashicorp-vault' ||
      Boolean(options.vaultAddr && options.transitKey && (options.vaultToken || options.vaultTokenProvider));
    if (hasVaultPartial) {
      const vaultToken = options.vaultToken ?? (options.vaultTokenProvider ? undefined : undefined);
      if (!options.vaultAddr || (!vaultToken && !options.vaultTokenProvider) || !options.transitKey) {
        if (provider === 'hashicorp-vault') {
          throw new Error(
            'KMS_CONFIG_INVALID: hashicorp-vault requires vaultAddr, transitKey, and vaultToken (or vaultTokenProvider).',
          );
        }
      } else {
        const addr = validateKmsEndpointUrl(options.vaultAddr, 'vaultAddr', {
          allowPrivateVpc: options.allowPrivateVpc ?? true,
        });
        this.vaultConfig = {
          addr,
          token: vaultToken,
          tokenProvider: options.vaultTokenProvider,
          transitKey: options.transitKey,
          namespace: options.vaultNamespace,
          derivedContext: Boolean(options.vaultTransitDerivedContext),
          cache: {},
        };
      }
    }

    // 3. Optional or primary AWS KMS config
    const envAws = options.useAwsEnvCredentials ? resolveAwsCredentialsFromEnv() : undefined;
    const hasAwsWorkloadCreds = Boolean(
      options.useAwsEnvCredentials &&
        ((process.env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim() && process.env.AWS_ROLE_ARN?.trim()) ||
          process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim() ||
          process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim()),
    );
    const envAwsRegion =
      envAws?.region ??
      (options.useAwsEnvCredentials
        ? process.env.AWS_REGION?.trim() || process.env.AWS_DEFAULT_REGION?.trim() || undefined
        : undefined);
    const hasAwsPartial =
      provider === 'aws-kms' ||
      Boolean(
        (options.awsRegion || envAwsRegion) &&
          (options.awsCredentialsProvider ||
            (options.awsAccessKeyId && options.awsSecretAccessKey) ||
            envAws ||
            hasAwsWorkloadCreds),
      );
    if (hasAwsPartial) {
      const region = options.awsRegion ?? envAwsRegion;
      const hasCreds = Boolean(
        options.awsCredentialsProvider ||
          (options.awsAccessKeyId && options.awsSecretAccessKey) ||
          envAws ||
          hasAwsWorkloadCreds,
      );
      if (!region || !hasCreds || (provider === 'aws-kms' && !options.keyId)) {
        if (provider === 'aws-kms') {
          throw new Error(
            'KMS_CONFIG_INVALID: aws-kms requires awsRegion, keyId, and awsAccessKeyId/awsSecretAccessKey (or awsCredentialsProvider / useAwsEnvCredentials).',
          );
        }
      } else {
        const endpoint = options.awsEndpoint
          ? validateKmsEndpointUrl(options.awsEndpoint, 'awsEndpoint', {
              allowPrivateVpc: options.allowPrivateVpc ?? false,
            })
          : `https://kms.${region}.amazonaws.com`;
        this.awsConfig = {
          region,
          accessKeyId: options.awsAccessKeyId ?? envAws?.accessKeyId,
          secretAccessKey: options.awsSecretAccessKey ?? envAws?.secretAccessKey,
          sessionToken: options.awsSessionToken ?? envAws?.sessionToken,
          credentialsProvider: options.awsCredentialsProvider,
          useEnvCredentials: Boolean(options.useAwsEnvCredentials),
          endpoint,
        };
      }
    }

    // 4. Optional or primary GCP Cloud KMS config
    const hasGcpPartial =
      provider === 'gcp-kms' ||
      Boolean(
        options.gcpKeyResourceName &&
          (options.gcpAccessToken || options.gcpTokenProvider || options.useGcpMetadataToken),
      );
    if (hasGcpPartial) {
      const gcpAccessToken = options.gcpAccessToken;
      const hasGcpAuth = Boolean(gcpAccessToken || options.gcpTokenProvider || options.useGcpMetadataToken);
      if (!options.gcpKeyResourceName || !hasGcpAuth) {
        if (provider === 'gcp-kms') {
          throw new Error(
            'KMS_CONFIG_INVALID: gcp-kms requires gcpKeyResourceName and gcpAccessToken (or gcpTokenProvider / useGcpMetadataToken).',
          );
        }
      } else {
        const endpoint = options.gcpEndpoint
          ? validateKmsEndpointUrl(options.gcpEndpoint, 'gcpEndpoint', {
              allowPrivateVpc: options.allowPrivateVpc ?? false,
            })
          : 'https://cloudkms.googleapis.com';
        this.gcpConfig = {
          keyResourceName: options.gcpKeyResourceName.replace(/^\/+/, ''),
          accessToken: gcpAccessToken,
          tokenProvider: options.gcpTokenProvider,
          useMetadataToken: Boolean(options.useGcpMetadataToken),
          serviceAccount: options.gcpServiceAccount,
          endpoint,
          cache: {},
        };
      }
    }

    // 5. Optional or primary Azure Key Vault config
    const hasAzurePartial =
      provider === 'azure-keyvault' ||
      Boolean(
        options.azureVaultUrl &&
          options.azureKeyName &&
          (options.azureAccessToken || options.azureTokenProvider || options.useAzureManagedIdentity),
      );
    if (hasAzurePartial) {
      const azureAccessToken = options.azureAccessToken;
      const hasAzureAuth = Boolean(
        azureAccessToken || options.azureTokenProvider || options.useAzureManagedIdentity,
      );
      if (!options.azureVaultUrl || !options.azureKeyName || !hasAzureAuth) {
        if (provider === 'azure-keyvault') {
          throw new Error(
            'KMS_CONFIG_INVALID: azure-keyvault requires azureVaultUrl, azureKeyName, and azureAccessToken (or azureTokenProvider / useAzureManagedIdentity).',
          );
        }
      } else {
        const vaultUrl = validateKmsEndpointUrl(options.azureVaultUrl, 'azureVaultUrl', {
          allowPrivateVpc: options.allowPrivateVpc ?? false,
        });
        this.azureConfig = {
          vaultUrl,
          keyName: options.azureKeyName,
          keyVersion: options.azureKeyVersion,
          accessToken: azureAccessToken,
          tokenProvider: options.azureTokenProvider,
          useManagedIdentity: Boolean(options.useAzureManagedIdentity),
          managedIdentityClientId: options.azureManagedIdentityClientId,
          cache: {},
        };
      }
    }

    // Enforce active provider readiness (fail closed)
    if (provider === 'local-aes256') {
      if (!this.keyMaterial) {
        throw new Error('KMS_CONFIG_INVALID: local-aes256 requires masterKey.');
      }
      this.keyId = options.keyId ?? 'local-master-v1';
    } else if (provider === 'hashicorp-vault') {
      if (!this.vaultConfig) {
        throw new Error('KMS_CONFIG_INVALID: hashicorp-vault configuration is incomplete.');
      }
      this.keyId = options.keyId ?? this.vaultConfig.transitKey;
    } else if (provider === 'aws-kms') {
      if (!this.awsConfig || !options.keyId) {
        throw new Error('KMS_CONFIG_INVALID: aws-kms configuration is incomplete.');
      }
      this.keyId = options.keyId;
    } else if (provider === 'gcp-kms') {
      if (!this.gcpConfig) {
        throw new Error('KMS_CONFIG_INVALID: gcp-kms configuration is incomplete.');
      }
      this.keyId = options.keyId ?? this.gcpConfig.keyResourceName;
    } else {
      if (!this.azureConfig) {
        throw new Error('KMS_CONFIG_INVALID: azure-keyvault configuration is incomplete.');
      }
      this.keyId = options.keyId ?? this.azureConfig.keyName;
    }
  }

  private aad(orgId: string, name: string): Buffer {
    return Buffer.from(`grantbound:vault:v1:${orgId}:${name}`, 'utf8');
  }

  private computeContextMac(
    dek: Buffer,
    orgId: string,
    name: string,
    env: Pick<KmsEnvelope, 'provider' | 'keyId' | 'wrappedDek'>,
  ): string {
    return createHmac('sha256', dek)
      .update(
        `grantbound:kms-ctx:v1:${env.provider}:${env.keyId}:${orgId}:${name}:${env.wrappedDek ?? ''}`,
        'utf8',
      )
      .digest('base64');
  }

  private verifyContextMac(dek: Buffer, orgId: string, name: string, env: KmsEnvelope): void {
    const requiresMac = env.provider === 'hashicorp-vault' || env.provider === 'azure-keyvault';
    if (!env.contextMac) {
      if (requiresMac) {
        throw new Error(
          `KMS_AAD_MISMATCH: Envelope for "${name}" (${env.provider}) is missing required contextMac binding.`,
        );
      }
      return;
    }
    const expected = Buffer.from(this.computeContextMac(dek, orgId, name, env), 'base64');
    const actual = Buffer.from(env.contextMac, 'base64');
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
      throw new Error(
        `KMS_AAD_MISMATCH: Context binding verification failed for secret "${name}" (possible AAD mismatch or envelope tampering).`,
      );
    }
  }

  private async resolveDynamicToken(
    staticToken: string | undefined,
    providerFn: AccessTokenProvider | undefined,
    fallbackFetcher: (() => Promise<{ accessToken: string; expiresAt: number }>) | undefined,
    cache: CachedTokenState,
    label: string,
  ): Promise<string> {
    const now = Date.now();
    if (cache.token && (!cache.expiresAt || cache.expiresAt > now + 60_000)) {
      return cache.token;
    }
    if (providerFn) {
      const resolved = await providerFn();
      if (typeof resolved === 'string') {
        if (!resolved) throw new Error(`KMS_AUTH_FAILED: ${label} token provider returned empty token.`);
        return resolved;
      }
      if (!resolved?.accessToken) {
        throw new Error(`KMS_AUTH_FAILED: ${label} token provider returned empty accessToken.`);
      }
      if (resolved.expiresAt) {
        cache.token = resolved.accessToken;
        cache.expiresAt = resolved.expiresAt;
      }
      return resolved.accessToken;
    }
    if (fallbackFetcher) {
      const fetched = await fallbackFetcher();
      cache.token = fetched.accessToken;
      cache.expiresAt = fetched.expiresAt;
      return fetched.accessToken;
    }
    if (staticToken) return staticToken;
    throw new Error(`KMS_AUTH_FAILED: No access token available for ${label}.`);
  }

  private async resolveAwsCredentials(): Promise<AwsResolvedCredentials> {
    if (!this.awsConfig) {
      throw new Error('KMS_CONFIG_INVALID: AWS KMS is not configured.');
    }
    if (this.awsConfig.credentialsProvider) {
      const creds = await this.awsConfig.credentialsProvider();
      if (!creds.accessKeyId || !creds.secretAccessKey) {
        throw new Error('KMS_AUTH_FAILED: AWS credentials provider returned incomplete credentials.');
      }
      return creds;
    }
    if (this.awsConfig.useEnvCredentials) {
      const envCreds = resolveAwsCredentialsFromEnv();
      if (envCreds) {
        return envCreds;
      }
      const workloadCreds = await resolveAwsDefaultCredentials({
        region: this.awsConfig.region,
        hooks: { enableMetadataFallback: false },
      });
      if (workloadCreds) {
        return {
          accessKeyId: workloadCreds.accessKeyId,
          secretAccessKey: workloadCreds.secretAccessKey,
          sessionToken: workloadCreds.sessionToken,
        };
      }
      throw new Error(
        'KMS_AUTH_FAILED: AWS credentials could not be resolved from environment, IRSA web identity, or ECS metadata.',
      );
    }
    if (this.awsConfig.accessKeyId && this.awsConfig.secretAccessKey) {
      return {
        accessKeyId: this.awsConfig.accessKeyId,
        secretAccessKey: this.awsConfig.secretAccessKey,
        sessionToken: this.awsConfig.sessionToken,
      };
    }
    throw new Error('KMS_AUTH_FAILED: No AWS credentials available.');
  }

  private validateAllowTargets(allowTargets: string[]): string[] {
    if (!Array.isArray(allowTargets) || allowTargets.length === 0) {
      throw new Error('KMS_INVALID_ALLOW_TARGET: allowTargets must be a non-empty array of explicit target identifiers.');
    }
    const cleaned: string[] = [];
    for (const raw of allowTargets) {
      const t = typeof raw === 'string' ? raw.trim() : '';
      if (!t) {
        throw new Error('KMS_INVALID_ALLOW_TARGET: allowTargets entries must be non-empty strings.');
      }
      if (t === '*' || t === ':*') {
        throw new Error(
          'KMS_INVALID_ALLOW_TARGET: Global wildcard "*" allowTargets is forbidden; scope secrets to explicit targets (e.g. "mcp:slack", "model:id").',
        );
      }
      cleaned.push(t);
    }
    return cleaned;
  }

  private assertTargetAuthorized(rec: SecretRecord, target: string): void {
    const permitted = rec.allowTargets.some((pattern) => {
      if (pattern === '*' || pattern === ':*') return false;
      if (pattern === target) return true;
      if (pattern.endsWith(':*') && pattern.length > 2 && target.startsWith(pattern.slice(0, -1))) return true;
      return false;
    });
    if (!permitted) {
      throw new Error(`SECRET_NOT_AUTHORIZED: Secret "${rec.name}" is not allowed for target "${target}".`);
    }
  }

  private encryptWithKey(key: Buffer, orgId: string, name: string, plaintextValue: string): { iv: string; tag: string; ciphertext: string } {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(this.aad(orgId, name));
    const enc = Buffer.concat([cipher.update(plaintextValue, 'utf8'), cipher.final()]);
    return {
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: enc.toString('base64'),
    };
  }

  private decryptWithKey(key: Buffer, orgId: string, name: string, env: KmsEnvelope): string {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
    decipher.setAAD(this.aad(orgId, name));
    decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(env.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  }

  setSecret(orgId: string, name: string, plaintextValue: string, allowTargets: string[]): Omit<SecretRecord, 'envelope'> {
    if (this.provider !== 'local-aes256' || !this.keyMaterial) {
      throw new Error(
        `KMS_ASYNC_REQUIRED: Provider "${this.provider}" requires setSecretAsync() for remote KMS envelope encryption.`,
      );
    }
    const validatedTargets = this.validateAllowTargets(allowTargets);
    const enc = this.encryptWithKey(this.keyMaterial, orgId, name, plaintextValue);
    const rec: SecretRecord = {
      name,
      orgId,
      allowTargets: validatedTargets,
      envelope: {
        provider: this.provider,
        keyId: this.keyId,
        ...enc,
      },
      createdAt: new Date().toISOString(),
    };
    this.secrets.set(`${orgId}:${name}`, rec);
    return { name: rec.name, orgId: rec.orgId, allowTargets: rec.allowTargets, createdAt: rec.createdAt };
  }

  private async generateAndWrapDek(orgId: string, name: string): Promise<{ dek: Buffer; wrappedDek: string; keyId: string }> {
    if (this.provider === 'hashicorp-vault' && this.vaultConfig) {
      const dek = randomBytes(32);
      const vaultToken = await this.resolveDynamicToken(
        this.vaultConfig.token,
        this.vaultConfig.tokenProvider,
        undefined,
        this.vaultConfig.cache,
        'hashicorp-vault',
      );
      const url = `${this.vaultConfig.addr}/v1/transit/encrypt/${encodeURIComponent(this.vaultConfig.transitKey)}`;
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Vault-Token': vaultToken,
      };
      if (this.vaultConfig.namespace) headers['X-Vault-Namespace'] = this.vaultConfig.namespace;
      const payload: Record<string, string> = { plaintext: dek.toString('base64') };
      if (this.vaultConfig.derivedContext) {
        payload.context = this.aad(orgId, name).toString('base64');
      }
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        dek.fill(0);
        throw new Error(`KMS_WRAP_FAILED: HashiCorp Vault transit encrypt returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { data?: { ciphertext?: string } };
      const wrappedDek = json.data?.ciphertext;
      if (!wrappedDek) {
        dek.fill(0);
        throw new Error('KMS_WRAP_FAILED: HashiCorp Vault transit response missing data.ciphertext.');
      }
      return { dek, wrappedDek, keyId: this.keyId };
    }

    if (this.provider === 'aws-kms' && this.awsConfig) {
      const awsCreds = await this.resolveAwsCredentials();
      const url = `${this.awsConfig.endpoint}/`;
      const body = JSON.stringify({
        KeyId: this.keyId,
        KeySpec: 'AES_256',
        EncryptionContext: { orgId, secretName: name },
      });
      const headers = signAwsKmsSigV4({
        url,
        body,
        amzTarget: 'TrentService.GenerateDataKey',
        region: this.awsConfig.region,
        accessKeyId: awsCreds.accessKeyId,
        secretAccessKey: awsCreds.secretAccessKey,
        sessionToken: awsCreds.sessionToken,
      });
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        throw new Error(`KMS_WRAP_FAILED: AWS KMS GenerateDataKey returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { Plaintext?: string; CiphertextBlob?: string; KeyId?: string };
      if (!json.Plaintext || !json.CiphertextBlob) {
        throw new Error('KMS_WRAP_FAILED: AWS KMS GenerateDataKey response missing Plaintext or CiphertextBlob.');
      }
      const dek = Buffer.from(json.Plaintext, 'base64');
      if (dek.length !== 32) {
        dek.fill(0);
        throw new Error(`KMS_WRAP_FAILED: Expected 32-byte DEK from AWS KMS, got ${dek.length} bytes.`);
      }
      return { dek, wrappedDek: json.CiphertextBlob, keyId: json.KeyId ?? this.keyId };
    }

    if (this.provider === 'gcp-kms' && this.gcpConfig) {
      const dek = randomBytes(32);
      const accessToken = await this.resolveDynamicToken(
        this.gcpConfig.accessToken,
        this.gcpConfig.tokenProvider,
        this.gcpConfig.useMetadataToken
          ? () => fetchGcpMetadataToken({ fetchImpl: this.fetchImpl, serviceAccount: this.gcpConfig?.serviceAccount })
          : undefined,
        this.gcpConfig.cache,
        'gcp-kms',
      );
      const url = `${this.gcpConfig.endpoint}/v1/${this.gcpConfig.keyResourceName}:encrypt`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          plaintext: dek.toString('base64'),
          additionalAuthenticatedData: this.aad(orgId, name).toString('base64'),
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        dek.fill(0);
        throw new Error(`KMS_WRAP_FAILED: GCP Cloud KMS encrypt returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { ciphertext?: string };
      if (!json.ciphertext) {
        dek.fill(0);
        throw new Error('KMS_WRAP_FAILED: GCP Cloud KMS response missing ciphertext.');
      }
      return { dek, wrappedDek: json.ciphertext, keyId: this.keyId };
    }

    if (this.provider === 'azure-keyvault' && this.azureConfig) {
      const dek = randomBytes(32);
      const accessToken = await this.resolveDynamicToken(
        this.azureConfig.accessToken,
        this.azureConfig.tokenProvider,
        this.azureConfig.useManagedIdentity
          ? () =>
              fetchAzureManagedIdentityToken({
                fetchImpl: this.fetchImpl,
                clientId: this.azureConfig?.managedIdentityClientId,
              })
          : undefined,
        this.azureConfig.cache,
        'azure-keyvault',
      );
      const versionSegment = this.azureConfig.keyVersion ? `/${encodeURIComponent(this.azureConfig.keyVersion)}` : '';
      const url = `${this.azureConfig.vaultUrl}/keys/${encodeURIComponent(this.azureConfig.keyName)}${versionSegment}/wrapkey?api-version=7.4`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          alg: 'RSA-OAEP-256',
          value: dek.toString('base64url'),
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        dek.fill(0);
        throw new Error(`KMS_WRAP_FAILED: Azure Key Vault wrapkey returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { value?: string; kid?: string };
      if (!json.value) {
        dek.fill(0);
        throw new Error('KMS_WRAP_FAILED: Azure Key Vault wrapkey response missing value.');
      }
      return { dek, wrappedDek: json.value, keyId: json.kid ?? this.keyId };
    }

    throw new Error(`KMS_CONFIG_INVALID: Provider "${this.provider}" is not configured for remote wrapping.`);
  }

  private async unwrapDek(orgId: string, name: string, env: KmsEnvelope): Promise<Buffer> {
    if (!env.wrappedDek) {
      throw new Error('KMS_ENVELOPE_INVALID: Missing wrappedDek in KMS envelope.');
    }

    // Dispatch on env.provider (not this.provider) so envelopes remain decryptable across KMS provider migrations.
    if (env.provider === 'hashicorp-vault' && this.vaultConfig) {
      const vaultToken = await this.resolveDynamicToken(
        this.vaultConfig.token,
        this.vaultConfig.tokenProvider,
        undefined,
        this.vaultConfig.cache,
        'hashicorp-vault',
      );
      const transitKey = env.keyId || this.vaultConfig.transitKey;
      const url = `${this.vaultConfig.addr}/v1/transit/decrypt/${encodeURIComponent(transitKey)}`;
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Vault-Token': vaultToken,
      };
      if (this.vaultConfig.namespace) headers['X-Vault-Namespace'] = this.vaultConfig.namespace;
      const payload: Record<string, string> = { ciphertext: env.wrappedDek };
      if (this.vaultConfig.derivedContext) {
        payload.context = this.aad(orgId, name).toString('base64');
      }
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        throw new Error(`KMS_UNWRAP_FAILED: HashiCorp Vault transit decrypt returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { data?: { plaintext?: string } };
      if (!json.data?.plaintext) {
        throw new Error('KMS_UNWRAP_FAILED: HashiCorp Vault transit response missing data.plaintext.');
      }
      return Buffer.from(json.data.plaintext, 'base64');
    }

    if (env.provider === 'aws-kms' && this.awsConfig) {
      const awsCreds = await this.resolveAwsCredentials();
      const url = `${this.awsConfig.endpoint}/`;
      const body = JSON.stringify({
        CiphertextBlob: env.wrappedDek,
        KeyId: env.keyId,
        EncryptionContext: { orgId, secretName: name },
      });
      const headers = signAwsKmsSigV4({
        url,
        body,
        amzTarget: 'TrentService.Decrypt',
        region: this.awsConfig.region,
        accessKeyId: awsCreds.accessKeyId,
        secretAccessKey: awsCreds.secretAccessKey,
        sessionToken: awsCreds.sessionToken,
      });
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        throw new Error(`KMS_UNWRAP_FAILED: AWS KMS Decrypt returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { Plaintext?: string };
      if (!json.Plaintext) {
        throw new Error('KMS_UNWRAP_FAILED: AWS KMS Decrypt response missing Plaintext.');
      }
      return Buffer.from(json.Plaintext, 'base64');
    }

    if (env.provider === 'gcp-kms' && this.gcpConfig) {
      const accessToken = await this.resolveDynamicToken(
        this.gcpConfig.accessToken,
        this.gcpConfig.tokenProvider,
        this.gcpConfig.useMetadataToken
          ? () => fetchGcpMetadataToken({ fetchImpl: this.fetchImpl, serviceAccount: this.gcpConfig?.serviceAccount })
          : undefined,
        this.gcpConfig.cache,
        'gcp-kms',
      );
      const resourcePath = env.keyId.startsWith('projects/') ? env.keyId : this.gcpConfig.keyResourceName;
      const url = `${this.gcpConfig.endpoint}/v1/${resourcePath}:decrypt`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          ciphertext: env.wrappedDek,
          additionalAuthenticatedData: this.aad(orgId, name).toString('base64'),
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        throw new Error(`KMS_UNWRAP_FAILED: GCP Cloud KMS decrypt returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { plaintext?: string };
      if (!json.plaintext) {
        throw new Error('KMS_UNWRAP_FAILED: GCP Cloud KMS response missing plaintext.');
      }
      return Buffer.from(json.plaintext, 'base64');
    }

    if (env.provider === 'azure-keyvault' && this.azureConfig) {
      const accessToken = await this.resolveDynamicToken(
        this.azureConfig.accessToken,
        this.azureConfig.tokenProvider,
        this.azureConfig.useManagedIdentity
          ? () =>
              fetchAzureManagedIdentityToken({
                fetchImpl: this.fetchImpl,
                clientId: this.azureConfig?.managedIdentityClientId,
              })
          : undefined,
        this.azureConfig.cache,
        'azure-keyvault',
      );
      const versionSegment = this.azureConfig.keyVersion ? `/${encodeURIComponent(this.azureConfig.keyVersion)}` : '';
      let keyBaseUrl = `${this.azureConfig.vaultUrl}/keys/${encodeURIComponent(this.azureConfig.keyName)}${versionSegment}`;
      if (env.keyId) {
        if (/^https?:\/\//i.test(env.keyId)) {
          try {
            const kidUrl = new URL(env.keyId);
            const vaultOrigin = new URL(this.azureConfig.vaultUrl).origin;
            if (kidUrl.origin === vaultOrigin && kidUrl.pathname.startsWith('/keys/')) {
              keyBaseUrl = `${kidUrl.origin}${kidUrl.pathname.replace(/\/+$/, '')}`;
            }
          } catch {
            // Fall back to configured vaultUrl + keyName
          }
        } else {
          keyBaseUrl = `${this.azureConfig.vaultUrl}/keys/${encodeURIComponent(env.keyId)}${versionSegment}`;
        }
      }
      const url = `${keyBaseUrl}/unwrapkey?api-version=7.4`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          alg: 'RSA-OAEP-256',
          value: env.wrappedDek,
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) {
        throw new Error(`KMS_UNWRAP_FAILED: Azure Key Vault unwrapkey returned HTTP ${res.status}.`);
      }
      const json = (await res.json()) as { value?: string };
      if (!json.value) {
        throw new Error('KMS_UNWRAP_FAILED: Azure Key Vault unwrapkey response missing value.');
      }
      return Buffer.from(json.value, 'base64url');
    }

    throw new Error(`KMS_CONFIG_INVALID: Envelope provider "${env.provider}" is not configured for remote unwrapping.`);
  }

  async setSecretAsync(
    orgId: string,
    name: string,
    plaintextValue: string,
    allowTargets: string[],
  ): Promise<Omit<SecretRecord, 'envelope'>> {
    if (this.provider === 'local-aes256') {
      return this.setSecret(orgId, name, plaintextValue, allowTargets);
    }
    const validatedTargets = this.validateAllowTargets(allowTargets);
    const { dek, wrappedDek, keyId } = await this.generateAndWrapDek(orgId, name);
    try {
      const enc = this.encryptWithKey(dek, orgId, name, plaintextValue);
      const contextMac = this.computeContextMac(dek, orgId, name, {
        provider: this.provider,
        keyId,
        wrappedDek,
      });
      const rec: SecretRecord = {
        name,
        orgId,
        allowTargets: validatedTargets,
        envelope: {
          provider: this.provider,
          keyId,
          ...enc,
          wrappedDek,
          contextMac,
        },
        createdAt: new Date().toISOString(),
      };
      this.secrets.set(`${orgId}:${name}`, rec);
      return { name: rec.name, orgId: rec.orgId, allowTargets: rec.allowTargets, createdAt: rec.createdAt };
    } finally {
      dek.fill(0);
    }
  }

  listMetadata(orgId: string): Array<{ name: string; allowTargets: string[]; provider: KmsProviderKind; createdAt: string }> {
    return [...this.secrets.values()]
      .filter((s) => s.orgId === orgId)
      .map((s) => ({
        name: s.name,
        allowTargets: s.allowTargets,
        provider: s.envelope.provider,
        createdAt: s.createdAt,
      }));
  }

  resolveSecretForTarget(orgId: string, name: string, target: string): string {
    if (this.provider !== 'local-aes256' || !this.keyMaterial) {
      throw new Error(
        `KMS_ASYNC_REQUIRED: Provider "${this.provider}" requires resolveSecretForTargetAsync() for remote KMS decryption.`,
      );
    }
    const rec = this.secrets.get(`${orgId}:${name}`);
    if (!rec) throw new Error(`SECRET_NOT_FOUND: ${name}`);
    if (rec.envelope.provider !== 'local-aes256') {
      throw new Error(
        `KMS_ASYNC_REQUIRED: Secret "${name}" uses provider "${rec.envelope.provider}" and requires resolveSecretForTargetAsync().`,
      );
    }
    this.assertTargetAuthorized(rec, target);
    return this.decryptWithKey(this.keyMaterial, orgId, name, rec.envelope);
  }

  async resolveSecretForTargetAsync(orgId: string, name: string, target: string): Promise<string> {
    const rec = this.secrets.get(`${orgId}:${name}`);
    if (!rec) throw new Error(`SECRET_NOT_FOUND: ${name}`);
    this.assertTargetAuthorized(rec, target);

    // Dispatch based on rec.envelope.provider so secrets encrypted before a provider migration still decrypt.
    if (rec.envelope.provider === 'local-aes256') {
      if (!this.keyMaterial) {
        throw new Error(
          `KMS_CONFIG_INVALID: Secret "${name}" was encrypted with "local-aes256" but masterKey is not configured on this broker.`,
        );
      }
      return this.decryptWithKey(this.keyMaterial, orgId, name, rec.envelope);
    }

    const dek = await this.unwrapDek(orgId, name, rec.envelope);
    try {
      if (dek.length !== 32) {
        throw new Error(`KMS_UNWRAP_FAILED: Unwrapped DEK must be 32 bytes, got ${dek.length}.`);
      }
      this.verifyContextMac(dek, orgId, name, rec.envelope);
      return this.decryptWithKey(dek, orgId, name, rec.envelope);
    } finally {
      dek.fill(0);
    }
  }

  getSecretRecord(orgId: string, name: string): SecretRecord | undefined {
    return this.secrets.get(`${orgId}:${name}`);
  }

  importSecretRecord(record: SecretRecord): void {
    this.secrets.set(`${record.orgId}:${record.name}`, record);
  }

  deleteSecret(orgId: string, name: string): boolean {
    return this.secrets.delete(`${orgId}:${name}`);
  }
}
