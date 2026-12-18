import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';

export type KmsProviderKind = 'local-aes256' | 'aws-kms' | 'gcp-kms' | 'azure-keyvault' | 'hashicorp-vault';

export interface KmsEnvelope {
  provider: KmsProviderKind;
  keyId: string;
  iv: string;
  tag: string;
  ciphertext: string;
  /** KMS-wrapped 32-byte DEK (base64, base64url, or Vault transit ciphertext) for remote KMS providers. */
  wrappedDek?: string;
}

export interface SecretRecord {
  name: string;
  orgId: string;
  allowTargets: string[];
  envelope: KmsEnvelope;
  createdAt: string;
}

export interface KmsSecretBrokerOptions {
  provider?: KmsProviderKind;
  keyId?: string;
  /** Master key material required for `local-aes256` embedded mode. */
  masterKey?: string;
  // HashiCorp Vault Transit configuration
  vaultAddr?: string;
  vaultToken?: string;
  transitKey?: string;
  vaultNamespace?: string;
  // AWS KMS configuration
  awsRegion?: string;
  awsAccessKeyId?: string;
  awsSecretAccessKey?: string;
  awsSessionToken?: string;
  awsEndpoint?: string;
  // GCP Cloud KMS configuration
  gcpKeyResourceName?: string;
  gcpAccessToken?: string;
  gcpEndpoint?: string;
  // Azure Key Vault configuration
  azureVaultUrl?: string;
  azureKeyName?: string;
  azureKeyVersion?: string;
  azureAccessToken?: string;
  /** Injectable fetch implementation for deterministic unit tests. */
  fetchImpl?: typeof fetch;
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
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
  headersToSign.sort(([a], [b]) => a.localeCompare(b));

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

function assertValidUrl(raw: string, label: string): string {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error('bad protocol');
    }
    return parsed.toString().replace(/\/$/, '');
  } catch {
    throw new Error(`KMS_CONFIG_INVALID: Invalid ${label} URL.`);
  }
}

/**
 * Pluggable KMS / Vault CMEK Secret Broker with capability-scoped `--allow` target gating.
 * - Supports synchronous `local-aes256` encryption for embedded/local mode.
 * - Supports real async envelope encryption (`setSecretAsync` / `resolveSecretForTargetAsync`)
 *   for HashiCorp Vault Transit, AWS KMS, GCP Cloud KMS, and Azure Key Vault.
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

  // Provider-specific validated configs
  private readonly vaultConfig?: { addr: string; token: string; transitKey: string; namespace?: string };
  private readonly awsConfig?: {
    region: string;
    accessKeyId: string;
    secretAccessKey: string;
    sessionToken?: string;
    endpoint: string;
  };
  private readonly gcpConfig?: { keyResourceName: string; accessToken: string; endpoint: string };
  private readonly azureConfig?: { vaultUrl: string; keyName: string; keyVersion?: string; accessToken: string };

  constructor(options: KmsSecretBrokerOptions) {
    this.provider = options.provider ?? 'local-aes256';
    this.fetchImpl = options.fetchImpl ?? fetch;

    if (this.provider === 'local-aes256') {
      if (!options.masterKey) {
        throw new Error('KMS_CONFIG_INVALID: local-aes256 requires masterKey.');
      }
      this.keyId = options.keyId ?? 'local-master-v1';
      this.keyMaterial = createHash('sha256').update(options.masterKey).digest();
      return;
    }

    if (this.provider === 'hashicorp-vault') {
      if (!options.vaultAddr || !options.vaultToken || !options.transitKey) {
        throw new Error(
          'KMS_CONFIG_INVALID: hashicorp-vault requires vaultAddr, vaultToken, and transitKey.',
        );
      }
      const addr = assertValidUrl(options.vaultAddr, 'vaultAddr');
      this.vaultConfig = {
        addr,
        token: options.vaultToken,
        transitKey: options.transitKey,
        namespace: options.vaultNamespace,
      };
      this.keyId = options.keyId ?? options.transitKey;
      return;
    }

    if (this.provider === 'aws-kms') {
      if (!options.awsRegion || !options.keyId || !options.awsAccessKeyId || !options.awsSecretAccessKey) {
        throw new Error(
          'KMS_CONFIG_INVALID: aws-kms requires awsRegion, keyId, awsAccessKeyId, and awsSecretAccessKey.',
        );
      }
      const endpoint = options.awsEndpoint
        ? assertValidUrl(options.awsEndpoint, 'awsEndpoint')
        : `https://kms.${options.awsRegion}.amazonaws.com`;
      this.awsConfig = {
        region: options.awsRegion,
        accessKeyId: options.awsAccessKeyId,
        secretAccessKey: options.awsSecretAccessKey,
        sessionToken: options.awsSessionToken,
        endpoint,
      };
      this.keyId = options.keyId;
      return;
    }

    if (this.provider === 'gcp-kms') {
      if (!options.gcpKeyResourceName || !options.gcpAccessToken) {
        throw new Error(
          'KMS_CONFIG_INVALID: gcp-kms requires gcpKeyResourceName and gcpAccessToken.',
        );
      }
      const endpoint = options.gcpEndpoint
        ? assertValidUrl(options.gcpEndpoint, 'gcpEndpoint')
        : 'https://cloudkms.googleapis.com';
      this.gcpConfig = {
        keyResourceName: options.gcpKeyResourceName.replace(/^\/+/, ''),
        accessToken: options.gcpAccessToken,
        endpoint,
      };
      this.keyId = options.keyId ?? this.gcpConfig.keyResourceName;
      return;
    }

    if (this.provider === 'azure-keyvault') {
      if (!options.azureVaultUrl || !options.azureKeyName || !options.azureAccessToken) {
        throw new Error(
          'KMS_CONFIG_INVALID: azure-keyvault requires azureVaultUrl, azureKeyName, and azureAccessToken.',
        );
      }
      const vaultUrl = assertValidUrl(options.azureVaultUrl, 'azureVaultUrl');
      this.azureConfig = {
        vaultUrl,
        keyName: options.azureKeyName,
        keyVersion: options.azureKeyVersion,
        accessToken: options.azureAccessToken,
      };
      this.keyId = options.keyId ?? options.azureKeyName;
      return;
    }

    throw new Error(`KMS_CONFIG_INVALID: Unsupported KMS provider "${String(this.provider)}".`);
  }

  private aad(orgId: string, name: string): Buffer {
    return Buffer.from(`grantbound:vault:v1:${orgId}:${name}`, 'utf8');
  }

  private assertTargetAuthorized(rec: SecretRecord, target: string): void {
    const permitted = rec.allowTargets.some((pattern) => {
      if (pattern === '*' || pattern === target) return true;
      if (pattern.endsWith(':*') && target.startsWith(pattern.slice(0, -1))) return true;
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
    const enc = this.encryptWithKey(this.keyMaterial, orgId, name, plaintextValue);
    const rec: SecretRecord = {
      name,
      orgId,
      allowTargets: [...allowTargets],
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
      const url = `${this.vaultConfig.addr}/v1/transit/encrypt/${encodeURIComponent(this.vaultConfig.transitKey)}`;
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Vault-Token': this.vaultConfig.token,
      };
      if (this.vaultConfig.namespace) headers['X-Vault-Namespace'] = this.vaultConfig.namespace;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ plaintext: dek.toString('base64') }),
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
        accessKeyId: this.awsConfig.accessKeyId,
        secretAccessKey: this.awsConfig.secretAccessKey,
        sessionToken: this.awsConfig.sessionToken,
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
      const url = `${this.gcpConfig.endpoint}/v1/${this.gcpConfig.keyResourceName}:encrypt`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.gcpConfig.accessToken}`,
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
      const versionSegment = this.azureConfig.keyVersion ? `/${encodeURIComponent(this.azureConfig.keyVersion)}` : '';
      const url = `${this.azureConfig.vaultUrl}/keys/${encodeURIComponent(this.azureConfig.keyName)}${versionSegment}/wrapkey?api-version=7.4`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.azureConfig.accessToken}`,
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

    if (this.provider === 'hashicorp-vault' && this.vaultConfig) {
      const url = `${this.vaultConfig.addr}/v1/transit/decrypt/${encodeURIComponent(this.vaultConfig.transitKey)}`;
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Vault-Token': this.vaultConfig.token,
      };
      if (this.vaultConfig.namespace) headers['X-Vault-Namespace'] = this.vaultConfig.namespace;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ciphertext: env.wrappedDek }),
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

    if (this.provider === 'aws-kms' && this.awsConfig) {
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
        accessKeyId: this.awsConfig.accessKeyId,
        secretAccessKey: this.awsConfig.secretAccessKey,
        sessionToken: this.awsConfig.sessionToken,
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

    if (this.provider === 'gcp-kms' && this.gcpConfig) {
      const url = `${this.gcpConfig.endpoint}/v1/${this.gcpConfig.keyResourceName}:decrypt`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.gcpConfig.accessToken}`,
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

    if (this.provider === 'azure-keyvault' && this.azureConfig) {
      const versionSegment = this.azureConfig.keyVersion ? `/${encodeURIComponent(this.azureConfig.keyVersion)}` : '';
      const url = `${this.azureConfig.vaultUrl}/keys/${encodeURIComponent(this.azureConfig.keyName)}${versionSegment}/unwrapkey?api-version=7.4`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.azureConfig.accessToken}`,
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

    throw new Error(`KMS_CONFIG_INVALID: Provider "${this.provider}" is not configured for remote unwrapping.`);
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
    const { dek, wrappedDek, keyId } = await this.generateAndWrapDek(orgId, name);
    try {
      const enc = this.encryptWithKey(dek, orgId, name, plaintextValue);
      const rec: SecretRecord = {
        name,
        orgId,
        allowTargets: [...allowTargets],
        envelope: {
          provider: this.provider,
          keyId,
          ...enc,
          wrappedDek,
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
    this.assertTargetAuthorized(rec, target);
    return this.decryptWithKey(this.keyMaterial, orgId, name, rec.envelope);
  }

  async resolveSecretForTargetAsync(orgId: string, name: string, target: string): Promise<string> {
    if (this.provider === 'local-aes256') {
      return this.resolveSecretForTarget(orgId, name, target);
    }
    const rec = this.secrets.get(`${orgId}:${name}`);
    if (!rec) throw new Error(`SECRET_NOT_FOUND: ${name}`);
    this.assertTargetAuthorized(rec, target);
    const dek = await this.unwrapDek(orgId, name, rec.envelope);
    try {
      if (dek.length !== 32) {
        throw new Error(`KMS_UNWRAP_FAILED: Unwrapped DEK must be 32 bytes, got ${dek.length}.`);
      }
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
