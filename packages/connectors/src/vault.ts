import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export type KmsProviderKind = 'local-aes256' | 'aws-kms' | 'gcp-kms' | 'azure-keyvault' | 'hashicorp-vault';

export interface KmsEnvelope {
  provider: KmsProviderKind;
  keyId: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface SecretRecord {
  name: string;
  orgId: string;
  allowTargets: string[];
  envelope: KmsEnvelope;
  createdAt: string;
}

/**
 * Pluggable KMS / Vault CMEK Secret Broker with capability-scoped `--allow` target gating.
 * - Never returns raw plaintext from listing APIs.
 * - Fails closed with `SECRET_NOT_AUTHORIZED` if a connector/MCP target is not explicitly allowlisted.
 */
export class KmsSecretBroker {
  private readonly provider: KmsProviderKind;
  private readonly keyId: string;
  private readonly keyMaterial: Buffer;
  private readonly secrets = new Map<string, SecretRecord>();

  constructor(options: { provider?: KmsProviderKind; keyId?: string; masterKey: string }) {
    this.provider = options.provider ?? 'local-aes256';
    this.keyId = options.keyId ?? 'local-master-v1';
    this.keyMaterial = createHash('sha256').update(options.masterKey).digest();
  }

  setSecret(orgId: string, name: string, plaintextValue: string, allowTargets: string[]): Omit<SecretRecord, 'envelope'> {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.keyMaterial, iv);
    cipher.setAAD(Buffer.from(`grantbound:vault:v1:${orgId}:${name}`, 'utf8'));
    const enc = Buffer.concat([cipher.update(plaintextValue, 'utf8'), cipher.final()]);
    const rec: SecretRecord = {
      name,
      orgId,
      allowTargets: [...allowTargets],
      envelope: {
        provider: this.provider,
        keyId: this.keyId,
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        ciphertext: enc.toString('base64'),
      },
      createdAt: new Date().toISOString(),
    };
    this.secrets.set(`${orgId}:${name}`, rec);
    return { name: rec.name, orgId: rec.orgId, allowTargets: rec.allowTargets, createdAt: rec.createdAt };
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
    const rec = this.secrets.get(`${orgId}:${name}`);
    if (!rec) throw new Error(`SECRET_NOT_FOUND: ${name}`);

    const permitted = rec.allowTargets.some((pattern) => {
      if (pattern === '*' || pattern === target) return true;
      if (pattern.endsWith(':*') && target.startsWith(pattern.slice(0, -1))) return true;
      return false;
    });
    if (!permitted) {
      throw new Error(`SECRET_NOT_AUTHORIZED: Secret "${name}" is not allowed for target "${target}".`);
    }

    const decipher = createDecipheriv('aes-256-gcm', this.keyMaterial, Buffer.from(rec.envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(`grantbound:vault:v1:${orgId}:${name}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(rec.envelope.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(rec.envelope.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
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

