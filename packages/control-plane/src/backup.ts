import { createCipheriv, createDecipheriv, createHash, randomBytes, scrypt, scryptSync } from 'node:crypto';
import { SETUP_CAPABILITY_IDS } from './kernel.js';
import type { BotProfile } from './types.js';

export interface EncryptedBackupEnvelope {
  format: 'grantbound-workforce-backup-v1';
  algorithm: 'aes-256-gcm';
  kdf?: 'scrypt-v1';
  saltBase64?: string;
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
  createdAt: string;
}

const BACKUP_AAD = Buffer.from('grantbound-workforce-backup-v1', 'utf8');
const PRIVILEGED_SETUP_CAPS = new Set<string>(SETUP_CAPABILITY_IDS);

function deriveLegacySha256Key(passphraseOrKey: string): Buffer {
  return createHash('sha256').update(passphraseOrKey).digest();
}

function deriveScryptKey(passphraseOrKey: string, salt: Buffer): Buffer {
  return scryptSync(passphraseOrKey, salt, 32);
}

function deriveScryptKeyAsync(passphraseOrKey: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(passphraseOrKey, salt, 32, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });
}

function sealWithKey(payload: unknown, key: Buffer, salt: Buffer): EncryptedBackupEnvelope {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(BACKUP_AAD);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    format: 'grantbound-workforce-backup-v1',
    algorithm: 'aes-256-gcm',
    kdf: 'scrypt-v1',
    saltBase64: salt.toString('base64'),
    ivBase64: iv.toString('base64'),
    authTagBase64: authTag.toString('base64'),
    ciphertextBase64: encrypted.toString('base64'),
    createdAt: new Date().toISOString(),
  };
}

export function encryptBackupPayload(payload: unknown, masterKey: string): EncryptedBackupEnvelope {
  const salt = randomBytes(16);
  const key = deriveScryptKey(masterKey, salt);
  return sealWithKey(payload, key, salt);
}

export async function encryptBackupPayloadAsync(payload: unknown, masterKey: string): Promise<EncryptedBackupEnvelope> {
  const salt = randomBytes(16);
  const key = await deriveScryptKeyAsync(masterKey, salt);
  return sealWithKey(payload, key, salt);
}

function unsealWithKey<T>(envelope: EncryptedBackupEnvelope, key: Buffer, useAad: boolean): T {
  const iv = Buffer.from(envelope.ivBase64, 'base64');
  const authTag = Buffer.from(envelope.authTagBase64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertextBase64, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  if (useAad) {
    decipher.setAAD(BACKUP_AAD);
  }
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8')) as T;
}

export function decryptBackupPayload<T = unknown>(envelope: EncryptedBackupEnvelope, masterKey: string): T {
  if (envelope.format !== 'grantbound-workforce-backup-v1') {
    throw new Error(`UNSUPPORTED_BACKUP_FORMAT: ${envelope.format}`);
  }
  if (envelope.kdf === 'scrypt-v1' && !envelope.saltBase64) {
    throw new Error('INVALID_BACKUP_ENVELOPE: scrypt-v1 envelope missing salt.');
  }
  const useScrypt = envelope.kdf === 'scrypt-v1' && Boolean(envelope.saltBase64);
  const key = useScrypt
    ? deriveScryptKey(masterKey, Buffer.from(envelope.saltBase64!, 'base64'))
    : deriveLegacySha256Key(masterKey);
  return unsealWithKey<T>(envelope, key, useScrypt);
}

export async function decryptBackupPayloadAsync<T = unknown>(envelope: EncryptedBackupEnvelope, masterKey: string): Promise<T> {
  if (envelope.format !== 'grantbound-workforce-backup-v1') {
    throw new Error(`UNSUPPORTED_BACKUP_FORMAT: ${envelope.format}`);
  }
  if (envelope.kdf === 'scrypt-v1' && !envelope.saltBase64) {
    throw new Error('INVALID_BACKUP_ENVELOPE: scrypt-v1 envelope missing salt.');
  }
  const useScrypt = envelope.kdf === 'scrypt-v1' && Boolean(envelope.saltBase64);
  const key = useScrypt
    ? await deriveScryptKeyAsync(masterKey, Buffer.from(envelope.saltBase64!, 'base64'))
    : deriveLegacySha256Key(masterKey);
  return unsealWithKey<T>(envelope, key, useScrypt);
}

/**
 * Portable declarative bot bundle (`.gb-bot.yaml` / JSON-compatible YAML subset).
 * Allows Git-synced bot templates and effortless migration between a Mac mini M4 and VPC clusters.
 */
export interface PortableBotBundle {
  apiVersion: 'grantbound.workforce/v1';
  kind: 'BotTemplate';
  metadata: {
    name: string;
    slug: string;
    botKind: BotProfile['kind'];
  };
  spec: {
    rolePrompt: string;
    modelEndpointId?: string;
    egressPolicy: BotProfile['egressPolicy'];
    egressAllowlist?: string[];
    allowedCapabilities: string[];
    dailyBudgetUsd: number;
    dailyBudgetTokens: number;
  };
}

export function exportBotToYaml(bot: BotProfile): string {
  const lines = [
    `apiVersion: grantbound.workforce/v1`,
    `kind: BotTemplate`,
    `metadata:`,
    `  name: ${JSON.stringify(bot.name)}`,
    `  slug: ${JSON.stringify(bot.slug)}`,
    `  botKind: ${JSON.stringify(bot.kind)}`,
    `spec:`,
    `  rolePrompt: ${JSON.stringify(bot.rolePrompt)}`,
    ...(bot.modelEndpointId ? [`  modelEndpointId: ${JSON.stringify(bot.modelEndpointId)}`] : []),
    `  egressPolicy: ${JSON.stringify(bot.egressPolicy)}`,
    `  dailyBudgetUsd: ${bot.dailyBudgetUsd}`,
    `  dailyBudgetTokens: ${bot.dailyBudgetTokens}`,
    ...(bot.egressAllowlist && bot.egressAllowlist.length > 0
      ? ['  egressAllowlist:', ...bot.egressAllowlist.map((h) => `    - ${JSON.stringify(h)}`)]
      : []),
    `  allowedCapabilities:`,
    ...bot.allowedCapabilities.map((c) => `    - ${JSON.stringify(c)}`),
  ];
  return lines.join('\n') + '\n';
}

function validateAndSanitizeBotBundle(bundle: PortableBotBundle): PortableBotBundle {
  const name = String(bundle.metadata?.name ?? '').trim();
  const slug = String(bundle.metadata?.slug ?? '').trim();
  const botKind = bundle.metadata?.botKind;
  if (!name || !slug) {
    throw new Error('INVALID_BOT_YAML: metadata.name and metadata.slug are required.');
  }
  if (botKind !== 'personal' && botKind !== 'specialist') {
    throw new Error(`INVALID_BOT_YAML: invalid botKind "${String(botKind)}".`);
  }
  const egressPolicy = bundle.spec?.egressPolicy;
  if (egressPolicy !== 'deny_all' && egressPolicy !== 'allowlist_only' && egressPolicy !== 'internal_only') {
    throw new Error(`INVALID_BOT_YAML: invalid egressPolicy "${String(egressPolicy)}".`);
  }
  const dailyBudgetUsd = Number(bundle.spec?.dailyBudgetUsd);
  const dailyBudgetTokens = Number(bundle.spec?.dailyBudgetTokens);
  if (!Number.isFinite(dailyBudgetUsd) || dailyBudgetUsd <= 0) {
    throw new Error('INVALID_BOT_YAML: dailyBudgetUsd must be a finite positive number.');
  }
  if (!Number.isFinite(dailyBudgetTokens) || dailyBudgetTokens <= 0) {
    throw new Error('INVALID_BOT_YAML: dailyBudgetTokens must be a finite positive number.');
  }
  const rawCaps = Array.isArray(bundle.spec?.allowedCapabilities) ? bundle.spec.allowedCapabilities : [];
  const sanitizedCaps = Array.from(
    new Set(
      rawCaps
        .map((c) => String(c).trim())
        .filter((c) => c.length > 0 && !PRIVILEGED_SETUP_CAPS.has(c)),
    ),
  );
  const rawAllowlist = Array.isArray(bundle.spec?.egressAllowlist) ? bundle.spec.egressAllowlist : undefined;
  const egressAllowlist = rawAllowlist
    ? Array.from(new Set(rawAllowlist.map((h) => String(h).trim()).filter(Boolean)))
    : undefined;

  return {
    apiVersion: 'grantbound.workforce/v1',
    kind: 'BotTemplate',
    metadata: { name, slug, botKind },
    spec: {
      rolePrompt: String(bundle.spec?.rolePrompt ?? '').trim() || 'You are a helpful AI coworker.',
      modelEndpointId: bundle.spec?.modelEndpointId ? String(bundle.spec.modelEndpointId).trim() : undefined,
      egressPolicy,
      ...(egressAllowlist ? { egressAllowlist } : {}),
      dailyBudgetUsd,
      dailyBudgetTokens,
      allowedCapabilities: sanitizedCaps,
    },
  };
}

function parseYamlListSection(raw: string, key: string): string[] {
  const lines = raw.split('\n');
  const out: string[] = [];
  let inSection = false;
  let sectionIndent = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    const indent = line.length - line.trimStart().length;
    if (!inSection) {
      if (trimmed === `${key}:`) {
        inSection = true;
        sectionIndent = indent;
      }
      continue;
    }
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (indent <= sectionIndent && !trimmed.startsWith('- ')) break;
    if (trimmed.startsWith('- ')) {
      const val = trimmed.slice(2).trim();
      out.push(val.startsWith('"') ? (JSON.parse(val) as string) : val);
    }
  }
  return out;
}

export function parseBotYaml(raw: string): PortableBotBundle {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    return validateAndSanitizeBotBundle(JSON.parse(trimmed) as PortableBotBundle);
  }
  const getScalar = (key: string, required = true): string | undefined => {
    const match = trimmed.match(new RegExp(`^\\s*${key}:\\s*(.+)$`, 'm'));
    if (!match?.[1]) {
      if (required) throw new Error(`INVALID_BOT_YAML: missing "${key}"`);
      return undefined;
    }
    const v = match[1].trim();
    return v.startsWith('"') ? (JSON.parse(v) as string) : v;
  };
  const allowedCapabilities = parseYamlListSection(trimmed, 'allowedCapabilities');
  const egressAllowlist = parseYamlListSection(trimmed, 'egressAllowlist');
  const modelEndpointId = getScalar('modelEndpointId', false);

  return validateAndSanitizeBotBundle({
    apiVersion: 'grantbound.workforce/v1',
    kind: 'BotTemplate',
    metadata: {
      name: getScalar('name')!,
      slug: getScalar('slug')!,
      botKind: getScalar('botKind') as BotProfile['kind'],
    },
    spec: {
      rolePrompt: getScalar('rolePrompt')!,
      ...(modelEndpointId ? { modelEndpointId } : {}),
      egressPolicy: getScalar('egressPolicy') as BotProfile['egressPolicy'],
      ...(egressAllowlist.length > 0 ? { egressAllowlist } : {}),
      dailyBudgetUsd: Number(getScalar('dailyBudgetUsd')!),
      dailyBudgetTokens: Number(getScalar('dailyBudgetTokens')!),
      allowedCapabilities,
    },
  });
}
