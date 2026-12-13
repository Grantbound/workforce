import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import type { BotProfile } from './types.js';

export interface EncryptedBackupEnvelope {
  format: 'grantbound-workforce-backup-v1';
  algorithm: 'aes-256-gcm';
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
  createdAt: string;
}

function deriveKey(passphraseOrKey: string): Buffer {
  return createHash('sha256').update(passphraseOrKey).digest();
}

export function encryptBackupPayload(payload: unknown, masterKey: string): EncryptedBackupEnvelope {
  const key = deriveKey(masterKey);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    format: 'grantbound-workforce-backup-v1',
    algorithm: 'aes-256-gcm',
    ivBase64: iv.toString('base64'),
    authTagBase64: authTag.toString('base64'),
    ciphertextBase64: encrypted.toString('base64'),
    createdAt: new Date().toISOString(),
  };
}

export function decryptBackupPayload<T = unknown>(envelope: EncryptedBackupEnvelope, masterKey: string): T {
  if (envelope.format !== 'grantbound-workforce-backup-v1') {
    throw new Error(`UNSUPPORTED_BACKUP_FORMAT: ${envelope.format}`);
  }
  const key = deriveKey(masterKey);
  const iv = Buffer.from(envelope.ivBase64, 'base64');
  const authTag = Buffer.from(envelope.authTagBase64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertextBase64, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8')) as T;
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
    egressPolicy: BotProfile['egressPolicy'];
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
    `  egressPolicy: ${JSON.stringify(bot.egressPolicy)}`,
    `  dailyBudgetUsd: ${bot.dailyBudgetUsd}`,
    `  dailyBudgetTokens: ${bot.dailyBudgetTokens}`,
    `  allowedCapabilities:`,
    ...bot.allowedCapabilities.map((c) => `    - ${JSON.stringify(c)}`),
  ];
  return lines.join('\n') + '\n';
}

export function parseBotYaml(raw: string): PortableBotBundle {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed) as PortableBotBundle;
  }
  const getScalar = (key: string): string => {
    const match = trimmed.match(new RegExp(`^\\s*${key}:\\s*(.+)$`, 'm'));
    if (!match?.[1]) throw new Error(`INVALID_BOT_YAML: missing "${key}"`);
    const v = match[1].trim();
    return v.startsWith('"') ? (JSON.parse(v) as string) : v;
  };
  const capBlock = trimmed.split('allowedCapabilities:')[1] ?? '';
  const allowedCapabilities = capBlock
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.startsWith('- '))
    .map((l) => {
      const val = l.slice(2).trim();
      return val.startsWith('"') ? (JSON.parse(val) as string) : val;
    });

  return {
    apiVersion: 'grantbound.workforce/v1',
    kind: 'BotTemplate',
    metadata: {
      name: getScalar('name'),
      slug: getScalar('slug'),
      botKind: getScalar('botKind') as BotProfile['kind'],
    },
    spec: {
      rolePrompt: getScalar('rolePrompt'),
      egressPolicy: getScalar('egressPolicy') as BotProfile['egressPolicy'],
      dailyBudgetUsd: Number(getScalar('dailyBudgetUsd')),
      dailyBudgetTokens: Number(getScalar('dailyBudgetTokens')),
      allowedCapabilities,
    },
  };
}
