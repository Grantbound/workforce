import { createHash, createHmac } from 'node:crypto';
import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';
import type { AuditEvent } from './types.js';
import { exportAuditOcsfNdjson } from './siem.js';

function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

function signS3PutHeaders(params: {
  url: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  body: Buffer;
  extraHeaders: Record<string, string>;
  now: Date;
}): Record<string, string> {
  const parsed = new URL(params.url);
  const amzDate = params.now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.body);

  const headers: Record<string, string> = {
    host: parsed.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
    ...(params.sessionToken ? { 'x-amz-security-token': params.sessionToken } : {}),
  };
  for (const [k, v] of Object.entries(params.extraHeaders)) {
    headers[k.toLowerCase()] = v.trim();
  }

  const sortedKeys = Object.keys(headers).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${headers[k]}\n`).join('');
  const signedHeaders = sortedKeys.join(';');
  const canonicalRequest = ['PUT', parsed.pathname || '/', parsed.searchParams.toString(), canonicalHeaders, signedHeaders, payloadHash].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/s3/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  return {
    ...headers,
    authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

export type ObjectLockMode = 'COMPLIANCE' | 'GOVERNANCE';

export interface S3WormArchiverConfig {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  objectLockMode?: ObjectLockMode;
  retentionDays?: number;
  prefix?: string;
  fetchImpl?: typeof fetch;
}

export interface S3ArchiveResult {
  key: string;
  url: string;
  eventCount: number;
  sha256: string;
  contentMd5: string;
  objectLockMode: ObjectLockMode;
  retainUntilDate: string;
}

/**
 * Zero-dependency S3 / MinIO WORM Audit Archiver with AWS SigV4 signing,
 * mandatory `Content-MD5`, and S3 Object Lock (`COMPLIANCE` / `GOVERNANCE`) headers.
 */
export class S3WormArchiver {
  private readonly cfg: S3WormArchiverConfig;

  constructor(config: S3WormArchiverConfig) {
    if (!config.endpoint || !config.bucket || !config.region || !config.accessKeyId || !config.secretAccessKey) {
      throw new Error(
        'S3_CONFIG_INVALID: S3WormArchiver requires endpoint, bucket, region, accessKeyId, and secretAccessKey.',
      );
    }
    this.cfg = config;
  }

  static fromEnv(env: Record<string, string | undefined> = process.env): S3WormArchiver | undefined {
    const endpoint = env.S3_ENDPOINT?.trim();
    const bucket = env.S3_BUCKET?.trim();
    if (!endpoint && !bucket) return undefined;
    const region = env.S3_REGION?.trim() || env.AWS_REGION?.trim() || 'us-east-1';
    const accessKeyId = env.S3_ACCESS_KEY_ID?.trim() || env.AWS_ACCESS_KEY_ID?.trim() || '';
    const secretAccessKey = env.S3_SECRET_ACCESS_KEY?.trim() || env.AWS_SECRET_ACCESS_KEY?.trim() || '';
    const sessionToken = env.S3_SESSION_TOKEN?.trim() || env.AWS_SESSION_TOKEN?.trim();
    const modeRaw = (env.S3_OBJECT_LOCK_MODE ?? 'COMPLIANCE').toUpperCase();
    const objectLockMode: ObjectLockMode = modeRaw === 'GOVERNANCE' ? 'GOVERNANCE' : 'COMPLIANCE';
    const retentionDays = Math.max(1, Number(env.S3_RETENTION_DAYS ?? 2555) || 2555);
    return new S3WormArchiver({
      endpoint: endpoint ?? '',
      bucket: bucket ?? '',
      region,
      accessKeyId,
      secretAccessKey,
      sessionToken,
      objectLockMode,
      retentionDays,
      prefix: env.S3_ARCHIVE_PREFIX?.trim() || 'grantbound-audit',
    });
  }

  async archiveAuditEvents(orgId: string, events: readonly AuditEvent[], now = new Date()): Promise<S3ArchiveResult> {
    const payload = exportAuditOcsfNdjson(events);
    const bodyBuf = Buffer.from(payload, 'utf8');
    const contentMd5 = createHash('md5').update(bodyBuf).digest('base64');
    const sha256 = sha256Hex(bodyBuf);

    const datePrefix = now.toISOString().slice(0, 10).replace(/-/g, '/');
    const safeOrg = orgId.replace(/[^a-zA-Z0-9_-]/g, '_');
    const prefix = (this.cfg.prefix ?? 'grantbound-audit').replace(/^\/+|\/+$/g, '');
    const key = `${prefix}/${safeOrg}/${datePrefix}/audit-${now.getTime()}-${sha256.slice(0, 12)}.ndjson`;

    const base = this.cfg.endpoint.replace(/\/+$/, '');
    const url = `${base}/${encodeURIComponent(this.cfg.bucket)}/${key.split('/').map(encodeURIComponent).join('/')}`;
    await assertSafeOutboundUrl(url, { allowHttpLoopback: true, allowPrivateVpc: true });

    const objectLockMode: ObjectLockMode = this.cfg.objectLockMode ?? 'COMPLIANCE';
    const retentionDays = Math.max(1, this.cfg.retentionDays ?? 2555);
    const retainUntilDate = new Date(now.getTime() + retentionDays * 86_400_000).toISOString();

    const signedHeaders = signS3PutHeaders({
      url,
      region: this.cfg.region,
      accessKeyId: this.cfg.accessKeyId,
      secretAccessKey: this.cfg.secretAccessKey,
      sessionToken: this.cfg.sessionToken,
      body: bodyBuf,
      extraHeaders: {
        'content-type': 'application/x-ndjson',
        'content-md5': contentMd5,
        'x-amz-object-lock-mode': objectLockMode,
        'x-amz-object-lock-retain-until-date': retainUntilDate,
      },
      now,
    });

    const fetcher = this.cfg.fetchImpl ?? fetch;
    const res = await fetcher(url, {
      method: 'PUT',
      headers: signedHeaders,
      body: payload,
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });

    if (!res.ok) {
      const errText = (await res.text().catch(() => '')).slice(0, 300);
      throw new Error(`S3_ARCHIVE_FAILED: HTTP ${res.status} ${errText}`.trim());
    }

    return {
      key,
      url,
      eventCount: events.length,
      sha256,
      contentMd5,
      objectLockMode,
      retainUntilDate,
    };
  }
}
