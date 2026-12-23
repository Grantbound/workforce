/**
 * VPC-Private Cloud Inference Adapters:
 * - AWS Bedrock Runtime (Converse API over AWS PrivateLink with native AWS SigV4, STS/IRSA/ECS/EC2 hooks, or Bearer auth)
 * - Google Vertex AI (GenerateContent / StreamGenerateContent over Private Service Connect with ADC JWT / GCE metadata auth)
 * - Google Gemini API (AI Studio GenerateContent / StreamGenerateContent SSE with tool calls)
 */

import { createHash, createHmac, createSign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { crc32 } from 'node:zlib';
import type { ModelEndpoint, RouterMessage, RouterToolCall, RouterToolSpec } from './index.js';
import { ssrfSafeFetch, sanitizeUpstreamErrorBody, validateOutboundUrlSync } from './ssrf.js';

function matchesAllowedHostList(hostname: string, envList?: string): boolean {
  if (!envList) return false;
  const h = hostname.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  for (const rawEntry of envList.split(',')) {
    const entry = rawEntry.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!entry) continue;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1);
      if (h.endsWith(suffix) && h.length > suffix.length) return true;
    } else if (h === entry) {
      return true;
    }
  }
  return false;
}

export function isAllowedAmbientAwsHost(hostname: string): boolean {
  const h = hostname.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h.endsWith('.amazonaws.com') || h.endsWith('.amazonaws.com.cn')) return true;
  return matchesAllowedHostList(h, process.env.GRANTBOUND_BEDROCK_ALLOWED_HOSTS);
}

export function isAllowedAmbientGcpHost(hostname: string): boolean {
  const h = hostname.toLowerCase().trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h === 'googleapis.com' || h.endsWith('.googleapis.com')) return true;
  return matchesAllowedHostList(h, process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS);
}

export interface CloudTurnResult {
  text: string;
  toolCalls: RouterToolCall[];
  inputTokens: number;
  outputTokens: number;
  streamed?: boolean;
  stopReason?: string;
}

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  expirationMs?: number;
}

export interface AwsCredentialResolutionHooks {
  /** Custom credential provider override (for testing or enterprise credential brokers). */
  resolveCustom?: () => Promise<AwsCredentials | undefined> | AwsCredentials | undefined;
  /** Override STS WebIdentity (IRSA) credential exchange. */
  resolveWebIdentity?: (params: {
    roleArn: string;
    tokenFile: string;
    roleSessionName: string;
    region: string;
    signal?: AbortSignal;
  }) => Promise<AwsCredentials | undefined>;
  /** Override ECS container metadata credential resolution. */
  resolveEcsMetadata?: (params: {
    uri: string;
    authToken?: string;
    signal?: AbortSignal;
  }) => Promise<AwsCredentials | undefined>;
  /** Override EC2 IMDSv2 metadata credential resolution. */
  resolveEc2Imds?: (params: { signal?: AbortSignal }) => Promise<AwsCredentials | undefined>;
  /** Disable network metadata fallback when false (useful in offline/unit tests). */
  enableMetadataFallback?: boolean;
}

export interface GcpAccessTokenResult {
  accessToken: string;
  expiresAtMs?: number;
}

export interface GcpAuthResolutionHooks {
  /** Custom GCP access token override (for testing or enterprise credential brokers). */
  resolveCustom?: () => Promise<GcpAccessTokenResult | undefined> | GcpAccessTokenResult | undefined;
  /** Override GOOGLE_APPLICATION_CREDENTIALS service account exchange. */
  resolveServiceAccount?: (params: {
    credentialsPath: string;
    scope: string;
    signal?: AbortSignal;
  }) => Promise<GcpAccessTokenResult | undefined>;
  /** Override GCE metadata server token fetch. */
  resolveGceMetadata?: (params: { signal?: AbortSignal }) => Promise<GcpAccessTokenResult | undefined>;
  /** Disable GCE metadata fallback when false. */
  enableMetadataFallback?: boolean;
}

const MAX_CLOUD_AUTH_CACHE_ENTRIES = 256;
const cachedAwsCreds = new Map<string, AwsCredentials>();
const cachedGcpTokens = new Map<string, GcpAccessTokenResult>();

function setBoundedCache<V>(cache: Map<string, V>, key: string, value: V): void {
  cache.delete(key);
  cache.set(key, value);
  while (cache.size > MAX_CLOUD_AUTH_CACHE_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
}

/** Clears cached dynamic cloud credentials (AWS STS/IMDS and GCP ADC tokens). */
export function clearCloudAuthCaches(): void {
  cachedAwsCreds.clear();
  cachedGcpTokens.clear();
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

/**
 * RFC 3986 URI encoding required by AWS SigV4 (also encodes `! ' ( ) *`).
 */
function awsUriEncode(input: string): string {
  return encodeURIComponent(input).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * Builds the AWS SigV4 Canonical URI.
 * Per AWS SigV4 spec, every non-S3 service (including `bedrock`) requires each path segment
 * to be URI-encoded twice (e.g. `:` is `%3A` on the wire and `%253A` in the canonical request).
 */
function buildCanonicalUri(pathname: string, service: string): string {
  if (!pathname || pathname === '/') return '/';
  const doubleEncode = service.toLowerCase() !== 's3';
  return pathname
    .split('/')
    .map((segment) => {
      let decoded = segment;
      try {
        decoded = decodeURIComponent(segment);
      } catch {
        // Keep malformed percent sequences verbatim
      }
      const encodedOnce = awsUriEncode(decoded);
      return doubleEncode ? awsUriEncode(encodedOnce) : encodedOnce;
    })
    .join('/');
}

/**
 * Signs an AWS HTTP request using AWS Signature Version 4 (zero external SDK deps).
 * Automatically includes `x-amz-security-token` in canonical headers, signed headers,
 * and returned request headers whenever `sessionToken` is provided (STS / IRSA / ECS / EC2).
 */
export function signAwsSigV4Headers(params: {
  method: string;
  url: string;
  body: string;
  service: string;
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

  const canonicalHeadersList: Array<[string, string]> = [
    ['content-type', 'application/json'],
    ['host', parsed.host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
  ];
  if (params.sessionToken) {
    canonicalHeadersList.push(['x-amz-security-token', params.sessionToken]);
  }
  canonicalHeadersList.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const canonicalHeaders = canonicalHeadersList.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = canonicalHeadersList.map(([k]) => k).join(';');
  const canonicalUri = buildCanonicalUri(parsed.pathname || '/', params.service);
  const canonicalQuery = [...parsed.searchParams.entries()]
    .map(([k, v]) => [awsUriEncode(k), awsUriEncode(v)] as const)
    .sort(([ka, va], [kb, vb]) => (ka === kb ? (va < vb ? -1 : va > vb ? 1 : 0) : ka < kb ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');

  const canonicalRequest = [
    params.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, params.service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  const out: Record<string, string> = {
    'Content-Type': 'application/json',
    'x-amz-date': amzDate,
    'x-amz-content-sha256': payloadHash,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (params.sessionToken) {
    out['x-amz-security-token'] = params.sessionToken;
  }
  return out;
}

function inferAwsRegion(url: string): string {
  const m = url.match(/bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com/i);
  return m?.[1] ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
}

function extractXmlTag(xml: string, tag: string): string | undefined {
  const m = xml.match(new RegExp(`<${tag}>([^<]+)</${tag}>`));
  return m?.[1]?.trim();
}

/**
 * Resolves AWS credentials following the standard AWS chain:
 * 1. Custom hook (`hooks.resolveCustom`)
 * 2. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`)
 * 3. IRSA / Web Identity (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`)
 * 4. ECS container metadata (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` / `FULL_URI`)
 * 5. EC2 IMDSv2 metadata fallback (when enabled)
 */
export async function resolveAwsCredentials(options: {
  region?: string;
  roleArn?: string;
  endpoint?: string;
  cacheKey?: string;
  signal?: AbortSignal;
  hooks?: AwsCredentialResolutionHooks;
} = {}): Promise<AwsCredentials | undefined> {
  const hooks = options.hooks;
  if (hooks?.resolveCustom) {
    const custom = await hooks.resolveCustom();
    if (custom) return custom;
  }

  const envAccessKey = process.env.AWS_ACCESS_KEY_ID?.trim();
  const envSecretKey = process.env.AWS_SECRET_ACCESS_KEY?.trim();
  if (envAccessKey && envSecretKey) {
    return {
      accessKeyId: envAccessKey,
      secretAccessKey: envSecretKey,
      sessionToken: process.env.AWS_SESSION_TOKEN?.trim() || undefined,
    };
  }

  const region = options.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';
  const roleArn = options.roleArn?.trim() || process.env.AWS_ROLE_ARN?.trim();
  const tokenFile = process.env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim();
  const roleSessionName = process.env.AWS_ROLE_SESSION_NAME?.trim() || 'grantbound-workforce';
  const ecsRel = process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim();
  const ecsFull = process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim();
  const ecsUri = ecsRel ? `http://169.254.170.2${ecsRel}` : ecsFull;

  const awsCacheKey = [
    options.cacheKey ?? options.endpoint ?? '',
    region,
    roleArn ?? '',
    tokenFile ?? '',
    ecsUri ?? '',
  ].join('|');

  const cached = cachedAwsCreds.get(awsCacheKey);
  if (cached && (!cached.expirationMs || cached.expirationMs > Date.now() + 60_000)) {
    return cached;
  }

  // 3. IRSA / WebIdentity STS AssumeRoleWithWebIdentity
  if (roleArn && tokenFile) {
    if (hooks?.resolveWebIdentity) {
      const creds = await hooks.resolveWebIdentity({ roleArn, tokenFile, roleSessionName, region, signal: options.signal });
      if (creds) {
        setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
        return creds;
      }
    } else {
      const jwt = (await readFile(tokenFile, 'utf8')).trim();
      const stsUrl = `https://sts.${encodeURIComponent(region)}.amazonaws.com/`;
      const form = new URLSearchParams({
        Action: 'AssumeRoleWithWebIdentity',
        Version: '2011-06-15',
        RoleArn: roleArn,
        RoleSessionName: roleSessionName,
        WebIdentityToken: jwt,
      });
      const res = await ssrfSafeFetch(
        stsUrl,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
          redirect: 'error',
          signal: options.signal ?? AbortSignal.timeout(5000),
        },
        { allowHttpLoopback: false, allowPrivateVpc: true },
      );
      if (res.ok) {
        const xml = await res.text();
        const accessKeyId = extractXmlTag(xml, 'AccessKeyId');
        const secretAccessKey = extractXmlTag(xml, 'SecretAccessKey');
        const sessionToken = extractXmlTag(xml, 'SessionToken');
        const expiration = extractXmlTag(xml, 'Expiration');
        if (accessKeyId && secretAccessKey) {
          const creds: AwsCredentials = {
            accessKeyId,
            secretAccessKey,
            sessionToken,
            expirationMs: expiration ? Date.parse(expiration) : Date.now() + 15 * 60_000,
          };
          setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
          return creds;
        }
      }
    }
  }

  // 4. ECS Container Credentials
  if (ecsUri) {
    const authToken = process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN?.trim();
    if (hooks?.resolveEcsMetadata) {
      const creds = await hooks.resolveEcsMetadata({ uri: ecsUri, authToken, signal: options.signal });
      if (creds) {
        setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
        return creds;
      }
    } else {
      const parsedEcs = new URL(ecsUri);
      const allowedEcsHost =
        parsedEcs.hostname === '169.254.170.2' ||
        parsedEcs.hostname === '127.0.0.1' ||
        parsedEcs.hostname === 'localhost' ||
        parsedEcs.hostname === '[::1]';
      if (allowedEcsHost) {
        const res = await fetch(ecsUri, {
          headers: authToken ? { Authorization: authToken } : undefined,
          redirect: 'error',
          signal: options.signal ?? AbortSignal.timeout(2000),
        });
        if (res.ok) {
          const json = (await res.json()) as {
            AccessKeyId?: string;
            SecretAccessKey?: string;
            Token?: string;
            Expiration?: string;
          };
          if (json.AccessKeyId && json.SecretAccessKey) {
            const creds: AwsCredentials = {
              accessKeyId: json.AccessKeyId,
              secretAccessKey: json.SecretAccessKey,
              sessionToken: json.Token,
              expirationMs: json.Expiration ? Date.parse(json.Expiration) : Date.now() + 15 * 60_000,
            };
            setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
            return creds;
          }
        }
      }
    }
  }

  // 5. EC2 IMDSv2 fallback
  if (hooks?.enableMetadataFallback !== false && process.env.AWS_EC2_METADATA_DISABLED !== 'true') {
    if (hooks?.resolveEc2Imds) {
      const creds = await hooks.resolveEc2Imds({ signal: options.signal });
      if (creds) {
        setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
        return creds;
      }
    } else {
      try {
        const tokRes = await fetch('http://169.254.169.254/latest/api/token', {
          method: 'PUT',
          headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' },
          redirect: 'error',
          signal: AbortSignal.timeout(1000),
        });
        if (tokRes.ok) {
          const imdsToken = (await tokRes.text()).trim();
          const roleRes = await fetch('http://169.254.169.254/latest/meta-data/iam/security-credentials/', {
            headers: { 'X-aws-ec2-metadata-token': imdsToken },
            redirect: 'error',
            signal: AbortSignal.timeout(1000),
          });
          if (roleRes.ok) {
            const roleName = (await roleRes.text()).trim().split('\n')[0]?.trim();
            if (roleName) {
              const credRes = await fetch(
                `http://169.254.169.254/latest/meta-data/iam/security-credentials/${encodeURIComponent(roleName)}`,
                {
                  headers: { 'X-aws-ec2-metadata-token': imdsToken },
                  redirect: 'error',
                  signal: AbortSignal.timeout(1000),
                },
              );
              if (credRes.ok) {
                const json = (await credRes.json()) as {
                  AccessKeyId?: string;
                  SecretAccessKey?: string;
                  Token?: string;
                  Expiration?: string;
                };
                if (json.AccessKeyId && json.SecretAccessKey) {
                  const creds: AwsCredentials = {
                    accessKeyId: json.AccessKeyId,
                    secretAccessKey: json.SecretAccessKey,
                    sessionToken: json.Token,
                    expirationMs: json.Expiration ? Date.parse(json.Expiration) : Date.now() + 15 * 60_000,
                  };
                  setBoundedCache(cachedAwsCreds, awsCacheKey, creds);
                  return creds;
                }
              }
            }
          }
        }
      } catch {
        // Not running on EC2 / IMDS unreachable
      }
    }
  }

  return undefined;
}

/**
 * Builds an RS256 signed JWT assertion for Google Cloud Service Account OAuth2 JWT-Bearer token exchange.
 */
export function createServiceAccountJwtAssertion(
  sa: { client_email: string; private_key: string; token_uri?: string },
  scope = 'https://www.googleapis.com/auth/cloud-platform',
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const tokenUri = sa.token_uri || 'https://oauth2.googleapis.com/token';
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      iss: sa.client_email,
      sub: sa.client_email,
      aud: tokenUri,
      scope,
      iat: nowSec,
      exp: nowSec + 3600,
    }),
    'utf8',
  ).toString('base64url');

  const signingInput = `${header}.${payload}`;
  const signer = createSign('RSA-SHA256');
  signer.update(signingInput, 'utf8');
  signer.end();
  const signature = signer.sign(sa.private_key).toString('base64url');
  return `${signingInput}.${signature}`;
}

/**
 * Resolves a Google Cloud OAuth2 access token for Vertex AI via Application Default Credentials (ADC):
 * 1. Custom hook (`hooks.resolveCustom`)
 * 2. Scoped cached token (if >60s remaining)
 * 3. `GOOGLE_APPLICATION_CREDENTIALS` JSON file (Service Account JWT exchange or Authorized User refresh token)
 * 4. GCE Metadata Server fallback (`http://metadata.google.internal/...`)
 */
export async function resolveGcpAccessToken(options: {
  scope?: string;
  credentialsPath?: string;
  serviceAccountEmail?: string;
  endpoint?: string;
  cacheKey?: string;
  signal?: AbortSignal;
  hooks?: GcpAuthResolutionHooks;
} = {}): Promise<GcpAccessTokenResult | undefined> {
  const scope = options.scope ?? 'https://www.googleapis.com/auth/cloud-platform';
  const hooks = options.hooks;

  if (hooks?.resolveCustom) {
    const custom = await hooks.resolveCustom();
    if (custom) return custom;
  }

  const credPath = options.credentialsPath?.trim() || process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim();
  const saEmail = options.serviceAccountEmail?.trim() || '';
  const gcpCacheKey = [
    options.cacheKey ?? options.endpoint ?? '',
    scope,
    credPath ?? '',
    saEmail,
  ].join('|');

  const cached = cachedGcpTokens.get(gcpCacheKey);
  if (cached && (!cached.expiresAtMs || cached.expiresAtMs > Date.now() + 60_000)) {
    return cached;
  }

  if (credPath) {
    if (hooks?.resolveServiceAccount) {
      const tok = await hooks.resolveServiceAccount({ credentialsPath: credPath, scope, signal: options.signal });
      if (tok) {
        setBoundedCache(cachedGcpTokens, gcpCacheKey, tok);
        return tok;
      }
    } else {
      const raw = await readFile(credPath, 'utf8');
      const parsed = JSON.parse(raw) as {
        type?: string;
        client_email?: string;
        private_key?: string;
        token_uri?: string;
        client_id?: string;
        client_secret?: string;
        refresh_token?: string;
      };

      if (parsed.type === 'service_account' && parsed.client_email && parsed.private_key) {
        const saScopedKey = [options.cacheKey ?? options.endpoint ?? '', scope, credPath, parsed.client_email].join('|');
        const saCached = cachedGcpTokens.get(saScopedKey);
        if (saCached && (!saCached.expiresAtMs || saCached.expiresAtMs > Date.now() + 60_000)) {
          return saCached;
        }
        const tokenUri = parsed.token_uri || 'https://oauth2.googleapis.com/token';
        const assertion = createServiceAccountJwtAssertion(
          { client_email: parsed.client_email, private_key: parsed.private_key, token_uri: tokenUri },
          scope,
        );
        const form = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
        });
        const res = await ssrfSafeFetch(
          tokenUri,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form.toString(),
            redirect: 'error',
            signal: options.signal ?? AbortSignal.timeout(10_000),
          },
          { allowHttpLoopback: false, allowPrivateVpc: true },
        );
        if (!res.ok) {
          throw new Error(`GCP_ADC_TOKEN_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
        }
        const json = (await res.json()) as { access_token?: string; expires_in?: number };
        if (json.access_token) {
          const tok: GcpAccessTokenResult = {
            accessToken: json.access_token,
            expiresAtMs: Date.now() + (json.expires_in ?? 3600) * 1000,
          };
          setBoundedCache(cachedGcpTokens, gcpCacheKey, tok);
          setBoundedCache(cachedGcpTokens, saScopedKey, tok);
          return tok;
        }
      } else if (parsed.type === 'authorized_user' && parsed.client_id && parsed.client_secret && parsed.refresh_token) {
        const tokenUri = parsed.token_uri || 'https://oauth2.googleapis.com/token';
        const form = new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: parsed.client_id,
          client_secret: parsed.client_secret,
          refresh_token: parsed.refresh_token,
        });
        const res = await ssrfSafeFetch(
          tokenUri,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form.toString(),
            redirect: 'error',
            signal: options.signal ?? AbortSignal.timeout(10_000),
          },
          { allowHttpLoopback: false, allowPrivateVpc: true },
        );
        if (!res.ok) {
          throw new Error(`GCP_ADC_REFRESH_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
        }
        const json = (await res.json()) as { access_token?: string; expires_in?: number };
        if (json.access_token) {
          const tok: GcpAccessTokenResult = {
            accessToken: json.access_token,
            expiresAtMs: Date.now() + (json.expires_in ?? 3600) * 1000,
          };
          setBoundedCache(cachedGcpTokens, gcpCacheKey, tok);
          return tok;
        }
      }
    }
  }

  // GCE Metadata Server fallback
  if (hooks?.enableMetadataFallback !== false && process.env.GCP_METADATA_DISABLED !== 'true') {
    if (hooks?.resolveGceMetadata) {
      const tok = await hooks.resolveGceMetadata({ signal: options.signal });
      if (tok) {
        setBoundedCache(cachedGcpTokens, gcpCacheKey, tok);
        return tok;
      }
    } else {
      try {
        const saSegment = encodeURIComponent(saEmail || 'default');
        const res = await fetch(
          `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/${saSegment}/token`,
          {
            method: 'GET',
            headers: { 'Metadata-Flavor': 'Google' },
            redirect: 'error',
            signal: AbortSignal.timeout(1500),
          },
        );
        if (res.ok) {
          const json = (await res.json()) as { access_token?: string; expires_in?: number };
          if (json.access_token) {
            const tok: GcpAccessTokenResult = {
              accessToken: json.access_token,
              expiresAtMs: Date.now() + (json.expires_in ?? 3600) * 1000,
            };
            setBoundedCache(cachedGcpTokens, gcpCacheKey, tok);
            return tok;
          }
        }
      } catch {
        // Not running on GCE / metadata unreachable
      }
    }
  }

  return undefined;
}

function buildBedrockMessages(messages: RouterMessage[]): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  for (const m of messages) {
    if (m.role === 'system') continue;
    if (m.role === 'assistant') {
      const content: Array<Record<string, unknown>> = [];
      if (m.content) content.push({ text: m.content });
      for (const tc of m.toolCalls ?? []) {
        content.push({
          toolUse: {
            toolUseId: tc.id,
            name: tc.name,
            input: tc.arguments ?? {},
          },
        });
      }
      if (content.length > 0) out.push({ role: 'assistant', content });
      continue;
    }
    if (m.role === 'tool') {
      const toolResultBlock = {
        toolResult: {
          toolUseId: m.toolCallId ?? `tc_${Date.now()}`,
          content: [{ text: m.content }],
        },
      };
      const prev = out[out.length - 1];
      if (prev && prev.role === 'user' && Array.isArray(prev.content)) {
        (prev.content as Array<Record<string, unknown>>).push(toolResultBlock);
      } else {
        out.push({ role: 'user', content: [toolResultBlock] });
      }
      continue;
    }
    const userBlocks: Array<Record<string, unknown>> = [];
    if (m.content) userBlocks.push({ text: m.content });
    for (const img of m.images ?? []) {
      const fmt = img.mimeType === 'image/jpeg' ? 'jpeg' : img.mimeType === 'image/gif' ? 'gif' : img.mimeType === 'image/webp' ? 'webp' : 'png';
      userBlocks.push({
        image: {
          format: fmt,
          source: { bytes: img.base64 },
        },
      });
    }
    if (userBlocks.length === 0) userBlocks.push({ text: '' });
    const prev = out[out.length - 1];
    if (prev && prev.role === 'user' && Array.isArray(prev.content)) {
      (prev.content as Array<Record<string, unknown>>).push(...userBlocks);
    } else {
      out.push({ role: 'user', content: userBlocks });
    }
  }
  return out;
}

function buildGeminiContents(messages: RouterMessage[]): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  const toolCallIdToName = new Map<string, string>();
  for (const m of messages) {
    if (m.role === 'system') continue;
    if (m.role === 'assistant') {
      const parts: Array<Record<string, unknown>> = [];
      if (m.content) parts.push({ text: m.content });
      for (const tc of m.toolCalls ?? []) {
        if (tc.id && tc.name) {
          toolCallIdToName.set(tc.id, tc.name);
        }
        parts.push({
          functionCall: {
            ...(tc.id ? { id: tc.id } : {}),
            name: tc.name,
            args: tc.arguments ?? {},
          },
        });
      }
      if (parts.length > 0) out.push({ role: 'model', parts });
      continue;
    }
    if (m.role === 'tool') {
      let parsedResp: Record<string, unknown>;
      try {
        const j = JSON.parse(m.content);
        parsedResp = j && typeof j === 'object' && !Array.isArray(j) ? (j as Record<string, unknown>) : { result: j };
      } catch {
        parsedResp = { result: m.content };
      }
      const resolvedName =
        m.toolName ?? (m.toolCallId ? toolCallIdToName.get(m.toolCallId) : undefined) ?? 'tool';
      const part = {
        functionResponse: {
          ...(m.toolCallId ? { id: m.toolCallId } : {}),
          name: resolvedName,
          response: parsedResp,
        },
      };
      const prev = out[out.length - 1];
      if (prev && prev.role === 'user' && Array.isArray(prev.parts)) {
        (prev.parts as Array<Record<string, unknown>>).push(part);
      } else {
        out.push({ role: 'user', parts: [part] });
      }
      continue;
    }
    const userParts: Array<Record<string, unknown>> = [];
    if (m.content) userParts.push({ text: m.content });
    for (const img of m.images ?? []) {
      userParts.push({
        inlineData: {
          mimeType: img.mimeType,
          data: img.base64,
        },
      });
    }
    if (userParts.length === 0) userParts.push({ text: '' });
    out.push({ role: 'user', parts: userParts });
  }
  return out;
}

interface GeminiResponseChunk {
  candidates?: Array<{
    finishReason?: string;
    content?: {
      parts?: Array<{
        text?: string;
        functionCall?: { id?: string; name: string; args?: Record<string, unknown> };
      }>;
    };
  }>;
  usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
}

async function readGeminiSseResponse(
  res: Response,
  idPrefix: string,
  onTextDelta?: (delta: string) => void,
): Promise<CloudTurnResult> {
  if (!res.body) {
    return { text: '', toolCalls: [], inputTokens: 0, outputTokens: 0, streamed: true };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let fullText = '';
  const toolCalls: RouterToolCall[] = [];
  let inputTokens = 0;
  let outputTokens = 0;
  let stopReason: string | undefined;

  const processLine = (rawLine: string) => {
    const line = rawLine.trim();
    if (!line.startsWith('data:')) return;
    const payload = line.slice(5).trim();
    if (!payload || payload === '[DONE]') return;
    try {
      const chunk = JSON.parse(payload) as GeminiResponseChunk;
      const candidate = chunk.candidates?.[0];
      if (candidate?.finishReason) stopReason = candidate.finishReason;
      for (const part of candidate?.content?.parts ?? []) {
        if (part.text) {
          fullText += part.text;
          onTextDelta?.(part.text);
        }
        if (part.functionCall && part.functionCall.name) {
          toolCalls.push({
            id: part.functionCall.id ?? `${idPrefix}_${Date.now()}_${toolCalls.length}`,
            name: part.functionCall.name,
            arguments: part.functionCall.args ?? {},
          });
        }
      }
      if (chunk.usageMetadata?.promptTokenCount) inputTokens = chunk.usageMetadata.promptTokenCount;
      if (chunk.usageMetadata?.candidatesTokenCount) outputTokens = chunk.usageMetadata.candidatesTokenCount;
    } catch {
      // ignore SSE comments / keep-alives
    }
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() ?? '';
    for (const rawLine of lines) processLine(rawLine);
  }
  if (buffer.trim()) processLine(buffer);

  return {
    text: fullText,
    toolCalls,
    inputTokens,
    outputTokens,
    streamed: true,
    stopReason,
  };
}

export type AwsEventStreamHeaderValue = string | boolean | number | bigint | Uint8Array | Date;

export interface AwsEventStreamFrame {
  headers: Record<string, AwsEventStreamHeaderValue>;
  payload: Uint8Array;
}

const MAX_EVENTSTREAM_FRAME_BYTES = 16 * 1024 * 1024;

/**
 * Encodes a single AWS EventStream binary frame (`application/vnd.amazon.eventstream`)
 * with IEEE CRC32 prelude and message checksums.
 */
export function encodeAwsEventStreamFrame(
  headers: Record<string, string>,
  payload: Uint8Array | string = '',
): Uint8Array {
  const headerChunks: Buffer[] = [];
  for (const [name, value] of Object.entries(headers)) {
    const nameBuf = Buffer.from(name, 'utf8');
    const valBuf = Buffer.from(value, 'utf8');
    if (nameBuf.length > 255) {
      throw new Error(`BEDROCK_EVENTSTREAM_HEADER_TOO_LONG: Header name "${name}" exceeds 255 bytes.`);
    }
    if (valBuf.length > 65535) {
      throw new Error(`BEDROCK_EVENTSTREAM_HEADER_TOO_LONG: Header value for "${name}" exceeds 65535 bytes.`);
    }
    const entry = Buffer.allocUnsafe(1 + nameBuf.length + 1 + 2 + valBuf.length);
    let pos = 0;
    entry.writeUInt8(nameBuf.length, pos);
    pos += 1;
    nameBuf.copy(entry, pos);
    pos += nameBuf.length;
    entry.writeUInt8(7, pos); // type 7 = UTF-8 string
    pos += 1;
    entry.writeUInt16BE(valBuf.length, pos);
    pos += 2;
    valBuf.copy(entry, pos);
    headerChunks.push(entry);
  }
  const headersBuf = Buffer.concat(headerChunks);
  const payloadBuf = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
  const totalLength = 12 + headersBuf.length + payloadBuf.length + 4;

  const frame = Buffer.allocUnsafe(totalLength);
  frame.writeUInt32BE(totalLength, 0);
  frame.writeUInt32BE(headersBuf.length, 4);
  const preludeCrc = crc32(frame.subarray(0, 8)) >>> 0;
  frame.writeUInt32BE(preludeCrc, 8);
  headersBuf.copy(frame, 12);
  payloadBuf.copy(frame, 12 + headersBuf.length);
  const messageCrc = crc32(frame.subarray(0, totalLength - 4)) >>> 0;
  frame.writeUInt32BE(messageCrc, totalLength - 4);
  return new Uint8Array(frame.buffer, frame.byteOffset, frame.byteLength);
}

/**
 * Decodes a single AWS EventStream binary frame starting at `offset`.
 * Returns `undefined` when more bytes are needed; throws on malformed frames or CRC mismatch.
 */
export function decodeAwsEventStreamFrame(
  data: Uint8Array,
  offset = 0,
): { frame: AwsEventStreamFrame; bytesRead: number } | undefined {
  const remaining = data.byteLength - offset;
  if (remaining < 12) return undefined;

  const view = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  const totalLength = view.readUInt32BE(offset);
  const headersLength = view.readUInt32BE(offset + 4);
  const preludeCrc = view.readUInt32BE(offset + 8);

  if (totalLength < 16 || totalLength > MAX_EVENTSTREAM_FRAME_BYTES) {
    throw new Error(`BEDROCK_EVENTSTREAM_INVALID_LENGTH: Invalid frame length ${totalLength}.`);
  }
  if (headersLength > totalLength - 16) {
    throw new Error(`BEDROCK_EVENTSTREAM_INVALID_HEADERS: Headers length ${headersLength} exceeds frame bounds.`);
  }
  const actualPreludeCrc = crc32(view.subarray(offset, offset + 8)) >>> 0;
  if (actualPreludeCrc !== preludeCrc) {
    throw new Error('BEDROCK_EVENTSTREAM_CRC_MISMATCH: EventStream prelude CRC32 verification failed.');
  }

  if (remaining < totalLength) return undefined;

  const messageCrc = view.readUInt32BE(offset + totalLength - 4);
  const actualMessageCrc = crc32(view.subarray(offset, offset + totalLength - 4)) >>> 0;
  if (actualMessageCrc !== messageCrc) {
    throw new Error('BEDROCK_EVENTSTREAM_CRC_MISMATCH: EventStream message CRC32 verification failed.');
  }

  const headers: Record<string, AwsEventStreamHeaderValue> = {};
  let pos = offset + 12;
  const headersEnd = pos + headersLength;

  while (pos < headersEnd) {
    const nameLen = view.readUInt8(pos);
    pos += 1;
    if (pos + nameLen + 1 > headersEnd) {
      throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Header name exceeds header section bounds.');
    }
    const name = view.toString('utf8', pos, pos + nameLen);
    pos += nameLen;
    const valueType = view.readUInt8(pos);
    pos += 1;

    switch (valueType) {
      case 0:
        headers[name] = true;
        break;
      case 1:
        headers[name] = false;
        break;
      case 2:
        if (pos + 1 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated byte header.');
        headers[name] = view.readInt8(pos);
        pos += 1;
        break;
      case 3:
        if (pos + 2 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated short header.');
        headers[name] = view.readInt16BE(pos);
        pos += 2;
        break;
      case 4:
        if (pos + 4 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated int header.');
        headers[name] = view.readInt32BE(pos);
        pos += 4;
        break;
      case 5:
        if (pos + 8 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated long header.');
        headers[name] = view.readBigInt64BE(pos);
        pos += 8;
        break;
      case 6: {
        if (pos + 2 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated bytes length.');
        const len = view.readUInt16BE(pos);
        pos += 2;
        if (pos + len > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated bytes value.');
        headers[name] = Uint8Array.from(view.subarray(pos, pos + len));
        pos += len;
        break;
      }
      case 7: {
        if (pos + 2 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated string length.');
        const len = view.readUInt16BE(pos);
        pos += 2;
        if (pos + len > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated string value.');
        headers[name] = view.toString('utf8', pos, pos + len);
        pos += len;
        break;
      }
      case 8:
        if (pos + 8 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated timestamp header.');
        headers[name] = new Date(Number(view.readBigInt64BE(pos)));
        pos += 8;
        break;
      case 9:
        if (pos + 16 > headersEnd) throw new Error('BEDROCK_EVENTSTREAM_INVALID_HEADERS: Truncated uuid header.');
        headers[name] = Uint8Array.from(view.subarray(pos, pos + 16));
        pos += 16;
        break;
      default:
        throw new Error(`BEDROCK_EVENTSTREAM_INVALID_HEADER_TYPE: Unknown header value type ${valueType}.`);
    }
  }

  const payload = Uint8Array.from(view.subarray(headersEnd, offset + totalLength - 4));
  return { frame: { headers, payload }, bytesRead: totalLength };
}

function safeParseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

async function readBedrockEventStreamResponse(
  res: Response,
  onTextDelta?: (delta: string) => void,
): Promise<CloudTurnResult> {
  if (!res.body) {
    return { text: '', toolCalls: [], inputTokens: 0, outputTokens: 0, streamed: true };
  }

  const reader = res.body.getReader();
  let pending: Buffer = Buffer.alloc(0);
  let fullText = '';
  let inputTokens = 0;
  let outputTokens = 0;
  let stopReason: string | undefined;
  const toolBlocks = new Map<
    number,
    { id: string; name: string; inputJson: string; initialInput?: Record<string, unknown> }
  >();

  const processFrame = (frame: AwsEventStreamFrame) => {
    const messageType = String(frame.headers[':message-type'] ?? 'event');
    const eventType = String(frame.headers[':event-type'] ?? '');
    const payloadText = Buffer.from(frame.payload).toString('utf8').trim();

    if (messageType === 'exception' || messageType === 'error') {
      const exceptionType = String(frame.headers[':exception-type'] ?? frame.headers[':error-code'] ?? 'unknown');
      let message = payloadText;
      if (payloadText) {
        try {
          const parsedErr = JSON.parse(payloadText) as { message?: string; Message?: string };
          message = parsedErr.message ?? parsedErr.Message ?? payloadText;
        } catch {
          // keep raw payloadText
        }
      }
      throw new Error(`BEDROCK_STREAM_EXCEPTION_${exceptionType}: ${sanitizeUpstreamErrorBody(message)}`);
    }

    if (!payloadText) return;
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(payloadText) as Record<string, unknown>;
    } catch {
      return;
    }

    if (eventType === 'contentBlockStart') {
      const ev = (payload.contentBlockStart as Record<string, unknown> | undefined) ?? payload;
      const idx = typeof ev.contentBlockIndex === 'number' ? ev.contentBlockIndex : toolBlocks.size;
      const start = ev.start as { toolUse?: { toolUseId?: string; name?: string } } | undefined;
      if (start?.toolUse?.name) {
        toolBlocks.set(idx, {
          id: start.toolUse.toolUseId || `bedrock_tc_${Date.now()}_${idx}`,
          name: start.toolUse.name,
          inputJson: '',
        });
      }
      return;
    }

    if (eventType === 'contentBlockDelta') {
      const ev = (payload.contentBlockDelta as Record<string, unknown> | undefined) ?? payload;
      const delta = ev.delta as { text?: string; toolUse?: { input?: string | Record<string, unknown> } } | undefined;
      if (typeof delta?.text === 'string' && delta.text.length > 0) {
        fullText += delta.text;
        onTextDelta?.(delta.text);
      }
      if (delta?.toolUse) {
        const idx = typeof ev.contentBlockIndex === 'number' ? ev.contentBlockIndex : toolBlocks.size - 1;
        const block = toolBlocks.get(idx);
        if (block) {
          if (typeof delta.toolUse.input === 'string') {
            block.inputJson += delta.toolUse.input;
          } else if (delta.toolUse.input && typeof delta.toolUse.input === 'object') {
            block.initialInput = delta.toolUse.input;
          }
        }
      }
      return;
    }

    if (eventType === 'messageStop') {
      const ev = (payload.messageStop as Record<string, unknown> | undefined) ?? payload;
      if (typeof ev.stopReason === 'string') stopReason = ev.stopReason;
      return;
    }

    if (eventType === 'metadata') {
      const ev = (payload.metadata as Record<string, unknown> | undefined) ?? payload;
      const usage = ev.usage as { inputTokens?: number; outputTokens?: number } | undefined;
      if (typeof usage?.inputTokens === 'number') inputTokens = usage.inputTokens;
      if (typeof usage?.outputTokens === 'number') outputTokens = usage.outputTokens;
    }
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    pending = pending.length === 0 ? Buffer.from(value) : Buffer.concat([pending, Buffer.from(value)]);

    let offset = 0;
    while (offset < pending.length) {
      const decoded = decodeAwsEventStreamFrame(pending, offset);
      if (!decoded) break;
      processFrame(decoded.frame);
      offset += decoded.bytesRead;
    }
    if (offset > 0) {
      pending = pending.subarray(offset);
    }
  }

  if (pending.length > 0) {
    throw new Error('BEDROCK_EVENTSTREAM_TRUNCATED: Incomplete trailing AWS EventStream frame.');
  }

  const toolCalls: RouterToolCall[] = [...toolBlocks.entries()]
    .sort(([a], [b]) => a - b)
    .map(([, block]) => ({
      id: block.id,
      name: block.name,
      arguments: block.inputJson.trim() ? safeParseJsonObject(block.inputJson) : (block.initialInput ?? {}),
    }));

  return {
    text: fullText,
    toolCalls,
    inputTokens,
    outputTokens,
    streamed: true,
    stopReason,
  };
}

export interface BedrockConverseOptions {
  awsAuthHooks?: AwsCredentialResolutionHooks;
  onTextDelta?: (delta: string) => void;
  maxTokens?: number;
  /** Set false to refuse ambient host AWS credentials (e.g. unauthenticated setup bootstrap probes). */
  allowAmbientCredentials?: boolean;
}

/**
 * Calls AWS Bedrock Runtime Converse / ConverseStream API (or VPC PrivateLink endpoint).
 * Supports native AWS SigV4 (IAM/STS/IRSA/ECS/EC2 with `x-amz-security-token`), Bearer token auth,
 * and real AWS EventStream binary streaming (`/converse-stream`) with clean JSON fallback.
 */
export async function callBedrockConverse(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
  onTextDeltaOrOptions?: ((delta: string) => void) | BedrockConverseOptions,
  extraOptions?: {
    awsAuthHooks?: AwsCredentialResolutionHooks;
    maxTokens?: number;
    allowAmbientCredentials?: boolean;
  },
): Promise<CloudTurnResult> {
  const onTextDelta =
    typeof onTextDeltaOrOptions === 'function' ? onTextDeltaOrOptions : onTextDeltaOrOptions?.onTextDelta;
  const awsAuthHooks =
    typeof onTextDeltaOrOptions === 'function'
      ? extraOptions?.awsAuthHooks
      : (onTextDeltaOrOptions?.awsAuthHooks ?? extraOptions?.awsAuthHooks);
  const maxTokens =
    typeof onTextDeltaOrOptions === 'function'
      ? extraOptions?.maxTokens
      : (onTextDeltaOrOptions?.maxTokens ?? extraOptions?.maxTokens);
  const allowAmbientCredentials =
    typeof onTextDeltaOrOptions === 'function'
      ? extraOptions?.allowAmbientCredentials
      : (onTextDeltaOrOptions?.allowAmbientCredentials ?? extraOptions?.allowAmbientCredentials);
  const resolvedMaxTokens =
    typeof maxTokens === 'number' && Number.isInteger(maxTokens) && maxTokens > 0
      ? maxTokens
      : typeof endpoint.maxTokens === 'number' && Number.isInteger(endpoint.maxTokens) && endpoint.maxTokens > 0
        ? endpoint.maxTokens
        : undefined;

  const wantStream = Boolean(onTextDelta);
  const base = (endpoint.baseUrl ?? 'https://bedrock-runtime.us-east-1.amazonaws.com').replace(/\/$/, '');
  const actionPath = wantStream ? 'converse-stream' : 'converse';
  const targetUrl = `${base}/model/${awsUriEncode(endpoint.model)}/${actionPath}`;
  const parsedTarget = validateOutboundUrlSync(targetUrl, {
    allowHttpLoopback: false,
    allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
  });

  const systemBlocks = messages
    .filter((m) => m.role === 'system')
    .map((m) => ({ text: m.content }));
  const converseMessages = buildBedrockMessages(messages);

  const body: Record<string, unknown> = {
    messages: converseMessages,
    ...(systemBlocks.length > 0 ? { system: systemBlocks } : {}),
    ...(resolvedMaxTokens ? { inferenceConfig: { maxTokens: resolvedMaxTokens } } : {}),
    ...(tools.length > 0
      ? {
          toolConfig: {
            tools: tools.map((t) => ({
              toolSpec: { name: t.name, description: t.description, inputSchema: { json: t.inputSchema } },
            })),
          },
        }
      : {}),
  };
  const bodyStr = JSON.stringify(body);

  let headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (endpoint.apiKey && !endpoint.apiKey.startsWith('sigv4:')) {
    headers['Authorization'] = `Bearer ${endpoint.apiKey}`;
  } else {
    if (allowAmbientCredentials === false) {
      throw new Error(
        'CLOUD_AMBIENT_AUTH_DISABLED: Ambient host AWS credentials are not permitted in this context; supply an explicit API key.',
      );
    }
    if (!isAllowedAmbientAwsHost(parsedTarget.hostname)) {
      throw new Error(
        `CLOUD_AMBIENT_AUTH_HOST_DENIED: Refusing to sign ambient AWS credentials for non-official host "${parsedTarget.hostname}". Configure GRANTBOUND_BEDROCK_ALLOWED_HOSTS for custom VPC PrivateLink endpoints or supply an explicit API key.`,
      );
    }
    const region = inferAwsRegion(targetUrl);
    const awsCreds = await resolveAwsCredentials({ region, endpoint: base, signal, hooks: awsAuthHooks });
    if (awsCreds) {
      headers = signAwsSigV4Headers({
        method: 'POST',
        url: targetUrl,
        body: bodyStr,
        service: 'bedrock',
        region,
        accessKeyId: awsCreds.accessKeyId,
        secretAccessKey: awsCreds.secretAccessKey,
        sessionToken: awsCreds.sessionToken,
      });
    }
  }

  const res = await ssrfSafeFetch(
    targetUrl,
    {
      method: 'POST',
      headers,
      body: bodyStr,
      redirect: 'error',
      signal,
    },
    {
      allowHttpLoopback: false,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
    },
  );
  if (!res.ok) throw new Error(`BEDROCK_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);

  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  if (wantStream && contentType.includes('application/vnd.amazon.eventstream') && res.body) {
    return readBedrockEventStreamResponse(res, onTextDelta);
  }

  const json = (await res.json()) as {
    stopReason?: string;
    output?: {
      message?: {
        content?: Array<{ text?: string; toolUse?: { toolUseId: string; name: string; input: Record<string, unknown> } }>;
      };
    };
    usage?: { inputTokens?: number; outputTokens?: number };
  };

  const textParts: string[] = [];
  const toolCalls: RouterToolCall[] = [];
  for (const c of json.output?.message?.content ?? []) {
    if (c.text) textParts.push(c.text);
    if (c.toolUse) {
      toolCalls.push({ id: c.toolUse.toolUseId, name: c.toolUse.name, arguments: c.toolUse.input ?? {} });
    }
  }
  const fullText = textParts.join('\n');
  if (wantStream && fullText) onTextDelta?.(fullText);
  return {
    text: fullText,
    toolCalls,
    inputTokens: json.usage?.inputTokens ?? 0,
    outputTokens: json.usage?.outputTokens ?? 0,
    streamed: false,
    stopReason: json.stopReason,
  };
}

/**
 * Calls Google Vertex AI GenerateContent / StreamGenerateContent over Private Service Connect (PSC).
 * Uses explicit Bearer `apiKey` if supplied, or automatically resolves GCP ADC (`GOOGLE_APPLICATION_CREDENTIALS`
 * service-account JWT exchange / GCE metadata token fallback) ONLY for official `*.googleapis.com` hosts
 * or operator-allowlisted `GRANTBOUND_VERTEX_ALLOWED_HOSTS` PSC endpoints.
 */
export async function callVertexGenerateContent(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
  onTextDelta?: (delta: string) => void,
  options?: {
    gcpAuthHooks?: GcpAuthResolutionHooks;
    maxTokens?: number;
    allowAmbientCredentials?: boolean;
  },
): Promise<CloudTurnResult> {
  const defaultLoc = process.env.VERTEX_LOCATION ?? process.env.GOOGLE_CLOUD_REGION ?? 'us-central1';
  const defaultProj = process.env.VERTEX_PROJECT ?? process.env.GOOGLE_CLOUD_PROJECT;
  let base = (endpoint.baseUrl ?? `https://${defaultLoc}-aiplatform.googleapis.com/v1`).replace(/\/$/, '');
  if (!base.includes('/projects/') && defaultProj) {
    base = `${base}/projects/${encodeURIComponent(defaultProj)}/locations/${encodeURIComponent(defaultLoc)}`;
  }
  const wantStream = Boolean(onTextDelta);
  const targetUrl = wantStream
    ? `${base}/publishers/google/models/${encodeURIComponent(endpoint.model)}:streamGenerateContent?alt=sse`
    : `${base}/publishers/google/models/${encodeURIComponent(endpoint.model)}:generateContent`;

  const parsedTarget = validateOutboundUrlSync(targetUrl, {
    allowHttpLoopback: false,
    allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
  });

  const systemInstruction = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n\n');
  const contents = buildGeminiContents(messages);
  const resolvedMaxTokens =
    typeof options?.maxTokens === 'number' && Number.isInteger(options.maxTokens) && options.maxTokens > 0
      ? options.maxTokens
      : typeof endpoint.maxTokens === 'number' && Number.isInteger(endpoint.maxTokens) && endpoint.maxTokens > 0
        ? endpoint.maxTokens
        : undefined;

  const body: Record<string, unknown> = {
    contents,
    ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
    ...(resolvedMaxTokens ? { generationConfig: { maxOutputTokens: resolvedMaxTokens } } : {}),
    ...(tools.length > 0
      ? {
          tools: [
            {
              functionDeclarations: tools.map((t) => ({
                name: t.name,
                description: t.description,
                parameters: t.inputSchema,
              })),
            },
          ],
        }
      : {}),
  };

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (endpoint.apiKey) {
    headers['Authorization'] = `Bearer ${endpoint.apiKey}`;
  } else {
    if (options?.allowAmbientCredentials === false) {
      throw new Error(
        'CLOUD_AMBIENT_AUTH_DISABLED: Ambient host GCP credentials are not permitted in this context; supply an explicit access token.',
      );
    }
    if (!isAllowedAmbientGcpHost(parsedTarget.hostname)) {
      throw new Error(
        `CLOUD_AMBIENT_AUTH_HOST_DENIED: Refusing to attach ambient GCP credentials to non-official host "${parsedTarget.hostname}". Configure GRANTBOUND_VERTEX_ALLOWED_HOSTS for Private Service Connect endpoints or supply an explicit access token.`,
      );
    }
    const adcToken = await resolveGcpAccessToken({ endpoint: base, signal, hooks: options?.gcpAuthHooks });
    if (adcToken?.accessToken) {
      headers['Authorization'] = `Bearer ${adcToken.accessToken}`;
    }
  }

  const res = await ssrfSafeFetch(
    targetUrl,
    {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      redirect: 'error',
      signal,
    },
    {
      allowHttpLoopback: false,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
    },
  );
  if (!res.ok) throw new Error(`VERTEX_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);

  const contentType = res.headers.get('content-type') ?? '';
  if (wantStream && contentType.includes('text/event-stream') && res.body) {
    return readGeminiSseResponse(res, 'vtx', onTextDelta);
  }

  const json = (await res.json()) as GeminiResponseChunk;

  const textParts: string[] = [];
  const toolCalls: RouterToolCall[] = [];
  for (const part of json.candidates?.[0]?.content?.parts ?? []) {
    if (part.text) textParts.push(part.text);
    if (part.functionCall) {
      toolCalls.push({
        id: part.functionCall.id ?? `vtx_${Date.now()}_${toolCalls.length}`,
        name: part.functionCall.name,
        arguments: part.functionCall.args ?? {},
      });
    }
  }
  const fullText = textParts.join('\n');
  if (wantStream && fullText) onTextDelta?.(fullText);
  return {
    text: fullText,
    toolCalls,
    inputTokens: json.usageMetadata?.promptTokenCount ?? 0,
    outputTokens: json.usageMetadata?.candidatesTokenCount ?? 0,
    streamed: false,
    stopReason: json.candidates?.[0]?.finishReason,
  };
}

/**
 * Calls Google Gemini API (AI Studio / generativelanguage.googleapis.com).
 * Supports real SSE streaming (`streamGenerateContent?alt=sse`) with tool calls (`functionCall` parts)
 * alongside `onTextDelta`.
 */
export async function callGeminiGenerateContent(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
  onTextDelta?: (delta: string) => void,
  options?: { maxTokens?: number },
): Promise<CloudTurnResult> {
  const base = (endpoint.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, '');
  const wantStream = Boolean(onTextDelta);
  const targetUrl = wantStream
    ? `${base}/models/${encodeURIComponent(endpoint.model)}:streamGenerateContent?alt=sse`
    : `${base}/models/${encodeURIComponent(endpoint.model)}:generateContent`;

  const systemInstruction = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n\n');
  const contents = buildGeminiContents(messages);
  const resolvedMaxTokens =
    typeof options?.maxTokens === 'number' && Number.isInteger(options.maxTokens) && options.maxTokens > 0
      ? options.maxTokens
      : typeof endpoint.maxTokens === 'number' && Number.isInteger(endpoint.maxTokens) && endpoint.maxTokens > 0
        ? endpoint.maxTokens
        : undefined;

  const body: Record<string, unknown> = {
    contents,
    ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
    ...(resolvedMaxTokens ? { generationConfig: { maxOutputTokens: resolvedMaxTokens } } : {}),
    ...(tools.length > 0
      ? {
          tools: [
            {
              functionDeclarations: tools.map((t) => ({
                name: t.name,
                description: t.description,
                parameters: t.inputSchema,
              })),
            },
          ],
        }
      : {}),
  };

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (endpoint.apiKey) headers['x-goog-api-key'] = endpoint.apiKey;

  const res = await ssrfSafeFetch(
    targetUrl,
    {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      redirect: 'error',
      signal,
    },
    {
      allowHttpLoopback: false,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
    },
  );
  if (!res.ok) throw new Error(`GEMINI_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);

  const contentType = res.headers.get('content-type') ?? '';
  if (wantStream && contentType.includes('text/event-stream') && res.body) {
    return readGeminiSseResponse(res, 'gem', onTextDelta);
  }

  const json = (await res.json()) as GeminiResponseChunk;

  const textParts: string[] = [];
  const toolCalls: RouterToolCall[] = [];
  for (const part of json.candidates?.[0]?.content?.parts ?? []) {
    if (part.text) textParts.push(part.text);
    if (part.functionCall) {
      toolCalls.push({
        id: part.functionCall.id ?? `gem_${Date.now()}_${toolCalls.length}`,
        name: part.functionCall.name,
        arguments: part.functionCall.args ?? {},
      });
    }
  }
  const fullText = textParts.join('\n');
  if (wantStream && fullText) onTextDelta?.(fullText);
  return {
    text: fullText,
    toolCalls,
    inputTokens: json.usageMetadata?.promptTokenCount ?? 0,
    outputTokens: json.usageMetadata?.candidatesTokenCount ?? 0,
    streamed: false,
    stopReason: json.candidates?.[0]?.finishReason,
  };
}
