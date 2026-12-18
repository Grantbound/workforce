/**
 * VPC-Private Cloud Inference Adapters:
 * - AWS Bedrock Runtime (Converse API over AWS PrivateLink with native AWS SigV4, STS/IRSA/ECS/EC2 hooks, or Bearer auth)
 * - Google Vertex AI (GenerateContent / StreamGenerateContent over Private Service Connect with ADC JWT / GCE metadata auth)
 * - Google Gemini API (AI Studio GenerateContent / StreamGenerateContent SSE with tool calls)
 */

import { createHash, createHmac, createSign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { ModelEndpoint, RouterMessage, RouterToolCall, RouterToolSpec } from './index.js';
import { assertSafeOutboundUrl, sanitizeUpstreamErrorBody } from './ssrf.js';

export interface CloudTurnResult {
  text: string;
  toolCalls: RouterToolCall[];
  inputTokens: number;
  outputTokens: number;
  streamed?: boolean;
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

let cachedAwsCreds: AwsCredentials | undefined;
let cachedGcpToken: { scope: string; token: GcpAccessTokenResult } | undefined;

/** Clears cached dynamic cloud credentials (AWS STS/IMDS and GCP ADC tokens). */
export function clearCloudAuthCaches(): void {
  cachedAwsCreds = undefined;
  cachedGcpToken = undefined;
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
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
  canonicalHeadersList.sort(([a], [b]) => a.localeCompare(b));

  const canonicalHeaders = canonicalHeadersList.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = canonicalHeadersList.map(([k]) => k).join(';');
  const canonicalUri = parsed.pathname || '/';
  const canonicalQuery = [...parsed.searchParams.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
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

  if (cachedAwsCreds && (!cachedAwsCreds.expirationMs || cachedAwsCreds.expirationMs > Date.now() + 60_000)) {
    return cachedAwsCreds;
  }

  const region = options.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1';

  // 3. IRSA / WebIdentity STS AssumeRoleWithWebIdentity
  const roleArn = process.env.AWS_ROLE_ARN?.trim();
  const tokenFile = process.env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim();
  if (roleArn && tokenFile) {
    const roleSessionName = process.env.AWS_ROLE_SESSION_NAME?.trim() || 'grantbound-workforce';
    if (hooks?.resolveWebIdentity) {
      const creds = await hooks.resolveWebIdentity({ roleArn, tokenFile, roleSessionName, region, signal: options.signal });
      if (creds) {
        cachedAwsCreds = creds;
        return creds;
      }
    } else {
      const jwt = (await readFile(tokenFile, 'utf8')).trim();
      const stsUrl = `https://sts.${encodeURIComponent(region)}.amazonaws.com/`;
      await assertSafeOutboundUrl(stsUrl, { allowHttpLoopback: false, allowPrivateVpc: false });
      const form = new URLSearchParams({
        Action: 'AssumeRoleWithWebIdentity',
        Version: '2011-06-15',
        RoleArn: roleArn,
        RoleSessionName: roleSessionName,
        WebIdentityToken: jwt,
      });
      const res = await fetch(stsUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        redirect: 'error',
        signal: options.signal ?? AbortSignal.timeout(5000),
      });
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
          cachedAwsCreds = creds;
          return creds;
        }
      }
    }
  }

  // 4. ECS Container Credentials
  const ecsRel = process.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim();
  const ecsFull = process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim();
  const ecsUri = ecsRel ? `http://169.254.170.2${ecsRel}` : ecsFull;
  if (ecsUri) {
    const authToken = process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN?.trim();
    if (hooks?.resolveEcsMetadata) {
      const creds = await hooks.resolveEcsMetadata({ uri: ecsUri, authToken, signal: options.signal });
      if (creds) {
        cachedAwsCreds = creds;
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
            cachedAwsCreds = creds;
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
        cachedAwsCreds = creds;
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
                  cachedAwsCreds = creds;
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
 * 2. Cached token (if >60s remaining)
 * 3. `GOOGLE_APPLICATION_CREDENTIALS` JSON file (Service Account JWT exchange or Authorized User refresh token)
 * 4. GCE Metadata Server fallback (`http://metadata.google.internal/...`)
 */
export async function resolveGcpAccessToken(options: {
  scope?: string;
  signal?: AbortSignal;
  hooks?: GcpAuthResolutionHooks;
} = {}): Promise<GcpAccessTokenResult | undefined> {
  const scope = options.scope ?? 'https://www.googleapis.com/auth/cloud-platform';
  const hooks = options.hooks;

  if (hooks?.resolveCustom) {
    const custom = await hooks.resolveCustom();
    if (custom) return custom;
  }

  if (
    cachedGcpToken &&
    cachedGcpToken.scope === scope &&
    (!cachedGcpToken.token.expiresAtMs || cachedGcpToken.token.expiresAtMs > Date.now() + 60_000)
  ) {
    return cachedGcpToken.token;
  }

  const credPath = process.env.GOOGLE_APPLICATION_CREDENTIALS?.trim();
  if (credPath) {
    if (hooks?.resolveServiceAccount) {
      const tok = await hooks.resolveServiceAccount({ credentialsPath: credPath, scope, signal: options.signal });
      if (tok) {
        cachedGcpToken = { scope, token: tok };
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
        const tokenUri = parsed.token_uri || 'https://oauth2.googleapis.com/token';
        await assertSafeOutboundUrl(tokenUri, { allowHttpLoopback: false, allowPrivateVpc: false });
        const assertion = createServiceAccountJwtAssertion(
          { client_email: parsed.client_email, private_key: parsed.private_key, token_uri: tokenUri },
          scope,
        );
        const form = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
        });
        const res = await fetch(tokenUri, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
          redirect: 'error',
          signal: options.signal ?? AbortSignal.timeout(10_000),
        });
        if (!res.ok) {
          throw new Error(`GCP_ADC_TOKEN_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
        }
        const json = (await res.json()) as { access_token?: string; expires_in?: number };
        if (json.access_token) {
          const tok: GcpAccessTokenResult = {
            accessToken: json.access_token,
            expiresAtMs: Date.now() + (json.expires_in ?? 3600) * 1000,
          };
          cachedGcpToken = { scope, token: tok };
          return tok;
        }
      } else if (parsed.type === 'authorized_user' && parsed.client_id && parsed.client_secret && parsed.refresh_token) {
        const tokenUri = parsed.token_uri || 'https://oauth2.googleapis.com/token';
        await assertSafeOutboundUrl(tokenUri, { allowHttpLoopback: false, allowPrivateVpc: false });
        const form = new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: parsed.client_id,
          client_secret: parsed.client_secret,
          refresh_token: parsed.refresh_token,
        });
        const res = await fetch(tokenUri, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
          redirect: 'error',
          signal: options.signal ?? AbortSignal.timeout(10_000),
        });
        if (!res.ok) {
          throw new Error(`GCP_ADC_REFRESH_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
        }
        const json = (await res.json()) as { access_token?: string; expires_in?: number };
        if (json.access_token) {
          const tok: GcpAccessTokenResult = {
            accessToken: json.access_token,
            expiresAtMs: Date.now() + (json.expires_in ?? 3600) * 1000,
          };
          cachedGcpToken = { scope, token: tok };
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
        cachedGcpToken = { scope, token: tok };
        return tok;
      }
    } else {
      try {
        const res = await fetch(
          'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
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
            cachedGcpToken = { scope, token: tok };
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
    out.push({ role: 'user', content: [{ text: m.content }] });
  }
  return out;
}

function buildGeminiContents(messages: RouterMessage[]): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  for (const m of messages) {
    if (m.role === 'system') continue;
    if (m.role === 'assistant') {
      const parts: Array<Record<string, unknown>> = [];
      if (m.content) parts.push({ text: m.content });
      for (const tc of m.toolCalls ?? []) {
        parts.push({
          functionCall: {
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
      const part = {
        functionResponse: {
          name: m.toolName ?? 'tool',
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
    out.push({ role: 'user', parts: [{ text: m.content }] });
  }
  return out;
}

interface GeminiResponseChunk {
  candidates?: Array<{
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

  const processLine = (rawLine: string) => {
    const line = rawLine.trim();
    if (!line.startsWith('data:')) return;
    const payload = line.slice(5).trim();
    if (!payload || payload === '[DONE]') return;
    try {
      const chunk = JSON.parse(payload) as GeminiResponseChunk;
      for (const part of chunk.candidates?.[0]?.content?.parts ?? []) {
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
  };
}

/**
 * Calls AWS Bedrock Runtime Converse API (or VPC PrivateLink endpoint).
 * Supports native AWS SigV4 (IAM/STS/IRSA/ECS/EC2 with `x-amz-security-token`) AND Bearer token auth.
 */
export async function callBedrockConverse(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
  options?: { awsAuthHooks?: AwsCredentialResolutionHooks },
): Promise<CloudTurnResult> {
  const base = (endpoint.baseUrl ?? 'https://bedrock-runtime.us-east-1.amazonaws.com').replace(/\/$/, '');
  const targetUrl = `${base}/model/${encodeURIComponent(endpoint.model)}/converse`;
  await assertSafeOutboundUrl(targetUrl, {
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
    const region = inferAwsRegion(targetUrl);
    const awsCreds = await resolveAwsCredentials({ region, signal, hooks: options?.awsAuthHooks });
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

  const res = await fetch(targetUrl, {
    method: 'POST',
    headers,
    body: bodyStr,
    redirect: 'error',
    signal,
  });
  if (!res.ok) throw new Error(`BEDROCK_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);

  const json = (await res.json()) as {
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
  return {
    text: textParts.join('\n'),
    toolCalls,
    inputTokens: json.usage?.inputTokens ?? 0,
    outputTokens: json.usage?.outputTokens ?? 0,
    streamed: false,
  };
}

/**
 * Calls Google Vertex AI GenerateContent / StreamGenerateContent over Private Service Connect (PSC).
 * Uses explicit Bearer `apiKey` if supplied, or automatically resolves GCP ADC (`GOOGLE_APPLICATION_CREDENTIALS`
 * service-account JWT exchange / GCE metadata token fallback).
 */
export async function callVertexGenerateContent(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
  onTextDelta?: (delta: string) => void,
  options?: { gcpAuthHooks?: GcpAuthResolutionHooks },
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

  await assertSafeOutboundUrl(targetUrl, {
    allowHttpLoopback: false,
    allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
  });

  const systemInstruction = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n\n');
  const contents = buildGeminiContents(messages);

  const body: Record<string, unknown> = {
    contents,
    ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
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
    const adcToken = await resolveGcpAccessToken({ signal, hooks: options?.gcpAuthHooks });
    if (adcToken?.accessToken) {
      headers['Authorization'] = `Bearer ${adcToken.accessToken}`;
    }
  }

  const res = await fetch(targetUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    redirect: 'error',
    signal,
  });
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
): Promise<CloudTurnResult> {
  const base = (endpoint.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, '');
  const wantStream = Boolean(onTextDelta);
  const targetUrl = wantStream
    ? `${base}/models/${encodeURIComponent(endpoint.model)}:streamGenerateContent?alt=sse`
    : `${base}/models/${encodeURIComponent(endpoint.model)}:generateContent`;
  await assertSafeOutboundUrl(targetUrl, { allowHttpLoopback: false, allowPrivateVpc: false });

  const systemInstruction = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n\n');
  const contents = buildGeminiContents(messages);

  const body: Record<string, unknown> = {
    contents,
    ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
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

  const res = await fetch(targetUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    redirect: 'error',
    signal,
  });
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
  };
}
