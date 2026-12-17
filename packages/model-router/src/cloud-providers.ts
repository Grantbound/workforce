/**
 * VPC-Private Cloud Inference Adapters:
 * - AWS Bedrock Runtime (Converse API over AWS PrivateLink with native AWS SigV4 or Bearer auth)
 * - Google Vertex AI (GenerateContent over Private Service Connect)
 * - Google Gemini API (AI Studio)
 */

import { createHash, createHmac } from 'node:crypto';
import type { ModelEndpoint, RouterMessage, RouterToolCall, RouterToolSpec } from './index.js';
import { assertSafeOutboundUrl, sanitizeUpstreamErrorBody } from './ssrf.js';

export interface CloudTurnResult {
  text: string;
  toolCalls: RouterToolCall[];
  inputTokens: number;
  outputTokens: number;
}

function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest();
}

/**
 * Signs an AWS HTTP request using AWS Signature Version 4 (zero external SDK deps).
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

/**
 * Calls AWS Bedrock Runtime Converse API (or VPC PrivateLink endpoint).
 * Supports native AWS SigV4 (IAM/IRSA env vars) AND Bearer token auth.
 */
export async function callBedrockConverse(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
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
  const awsAccessKey = process.env.AWS_ACCESS_KEY_ID;
  const awsSecretKey = process.env.AWS_SECRET_ACCESS_KEY;
  if (endpoint.apiKey && !endpoint.apiKey.startsWith('sigv4:')) {
    headers['Authorization'] = `Bearer ${endpoint.apiKey}`;
  } else if (awsAccessKey && awsSecretKey) {
    headers = signAwsSigV4Headers({
      method: 'POST',
      url: targetUrl,
      body: bodyStr,
      service: 'bedrock',
      region: inferAwsRegion(targetUrl),
      accessKeyId: awsAccessKey,
      secretAccessKey: awsSecretKey,
      sessionToken: process.env.AWS_SESSION_TOKEN,
    });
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
  };
}

/**
 * Calls Google Vertex AI GenerateContent over Private Service Connect (PSC).
 */
export async function callVertexGenerateContent(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
): Promise<CloudTurnResult> {
  const defaultLoc = process.env.VERTEX_LOCATION ?? process.env.GOOGLE_CLOUD_REGION ?? 'us-central1';
  const defaultProj = process.env.VERTEX_PROJECT ?? process.env.GOOGLE_CLOUD_PROJECT;
  let base = (endpoint.baseUrl ?? `https://${defaultLoc}-aiplatform.googleapis.com/v1`).replace(/\/$/, '');
  if (!base.includes('/projects/') && defaultProj) {
    base = `${base}/projects/${encodeURIComponent(defaultProj)}/locations/${encodeURIComponent(defaultLoc)}`;
  }
  const targetUrl = `${base}/publishers/google/models/${encodeURIComponent(endpoint.model)}:generateContent`;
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
  if (endpoint.apiKey) headers['Authorization'] = `Bearer ${endpoint.apiKey}`;

  const res = await fetch(targetUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    redirect: 'error',
    signal,
  });
  if (!res.ok) throw new Error(`VERTEX_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);

  const json = (await res.json()) as {
    candidates?: Array<{
      content?: { parts?: Array<{ text?: string; functionCall?: { name: string; args?: Record<string, unknown> } }> };
    }>;
    usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
  };

  const textParts: string[] = [];
  const toolCalls: RouterToolCall[] = [];
  for (const part of json.candidates?.[0]?.content?.parts ?? []) {
    if (part.text) textParts.push(part.text);
    if (part.functionCall) {
      toolCalls.push({
        id: `vtx_${Date.now()}_${toolCalls.length}`,
        name: part.functionCall.name,
        arguments: part.functionCall.args ?? {},
      });
    }
  }
  return {
    text: textParts.join('\n'),
    toolCalls,
    inputTokens: json.usageMetadata?.promptTokenCount ?? 0,
    outputTokens: json.usageMetadata?.candidatesTokenCount ?? 0,
  };
}

/**
 * Calls Google Gemini API (AI Studio / generativelanguage.googleapis.com).
 */
export async function callGeminiGenerateContent(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
): Promise<CloudTurnResult> {
  const base = (endpoint.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, '');
  const targetUrl = `${base}/models/${encodeURIComponent(endpoint.model)}:generateContent`;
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

  const json = (await res.json()) as {
    candidates?: Array<{
      content?: { parts?: Array<{ text?: string; functionCall?: { name: string; args?: Record<string, unknown> } }> };
    }>;
    usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
  };

  const textParts: string[] = [];
  const toolCalls: RouterToolCall[] = [];
  for (const part of json.candidates?.[0]?.content?.parts ?? []) {
    if (part.text) textParts.push(part.text);
    if (part.functionCall) {
      toolCalls.push({
        id: `gem_${Date.now()}_${toolCalls.length}`,
        name: part.functionCall.name,
        arguments: part.functionCall.args ?? {},
      });
    }
  }
  return {
    text: textParts.join('\n'),
    toolCalls,
    inputTokens: json.usageMetadata?.promptTokenCount ?? 0,
    outputTokens: json.usageMetadata?.candidatesTokenCount ?? 0,
  };
}
