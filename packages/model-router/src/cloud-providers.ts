/**
 * VPC-Private Cloud Inference Adapters:
 * - AWS Bedrock Runtime (Converse API over AWS PrivateLink)
 * - Google Vertex AI (GenerateContent over Private Service Connect)
 * - Azure AI Foundry (OpenAI-compatible over Azure Private Link)
 */

import type { ModelEndpoint, RouterMessage, RouterToolCall, RouterToolSpec } from './index.js';
import { assertSafeOutboundUrl, sanitizeUpstreamErrorBody } from './ssrf.js';

export interface CloudTurnResult {
  text: string;
  toolCalls: RouterToolCall[];
  inputTokens: number;
  outputTokens: number;
}

/**
 * Calls AWS Bedrock Runtime Converse API (or VPC PrivateLink endpoint).
 * Supports bearer token / IAM proxy header for zero-static-key IRSA environments.
 */
export async function callBedrockConverse(
  endpoint: ModelEndpoint,
  messages: RouterMessage[],
  tools: RouterToolSpec[],
  signal?: AbortSignal,
): Promise<CloudTurnResult> {
  const base = (endpoint.baseUrl ?? 'https://bedrock-runtime.us-east-1.amazonaws.com').replace(/\/$/, '');
  const targetUrl = `${base}/model/${encodeURIComponent(endpoint.model)}/converse`;
  await assertSafeOutboundUrl(targetUrl, { allowHttpLoopback: false, allowPrivateVpc: false });

  const systemBlocks = messages
    .filter((m) => m.role === 'system')
    .map((m) => ({ text: m.content }));
  const converseMessages = messages
    .filter((m) => m.role !== 'system')
    .map((m) => ({
      role: m.role === 'assistant' ? 'assistant' : 'user',
      content: [{ text: m.content }],
    }));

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

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (endpoint.apiKey) headers['Authorization'] = `Bearer ${endpoint.apiKey}`;

  const res = await fetch(targetUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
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
  const base = (endpoint.baseUrl ?? 'https://us-central1-aiplatform.googleapis.com/v1').replace(/\/$/, '');
  const targetUrl = `${base}/publishers/google/models/${encodeURIComponent(endpoint.model)}:generateContent`;
  await assertSafeOutboundUrl(targetUrl, { allowHttpLoopback: false, allowPrivateVpc: false });

  const systemInstruction = messages
    .filter((m) => m.role === 'system')
    .map((m) => m.content)
    .join('\n\n');
  const contents = messages
    .filter((m) => m.role !== 'system')
    .map((m) => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: m.content }],
    }));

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
  const contents = messages
    .filter((m) => m.role !== 'system')
    .map((m) => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: m.content }],
    }));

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

