/**
 * Wave 7 External AG-UI Agent Adapter + Grantbound Tool Proxy.
 *
 * Security invariants:
 * - Strict SSRF/IMDS preflight blocks cloud metadata endpoints unconditionally and blocks
 *   private/loopback networks unless explicitly opted in for local development/testing.
 * - Remote auth tokens are resolved transiently from the Control Plane KMS broker and never
 *   exposed to sandboxes, prompts, or client responses.
 * - Every tool call emitted by an external AG-UI agent (LangGraph, Google ADK, CrewAI,
 *   Claude Agent SDK, Mastra, Bedrock AgentCore) MUST proxy through `@grantbound/core`
 *   with Priority-50 guardrails, HMAC approvals, and immutable audit receipts.
 */

import { isIP } from 'node:net';
import { assertSafeOutboundUrl, isCloudMetadataHost } from '@grantbound/workforce-model-router';
import type { RemoteAguiConfig } from './types.js';

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  '100.100.100.200',
  'fd00:ec2::254',
  '[fd00:ec2::254]',
  '::ffff:169.254.169.254',
  '::ffff:a9fe:a9fe',
  '::ffff:169.254.170.2',
  '::ffff:a9fe:aa02',
  '::ffff:100.100.100.200',
  '::ffff:6464:64c8',
]);

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower === '::1' || lower === '0.0.0.0') {
    return true;
  }
  const ipVer = isIP(lower);
  if (ipVer === 4) {
    const parts = lower.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
    if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true;
  } else if (ipVer === 6) {
    if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      const rest = lower.slice('::ffff:'.length);
      if (isIP(rest) === 4) return isPrivateOrLoopbackHost(rest);
      // Handle hex-encoded IPv4-mapped IPv6 (e.g. ::ffff:a9fe:a9fe)
      const hexParts = rest.split(':');
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0]!, 16);
        const lo = Number.parseInt(hexParts[1]!, 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrLoopbackHost(ipv4);
        }
      }
      return true;
    }
  }
  return false;
}

export interface RemoteAguiPreflightResult {
  allowed: boolean;
  reason?: string;
  normalizedUrl?: string;
  hostname?: string;
}

/**
 * Validates a remote AG-UI endpoint URL against SSRF and cloud IMDS attacks.
 */
export function validateRemoteAguiUrl(
  rawUrl: string,
  opts?: { allowPrivateLoopback?: boolean },
): RemoteAguiPreflightResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, reason: 'REMOTE_AGUI_INVALID_URL: Endpoint must be a valid http(s) URL.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { allowed: false, reason: `REMOTE_AGUI_SCHEME_DENIED: Unsupported scheme "${parsed.protocol}".` };
  }
  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'REMOTE_AGUI_INVALID_URL: Embedded URL credentials are forbidden.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    return { allowed: false, reason: 'REMOTE_AGUI_INVALID_URL: Hostname is required.' };
  }
  if (BLOCKED_METADATA_HOSTS.has(host) || host.startsWith('169.254.') || isCloudMetadataHost(host)) {
    return {
      allowed: false,
      reason: `REMOTE_AGUI_SSRF_BLOCKED: Cloud metadata / link-local endpoint "${host}" is strictly forbidden.`,
    };
  }
  if (isPrivateOrLoopbackHost(host) && !opts?.allowPrivateLoopback) {
    return {
      allowed: false,
      reason: `REMOTE_AGUI_SSRF_BLOCKED: Private or loopback host "${host}" is blocked by default SSRF policy.`,
    };
  }
  if (parsed.protocol === 'http:' && !opts?.allowPrivateLoopback) {
    return {
      allowed: false,
      reason: 'REMOTE_AGUI_HTTPS_REQUIRED: Public remote AG-UI endpoints must use HTTPS.',
    };
  }
  return { allowed: true, normalizedUrl: parsed.toString(), hostname: host };
}

export interface RemoteAguiToolCall {
  id: string;
  name: string;
  args: Record<string, unknown>;
}

export interface RemoteAguiTurnResult {
  text: string;
  toolCallsExecuted: Array<{
    name: string;
    decision: 'allowed' | 'approval_required' | 'denied';
    summary: string;
    output?: unknown;
  }>;
  eventsCount: number;
}

export interface InvokeRemoteAguiInput {
  config: RemoteAguiConfig;
  threadId: string;
  runId: string;
  botName: string;
  messages: Array<{ role: 'user' | 'assistant' | 'system'; content: string }>;
  availableTools: Array<{ name: string; description: string }>;
  bearerToken?: string;
  externalInputGuardrail: boolean;
  onTextDelta?: (delta: string) => void;
  executeProxiedTool: (
    toolName: string,
    args: Record<string, unknown>,
  ) => Promise<{ decision: 'allowed' | 'approval_required' | 'denied'; summary: string; output?: unknown }>;
  fetchFn?: typeof fetch;
}

/**
 * Invokes an external AG-UI compatible agent over HTTP/SSE while routing every tool call
 * strictly through Grantbound's Tool Proxy (`executeProxiedTool`).
 */
export async function invokeRemoteAguiAgent(input: InvokeRemoteAguiInput): Promise<RemoteAguiTurnResult> {
  const allowPrivate = input.config.allowPrivateLoopback === true;
  const preflight = validateRemoteAguiUrl(input.config.endpointUrl, {
    allowPrivateLoopback: allowPrivate,
  });
  if (!preflight.allowed || !preflight.normalizedUrl) {
    throw new Error(preflight.reason ?? 'REMOTE_AGUI_SSRF_BLOCKED');
  }
  // DNS-resolving SSRF/rebinding check before making outbound network request (skipped only for custom mock fetchFn)
  if (!input.fetchFn) {
    try {
      await assertSafeOutboundUrl(preflight.normalizedUrl, {
        allowHttpLoopback: allowPrivate,
        allowPrivateVpc: allowPrivate,
      });
    } catch (err) {
      throw new Error(`REMOTE_AGUI_SSRF_BLOCKED: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const timeoutMs = Math.max(1000, Math.min(60_000, input.config.timeoutMs ?? 20_000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const fetchImpl = input.fetchFn ?? fetch;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'text/event-stream, application/json',
    'X-Grantbound-Guardrail': input.externalInputGuardrail ? 'priority-50-armed' : 'standard',
  };
  if (input.bearerToken) {
    headers.Authorization = `Bearer ${input.bearerToken}`;
  }

  let response: Response;
  try {
    response = await fetchImpl(preflight.normalizedUrl, {
      method: 'POST',
      headers,
      redirect: 'error',
      signal: controller.signal,
      body: JSON.stringify({
        threadId: input.threadId,
        runId: input.runId,
        messages: input.messages.map((m, idx) => ({ id: `m_${idx}`, role: m.role, content: m.content })),
        tools: input.availableTools,
        state: {
          grantboundManaged: true,
          externalInputGuardrail: input.externalInputGuardrail,
        },
      }),
    });
  } catch (err) {
    clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error(`REMOTE_AGUI_TIMEOUT: Remote agent exceeded ${timeoutMs}ms timeout.`);
    }
    throw new Error(`REMOTE_AGUI_UNREACHABLE: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (!response.ok) {
    clearTimeout(timer);
    const errText = await response.text().catch(() => '');
    throw new Error(`REMOTE_AGUI_HTTP_${response.status}: ${errText.slice(0, 240)}`);
  }

  const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
  let text = '';
  const pendingTools: RemoteAguiToolCall[] = [];
  let eventsCount = 0;

  try {
    if (contentType.includes('text/event-stream')) {
      const toolBuffers = new Map<string, { name: string; argsRaw: string }>();
      const processSseBlock = (block: string) => {
        const dataLines = block
          .split(/\r?\n/)
          .filter((l) => l.startsWith('data:'))
          .map((l) => l.slice(5).trim());
        if (dataLines.length === 0) return;
        const joined = dataLines.join('\n');
        if (!joined || joined === '[DONE]') return;
        let ev: Record<string, unknown>;
        try {
          ev = JSON.parse(joined) as Record<string, unknown>;
        } catch {
          return;
        }
        eventsCount++;
        const evType = String(ev.type ?? '');
        if (evType === 'TEXT_MESSAGE_CONTENT' && typeof ev.delta === 'string') {
          text += ev.delta;
          input.onTextDelta?.(ev.delta);
        } else if (evType === 'TOOL_CALL_START') {
          const id = String(ev.toolCallId ?? `tc_${pendingTools.length + 1}`);
          const name = String(ev.toolCallName ?? '');
          if (name) toolBuffers.set(id, { name, argsRaw: '' });
        } else if (evType === 'TOOL_CALL_ARGS') {
          const id = String(ev.toolCallId ?? '');
          const buf = toolBuffers.get(id);
          if (buf && typeof ev.delta === 'string') buf.argsRaw += ev.delta;
        } else if (evType === 'TOOL_CALL_END') {
          const id = String(ev.toolCallId ?? '');
          const buf = toolBuffers.get(id);
          if (buf) {
            let args: Record<string, unknown> = {};
            try {
              if (buf.argsRaw.trim()) args = JSON.parse(buf.argsRaw) as Record<string, unknown>;
            } catch {
              args = { raw: buf.argsRaw };
            }
            pendingTools.push({ id, name: buf.name, args });
            toolBuffers.delete(id);
          }
        } else if (evType === 'RUN_ERROR') {
          throw new Error(`REMOTE_AGUI_RUN_ERROR: ${String(ev.message ?? 'Remote agent reported an error.')}`);
        }
      };

      if (response.body) {
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        const MAX_SSE_BYTES = 8 * 1024 * 1024;
        let receivedBytes = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            receivedBytes += value.byteLength;
            if (receivedBytes > MAX_SSE_BYTES) {
              throw new Error('REMOTE_AGUI_STREAM_TOO_LARGE: Remote SSE stream exceeded 8 MiB limit.');
            }
            buffer += decoder.decode(value, { stream: true });
            const blocks = buffer.split(/\r?\n\r?\n/);
            buffer = blocks.pop() ?? '';
            for (const block of blocks) {
              processSseBlock(block);
            }
          }
          buffer += decoder.decode();
          if (buffer.trim()) processSseBlock(buffer);
        } finally {
          reader.releaseLock();
        }
      } else {
        const rawSse = await response.text();
        for (const block of rawSse.split(/\r?\n\r?\n/)) {
          processSseBlock(block);
        }
      }
      // Flush any unterminated tool buffers
      for (const [id, buf] of toolBuffers.entries()) {
        let args: Record<string, unknown> = {};
        try {
          if (buf.argsRaw.trim()) args = JSON.parse(buf.argsRaw) as Record<string, unknown>;
        } catch {
          args = { raw: buf.argsRaw };
        }
        pendingTools.push({ id, name: buf.name, args });
      }
    } else {
      const MAX_JSON_BYTES = 2 * 1024 * 1024;
      let rawJson = '';
      if (response.body) {
        const reader = response.body.getReader();
        const chunks: Uint8Array[] = [];
        let receivedBytes = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              receivedBytes += value.byteLength;
              if (receivedBytes > MAX_JSON_BYTES) {
                await reader.cancel().catch(() => {});
                throw new Error('REMOTE_AGUI_RESPONSE_TOO_LARGE: Remote JSON response exceeded 2 MiB limit.');
              }
              chunks.push(value);
            }
          }
        } finally {
          reader.releaseLock();
        }
        rawJson = Buffer.concat(chunks).toString('utf8');
      } else {
        rawJson = await response.text();
        if (Buffer.byteLength(rawJson, 'utf8') > MAX_JSON_BYTES) {
          throw new Error('REMOTE_AGUI_RESPONSE_TOO_LARGE: Remote JSON response exceeded 2 MiB limit.');
        }
      }
      const body = JSON.parse(rawJson) as {
        text?: string;
        reply?: string;
        toolCalls?: Array<{ id?: string; name: string; args?: Record<string, unknown> }>;
      };
      eventsCount = 1;
      text = String(body.text ?? body.reply ?? '');
      if (text) input.onTextDelta?.(text);
      if (Array.isArray(body.toolCalls)) {
        for (let i = 0; i < body.toolCalls.length; i++) {
          const tc = body.toolCalls[i]!;
          if (tc?.name) {
            pendingTools.push({
              id: tc.id ?? `tc_${i + 1}`,
              name: String(tc.name),
              args: tc.args && typeof tc.args === 'object' ? tc.args : {},
            });
          }
        }
      }
    }
  } finally {
    clearTimeout(timer);
  }

  // Grantbound Tool Proxy: EVERY remote tool call runs strictly through @grantbound/core (capped at 10 per turn)
  const MAX_TOOL_CALLS_PER_TURN = 10;
  const toolCallsExecuted: RemoteAguiTurnResult['toolCallsExecuted'] = [];
  for (const tc of pendingTools.slice(0, MAX_TOOL_CALLS_PER_TURN)) {
    const proxied = await input.executeProxiedTool(tc.name, tc.args);
    toolCallsExecuted.push({
      name: tc.name,
      decision: proxied.decision,
      summary: proxied.summary,
      output: proxied.output,
    });
  }

  if (!text.trim()) {
    if (toolCallsExecuted.length > 0) {
      text = toolCallsExecuted.map((t) => `- **${t.name}** (${t.decision}): ${t.summary}`).join('\n');
    } else {
      text = `${input.botName} completed the remote AG-UI turn.`;
    }
  } else if (toolCallsExecuted.length > 0) {
    const toolLines = toolCallsExecuted
      .map((t) => `- \`${t.name}\` → **${t.decision}**: ${t.summary}`)
      .join('\n');
    text = `${text.trim()}\n\n**Grantbound Tool Proxy Results:**\n${toolLines}`;
  }

  return { text, toolCallsExecuted, eventsCount };
}
