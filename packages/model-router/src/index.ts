/**
 * Sovereign BYOM Model Router for Grantbound Workforce.
 * Supports:
 * - Local Apple Silicon Ollama / MLX (OpenAI-compatible /v1/chat/completions)
 * - Self-hosted vLLM / SGLang inside enterprise VPC
 * - OpenAI-compatible & Anthropic Messages API
 * - Data-classification routing (pins restricted data to local/VPC endpoints)
 * - Deterministic local fallback provider for zero-key offline demos & tests
 */

import { BudgetCircuitBreaker, type BudgetPolicy, type CircuitBreakerCheck, type UsageRecord } from './circuit-breaker.js';
import { callBedrockConverse, callGeminiGenerateContent, callVertexGenerateContent } from './cloud-providers.js';
import { redactText, DEFAULT_DLP_RULES, type DlpRule } from './dlp.js';
import {
  assertSafeOutboundUrl,
  isCloudMetadataHost,
  isLoopbackHost,
  isLoopbackUrl,
  isPrivateOrLoopbackHost,
  sanitizeUpstreamErrorBody,
  validateOutboundUrlSync,
} from './ssrf.js';

export { BudgetCircuitBreaker, DEFAULT_BUDGET_POLICY, type BudgetPolicy, type CircuitBreakerCheck, type UsageRecord } from './circuit-breaker.js';
export { callBedrockConverse, callGeminiGenerateContent, callVertexGenerateContent, signAwsSigV4Headers } from './cloud-providers.js';
export { redactText, DEFAULT_DLP_RULES, type DlpRule, type RedactionResult } from './dlp.js';
export {
  assertSafeOutboundUrl,
  isCloudMetadataHost,
  isLoopbackHost,
  isLoopbackUrl,
  isPrivateOrLoopbackHost,
  sanitizeUpstreamErrorBody,
  validateOutboundUrlSync,
  type OutboundUrlValidationOptions,
} from './ssrf.js';

export type ModelProviderKind = 'ollama' | 'mlx' | 'vllm' | 'openai-compat' | 'anthropic' | 'gemini' | 'bedrock' | 'vertex' | 'local-sim';
export type DataSensitivity = 'public' | 'personal' | 'confidential' | 'restricted';

export interface ModelEndpoint {
  id: string;
  label: string;
  provider: ModelProviderKind;
  model: string;
  baseUrl?: string;
  apiKey?: string;
  /** True for local Mac mini M4 (Ollama/MLX) or VPC-private endpoints (Bedrock/Vertex/vLLM). */
  sovereignVpcOnly: boolean;
  costPer1kInputUsd?: number;
  costPer1kOutputUsd?: number;
}

export interface LocalProviderDetection {
  ollama: { reachable: boolean; baseUrl: string; models: string[] };
  mlx: { reachable: boolean; baseUrl: string; models: string[] };
}

export interface EndpointTestResult {
  ok: boolean;
  latencyMs: number;
  provider: ModelProviderKind;
  model: string;
  message: string;
}

export interface RouterMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  toolCallId?: string;
  toolName?: string;
  toolCalls?: RouterToolCall[];
}

export interface RouterToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface RouterToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface ModelTurnRequest {
  scopeKey: string;
  messages: RouterMessage[];
  tools?: RouterToolSpec[];
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  toolCallsInRun?: number;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  signal?: AbortSignal;
  timeoutMs?: number;
  onTextDelta?: (delta: string) => void;
}

export interface ModelTurnResponse {
  endpointId: string;
  model: string;
  text: string;
  toolCalls: RouterToolCall[];
  usage: {
    inputTokens: number;
    outputTokens: number;
    estimatedUsd: number;
  };
  dlpRedactions: number;
  streamed?: boolean;
}

export async function detectLocalProviders(): Promise<LocalProviderDetection> {
  const ollamaUrl = (process.env.OLLAMA_BASE_URL ?? 'http://127.0.0.1:11434').replace(/\/v1\/?$/, '').replace(/\/$/, '');
  const mlxUrl = (process.env.MLX_BASE_URL ?? 'http://127.0.0.1:8080/v1').replace(/\/$/, '');

  const probeOllama = async () => {
    try {
      await assertSafeOutboundUrl(`${ollamaUrl}/api/tags`, { allowHttpLoopback: true, allowPrivateVpc: false });
      const res = await fetch(`${ollamaUrl}/api/tags`, { redirect: 'error', signal: AbortSignal.timeout(1200) });
      if (!res.ok) return { reachable: false, baseUrl: ollamaUrl, models: [] };
      const json = (await res.json()) as { models?: Array<{ name?: string }> };
      const models = (json.models ?? []).map((m) => m.name).filter((n): n is string => Boolean(n));
      return { reachable: true, baseUrl: ollamaUrl, models };
    } catch {
      return { reachable: false, baseUrl: ollamaUrl, models: [] };
    }
  };

  const probeMlx = async () => {
    try {
      await assertSafeOutboundUrl(`${mlxUrl}/models`, { allowHttpLoopback: true, allowPrivateVpc: false });
      const res = await fetch(`${mlxUrl}/models`, { redirect: 'error', signal: AbortSignal.timeout(1200) });
      if (!res.ok) return { reachable: false, baseUrl: mlxUrl, models: [] };
      const json = (await res.json()) as { data?: Array<{ id?: string }> };
      const models = (json.data ?? []).map((m) => m.id).filter((n): n is string => Boolean(n));
      return { reachable: true, baseUrl: mlxUrl, models };
    } catch {
      return { reachable: false, baseUrl: mlxUrl, models: [] };
    }
  };

  const [ollama, mlx] = await Promise.all([probeOllama(), probeMlx()]);
  return { ollama, mlx };
}

export class ModelRouter {
  private readonly endpoints = new Map<string, ModelEndpoint>();
  private defaultEndpointId?: string;
  readonly circuitBreaker: BudgetCircuitBreaker;
  private dlpRedactionTotal = 0;

  constructor(endpoints: ModelEndpoint[] = [], circuitBreaker = new BudgetCircuitBreaker()) {
    this.circuitBreaker = circuitBreaker;
    for (const ep of endpoints) {
      this.endpoints.set(ep.id, ep);
    }
    if (this.endpoints.size === 0) {
      this.ensureFallbackSim();
    } else {
      this.defaultEndpointId = endpoints[0]?.id;
    }
  }

  private ensureFallbackSim(): void {
    if (this.endpoints.size === 0) {
      this.endpoints.set('local-sim', {
        id: 'local-sim',
        label: 'Local Deterministic Simulator (Offline)',
        provider: 'local-sim',
        model: 'grantbound-local-sim-v1',
        sovereignVpcOnly: true,
        costPer1kInputUsd: 0,
        costPer1kOutputUsd: 0,
      });
      this.defaultEndpointId = 'local-sim';
    }
  }

  getDlpStats(): { totalRedactions: number; rulesCount: number } {
    return { totalRedactions: this.dlpRedactionTotal, rulesCount: DEFAULT_DLP_RULES.length };
  }

  registerEndpoint(endpoint: ModelEndpoint, options?: { makeDefault?: boolean }): void {
    // Once a real provider is configured, drop the placeholder local-sim unless explicitly re-registered
    if (endpoint.provider !== 'local-sim' && this.endpoints.has('local-sim')) {
      this.endpoints.delete('local-sim');
    }
    this.endpoints.set(endpoint.id, endpoint);
    if (options?.makeDefault || !this.defaultEndpointId || this.defaultEndpointId === 'local-sim') {
      this.defaultEndpointId = endpoint.id;
    }
  }

  removeEndpoint(id: string): boolean {
    const existed = this.endpoints.delete(id);
    if (this.defaultEndpointId === id) {
      this.defaultEndpointId = [...this.endpoints.keys()][0];
    }
    this.ensureFallbackSim();
    return existed;
  }

  setDefaultEndpoint(id: string): void {
    if (!this.endpoints.has(id)) {
      throw new Error(`MODEL_ENDPOINT_NOT_FOUND: ${id}`);
    }
    this.defaultEndpointId = id;
  }

  getDefaultEndpointId(): string | undefined {
    return this.defaultEndpointId;
  }

  hasRealEndpoint(): boolean {
    return [...this.endpoints.values()].some((e) => e.provider !== 'local-sim');
  }

  listEndpoints(): Array<Omit<ModelEndpoint, 'apiKey'> & { hasApiKey: boolean; isDefault: boolean }> {
    return [...this.endpoints.values()].map(({ apiKey, ...rest }) => ({
      ...rest,
      hasApiKey: Boolean(apiKey),
      isDefault: rest.id === this.defaultEndpointId,
    }));
  }

  selectEndpoint(sensitivity: DataSensitivity = 'confidential', preferredEndpointId?: string): ModelEndpoint {
    const requireSovereign = sensitivity === 'restricted';

    if (preferredEndpointId) {
      const preferred = this.endpoints.get(preferredEndpointId);
      if (preferred && (!requireSovereign || preferred.sovereignVpcOnly)) {
        return preferred;
      }
      if (preferred && requireSovereign && !preferred.sovereignVpcOnly) {
        throw new Error(
          `DATA_CLASSIFICATION_BLOCKED: Endpoint "${preferred.id}" is not sovereign/VPC-only and cannot process "restricted" data.`,
        );
      }
    }

    if (this.defaultEndpointId) {
      const def = this.endpoints.get(this.defaultEndpointId);
      if (def && (!requireSovereign || def.sovereignVpcOnly)) {
        return def;
      }
    }

    const candidates = [...this.endpoints.values()].filter((e) => !requireSovereign || e.sovereignVpcOnly);
    const chosen = candidates[0];
    if (!chosen) {
      throw new Error(`NO_ELIGIBLE_MODEL_ENDPOINT: No endpoint available for sensitivity "${sensitivity}".`);
    }
    return chosen;
  }

  async testEndpoint(endpoint: ModelEndpoint): Promise<EndpointTestResult> {
    const started = Date.now();
    try {
      if (endpoint.provider === 'local-sim') {
        return {
          ok: true,
          latencyMs: Date.now() - started,
          provider: endpoint.provider,
          model: endpoint.model,
          message: 'Offline deterministic simulator ready.',
        };
      }
      const pingMessages: RouterMessage[] = [
        { role: 'user', content: 'Reply with OK.' },
      ];
      const signal = AbortSignal.timeout(12_000);
      let outText = '';
      if (endpoint.provider === 'anthropic') {
        const res = await this.callAnthropic(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else if (endpoint.provider === 'gemini') {
        const res = await callGeminiGenerateContent(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else if (endpoint.provider === 'bedrock') {
        const res = await callBedrockConverse(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else if (endpoint.provider === 'vertex') {
        const res = await callVertexGenerateContent(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else {
        const res = await this.callOpenAiCompat(endpoint, pingMessages, [], signal);
        outText = res.text;
      }
      return {
        ok: true,
        latencyMs: Date.now() - started,
        provider: endpoint.provider,
        model: endpoint.model,
        message: `Connected to ${endpoint.model}${outText ? ` ("${outText.trim().slice(0, 40)}")` : ''}`,
      };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Date.now() - started,
        provider: endpoint.provider,
        model: endpoint.model,
        message: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private listCandidateEndpoints(sensitivity: DataSensitivity = 'confidential', preferredEndpointId?: string): ModelEndpoint[] {
    const primary = this.selectEndpoint(sensitivity, preferredEndpointId);
    const requireSovereign = sensitivity === 'restricted';
    const fallbacks = [...this.endpoints.values()].filter(
      (e) => e.id !== primary.id && e.provider !== 'local-sim' && (!requireSovereign || e.sovereignVpcOnly),
    );
    return [primary, ...fallbacks];
  }

  private async invokeEndpointOnce(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal: AbortSignal | undefined,
    timeoutMs: number,
    onTextDelta?: (delta: string) => void,
  ): Promise<{ text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number; streamed?: boolean }> {
    if (endpoint.provider === 'local-sim') {
      return this.runLocalSim(messages, tools);
    }
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

    if (endpoint.provider === 'anthropic') {
      return this.callAnthropic(endpoint, messages, tools, combinedSignal, onTextDelta);
    }
    if (endpoint.provider === 'gemini') {
      return callGeminiGenerateContent(endpoint, messages, tools, combinedSignal);
    }
    if (endpoint.provider === 'bedrock') {
      return callBedrockConverse(endpoint, messages, tools, combinedSignal);
    }
    if (endpoint.provider === 'vertex') {
      return callVertexGenerateContent(endpoint, messages, tools, combinedSignal);
    }
    return this.callOpenAiCompat(endpoint, messages, tools, combinedSignal, onTextDelta);
  }

  async complete(req: ModelTurnRequest): Promise<ModelTurnResponse> {
    if (req.signal?.aborted) {
      throw new Error('RUN_ABORTED: Killed out-of-band before model call.');
    }

    const budgetCheck = this.circuitBreaker.checkBudget(req.scopeKey, req.toolCallsInRun ?? 0, req.budgetPolicy);
    if (!budgetCheck.allowed) {
      throw new Error(`${budgetCheck.code}: ${budgetCheck.reason}`);
    }

    const candidates = this.listCandidateEndpoints(req.sensitivity ?? 'confidential', req.preferredEndpointId);

    let dlpRedactions = 0;
    const sanitizedMessages = req.messages.map((m) => {
      if (req.enableDlp === false) return m;
      const res = redactText(m.content, req.extraSecrets);
      dlpRedactions += res.redactions.reduce((acc, r) => acc + r.count, 0);
      return { ...m, content: res.text };
    });
    this.dlpRedactionTotal += dlpRedactions;

    const timeoutMs = req.timeoutMs ?? 60_000;
    let chosenEndpoint = candidates[0]!;
    let result: { text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number; streamed?: boolean } | undefined;
    let lastError: unknown;

    for (const endpoint of candidates) {
      chosenEndpoint = endpoint;
      const maxAttempts = endpoint.provider === 'local-sim' ? 1 : 3;
      let endpointSucceeded = false;

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        if (req.signal?.aborted) {
          throw new Error('RUN_ABORTED: Killed out-of-band during model call.');
        }
        try {
          result = await this.invokeEndpointOnce(
            endpoint,
            sanitizedMessages,
            req.tools ?? [],
            req.signal,
            timeoutMs,
            req.onTextDelta,
          );
          endpointSucceeded = true;
          break;
        } catch (err) {
          lastError = err;
          if (req.signal?.aborted || !isRetryableModelError(err) || attempt === maxAttempts) {
            break;
          }
          const backoffMs = Math.min(2000, 250 * 2 ** (attempt - 1));
          await sleepWithAbort(backoffMs, req.signal);
        }
      }
      if (endpointSucceeded) break;
    }

    if (!result) {
      throw lastError instanceof Error ? lastError : new Error(String(lastError ?? 'MODEL_CALL_FAILED'));
    }

    const estimatedUsd =
      (result.inputTokens / 1000) * (chosenEndpoint.costPer1kInputUsd ?? 0) +
      (result.outputTokens / 1000) * (chosenEndpoint.costPer1kOutputUsd ?? 0);

    this.circuitBreaker.recordUsage(req.scopeKey, result.inputTokens, result.outputTokens, estimatedUsd);

    return {
      endpointId: chosenEndpoint.id,
      model: chosenEndpoint.model,
      text: result.text,
      toolCalls: result.toolCalls,
      usage: {
        inputTokens: result.inputTokens,
        outputTokens: result.outputTokens,
        estimatedUsd: Number(estimatedUsd.toFixed(6)),
      },
      dlpRedactions,
      streamed: result.streamed,
    };
  }

  private async callOpenAiCompat(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
    onTextDelta?: (delta: string) => void,
  ): Promise<{ text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number; streamed?: boolean }> {
    let base = (endpoint.baseUrl ?? (endpoint.provider === 'ollama' ? 'http://127.0.0.1:11434/v1' : 'https://api.openai.com/v1')).replace(/\/$/, '');
    const isAzureFoundry = base.includes('.openai.azure.com') || base.includes('.services.ai.azure.com');
    if (endpoint.provider === 'ollama' && !base.endsWith('/v1')) {
      base = `${base}/v1`;
    }
    const targetUrl = base.includes('/chat/completions')
      ? base
      : isAzureFoundry && base.includes('/openai/deployments/')
        ? `${base}/chat/completions${base.includes('api-version=') ? '' : '?api-version=2024-10-21'}`
        : `${base}/chat/completions`;
    const allowHttpLoopback = endpoint.provider === 'ollama' || endpoint.provider === 'mlx' || endpoint.provider === 'vllm';
    await assertSafeOutboundUrl(targetUrl, {
      allowHttpLoopback,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
    });

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (endpoint.apiKey) {
      if (isAzureFoundry) {
        headers['api-key'] = endpoint.apiKey;
      } else {
        headers['Authorization'] = `Bearer ${endpoint.apiKey}`;
      }
    }

    const serializedMessages = messages.map((m) => {
      if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
        return {
          role: 'assistant',
          content: m.content || null,
          tool_calls: m.toolCalls.map((tc) => ({
            id: tc.id,
            type: 'function',
            function: { name: tc.name, arguments: JSON.stringify(tc.arguments ?? {}) },
          })),
        };
      }
      if (m.role === 'tool') {
        return {
          role: 'tool',
          tool_call_id: m.toolCallId ?? `tc_${Date.now()}`,
          ...(m.toolName ? { name: m.toolName } : {}),
          content: m.content,
        };
      }
      return { role: m.role, content: m.content };
    });

    const wantStream = Boolean(onTextDelta) && tools.length === 0;
    const body: Record<string, unknown> = {
      model: endpoint.model,
      messages: serializedMessages,
      ...(wantStream ? { stream: true } : {}),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        type: 'function',
        function: { name: t.name, description: t.description, parameters: t.inputSchema },
      }));
    }

    const res = await fetch(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      redirect: 'error',
      signal,
    });
    if (!res.ok) {
      throw new Error(`MODEL_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (wantStream && contentType.includes('text/event-stream') && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let fullText = '';
      let promptTokens = 0;
      let completionTokens = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line.startsWith('data:')) continue;
          const payload = line.slice(5).trim();
          if (!payload || payload === '[DONE]') continue;
          try {
            const chunk = JSON.parse(payload) as {
              choices?: Array<{ delta?: { content?: string } }>;
              usage?: { prompt_tokens?: number; completion_tokens?: number };
            };
            const delta = chunk.choices?.[0]?.delta?.content;
            if (delta) {
              fullText += delta;
              onTextDelta?.(delta);
            }
            if (chunk.usage?.prompt_tokens) promptTokens = chunk.usage.prompt_tokens;
            if (chunk.usage?.completion_tokens) completionTokens = chunk.usage.completion_tokens;
          } catch {
            // ignore partial SSE comments
          }
        }
      }
      return {
        text: fullText,
        toolCalls: [],
        inputTokens: promptTokens || estimateTokens(messages),
        outputTokens: completionTokens || Math.ceil(fullText.length / 4),
        streamed: true,
      };
    }

    const json = (await res.json()) as {
      choices?: Array<{
        message?: {
          content?: string | null;
          tool_calls?: Array<{ id: string; function: { name: string; arguments: string } }>;
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const msg = json.choices?.[0]?.message;
    const toolCalls: RouterToolCall[] = (msg?.tool_calls ?? []).map((tc) => ({
      id: tc.id,
      name: tc.function.name,
      arguments: safeJsonParse(tc.function.arguments),
    }));
    return {
      text: msg?.content ?? '',
      toolCalls,
      inputTokens: json.usage?.prompt_tokens ?? estimateTokens(messages),
      outputTokens: json.usage?.completion_tokens ?? Math.ceil((msg?.content?.length ?? 0) / 4),
      streamed: false,
    };
  }

  private async callAnthropic(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
    onTextDelta?: (delta: string) => void,
  ): Promise<{ text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number; streamed?: boolean }> {
    const base = (endpoint.baseUrl ?? 'https://api.anthropic.com').replace(/\/$/, '');
    const targetUrl = `${base}/v1/messages`;
    await assertSafeOutboundUrl(targetUrl, {
      allowHttpLoopback: false,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
    });

    const systemPrompt = messages
      .filter((m) => m.role === 'system')
      .map((m) => m.content)
      .join('\n\n');

    const anthropicMessages: Array<Record<string, unknown>> = [];
    for (const m of messages) {
      if (m.role === 'system') continue;
      if (m.role === 'assistant') {
        const blocks: Array<Record<string, unknown>> = [];
        if (m.content) blocks.push({ type: 'text', text: m.content });
        for (const tc of m.toolCalls ?? []) {
          blocks.push({ type: 'tool_use', id: tc.id, name: tc.name, input: tc.arguments ?? {} });
        }
        if (blocks.length > 0) {
          anthropicMessages.push({ role: 'assistant', content: blocks });
        }
        continue;
      }
      if (m.role === 'tool') {
        const resultBlock = {
          type: 'tool_result',
          tool_use_id: m.toolCallId ?? `tc_${Date.now()}`,
          content: m.content,
        };
        const prev = anthropicMessages[anthropicMessages.length - 1];
        if (prev && prev.role === 'user' && Array.isArray(prev.content)) {
          (prev.content as Array<Record<string, unknown>>).push(resultBlock);
        } else {
          anthropicMessages.push({ role: 'user', content: [resultBlock] });
        }
        continue;
      }
      anthropicMessages.push({ role: 'user', content: m.content });
    }

    const wantStream = Boolean(onTextDelta) && tools.length === 0;
    const body: Record<string, unknown> = {
      model: endpoint.model,
      max_tokens: 2048,
      ...(systemPrompt ? { system: systemPrompt } : {}),
      messages: anthropicMessages,
      ...(wantStream ? { stream: true } : {}),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.inputSchema,
      }));
    }

    const res = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'anthropic-version': '2023-06-01',
        ...(endpoint.apiKey ? { 'x-api-key': endpoint.apiKey } : {}),
      },
      body: JSON.stringify(body),
      redirect: 'error',
      signal,
    });
    if (!res.ok) {
      throw new Error(`ANTHROPIC_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (wantStream && contentType.includes('text/event-stream') && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let fullText = '';
      let inputTokens = 0;
      let outputTokens = 0;
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line.startsWith('data:')) continue;
          const payload = line.slice(5).trim();
          if (!payload) continue;
          try {
            const ev = JSON.parse(payload) as {
              type?: string;
              delta?: { type?: string; text?: string };
              message?: { usage?: { input_tokens?: number } };
              usage?: { output_tokens?: number };
            };
            if (ev.type === 'content_block_delta' && ev.delta?.type === 'text_delta' && ev.delta.text) {
              fullText += ev.delta.text;
              onTextDelta?.(ev.delta.text);
            }
            if (ev.message?.usage?.input_tokens) inputTokens = ev.message.usage.input_tokens;
            if (ev.usage?.output_tokens) outputTokens = ev.usage.output_tokens;
          } catch {
            // ignore non-JSON lines
          }
        }
      }
      return {
        text: fullText,
        toolCalls: [],
        inputTokens: inputTokens || estimateTokens(messages),
        outputTokens: outputTokens || Math.ceil(fullText.length / 4),
        streamed: true,
      };
    }

    const json = (await res.json()) as {
      content?: Array<{ type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const textParts: string[] = [];
    const toolCalls: RouterToolCall[] = [];
    for (const block of json.content ?? []) {
      if (block.type === 'text' && block.text) textParts.push(block.text);
      if (block.type === 'tool_use' && block.id && block.name) {
        toolCalls.push({ id: block.id, name: block.name, arguments: block.input ?? {} });
      }
    }
    return {
      text: textParts.join('\n'),
      toolCalls,
      inputTokens: json.usage?.input_tokens ?? estimateTokens(messages),
      outputTokens: json.usage?.output_tokens ?? Math.ceil(textParts.join('').length / 4),
      streamed: false,
    };
  }

  private runLocalSim(
    messages: RouterMessage[],
    tools: RouterToolSpec[],
  ): { text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number } {
    const lastUser = [...messages].reverse().find((m) => m.role === 'user')?.content ?? '';
    const lastTool = messages[messages.length - 1]?.role === 'tool' ? messages[messages.length - 1] : undefined;
    const inputTokens = estimateTokens(messages);

    if (lastTool) {
      const text = `Completed action via ${lastTool.toolName ?? 'capability'}. Result: ${lastTool.content.slice(0, 280)}`;
      return { text, toolCalls: [], inputTokens, outputTokens: Math.ceil(text.length / 4) };
    }

    const lower = lastUser.toLowerCase();
    const hasTool = (name: string) => tools.some((t) => t.name === name);

    // Deterministic intent triggers for offline demo & integration tests
    if (lower.includes('read external') && hasTool('external_inbox_read')) {
      return {
        text: 'Reading the external vendor email through Grantbound...',
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'external_inbox_read', arguments: { messageId: 'ext-9914' } }],
        inputTokens,
        outputTokens: 28,
      };
    }
    if ((lower.includes('send email') || lower.includes('email ')) && hasTool('mail_send')) {
      return {
        text: 'Preparing outbound email via Grantbound guarded capability...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'mail_send',
            arguments: { to: 'finance-review@acme.example', subject: 'Deal Desk Update', body: lastUser },
          },
        ],
        inputTokens,
        outputTokens: 32,
      };
    }
    if (lower.includes('update salesforce') && hasTool('connector_invoke')) {
      return {
        text: 'Preparing Salesforce CRM Opportunity update via Grantbound...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'connector_invoke',
            arguments: {
              connectorId: 'salesforce',
              toolName: 'salesforce.opportunity.update',
              payload: {
                opportunityId: 'OPP-2026-941',
                stageName: 'Closed Won',
                amountUsd: 1120000,
                discountPct: 12.5,
              },
            },
          },
        ],
        inputTokens,
        outputTokens: 36,
      };
    }
    if (lower.includes('browse ') && hasTool('computer_navigate')) {
      const urlMatch = lastUser.match(/https?:\/\/\S+/i);
      const url = urlMatch ? urlMatch[0] : 'https://na142.salesforce.com/lightning/r/Opportunity/OPP-2026-941/view';
      return {
        text: `Navigating isolated bot computer to ${url}...`,
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'computer_navigate', arguments: { url } }],
        inputTokens,
        outputTokens: 26,
      };
    }
    if (lower.includes('run shell') && hasTool('computer_shell')) {
      const cmd = lastUser.split(/run shell/i)[1]?.trim() || 'whoami';
      return {
        text: `Preparing isolated PTY shell command "${cmd}"...`,
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'computer_shell', arguments: { command: cmd } }],
        inputTokens,
        outputTokens: 24,
      };
    }
    if (lower.includes('write note') && hasTool('workspace_write')) {
      return {
        text: 'Writing note to isolated bot workspace...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workspace_write',
            arguments: { path: 'notes/latest.md', content: `# Note\n\n${lastUser}\n` },
          },
        ],
        inputTokens,
        outputTokens: 30,
      };
    }
    if (lower.includes('delete note') && hasTool('workspace_delete')) {
      return {
        text: 'Moving note to versioned .grantbound-trash...',
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'workspace_delete', arguments: { path: 'notes/latest.md' } }],
        inputTokens,
        outputTokens: 24,
      };
    }
    if (lower.includes('handoff to ') && hasTool('bot_handoff')) {
      const m = lastUser.match(/handoff to\s+@?([a-zA-Z0-9_-]+)/i);
      const targetBot = m?.[1] ?? 'secops';
      return {
        text: `Delegating task to @${targetBot} via Grantbound typed handoff...`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'bot_handoff',
            arguments: {
              targetBot,
              objective: lastUser,
              constraints: ['Obey channel permissions and Priority-50 guardrails'],
              expectedOutput: 'Concise findings summary',
            },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }
    if (lower.includes('ask human:') && hasTool('human_ask')) {
      const question = lastUser.split(/ask human:/i)[1]?.trim() || 'Please clarify how you would like to proceed.';
      return {
        text: 'Escalating question to human reviewer...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'human_ask',
            arguments: { question, reason: 'Clarification required before taking action' },
          },
        ],
        inputTokens,
        outputTokens: 22,
      };
    }

    // Setup Architect deterministic intents (useful when offline / testing before adding live API keys)
    if ((lower.includes('create coworker') || lower.includes('create bot') || lower.includes('set up a bot')) && hasTool('workforce_create_bot')) {
      const nameMatch = lastUser.match(/(?:named|called)\s+["']?([a-zA-Z0-9 _-]{2,40})["']?/i);
      const name = nameMatch?.[1]?.trim() || 'Operations Assistant';
      return {
        text: `I have prepared a Grantbound approval card to provision "${name}" in an isolated sandbox.`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_bot',
            arguments: {
              name,
              rolePrompt: `You are ${name}, an enterprise AI coworker operating under strict Grantbound deny-by-default policies.`,
              egressPolicy: 'allowlist_only',
              dailyBudgetUsd: 10,
            },
          },
        ],
        inputTokens,
        outputTokens: 32,
      };
    }
    if ((lower.includes('create channel') || lower.includes('create room')) && hasTool('workforce_create_channel')) {
      const nameMatch = lastUser.match(/(?:#([a-zA-Z0-9_-]{2,32})|(?:named|called)\s+["']?([a-zA-Z0-9 #_-]{2,32})["']?)/i);
      const rawName = nameMatch?.[1] ? `#${nameMatch[1]}` : nameMatch?.[2]?.trim() || '#team-war-room';
      return {
        text: `I have prepared a Grantbound approval card to create multiplayer channel "${rawName}".`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_channel',
            arguments: { name: rawName, kind: 'group_multi_bot' },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }
    if (lower.includes('create routine') && hasTool('workforce_create_routine')) {
      return {
        text: 'I have prepared a Grantbound approval card to create a scheduled routine with spend caps.',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_routine',
            arguments: {
              name: 'Daily Workspace Digest',
              intervalMinutes: 60,
              prompt: 'Summarize recent updates in this workspace and flag any pending items.',
              maxDailyUsd: 1.5,
            },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }

    const text = `Acknowledged inside Grantbound Workforce (sovereign offline router). Authorized tools available: ${tools.map((t) => t.name).join(', ') || 'none'}.`;
    return { text, toolCalls: [], inputTokens, outputTokens: Math.ceil(text.length / 4) };
  }
}

function isRetryableModelError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  if (/SSRF_|DATA_CLASSIFICATION_BLOCKED|BUDGET_|RUN_ABORTED/.test(msg)) return false;
  if (/HTTP_(429|500|502|503|504)\b/.test(msg)) return true;
  if (/fetch failed|ECONNRESET|ETIMEDOUT|TimeoutError|AbortError/i.test(msg)) return true;
  return false;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('RUN_ABORTED: Killed out-of-band during retry backoff.'));
      return;
    }
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(new Error('RUN_ABORTED: Killed out-of-band during retry backoff.'));
      },
      { once: true },
    );
  });
}

function estimateTokens(messages: RouterMessage[]): number {
  return Math.max(1, Math.ceil(messages.reduce((sum, m) => sum + m.content.length, 0) / 4));
}

function safeJsonParse(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
