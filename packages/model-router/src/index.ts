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
import { callBedrockConverse, callVertexGenerateContent } from './cloud-providers.js';
import { redactText, DEFAULT_DLP_RULES, type DlpRule } from './dlp.js';

export { BudgetCircuitBreaker, DEFAULT_BUDGET_POLICY, type BudgetPolicy, type CircuitBreakerCheck, type UsageRecord } from './circuit-breaker.js';
export { callBedrockConverse, callVertexGenerateContent } from './cloud-providers.js';
export { redactText, DEFAULT_DLP_RULES, type DlpRule, type RedactionResult } from './dlp.js';

export type ModelProviderKind = 'ollama' | 'mlx' | 'vllm' | 'openai-compat' | 'anthropic' | 'bedrock' | 'vertex' | 'local-sim';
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

export interface RouterMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  toolCallId?: string;
  toolName?: string;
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
}

export class ModelRouter {
  private readonly endpoints = new Map<string, ModelEndpoint>();
  readonly circuitBreaker: BudgetCircuitBreaker;
  private dlpRedactionTotal = 0;

  constructor(endpoints: ModelEndpoint[] = [], circuitBreaker = new BudgetCircuitBreaker()) {
    this.circuitBreaker = circuitBreaker;
    for (const ep of endpoints) {
      this.endpoints.set(ep.id, ep);
    }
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
    }
  }

  getDlpStats(): { totalRedactions: number; rulesCount: number } {
    return { totalRedactions: this.dlpRedactionTotal, rulesCount: DEFAULT_DLP_RULES.length };
  }

  registerEndpoint(endpoint: ModelEndpoint): void {
    this.endpoints.set(endpoint.id, endpoint);
  }

  listEndpoints(): Array<Omit<ModelEndpoint, 'apiKey'> & { hasApiKey: boolean }> {
    return [...this.endpoints.values()].map(({ apiKey, ...rest }) => ({
      ...rest,
      hasApiKey: Boolean(apiKey),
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

    const candidates = [...this.endpoints.values()].filter((e) => !requireSovereign || e.sovereignVpcOnly);
    const chosen = candidates[0];
    if (!chosen) {
      throw new Error(`NO_ELIGIBLE_MODEL_ENDPOINT: No endpoint available for sensitivity "${sensitivity}".`);
    }
    return chosen;
  }

  async complete(req: ModelTurnRequest): Promise<ModelTurnResponse> {
    if (req.signal?.aborted) {
      throw new Error('RUN_ABORTED: Killed out-of-band before model call.');
    }

    const budgetCheck = this.circuitBreaker.checkBudget(req.scopeKey, req.toolCallsInRun ?? 0, req.budgetPolicy);
    if (!budgetCheck.allowed) {
      throw new Error(`${budgetCheck.code}: ${budgetCheck.reason}`);
    }

    const endpoint = this.selectEndpoint(req.sensitivity ?? 'confidential', req.preferredEndpointId);

    let dlpRedactions = 0;
    const sanitizedMessages = req.messages.map((m) => {
      if (req.enableDlp === false) return m;
      const res = redactText(m.content, req.extraSecrets);
      dlpRedactions += res.redactions.reduce((acc, r) => acc + r.count, 0);
      return { ...m, content: res.text };
    });
    this.dlpRedactionTotal += dlpRedactions;

    let result: { text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number };

    if (endpoint.provider === 'local-sim') {
      result = this.runLocalSim(sanitizedMessages, req.tools ?? []);
    } else if (endpoint.provider === 'anthropic') {
      result = await this.callAnthropic(endpoint, sanitizedMessages, req.tools ?? [], req.signal);
    } else if (endpoint.provider === 'bedrock') {
      result = await callBedrockConverse(endpoint, sanitizedMessages, req.tools ?? [], req.signal);
    } else if (endpoint.provider === 'vertex') {
      result = await callVertexGenerateContent(endpoint, sanitizedMessages, req.tools ?? [], req.signal);
    } else {
      result = await this.callOpenAiCompat(endpoint, sanitizedMessages, req.tools ?? [], req.signal);
    }

    const estimatedUsd =
      (result.inputTokens / 1000) * (endpoint.costPer1kInputUsd ?? 0) +
      (result.outputTokens / 1000) * (endpoint.costPer1kOutputUsd ?? 0);

    this.circuitBreaker.recordUsage(req.scopeKey, result.inputTokens, result.outputTokens, estimatedUsd);

    return {
      endpointId: endpoint.id,
      model: endpoint.model,
      text: result.text,
      toolCalls: result.toolCalls,
      usage: {
        inputTokens: result.inputTokens,
        outputTokens: result.outputTokens,
        estimatedUsd: Number(estimatedUsd.toFixed(6)),
      },
      dlpRedactions,
    };
  }

  private async callOpenAiCompat(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
  ): Promise<{ text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number }> {
    const base = (endpoint.baseUrl ?? 'http://127.0.0.1:11434/v1').replace(/\/$/, '');
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (endpoint.apiKey) headers['Authorization'] = `Bearer ${endpoint.apiKey}`;

    const body: Record<string, unknown> = {
      model: endpoint.model,
      messages: messages.map((m) => ({
        role: m.role,
        content: m.content,
        ...(m.toolCallId ? { tool_call_id: m.toolCallId } : {}),
      })),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        type: 'function',
        function: { name: t.name, description: t.description, parameters: t.inputSchema },
      }));
    }

    const res = await fetch(`${base}/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal,
    });
    if (!res.ok) {
      throw new Error(`MODEL_HTTP_${res.status}: ${await res.text()}`);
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
    };
  }

  private async callAnthropic(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
  ): Promise<{ text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number }> {
    const base = (endpoint.baseUrl ?? 'https://api.anthropic.com').replace(/\/$/, '');
    const systemPrompt = messages
      .filter((m) => m.role === 'system')
      .map((m) => m.content)
      .join('\n\n');
    const nonSystem = messages.filter((m) => m.role !== 'system');

    const body: Record<string, unknown> = {
      model: endpoint.model,
      max_tokens: 2048,
      ...(systemPrompt ? { system: systemPrompt } : {}),
      messages: nonSystem.map((m) => ({
        role: m.role === 'assistant' ? 'assistant' : 'user',
        content: m.content,
      })),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.inputSchema,
      }));
    }

    const res = await fetch(`${base}/v1/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'anthropic-version': '2023-06-01',
        ...(endpoint.apiKey ? { 'x-api-key': endpoint.apiKey } : {}),
      },
      body: JSON.stringify(body),
      signal,
    });
    if (!res.ok) {
      throw new Error(`ANTHROPIC_HTTP_${res.status}: ${await res.text()}`);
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

    const text = `Acknowledged inside Grantbound Workforce (sovereign offline router). Authorized tools available: ${tools.map((t) => t.name).join(', ') || 'none'}.`;
    return { text, toolCalls: [], inputTokens, outputTokens: Math.ceil(text.length / 4) };
  }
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
