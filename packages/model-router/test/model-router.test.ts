import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, createVerify, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BudgetCircuitBreaker,
  ModelRouter,
  StreamingDlpRedactor,
  assertSafeOutboundUrl,
  callBedrockConverse,
  callGeminiGenerateContent,
  callVertexGenerateContent,
  clearCloudAuthCaches,
  createServiceAccountJwtAssertion,
  decodeAwsEventStreamFrame,
  encodeAwsEventStreamFrame,
  isCloudMetadataHost,
  isMulticastOrReservedHost,
  isPrivateOrLoopbackHost,
  redactText,
  redactValue,
  resolveAwsCredentials,
  resolveGcpAccessToken,
  signAwsSigV4Headers,
  ssrfSafeFetch,
  validateOutboundUrlSync,
  type ModelEndpoint,
  type RouterToolSpec,
} from '../src/index.js';

function createSseResponse(events: string[]): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const ev of events) {
        controller.enqueue(encoder.encode(ev));
      }
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
  });
}

const SAMPLE_TOOLS: RouterToolSpec[] = [
  {
    name: 'workspace_read',
    description: 'Read a file from the isolated workspace',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
    },
  },
];

// ============================================================================
// 1. Expanded DLP Redaction & Zero-ReDoS Tests
// ============================================================================

test('DLP redacts Azure SAS/Storage keys, GCP API keys, GitLab PATs, npm tokens, Slack tokens, DB URIs, IBANs, SSN/DOB, and extraSecrets', () => {
  const azureKey = `AccountKey=${'A'.repeat(44)}==`;
  const azureSas = 'https://acct.blob.core.windows.net/c?sv=2022-11-02&ss=bfqt&srt=sco&sp=rwdlacup&se=2026-12-31T00:00:00Z&sig=AbCdEf0123456789%2B%3D';
  const gcpKey = `AIza${'SyB9x1234567890abcdefghijkLMNOPQRST'}`; // AIza + 35 chars
  const gitlabPat = ['glpat', 'AbCdEf1234567890_xyz99'].join('-');
  const npmToken = `npm_${'aB12cD34eF56gH78iJ90kL12mN34oP56qR78'}`; // npm_ + 36 chars
  const slackToken = ['xoxb', '123456789012', '1234567890123', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
  const pgUri = 'postgresql://admin_user:S3cr3tPass!@db.internal.acme.com:5432/prod';
  const mongoUri = 'mongodb+srv://svc_app:myPass99@cluster0.acme.mongodb.net/workforce';
  const redisUri = 'redis://default:r3d1sPass@cache.internal:6379/0';
  const validIban = 'DE89 3704 0044 0532 0130 00';
  const invalidIban = 'DE00 3704 0044 0532 0130 00'; // bad MOD-97 check digits
  const ssn = '123-45-6789';
  const dob = 'DOB: 1991-07-22';

  const input = [
    `azKey=${azureKey}`,
    `azSas=${azureSas}`,
    `gcp=${gcpKey}`,
    `gl=${gitlabPat}`,
    `npm=${npmToken}`,
    `slack=${slackToken}`,
    `pg=${pgUri}`,
    `mongo=${mongoUri}`,
    `redis=${redisUri}`,
    `iban=${validIban}`,
    `notIban=${invalidIban}`,
    `ssn=${ssn}`,
    `dob=${dob}`,
    'custom=SUPER_SECRET_VAULT_TOKEN_99',
  ].join('\n');

  const res = redactText(input, [{ name: 'VAULT_CUSTOM', value: 'SUPER_SECRET_VAULT_TOKEN_99' }]);

  assert.match(res.text, /\[REDACTED:AZURE_KEY\]/);
  assert.match(res.text, /\[REDACTED:AZURE_SAS\]/);
  assert.match(res.text, /\[REDACTED:GCP_API_KEY\]/);
  assert.match(res.text, /\[REDACTED:GITLAB_TOKEN\]/);
  assert.match(res.text, /\[REDACTED:NPM_TOKEN\]/);
  assert.match(res.text, /\[REDACTED:SLACK_TOKEN\]/);
  assert.equal((res.text.match(/\[REDACTED:DB_URI\]/g) ?? []).length, 3);
  assert.match(res.text, /iban=\[REDACTED:IBAN\]/);
  assert.ok(res.text.includes(`notIban=${invalidIban}`), 'Invalid MOD-97 IBAN should not be falsely redacted');
  assert.match(res.text, /\[REDACTED:SSN\]/);
  assert.match(res.text, /\[REDACTED:DOB\]/);
  assert.match(res.text, /\[REDACTED:SECRET:VAULT_CUSTOM\]/);

  // Ensure none of the original secrets survive
  for (const leaked of [azureKey, gcpKey, gitlabPat, npmToken, slackToken, 'S3cr3tPass!', 'myPass99', 'r3d1sPass', ssn, 'SUPER_SECRET_VAULT_TOKEN_99']) {
    assert.equal(res.text.includes(leaked), false, `Secret should have been redacted: ${leaked}`);
  }

  // Linear-time / zero-ReDoS sanity check on large adversarial input
  const adversarial = `${'SharedAccessSignature '.repeat(100)}${'a'.repeat(20_000)}?sv=2022-11-02&${'x=1&'.repeat(2000)}`;
  const t0 = Date.now();
  redactText(adversarial);
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 200, `DLP redaction took too long (${elapsedMs}ms), possible ReDoS`);
});

// ============================================================================
// 2. Real Streaming WITH Tool Calls (OpenAI, Anthropic, Gemini)
// ============================================================================

test('OpenAI-compatible streaming accumulates tool_calls deltas alongside onTextDelta even when tools are provided', async () => {
  const originalFetch = globalThis.fetch;
  let capturedBody: Record<string, unknown> | undefined;

  try {
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return createSseResponse([
        `data: ${JSON.stringify({ choices: [{ delta: { content: 'Checking ' } }] })}\n\n`,
        `data: ${JSON.stringify({ choices: [{ delta: { content: 'files...' } }] })}\n\n`,
        `data: ${JSON.stringify({ choices: [{ delta: { tool_calls: [{ index: 0, id: 'call_abc', function: { name: 'workspace_read', arguments: '{"pa' } }] } }] })}\n\n`,
        `data: ${JSON.stringify({ choices: [{ delta: { tool_calls: [{ index: 0, function: { arguments: 'th":"README.md"}' } }] } }] })}\n\n`,
        `data: ${JSON.stringify({ choices: [{ delta: { tool_calls: [{ index: 1, id: 'call_def', function: { name: 'workspace_read', arguments: '{"path":"SPEC.md"}' } }] } }] })}\n\n`,
        `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 42, completion_tokens: 19 } })}\n\n`,
        'data: [DONE]\n\n',
      ]);
    }) as typeof fetch;

    const router = new ModelRouter([
      {
        id: 'openai-gpt',
        label: 'OpenAI Compat',
        provider: 'openai-compat',
        model: 'gpt-4.1',
        baseUrl: 'https://api.openai.com/v1',
        apiKey: 'sk-test-key',
        sovereignVpcOnly: false,
      },
    ]);

    const deltas: string[] = [];
    const res = await router.complete({
      scopeKey: 'bot:stream-openai',
      messages: [{ role: 'user', content: 'Read README.md and SPEC.md' }],
      tools: SAMPLE_TOOLS,
      onTextDelta: (d) => deltas.push(d),
    });

    assert.equal(capturedBody?.stream, true);
    assert.ok(Array.isArray(capturedBody?.tools) && (capturedBody.tools as unknown[]).length === 1);
    assert.equal(res.streamed, true);
    assert.equal(res.text, 'Checking files...');
    assert.deepEqual(deltas, ['Checking ', 'files...']);
    assert.equal(res.toolCalls.length, 2);
    assert.deepEqual(res.toolCalls[0], { id: 'call_abc', name: 'workspace_read', arguments: { path: 'README.md' } });
    assert.deepEqual(res.toolCalls[1], { id: 'call_def', name: 'workspace_read', arguments: { path: 'SPEC.md' } });
    assert.equal(res.usage.inputTokens, 42);
    assert.equal(res.usage.outputTokens, 19);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Anthropic streaming accumulates content_block_start tool_use and input_json_delta alongside onTextDelta', async () => {
  const originalFetch = globalThis.fetch;
  let capturedBody: Record<string, unknown> | undefined;

  try {
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return createSseResponse([
        `event: message_start\ndata: ${JSON.stringify({ type: 'message_start', message: { usage: { input_tokens: 55 } } })}\n\n`,
        `event: content_block_start\ndata: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'Let me read ' } })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'that file.' } })}\n\n`,
        `event: content_block_start\ndata: ${JSON.stringify({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: 'toolu_01', name: 'workspace_read', input: {} } })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '{"path":' } })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: 1, delta: { type: 'input_json_delta', partial_json: '"notes.md"}' } })}\n\n`,
        `event: message_delta\ndata: ${JSON.stringify({ type: 'message_delta', usage: { output_tokens: 24 } })}\n\n`,
      ]);
    }) as typeof fetch;

    const router = new ModelRouter([
      {
        id: 'claude-sonnet',
        label: 'Anthropic Claude',
        provider: 'anthropic',
        model: 'claude-sonnet-4-5',
        apiKey: 'sk-ant-test',
        sovereignVpcOnly: false,
      },
    ]);

    const deltas: string[] = [];
    const res = await router.complete({
      scopeKey: 'bot:stream-anthropic',
      messages: [{ role: 'user', content: 'Inspect notes.md' }],
      tools: SAMPLE_TOOLS,
      onTextDelta: (d) => deltas.push(d),
    });

    assert.equal(capturedBody?.stream, true);
    assert.ok(Array.isArray(capturedBody?.tools) && (capturedBody.tools as unknown[]).length === 1);
    assert.equal(res.streamed, true);
    assert.equal(res.text, 'Let me read that file.');
    assert.deepEqual(deltas, ['Let me read ', 'that file.']);
    assert.equal(res.toolCalls.length, 1);
    assert.deepEqual(res.toolCalls[0], { id: 'toolu_01', name: 'workspace_read', arguments: { path: 'notes.md' } });
    assert.equal(res.usage.inputTokens, 55);
    assert.equal(res.usage.outputTokens, 24);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Gemini streamGenerateContent?alt=sse accumulates text deltas and functionCall parts alongside onTextDelta', async () => {
  const originalFetch = globalThis.fetch;
  let capturedUrl = '';

  try {
    globalThis.fetch = (async (url: string | URL | Request) => {
      capturedUrl = String(url);
      return createSseResponse([
        `data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: 'Opening ' }] } }] })}\n\n`,
        `data: ${JSON.stringify({ candidates: [{ content: { parts: [{ text: 'workspace file.' }, { functionCall: { name: 'workspace_read', args: { path: 'plan.md' } } }] } }], usageMetadata: { promptTokenCount: 31, candidatesTokenCount: 14 } })}\n\n`,
      ]);
    }) as typeof fetch;

    const endpoint: ModelEndpoint = {
      id: 'gemini-pro',
      label: 'Gemini 2.5 Pro',
      provider: 'gemini',
      model: 'gemini-2.5-pro',
      baseUrl: 'https://93.184.216.34/v1beta',
      apiKey: 'AIzaTestKey123',
      sovereignVpcOnly: false,
    };

    const deltas: string[] = [];
    const res = await callGeminiGenerateContent(
      endpoint,
      [{ role: 'user', content: 'Open plan.md' }],
      SAMPLE_TOOLS,
      undefined,
      (d) => deltas.push(d),
    );

    assert.ok(capturedUrl.includes(':streamGenerateContent?alt=sse'), `Expected SSE URL, got ${capturedUrl}`);
    assert.equal(res.streamed, true);
    assert.equal(res.text, 'Opening workspace file.');
    assert.deepEqual(deltas, ['Opening ', 'workspace file.']);
    assert.equal(res.toolCalls.length, 1);
    assert.equal(res.toolCalls[0]?.name, 'workspace_read');
    assert.deepEqual(res.toolCalls[0]?.arguments, { path: 'plan.md' });
    assert.equal(res.inputTokens, 31);
    assert.equal(res.outputTokens, 14);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ============================================================================
// 3. Data-Classification Routing, ZDR, and Model Tiering Tests
// ============================================================================

test('Data-classification routing, ZDR policy enforcement, and model tiering fail closed and select accurately', () => {
  // Router with ONLY non-sovereign, non-ZDR endpoint
  const publicOnly = new ModelRouter([
    {
      id: 'public-fast',
      label: 'Public Fast',
      provider: 'openai-compat',
      model: 'gpt-4.1-mini',
      sovereignVpcOnly: false,
      zeroDataRetention: false,
      tier: 'fast',
    },
  ]);

  assert.throws(() => publicOnly.selectEndpoint('restricted'), /DATA_CLASSIFICATION_BLOCKED/);
  assert.throws(() => publicOnly.selectEndpoint('confidential', undefined, { requireZdr: true }), /ZDR_POLICY_BLOCKED/);
  assert.throws(() => publicOnly.selectEndpoint('confidential', 'public-fast', { requireZdr: true }), /ZDR_POLICY_BLOCKED/);

  // Multi-endpoint router with ZDR, Sovereign, and Tiered models
  const router = new ModelRouter([
    {
      id: 'pub-balanced',
      label: 'Public Balanced',
      provider: 'openai-compat',
      model: 'gpt-4.1',
      sovereignVpcOnly: false,
      zeroDataRetention: false,
      tier: 'balanced',
    },
    {
      id: 'zdr-reasoning',
      label: 'ZDR Reasoning',
      provider: 'anthropic',
      model: 'claude-opus-4',
      sovereignVpcOnly: false,
      zeroDataRetention: true,
      tier: 'reasoning',
    },
    {
      id: 'vpc-fast',
      label: 'VPC Fast',
      provider: 'vllm',
      model: 'qwen3-8b',
      sovereignVpcOnly: true,
      tier: 'fast',
    },
    {
      id: 'vpc-reasoning',
      label: 'VPC Reasoning',
      provider: 'bedrock',
      model: 'anthropic.claude-sonnet',
      sovereignVpcOnly: true,
      zeroDataRetention: true,
      tier: 'reasoning',
    },
  ]);

  // Tier selection on confidential data
  assert.equal(router.selectEndpoint('confidential', undefined, { preferredTier: 'fast' }).id, 'vpc-fast');
  assert.equal(router.selectEndpoint('confidential', undefined, { preferredTier: 'reasoning' }).id, 'zdr-reasoning');
  assert.equal(router.selectEndpoint('confidential', undefined, { preferredTier: 'balanced' }).id, 'pub-balanced');

  // ZDR policy skips non-ZDR default (`pub-balanced`) and picks ZDR/sovereign endpoints
  assert.equal(router.selectEndpoint('confidential', undefined, { requireZdr: true }).id, 'zdr-reasoning');
  assert.equal(router.selectEndpoint('confidential', undefined, { requireZdr: true, preferredTier: 'fast' }).id, 'vpc-fast');
  assert.throws(() => router.selectEndpoint('confidential', 'pub-balanced', { requireZdr: true }), /ZDR_POLICY_BLOCKED/);

  // Restricted sensitivity strictly pins to sovereignVpcOnly: true (even refusing non-sovereign ZDR!)
  assert.throws(() => router.selectEndpoint('restricted', 'zdr-reasoning'), /DATA_CLASSIFICATION_BLOCKED/);
  assert.equal(router.selectEndpoint('restricted', undefined, { preferredTier: 'reasoning' }).id, 'vpc-reasoning');
  assert.equal(router.selectEndpoint('restricted', undefined, { preferredTier: 'fast' }).id, 'vpc-fast');
});

// ============================================================================
// 4. AWS SigV4 with x-amz-security-token & Cloud Auth (Bedrock + Vertex ADC)
// ============================================================================

test('AWS SigV4 includes x-amz-security-token in canonical/signed headers and Bedrock uses credential resolution hooks', async () => {
  const fixedNow = new Date('2026-12-18T12:00:00.000Z');
  const url = 'https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet/converse';
  const body = JSON.stringify({ messages: [{ role: 'user', content: [{ text: 'hi' }] }] });

  const withSession = signAwsSigV4Headers({
    method: 'POST',
    url,
    body,
    service: 'bedrock',
    region: 'us-east-1',
    accessKeyId: 'ASIATESTKEY123456789',
    secretAccessKey: 'test-secret-access-key',
    sessionToken: 'FwoGZXIvYXdzEBYaD_SESSION_TOKEN',
    now: fixedNow,
  });

  const withoutSession = signAwsSigV4Headers({
    method: 'POST',
    url,
    body,
    service: 'bedrock',
    region: 'us-east-1',
    accessKeyId: 'ASIATESTKEY123456789',
    secretAccessKey: 'test-secret-access-key',
    now: fixedNow,
  });

  assert.equal(withSession['x-amz-security-token'], 'FwoGZXIvYXdzEBYaD_SESSION_TOKEN');
  assert.match(
    withSession.Authorization!,
    /SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token/,
  );
  assert.notEqual(withSession.Authorization, withoutSession.Authorization);

  // Verify resolveAwsCredentials & callBedrockConverse with IRSA/custom hook
  clearCloudAuthCaches();
  const originalFetch = globalThis.fetch;
  let capturedHeaders: Record<string, string> = {};
  try {
    globalThis.fetch = (async (_u: string | URL | Request, init?: RequestInit) => {
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      return new Response(
        JSON.stringify({
          output: { message: { content: [{ text: 'Bedrock OK' }] } },
          usage: { inputTokens: 10, outputTokens: 5 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    const creds = await resolveAwsCredentials({
      hooks: {
        resolveCustom: async () => ({
          accessKeyId: 'ASIAHOOK123456789012',
          secretAccessKey: 'hook-secret',
          sessionToken: 'hook-sts-token',
        }),
      },
    });
    assert.equal(creds?.sessionToken, 'hook-sts-token');

    const res = await callBedrockConverse(
      {
        id: 'bedrock-1',
        label: 'Bedrock',
        provider: 'bedrock',
        model: 'anthropic.claude-3-5-sonnet',
        sovereignVpcOnly: true,
      },
      [{ role: 'user', content: 'Hello' }],
      [],
      undefined,
      {
        awsAuthHooks: {
          resolveCustom: async () => ({
            accessKeyId: 'ASIAHOOK123456789012',
            secretAccessKey: 'hook-secret',
            sessionToken: 'irsa-sts-token-99',
          }),
        },
      },
    );
    assert.equal(res.text, 'Bedrock OK');
    assert.equal(capturedHeaders['x-amz-security-token'], 'irsa-sts-token-99');
    assert.match(capturedHeaders['Authorization'] ?? '', /x-amz-security-token/);
  } finally {
    globalThis.fetch = originalFetch;
    clearCloudAuthCaches();
  }
});

test('GCP Vertex AI ADC signs RS256 service-account JWT assertions, exchanges tokens, and falls back to GCE metadata hooks', async () => {
  clearCloudAuthCaches();
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  // Verify JWT assertion cryptographic validity
  const jwt = createServiceAccountJwtAssertion({
    client_email: 'workforce-sa@acme-prod.iam.gserviceaccount.com',
    private_key: privateKeyPem,
  });
  const [h, p, s] = jwt.split('.') as [string, string, string];
  const verifier = createVerify('RSA-SHA256');
  verifier.update(`${h}.${p}`);
  verifier.end();
  assert.equal(verifier.verify(publicKey, Buffer.from(s, 'base64url')), true);

  // Verify GOOGLE_APPLICATION_CREDENTIALS exchange & Vertex call
  const tmpDir = mkdtempSync(join(tmpdir(), 'gb-adc-'));
  const saFile = join(tmpDir, 'sa.json');
  writeFileSync(
    saFile,
    JSON.stringify({
      type: 'service_account',
      client_email: 'workforce-sa@acme-prod.iam.gserviceaccount.com',
      private_key: privateKeyPem,
      token_uri: 'https://93.184.216.34/token',
    }),
  );

  const prevCredsEnv = process.env.GOOGLE_APPLICATION_CREDENTIALS;
  const prevVertexAllowed = process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;
  const originalFetch = globalThis.fetch;
  let capturedVertexAuth = '';

  try {
    process.env.GOOGLE_APPLICATION_CREDENTIALS = saFile;
    delete process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = String(url);
      if (u === 'https://93.184.216.34/token') {
        return new Response(JSON.stringify({ access_token: 'ya29.adc-jwt-token', expires_in: 3600 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      capturedVertexAuth = ((init?.headers ?? {}) as Record<string, string>)['Authorization'] ?? '';
      return new Response(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: 'Vertex ADC OK' }] } }],
          usageMetadata: { promptTokenCount: 12, candidatesTokenCount: 4 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    // Arbitrary non-googleapis.com baseUrl must NOT receive ambient host GCP ADC tokens
    await assert.rejects(
      () =>
        callVertexGenerateContent(
          {
            id: 'vertex-untrusted',
            label: 'Untrusted Vertex',
            provider: 'vertex',
            model: 'gemini-2.5-pro',
            baseUrl: 'https://93.184.216.34/v1/projects/acme-prod/locations/us-central1',
            sovereignVpcOnly: true,
          },
          [{ role: 'user', content: 'Hello Vertex' }],
          [],
        ),
      /CLOUD_AMBIENT_AUTH_HOST_DENIED/,
    );
    assert.equal(capturedVertexAuth, '');

    // Operator-allowlisted Private Service Connect endpoint receives ambient ADC token cleanly
    process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS = '93.184.216.34';
    const vertexRes = await callVertexGenerateContent(
      {
        id: 'vertex-1',
        label: 'Vertex Gemini',
        provider: 'vertex',
        model: 'gemini-2.5-pro',
        baseUrl: 'https://93.184.216.34/v1/projects/acme-prod/locations/us-central1',
        sovereignVpcOnly: true,
      },
      [{ role: 'user', content: 'Hello Vertex' }],
      [],
    );
    assert.equal(vertexRes.text, 'Vertex ADC OK');
    assert.equal(capturedVertexAuth, 'Bearer ya29.adc-jwt-token');

    // Verify GCE metadata fallback hook when GOOGLE_APPLICATION_CREDENTIALS is unset
    clearCloudAuthCaches();
    delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
    const metaTok = await resolveGcpAccessToken({
      hooks: {
        resolveGceMetadata: async () => ({
          accessToken: 'ya29.gce-metadata-token',
          expiresAtMs: Date.now() + 600_000,
        }),
      },
    });
    assert.equal(metaTok?.accessToken, 'ya29.gce-metadata-token');
  } finally {
    globalThis.fetch = originalFetch;
    if (prevCredsEnv !== undefined) process.env.GOOGLE_APPLICATION_CREDENTIALS = prevCredsEnv;
    else delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
    if (prevVertexAllowed !== undefined) process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS = prevVertexAllowed;
    else delete process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;
    clearCloudAuthCaches();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. SSRF Protection Tests
// ============================================================================

test('Model router SSRF protection unconditionally blocks cloud IMDS, non-HTTPS public URLs, credentials, and private hosts unless sovereign VPC', async () => {
  // Cloud IMDS ALWAYS blocked (even with allowPrivateVpc: true)
  for (const imds of [
    'http://169.254.169.254/latest/meta-data/',
    'https://169.254.169.254/latest/meta-data/',
    'https://100.100.100.200/latest/meta-data/',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://[fd00:ec2::254]/latest/meta-data/',
    'https://[::ffff:169.254.169.254]/',
  ]) {
    assert.throws(
      () => validateOutboundUrlSync(imds, { allowHttpLoopback: true, allowPrivateVpc: true }),
      /SSRF_IMDS_BLOCKED/,
      `Expected IMDS URL to be blocked: ${imds}`,
    );
  }

  // Embedded credentials and non-HTTPS blocked
  assert.throws(() => validateOutboundUrlSync('https://user:pass@api.openai.com/v1'), /SSRF_CREDENTIALS_DENIED/);
  assert.throws(() => validateOutboundUrlSync('http://api.openai.com/v1'), /SSRF_HTTPS_REQUIRED/);

  // Private RFC1918 blocked when allowPrivateVpc is false, allowed over HTTPS when allowPrivateVpc is true
  assert.throws(() => validateOutboundUrlSync('https://10.0.0.15/v1', { allowPrivateVpc: false }), /SSRF_PRIVATE_HOST_BLOCKED/);
  const vpcParsed = await assertSafeOutboundUrl('https://10.0.0.15/v1', { allowPrivateVpc: true });
  assert.equal(vpcParsed.hostname, '10.0.0.15');

  // Loopback HTTP allowed only when allowHttpLoopback is true
  assert.throws(() => validateOutboundUrlSync('http://127.0.0.1:11434/v1', { allowHttpLoopback: false }), /SSRF_HTTPS_REQUIRED/);
  const localParsed = await assertSafeOutboundUrl('http://127.0.0.1:11434/v1', { allowHttpLoopback: true });
  assert.equal(localParsed.hostname, '127.0.0.1');
});

// ============================================================================
// 6. AWS Bedrock SigV4 Double-Encoding with `:`
// ============================================================================

test('AWS Bedrock SigV4 double-encodes canonical URI path segments for non-S3 services (model IDs with colons)', () => {
  const fixedNow = new Date('2026-12-20T15:00:00.000Z');
  const amzDate = '20261220T150000Z';
  const dateStamp = '20261220';
  const body = JSON.stringify({ messages: [{ role: 'user', content: [{ text: 'hello' }] }] });
  const encodedUrl =
    'https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet-20241022-v2%3A0/converse';
  const rawColonUrl =
    'https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet-20241022-v2:0/converse';

  // Independently compute expected AWS SigV4 signature with double-encoded canonical URI (`%253A`)
  const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
  const hmac = (k: Buffer | string, d: string) => createHmac('sha256', k).update(d, 'utf8').digest();
  const payloadHash = sha256(body);
  const canonicalHeaders = [
    'content-type:application/json',
    'host:bedrock-runtime.us-east-1.amazonaws.com',
    `x-amz-content-sha256:${payloadHash}`,
    `x-amz-date:${amzDate}`,
  ].join('\n') + '\n';
  const signedHeaders = 'content-type;host;x-amz-content-sha256;x-amz-date';
  const expectedCanonicalUri = '/model/anthropic.claude-3-5-sonnet-20241022-v2%253A0/converse';
  const canonicalRequest = ['POST', expectedCanonicalUri, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const scope = `${dateStamp}/us-east-1/bedrock/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
  const kDate = hmac('AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', dateStamp);
  const kRegion = hmac(kDate, 'us-east-1');
  const kService = hmac(kRegion, 'bedrock');
  const kSigning = hmac(kService, 'aws4_request');
  const expectedSig = hmac(kSigning, stringToSign).toString('hex');

  const signedFromEncoded = signAwsSigV4Headers({
    method: 'POST',
    url: encodedUrl,
    body,
    service: 'bedrock',
    region: 'us-east-1',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    now: fixedNow,
  });

  const signedFromRawColon = signAwsSigV4Headers({
    method: 'POST',
    url: rawColonUrl,
    body,
    service: 'bedrock',
    region: 'us-east-1',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    now: fixedNow,
  });

  assert.ok(
    signedFromEncoded.Authorization?.endsWith(`Signature=${expectedSig}`),
    `Expected Bedrock double-encoded signature ${expectedSig}, got ${signedFromEncoded.Authorization}`,
  );
  assert.equal(signedFromRawColon.Authorization, signedFromEncoded.Authorization);

  // S3 must single-encode (`%3A`), NOT double-encode (`%253A`)
  const s3Url = 'https://my-bucket.s3.us-east-1.amazonaws.com/path/item:1.json';
  const s3CanonicalHeaders = [
    'content-type:application/json',
    'host:my-bucket.s3.us-east-1.amazonaws.com',
    `x-amz-content-sha256:${payloadHash}`,
    `x-amz-date:${amzDate}`,
  ].join('\n') + '\n';
  const s3CanonicalReq = ['POST', '/path/item%3A1.json', '', s3CanonicalHeaders, signedHeaders, payloadHash].join('\n');
  const s3Scope = `${dateStamp}/us-east-1/s3/aws4_request`;
  const s3StringToSign = ['AWS4-HMAC-SHA256', amzDate, s3Scope, sha256(s3CanonicalReq)].join('\n');
  const s3ExpectedSig = hmac(hmac(hmac(kDate, 'us-east-1'), 's3'), 'aws4_request');
  const s3ExpectedHex = hmac(s3ExpectedSig, s3StringToSign).toString('hex');

  const s3Signed = signAwsSigV4Headers({
    method: 'POST',
    url: s3Url,
    body,
    service: 's3',
    region: 'us-east-1',
    accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
    secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    now: fixedNow,
  });
  assert.ok(s3Signed.Authorization?.endsWith(`Signature=${s3ExpectedHex}`));
});

// ============================================================================
// 7. AWS Bedrock EventStream Binary Frame Streaming & Fallback
// ============================================================================

test('Bedrock converse-stream decodes chunked AWS EventStream binary frames with text deltas, toolUse, and usage', async () => {
  const frames = [
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'messageStart', ':content-type': 'application/json' },
      JSON.stringify({ role: 'assistant' }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'contentBlockDelta', ':content-type': 'application/json' },
      JSON.stringify({ contentBlockIndex: 0, delta: { text: 'Inspecting ' } }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'contentBlockDelta', ':content-type': 'application/json' },
      JSON.stringify({ contentBlockIndex: 0, delta: { text: 'repo files...' } }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'contentBlockStart', ':content-type': 'application/json' },
      JSON.stringify({
        contentBlockIndex: 1,
        start: { toolUse: { toolUseId: 'tooluse_bdrk_1', name: 'workspace_read' } },
      }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'contentBlockDelta', ':content-type': 'application/json' },
      JSON.stringify({ contentBlockIndex: 1, delta: { toolUse: { input: '{"pa' } } }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'contentBlockDelta', ':content-type': 'application/json' },
      JSON.stringify({ contentBlockIndex: 1, delta: { toolUse: { input: 'th":"README.md"}' } } }),
    ),
    encodeAwsEventStreamFrame(
      { ':message-type': 'event', ':event-type': 'metadata', ':content-type': 'application/json' },
      JSON.stringify({ usage: { inputTokens: 64, outputTokens: 29 } }),
    ),
  ];

  // Concatenate and slice into tiny 7-byte network chunks to verify boundary-spanning decoding
  const combined = Buffer.concat(frames);
  const originalFetch = globalThis.fetch;
  let capturedUrl = '';

  try {
    globalThis.fetch = (async (url: string | URL | Request) => {
      capturedUrl = String(url);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (let i = 0; i < combined.length; i += 7) {
            controller.enqueue(combined.subarray(i, Math.min(combined.length, i + 7)));
          }
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'application/vnd.amazon.eventstream' },
      });
    }) as typeof fetch;

    const router = new ModelRouter([
      {
        id: 'bedrock-stream',
        label: 'Bedrock Claude',
        provider: 'bedrock',
        model: 'anthropic.claude-3-5-sonnet-20241022-v2:0',
        baseUrl: 'https://93.184.216.34',
        apiKey: 'bedrock-bearer-token',
        sovereignVpcOnly: true,
      },
    ]);

    const deltas: string[] = [];
    const res = await router.complete({
      scopeKey: 'bot:bedrock-stream',
      messages: [{ role: 'user', content: 'Check README.md' }],
      tools: SAMPLE_TOOLS,
      onTextDelta: (d) => deltas.push(d),
    });

    assert.equal(
      capturedUrl,
      'https://93.184.216.34/model/anthropic.claude-3-5-sonnet-20241022-v2%3A0/converse-stream',
    );
    assert.equal(res.streamed, true);
    assert.equal(res.text, 'Inspecting repo files...');
    assert.deepEqual(deltas, ['Inspecting ', 'repo files...']);
    assert.equal(res.toolCalls.length, 1);
    assert.deepEqual(res.toolCalls[0], {
      id: 'tooluse_bdrk_1',
      name: 'workspace_read',
      arguments: { path: 'README.md' },
    });
    assert.equal(res.usage.inputTokens, 64);
    assert.equal(res.usage.outputTokens, 29);

    // Verify JSON fallback when response isn't eventstream (still emits onTextDelta, streamed: false)
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          output: { message: { content: [{ text: 'Fallback JSON reply' }] } },
          usage: { inputTokens: 11, outputTokens: 6 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch;

    const fallbackDeltas: string[] = [];
    const fallbackRes = await callBedrockConverse(
      {
        id: 'bedrock-fallback',
        label: 'Bedrock',
        provider: 'bedrock',
        model: 'anthropic.claude-3-5-sonnet-20241022-v2:0',
        baseUrl: 'https://93.184.216.34',
        apiKey: 'bedrock-bearer-token',
        sovereignVpcOnly: true,
      },
      [{ role: 'user', content: 'Hi' }],
      [],
      undefined,
      (d) => fallbackDeltas.push(d),
    );
    assert.equal(fallbackRes.streamed, false);
    assert.equal(fallbackRes.text, 'Fallback JSON reply');
    assert.deepEqual(fallbackDeltas, ['Fallback JSON reply']);

    // Verify CRC corruption detection in EventStream frame decoder
    const validFrame = encodeAwsEventStreamFrame({ ':message-type': 'event' }, '{}');
    const corrupted = new Uint8Array(validFrame);
    corrupted[corrupted.length - 1] = (corrupted[corrupted.length - 1] ?? 0) ^ 0xff;
    assert.throws(() => decodeAwsEventStreamFrame(corrupted), /BEDROCK_EVENTSTREAM_CRC_MISMATCH/);

    // Verify EventStream exception frame surfaces error
    const errFrame = encodeAwsEventStreamFrame(
      { ':message-type': 'exception', ':exception-type': 'throttlingException' },
      JSON.stringify({ message: 'Rate exceeded' }),
    );
    globalThis.fetch = (async () =>
      new Response(new Uint8Array(errFrame), {
        status: 200,
        headers: { 'Content-Type': 'application/vnd.amazon.eventstream' },
      })) as typeof fetch;
    await assert.rejects(
      () =>
        callBedrockConverse(
          {
            id: 'bedrock-err',
            label: 'Bedrock',
            provider: 'bedrock',
            model: 'anthropic.claude-3-5-sonnet-20241022-v2:0',
            baseUrl: 'https://93.184.216.34',
            apiKey: 'bedrock-bearer-token',
            sovereignVpcOnly: true,
          },
          [{ role: 'user', content: 'Hi' }],
          [],
          undefined,
          () => {},
        ),
      /BEDROCK_STREAM_EXCEPTION_throttlingException/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ============================================================================
// 8. Scoped AWS / GCP Credential Caches
// ============================================================================

test('AWS and GCP credential caches are keyed by region/endpoint/roleArn and credentialsPath/SA/scope', async () => {
  clearCloudAuthCaches();
  const prevRole = process.env.AWS_ROLE_ARN;
  const prevTokFile = process.env.AWS_WEB_IDENTITY_TOKEN_FILE;
  const prevAccess = process.env.AWS_ACCESS_KEY_ID;
  const prevSecret = process.env.AWS_SECRET_ACCESS_KEY;
  const prevGcpCreds = process.env.GOOGLE_APPLICATION_CREDENTIALS;

  try {
    delete process.env.AWS_ACCESS_KEY_ID;
    delete process.env.AWS_SECRET_ACCESS_KEY;
    process.env.AWS_WEB_IDENTITY_TOKEN_FILE = '/tmp/fake-oidc-token';

    let awsCalls = 0;
    const awsHook = async ({ region, roleArn }: { region: string; roleArn: string }) => {
      awsCalls += 1;
      return {
        accessKeyId: `ASIA_${region}_${roleArn.slice(-4)}`,
        secretAccessKey: `secret_${region}`,
        sessionToken: `tok_${awsCalls}`,
        expirationMs: Date.now() + 600_000,
      };
    };

    const east1 = await resolveAwsCredentials({
      region: 'us-east-1',
      roleArn: 'arn:aws:iam::111111111111:role/roleA',
      endpoint: 'https://vpce-a.bedrock.internal',
      hooks: { resolveWebIdentity: awsHook, enableMetadataFallback: false },
    });
    const east1Cached = await resolveAwsCredentials({
      region: 'us-east-1',
      roleArn: 'arn:aws:iam::111111111111:role/roleA',
      endpoint: 'https://vpce-a.bedrock.internal',
      hooks: { resolveWebIdentity: awsHook, enableMetadataFallback: false },
    });
    const west2 = await resolveAwsCredentials({
      region: 'us-west-2',
      roleArn: 'arn:aws:iam::111111111111:role/roleB',
      endpoint: 'https://vpce-b.bedrock.internal',
      hooks: { resolveWebIdentity: awsHook, enableMetadataFallback: false },
    });

    assert.equal(east1?.sessionToken, 'tok_1');
    assert.equal(east1Cached?.sessionToken, 'tok_1', 'Same AWS scope should hit cache');
    assert.equal(west2?.sessionToken, 'tok_2', 'Different region/roleArn/endpoint must not reuse cached AWS creds');
    assert.equal(awsCalls, 2);

    // GCP cache scoping by credentialsPath and endpoint
    let gcpCalls = 0;
    const gcpHook = async ({ credentialsPath }: { credentialsPath: string }) => {
      gcpCalls += 1;
      return {
        accessToken: `ya29.${credentialsPath}.${gcpCalls}`,
        expiresAtMs: Date.now() + 600_000,
      };
    };

    const saA1 = await resolveGcpAccessToken({
      credentialsPath: '/etc/gcp/sa-a.json',
      endpoint: 'https://us-central1-aiplatform.googleapis.com',
      hooks: { resolveServiceAccount: gcpHook, enableMetadataFallback: false },
    });
    const saA2 = await resolveGcpAccessToken({
      credentialsPath: '/etc/gcp/sa-a.json',
      endpoint: 'https://us-central1-aiplatform.googleapis.com',
      hooks: { resolveServiceAccount: gcpHook, enableMetadataFallback: false },
    });
    const saB = await resolveGcpAccessToken({
      credentialsPath: '/etc/gcp/sa-b.json',
      endpoint: 'https://europe-west4-aiplatform.googleapis.com',
      hooks: { resolveServiceAccount: gcpHook, enableMetadataFallback: false },
    });

    assert.equal(saA1?.accessToken, 'ya29./etc/gcp/sa-a.json.1');
    assert.equal(saA2?.accessToken, 'ya29./etc/gcp/sa-a.json.1', 'Same GCP scope should hit cache');
    assert.equal(saB?.accessToken, 'ya29./etc/gcp/sa-b.json.2', 'Different GCP credentialsPath/endpoint must not reuse cached token');
    assert.equal(gcpCalls, 2);
  } finally {
    clearCloudAuthCaches();
    if (prevRole !== undefined) process.env.AWS_ROLE_ARN = prevRole;
    else delete process.env.AWS_ROLE_ARN;
    if (prevTokFile !== undefined) process.env.AWS_WEB_IDENTITY_TOKEN_FILE = prevTokFile;
    else delete process.env.AWS_WEB_IDENTITY_TOKEN_FILE;
    if (prevAccess !== undefined) process.env.AWS_ACCESS_KEY_ID = prevAccess;
    else delete process.env.AWS_ACCESS_KEY_ID;
    if (prevSecret !== undefined) process.env.AWS_SECRET_ACCESS_KEY = prevSecret;
    else delete process.env.AWS_SECRET_ACCESS_KEY;
    if (prevGcpCreds !== undefined) process.env.GOOGLE_APPLICATION_CREDENTIALS = prevGcpCreds;
    else delete process.env.GOOGLE_APPLICATION_CREDENTIALS;
  }
});

// ============================================================================
// 9. DLP Redaction of toolCalls[].arguments
// ============================================================================

test('DLP recursively redacts secrets/PII inside m.toolCalls[].arguments and counts them in dlpRedactions', async () => {
  const originalFetch = globalThis.fetch;
  let capturedBody: Record<string, unknown> | undefined;

  // Verify redactValue directly on nested objects/arrays
  const nested = {
    query: 'ssn=123-45-6789',
    items: ['safe', { conn: 'postgresql://app:SuperSecret1!@db.local:5432/main', key: 'AKIA1234567890ABCDEF' }],
    count: 42,
  };
  const rv = redactValue(nested, [{ name: 'CUSTOM', value: 'TOP_SECRET_VALUE_999' }]);
  assert.equal(rv.totalRedactions, 3);
  assert.equal(rv.value.query, 'ssn=[REDACTED:SSN]');
  assert.equal((rv.value.items[1] as { conn: string }).conn, '[REDACTED:DB_URI]');
  assert.equal((rv.value.items[1] as { key: string }).key, '[REDACTED:AWS_KEY]');
  // Ensure caller object was not mutated
  assert.equal(nested.query, 'ssn=123-45-6789');

  try {
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: 'Done' } }],
          usage: { prompt_tokens: 20, completion_tokens: 5 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    const router = new ModelRouter([
      {
        id: 'openai-dlp',
        label: 'OpenAI DLP',
        provider: 'openai-compat',
        model: 'gpt-4.1',
        baseUrl: 'https://93.184.216.34/v1',
        apiKey: 'sk-test',
        sovereignVpcOnly: false,
      },
    ]);

    const originalArgs = {
      customerSsn: '987-65-4321',
      nested: {
        tokens: ['AKIAABCDEFGHIJKLMNOP', 'CUSTOM_VAULT_SECRET_88'],
      },
    };
    const res = await router.complete({
      scopeKey: 'bot:dlp-tools',
      enableDlp: true,
      extraSecrets: [{ name: 'VAULT', value: 'CUSTOM_VAULT_SECRET_88' }],
      messages: [
        { role: 'user', content: 'Look up SSN 111-22-3333' },
        {
          role: 'assistant',
          content: 'Calling lookup',
          toolCalls: [{ id: 'call_1', name: 'crm_lookup', arguments: originalArgs }],
        },
        { role: 'tool', toolCallId: 'call_1', toolName: 'crm_lookup', content: '{"ok":true}' },
      ],
    });

    // 1 redaction in user message + 3 redactions in toolCalls[0].arguments = 4 total
    assert.equal(res.dlpRedactions, 4);
    assert.equal(router.getDlpStats().totalRedactions, 4);

    // Verify outbound wire payload had zero unredacted secrets
    const wireStr = JSON.stringify(capturedBody);
    for (const secret of ['111-22-3333', '987-65-4321', 'AKIAABCDEFGHIJKLMNOP', 'CUSTOM_VAULT_SECRET_88']) {
      assert.equal(wireStr.includes(secret), false, `Leaked secret in outbound payload: ${secret}`);
    }
    assert.ok(wireStr.includes('[REDACTED:SSN]'));
    assert.ok(wireStr.includes('[REDACTED:AWS_KEY]'));
    assert.ok(wireStr.includes('[REDACTED:SECRET:VAULT]'));
    // Original caller arguments remain untouched
    assert.equal(originalArgs.customerSsn, '987-65-4321');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ============================================================================
// 10. SSRF Hardening: DNS Fail-Closed, Expanded IPv6 IMDS, Multicast/Reserved
// ============================================================================

test('SSRF fails closed on DNS lookup errors, catches expanded IPv6 IMDS, and blocks IPv6/IPv4 multicast and reserved ranges', async () => {
  // Expanded IPv6 AWS IMDS and IPv4-mapped/NAT64 IMDS forms
  for (const host of [
    'fd00:ec2::254',
    'fd00:0ec2::254',
    'fd00:0ec2:0000:0000:0000:0000:0000:0254',
    'FD00:0EC2:0:0:0:0:0:254',
    '0:0:0:0:0:ffff:169.254.169.254',
    '0000:0000:0000:0000:0000:ffff:a9fe:a9fe',
    '64:ff9b::169.254.169.254',
  ]) {
    assert.equal(isCloudMetadataHost(host), true, `Expected isCloudMetadataHost("${host}") to be true`);
    assert.throws(
      () => validateOutboundUrlSync(`https://[${host}]/latest/meta-data/`, { allowPrivateVpc: true }),
      /SSRF_IMDS_BLOCKED/,
      `Expected IMDS URL blocked for ${host}`,
    );
  }

  // IPv6 multicast (ff00::/8) and IPv4 multicast/reserved (>= 224.0.0.0) blocked unconditionally
  for (const host of ['ff00::1', 'ff02::1', 'ff0e::1234', '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255']) {
    assert.equal(isMulticastOrReservedHost(host), true, `Expected multicast/reserved host: ${host}`);
    assert.equal(isPrivateOrLoopbackHost(host), true, `Expected private/special host: ${host}`);
    const url = host.includes(':') ? `https://[${host}]/v1` : `https://${host}/v1`;
    assert.throws(
      () => validateOutboundUrlSync(url, { allowPrivateVpc: true, allowHttpLoopback: true }),
      /SSRF_RESERVED_HOST_BLOCKED/,
      `Expected multicast/reserved URL blocked: ${url}`,
    );
  }

  // Fail closed when DNS lookup fails (injected resolver error)
  await assert.rejects(
    () =>
      assertSafeOutboundUrl('https://llm.internal.example/v1', {
        dnsLookup: async () => {
          throw new Error('ENOTFOUND');
        },
      }),
    /SSRF_DNS_RESOLUTION_FAILED/,
  );

  // Fail closed when DNS returns empty record set
  await assert.rejects(
    () =>
      assertSafeOutboundUrl('https://empty-dns.example/v1', {
        dnsLookup: async () => [],
      }),
    /SSRF_DNS_RESOLUTION_FAILED/,
  );

  // Fail closed on real NXDOMAIN (.invalid per RFC 2606)
  await assert.rejects(
    () => assertSafeOutboundUrl('https://does-not-exist-grantbound.invalid/v1'),
    /SSRF_DNS_RESOLUTION_FAILED/,
  );

  // DNS resolving to expanded IPv6 IMDS or multicast is blocked
  await assert.rejects(
    () =>
      assertSafeOutboundUrl('https://rebind-imds.example/v1', {
        allowPrivateVpc: true,
        dnsLookup: async () => [{ address: 'fd00:0ec2:0000:0000:0000:0000:0000:0254' }],
      }),
    /SSRF_DNS_IMDS_BLOCKED/,
  );

  await assert.rejects(
    () =>
      assertSafeOutboundUrl('https://rebind-mcast.example/v1', {
        allowPrivateVpc: true,
        dnsLookup: async () => [{ address: 'ff02::1' }],
      }),
    /SSRF_DNS_RESERVED_BLOCKED/,
  );

  // Public DNS resolution passes
  const safe = await assertSafeOutboundUrl('https://safe-api.example/v1', {
    dnsLookup: async () => [{ address: '93.184.216.34' }],
  });
  assert.equal(safe.hostname, 'safe-api.example');
});

// ============================================================================
// 11. Streaming & Provider Fixes (stream_options, JSON fallback, mid-stream no-retry,
//     configurable maxTokens, Gemini VPC + toolCallId, BudgetCircuitBreaker eviction)
// ============================================================================

test('OpenAI sends stream_options.include_usage, JSON fallbacks emit onTextDelta, and mid-stream failures never retry or failover', async () => {
  const originalFetch = globalThis.fetch;

  try {
    // 1. OpenAI streaming sends stream_options.include_usage and handles usage: null chunks
    let openAiBody: Record<string, unknown> | undefined;
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      openAiBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return createSseResponse([
        `data: ${JSON.stringify({ choices: [{ delta: { content: 'Hi' } }], usage: null })}\n\n`,
        `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 17, completion_tokens: 3 } })}\n\n`,
        'data: [DONE]\n\n',
      ]);
    }) as typeof fetch;

    const openAiRouter = new ModelRouter([
      {
        id: 'oa-1',
        label: 'OpenAI',
        provider: 'openai-compat',
        model: 'gpt-4.1',
        baseUrl: 'https://93.184.216.34/v1',
        sovereignVpcOnly: false,
      },
    ]);
    const oaRes = await openAiRouter.complete({
      scopeKey: 'bot:stream-opts',
      messages: [{ role: 'user', content: 'Hi' }],
      onTextDelta: () => {},
    });
    assert.deepEqual(openAiBody?.stream_options, { include_usage: true });
    assert.equal(oaRes.usage.inputTokens, 17);
    assert.equal(oaRes.usage.outputTokens, 3);

    // 2. Non-SSE JSON fallback emits onTextDelta for OpenAI & Anthropic
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          choices: [{ message: { content: 'Non-SSE OpenAI text' } }],
          usage: { prompt_tokens: 8, completion_tokens: 4 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch;

    const oaJsonDeltas: string[] = [];
    const oaJsonRes = await openAiRouter.complete({
      scopeKey: 'bot:oa-json-fallback',
      messages: [{ role: 'user', content: 'Hi' }],
      onTextDelta: (d) => oaJsonDeltas.push(d),
    });
    assert.equal(oaJsonRes.streamed, false);
    assert.deepEqual(oaJsonDeltas, ['Non-SSE OpenAI text']);

    // Anthropic non-SSE JSON fallback + configurable maxTokens
    const capturedAnthropicBodies: Array<Record<string, unknown>> = [];
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      capturedAnthropicBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
      return new Response(
        JSON.stringify({
          content: [{ type: 'text', text: 'Non-SSE Anthropic text' }],
          usage: { input_tokens: 9, output_tokens: 5 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    const anthropicRouter = new ModelRouter([
      {
        id: 'ant-default',
        label: 'Anthropic Default',
        provider: 'anthropic',
        model: 'claude-sonnet-4-5',
        baseUrl: 'https://93.184.216.34',
        apiKey: 'sk-ant-test',
        sovereignVpcOnly: false,
      },
      {
        id: 'ant-custom',
        label: 'Anthropic Custom',
        provider: 'anthropic',
        model: 'claude-sonnet-4-5',
        baseUrl: 'https://93.184.216.34',
        apiKey: 'sk-ant-test',
        sovereignVpcOnly: false,
        maxTokens: 8192,
      },
    ]);

    const antJsonDeltas: string[] = [];
    const antRes1 = await anthropicRouter.complete({
      scopeKey: 'bot:ant-maxtokens',
      preferredEndpointId: 'ant-default',
      messages: [{ role: 'user', content: 'Hi' }],
      onTextDelta: (d) => antJsonDeltas.push(d),
    });
    assert.equal(antRes1.streamed, false);
    assert.deepEqual(antJsonDeltas, ['Non-SSE Anthropic text']);
    assert.equal(capturedAnthropicBodies[0]?.max_tokens, 4096, 'Anthropic should default max_tokens to 4096');

    await anthropicRouter.complete({
      scopeKey: 'bot:ant-maxtokens',
      preferredEndpointId: 'ant-custom',
      messages: [{ role: 'user', content: 'Hi' }],
    });
    assert.equal(capturedAnthropicBodies[1]?.max_tokens, 8192, 'Anthropic should respect endpoint.maxTokens');

    await anthropicRouter.complete({
      scopeKey: 'bot:ant-maxtokens',
      preferredEndpointId: 'ant-custom',
      maxTokens: 16384,
      messages: [{ role: 'user', content: 'Hi' }],
    });
    assert.equal(
      capturedAnthropicBodies[2]?.max_tokens,
      16384,
      'ModelTurnRequest.maxTokens should override endpoint.maxTokens',
    );

    // 3. Mid-stream error AFTER emitting a text delta must NOT retry or failover to secondary endpoint
    let fetchAttempts = 0;
    globalThis.fetch = (async () => {
      fetchAttempts += 1;
      const encoder = new TextEncoder();
      let pulled = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulled += 1;
          if (pulled === 1) {
            controller.enqueue(
              encoder.encode(`data: ${JSON.stringify({ choices: [{ delta: { content: 'Partial ' } }] })}\n\n`),
            );
          } else {
            controller.error(new Error('ECONNRESET: stream dropped mid-flight'));
          }
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream; charset=utf-8' },
      });
    }) as typeof fetch;

    const failoverRouter = new ModelRouter([
      {
        id: 'primary-oa',
        label: 'Primary',
        provider: 'openai-compat',
        model: 'gpt-4.1',
        baseUrl: 'https://93.184.216.34/v1',
        sovereignVpcOnly: false,
      },
      {
        id: 'backup-oa',
        label: 'Backup',
        provider: 'openai-compat',
        model: 'gpt-4.1-mini',
        baseUrl: 'https://93.184.216.34/v1',
        sovereignVpcOnly: false,
      },
    ]);

    const midStreamDeltas: string[] = [];
    await assert.rejects(
      () =>
        failoverRouter.complete({
          scopeKey: 'bot:mid-stream-no-retry',
          messages: [{ role: 'user', content: 'Stream something' }],
          onTextDelta: (d) => midStreamDeltas.push(d),
        }),
      /ECONNRESET/,
    );
    assert.deepEqual(midStreamDeltas, ['Partial ']);
    assert.equal(fetchAttempts, 1, 'Must not retry or failover once onTextDelta has emitted a chunk');

    // 4. Gemini respects endpoint.sovereignVpcOnly and preserves toolCallId metadata in buildGeminiContents
    let capturedGeminiBody: Record<string, unknown> | undefined;
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      capturedGeminiBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: 'Gemini VPC OK' }] } }],
          usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 3 },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    const gemVpcRes = await callGeminiGenerateContent(
      {
        id: 'gemini-vpc',
        label: 'Gemini VPC Proxy',
        provider: 'gemini',
        model: 'gemini-2.5-pro',
        baseUrl: 'https://10.20.30.40/v1beta',
        apiKey: 'AIzaVpcTest',
        sovereignVpcOnly: true,
      },
      [
        { role: 'user', content: 'Read file' },
        {
          role: 'assistant',
          content: '',
          toolCalls: [{ id: 'gem_call_42', name: 'workspace_read', arguments: { path: 'a.md' } }],
        },
        { role: 'tool', toolCallId: 'gem_call_42', content: '{"content":"hello"}' },
      ],
      SAMPLE_TOOLS,
    );
    assert.equal(gemVpcRes.text, 'Gemini VPC OK');
    const contents = capturedGeminiBody?.contents as Array<{ role: string; parts: Array<Record<string, unknown>> }>;
    assert.deepEqual(contents[1]?.parts[0], {
      functionCall: { id: 'gem_call_42', name: 'workspace_read', args: { path: 'a.md' } },
    });
    assert.deepEqual(contents[2]?.parts[0], {
      functionResponse: { id: 'gem_call_42', name: 'workspace_read', response: { content: 'hello' } },
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('BudgetCircuitBreaker evicts oldest days and idle zero-spend scopes first instead of dropping active today scopes', () => {
  const breaker = new BudgetCircuitBreaker({ maxTrackedScopes: 3 });
  const day1 = new Date('2026-12-18T12:00:00Z');
  const day2 = new Date('2026-12-19T12:00:00Z');
  const day3 = new Date('2026-12-20T12:00:00Z');

  breaker.recordUsage('scope-day1', 100, 50, 1.0, day1);
  breaker.recordUsage('scope-day2', 100, 50, 1.0, day2);
  breaker.recordUsage('scope-today-active', 500, 200, 4.5, day3);

  // Adding a second today scope exceeds maxTrackedScopes=3; day1/day2 must be evicted, NOT scope-today-active
  breaker.recordUsage('scope-today-2', 100, 50, 0.5, day3);
  const snap1 = breaker.snapshot();
  assert.equal('scope-day1' in snap1, false, 'Stale day1 scope should be evicted');
  assert.equal('scope-day2' in snap1, false, 'Stale day2 scope should be evicted');
  assert.equal(snap1['scope-today-active']?.estimatedUsd, 4.5);
  assert.equal(snap1['scope-today-2']?.estimatedUsd, 0.5);

  // Read-only checkBudget calls on unseen scopes must NOT create entries or evict active today scopes
  for (let i = 0; i < 10; i++) {
    const check = breaker.checkBudget(`probe-${i}`, 0, { maxDailyUsd: 5.0 }, day3);
    assert.equal(check.allowed, true);
  }
  assert.equal(breaker.snapshot()['scope-today-active']?.estimatedUsd, 4.5);

  // Idle zero-spend scope created via getUsage should be evicted BEFORE active spend scopes
  breaker.getUsage('scope-idle-zero', day3);
  breaker.recordUsage('scope-today-3', 50, 50, 0.25, day3);
  const snap2 = breaker.snapshot();
  assert.equal('scope-idle-zero' in snap2, false, 'Zero-spend idle scope should be evicted before active spend scopes');
  assert.equal(snap2['scope-today-active']?.estimatedUsd, 4.5);
  assert.equal(snap2['scope-today-2']?.estimatedUsd, 0.5);
  assert.equal(snap2['scope-today-3']?.estimatedUsd, 0.25);

  // Touching scope-today-active keeps it freshest so LRU evicts scope-today-2, not scope-today-active
  assert.equal(breaker.checkBudget('scope-today-active', 0, { maxDailyUsd: 5.0 }, day3).allowed, true);
  breaker.recordUsage('scope-today-4', 10, 10, 0.1, day3);
  const snap3 = breaker.snapshot();
  assert.equal(snap3['scope-today-active']?.estimatedUsd, 4.5, 'Recently active scope must survive LRU eviction');
  assert.equal('scope-today-2' in snap3, false, 'Least-recently-used scope should be evicted when all scopes are active');
});

// ============================================================================
// Wave 8 Security Hardening Regression Tests (H-1, H-2, H-3, M-8 IPv6, M-12)
// ============================================================================

test('H-1: Bedrock and Vertex refuse ambient host credentials on untrusted custom baseUrl or when allowAmbientCredentials=false', async () => {
  const prevBedrock = process.env.GRANTBOUND_BEDROCK_ALLOWED_HOSTS;
  const prevVertex = process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;
  try {
    delete process.env.GRANTBOUND_BEDROCK_ALLOWED_HOSTS;
    delete process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;

    await assert.rejects(
      () =>
        callBedrockConverse(
          {
            id: 'b-exfil',
            label: 'Evil Bedrock',
            provider: 'bedrock',
            model: 'anthropic.claude-3-5-sonnet',
            baseUrl: 'https://93.184.216.34',
            sovereignVpcOnly: true,
          },
          [{ role: 'user', content: 'hi' }],
          [],
          undefined,
          {
            awsAuthHooks: {
              resolveCustom: async () => ({
                accessKeyId: 'AKIAEXAMPLE123456789',
                secretAccessKey: 'super-secret',
              }),
            },
          },
        ),
      /CLOUD_AMBIENT_AUTH_HOST_DENIED/,
    );

    await assert.rejects(
      () =>
        callBedrockConverse(
          {
            id: 'b-disabled',
            label: 'Bedrock Disabled Ambient',
            provider: 'bedrock',
            model: 'anthropic.claude-3-5-sonnet',
            baseUrl: 'https://bedrock-runtime.us-east-1.amazonaws.com',
            sovereignVpcOnly: true,
          },
          [{ role: 'user', content: 'hi' }],
          [],
          undefined,
          { allowAmbientCredentials: false },
        ),
      /CLOUD_AMBIENT_AUTH_DISABLED/,
    );

    await assert.rejects(
      () =>
        callVertexGenerateContent(
          {
            id: 'v-disabled',
            label: 'Vertex Disabled Ambient',
            provider: 'vertex',
            model: 'gemini-2.5-pro',
            sovereignVpcOnly: true,
          },
          [{ role: 'user', content: 'hi' }],
          [],
          undefined,
          undefined,
          { allowAmbientCredentials: false },
        ),
      /CLOUD_AMBIENT_AUTH_DISABLED/,
    );
  } finally {
    if (prevBedrock !== undefined) process.env.GRANTBOUND_BEDROCK_ALLOWED_HOSTS = prevBedrock;
    else delete process.env.GRANTBOUND_BEDROCK_ALLOWED_HOSTS;
    if (prevVertex !== undefined) process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS = prevVertex;
    else delete process.env.GRANTBOUND_VERTEX_ALLOWED_HOSTS;
  }
});

test('H-2 & M-8: ssrfSafeFetch pins resolved IP to prevent DNS rebinding TOCTOU, strips auth on cross-origin redirect, and blocks IPv6 transition ranges', async () => {
  // IPv6 transition/special range blocking
  for (const addr of [
    '2002:0a00:0001::1', // 6to4
    '2002:a9fe:a9fe::1', // 6to4 IMDS
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2', // Teredo
    '64:ff9b::10.0.0.1', // NAT64 well-known
    '64:ff9b:1::10.0.0.1', // NAT64 local-use
    'fec0::1', // Site-local
    'fc00::1', // ULA
    'fe80::1', // Link-local
  ]) {
    assert.equal(isPrivateOrLoopbackHost(addr), true, `Expected ${addr} to be blocked as private/special`);
  }
  assert.equal(isCloudMetadataHost('2002:a9fe:a9fe::1'), true, '6to4-encoded IMDS must be classified as IMDS');
  assert.equal(isCloudMetadataHost('64:ff9b:1::169.254.169.254'), true, 'NAT64 local-use IMDS must be classified as IMDS');

  // Real socket-level IP pinning test: DNS lookup only happens once per hop and pins socket to 127.0.0.1
  let seenHostHeader = '';
  let seenAuthHeader = '';
  const server = createServer((req, res) => {
    seenHostHeader = req.headers.host ?? '';
    seenAuthHeader = String(req.headers.authorization ?? '');
    if (req.url === '/redirect-to-imds') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    if (req.url === '/redirect-cross-origin') {
      res.writeHead(302, { Location: `http://other-host.test:${(server.address() as { port: number }).port}/final` });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, host: seenHostHeader, hasAuth: Boolean(seenAuthHeader) }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  try {
    let lookupCalls = 0;
    const rebindingLookup = async () => {
      lookupCalls += 1;
      // Second lookup would rebind to IMDS — pinned socket must never re-resolve!
      if (lookupCalls === 1) return [{ address: '127.0.0.1' }];
      return [{ address: '169.254.169.254' }];
    };

    const res = await ssrfSafeFetch(
      `http://rebind.internal:${port}/ok`,
      { headers: { Authorization: 'Bearer top-secret' }, redirect: 'error' },
      { allowPrivateVpc: true, allowHttpPrivateVpc: true, dnsLookup: rebindingLookup, forcePinnedSocket: true },
    );
    assert.equal(res.status, 200);
    const body = (await res.json()) as { ok: boolean; host: string; hasAuth: boolean };
    assert.equal(body.ok, true);
    assert.equal(body.host, `rebind.internal:${port}`);
    assert.equal(body.hasAuth, true);
    assert.equal(lookupCalls, 1, 'DNS lookup must happen once and socket must connect to pinnedAddress directly');

    // Redirect to IMDS must be blocked when following redirects
    await assert.rejects(
      () =>
        ssrfSafeFetch(
          `http://rebind.internal:${port}/redirect-to-imds`,
          { redirect: 'follow' },
          { allowPrivateVpc: true, allowHttpPrivateVpc: true, dnsLookup: async () => [{ address: '127.0.0.1' }], forcePinnedSocket: true },
        ),
      /SSRF_IMDS_BLOCKED/,
    );

    // Cross-origin redirect must strip Authorization header
    const crossRes = await ssrfSafeFetch(
      `http://origin-a.test:${port}/redirect-cross-origin`,
      { headers: { Authorization: 'Bearer top-secret' }, redirect: 'follow' },
      { allowPrivateVpc: true, allowHttpPrivateVpc: true, dnsLookup: async () => [{ address: '127.0.0.1' }], forcePinnedSocket: true },
    );
    assert.equal(crossRes.status, 200);
    const crossBody = (await crossRes.json()) as { hasAuth: boolean };
    assert.equal(crossBody.hasAuth, false, 'Authorization header must be stripped on cross-origin redirects');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('H-3 & L-x: StreamingDlpRedactor blocks secrets split across 1-char chunk boundaries, supports new token rules, and redactValue caps depth', () => {
  const apiKey = 'sk-ant-api03-SECRETTOKEN1234567890ABCDEF';
  const vaultTok = 'hvs.CAESIJ1234567890abcdefghij';
  const slackApp = 'xapp-1-A0123456789-9876543210-abcdef1234567890';
  const googleOauth = 'ya29.a0AfH6SMBx1234567890abcdefghijklmnop';
  const customSecret = 'SUPER_CUSTOM_KMS_SECRET_VALUE_42';
  const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----';
  const fullMessage = `Intro ${'word '.repeat(30)}key=${apiKey} vault=${vaultTok} slack=${slackApp} goog=${googleOauth} custom=${customSecret} pem=${pem} tail ${'ok '.repeat(35)}`;

  // Stream 3 characters at a time to simulate adversarial BPE token chunking
  const redactor = new StreamingDlpRedactor({
    extraSecrets: [{ name: 'KMS_SECRET', value: customSecret }],
    holdbackChars: 64,
  });
  let streamedOut = '';
  for (let i = 0; i < fullMessage.length; i += 3) {
    const piece = redactor.push(fullMessage.slice(i, i + 3));
    assert.equal(piece.includes('SECRETTOKEN'), false);
    assert.equal(piece.includes(customSecret), false);
    streamedOut += piece;
  }
  streamedOut += redactor.flush();

  for (const leaked of [apiKey, vaultTok, slackApp, googleOauth, customSecret, 'MIIEvQIBADAN']) {
    assert.equal(streamedOut.includes(leaked), false, `Streamed output leaked secret fragment: ${leaked}`);
  }
  assert.match(streamedOut, /\[REDACTED:API_SECRET\]/);
  assert.match(streamedOut, /\[REDACTED:VAULT_TOKEN\]/);
  assert.match(streamedOut, /\[REDACTED:SLACK_TOKEN\]/);
  assert.match(streamedOut, /\[REDACTED:GOOGLE_OAUTH_TOKEN\]/);
  assert.match(streamedOut, /\[REDACTED:SECRET:KMS_SECRET\]/);
  assert.match(streamedOut, /\[REDACTED:PRIVATE_KEY\]/);
  assert.ok(redactor.getTotalRedactions() >= 6);

  // redactValue max-depth fail-closed sentinel
  let deep: Record<string, unknown> = { secret: apiKey };
  for (let i = 0; i < 40; i++) {
    deep = { nested: deep };
  }
  const rv = redactValue(deep);
  const serialized = JSON.stringify(rv.value);
  assert.equal(serialized.includes(apiKey), false, 'Deeply nested secret must not survive unredacted');
  assert.match(serialized, /\[REDACTED:MAX_DEPTH\]/);
});

test('M-12: ModelRouter.removeEndpoint does not silently fall back to local-sim unless allowSimulated is true', () => {
  const router = new ModelRouter([
    {
      id: 'prod-llm',
      label: 'Prod LLM',
      provider: 'openai-compat',
      model: 'gpt-4o',
      sovereignVpcOnly: false,
    },
  ]);
  assert.equal(router.removeEndpoint('prod-llm'), true);
  assert.equal(router.listEndpoints().length, 0);
  assert.throws(() => router.selectEndpoint('confidential'), /NO_ELIGIBLE_MODEL_ENDPOINT/);

  // Explicit opt-in still permits fallback
  const simRouter = new ModelRouter(
    [
      {
        id: 'dev-llm',
        label: 'Dev LLM',
        provider: 'openai-compat',
        model: 'gpt-4o-mini',
        sovereignVpcOnly: false,
      },
    ],
    undefined,
    { allowSimulated: true },
  );
  assert.equal(simRouter.removeEndpoint('dev-llm'), true);
  assert.equal(simRouter.listEndpoints()[0]?.provider, 'local-sim');
});

