import test from 'node:test';
import assert from 'node:assert/strict';
import { createVerify, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ModelRouter,
  assertSafeOutboundUrl,
  callBedrockConverse,
  callGeminiGenerateContent,
  callVertexGenerateContent,
  clearCloudAuthCaches,
  createServiceAccountJwtAssertion,
  redactText,
  resolveAwsCredentials,
  resolveGcpAccessToken,
  signAwsSigV4Headers,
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
  const originalFetch = globalThis.fetch;
  let capturedVertexAuth = '';

  try {
    process.env.GOOGLE_APPLICATION_CREDENTIALS = saFile;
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
