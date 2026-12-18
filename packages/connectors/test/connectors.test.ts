import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import {
  assertSafeMcpUrlWithDns,
  ConnectorRegistry,
  invokeCustomMcpTool,
  KmsSecretBroker,
} from '../src/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('KmsSecretBroker fails closed with KMS_CONFIG_INVALID when cloud/Vault config is missing and enforces KMS_ASYNC_REQUIRED', () => {
  assert.throws(() => new KmsSecretBroker({ provider: 'local-aes256' }), /KMS_CONFIG_INVALID/);
  assert.throws(() => new KmsSecretBroker({ provider: 'hashicorp-vault', vaultAddr: 'https://vault.corp' }), /KMS_CONFIG_INVALID/);
  assert.throws(() => new KmsSecretBroker({ provider: 'aws-kms', keyId: 'arn:aws:kms:us-east-1:1:key/k', masterKey: 'fake' }), /KMS_CONFIG_INVALID/);
  assert.throws(() => new KmsSecretBroker({ provider: 'gcp-kms', gcpKeyResourceName: 'projects/p/locations/l/keyRings/r/cryptoKeys/k' }), /KMS_CONFIG_INVALID/);
  assert.throws(() => new KmsSecretBroker({ provider: 'azure-keyvault', azureVaultUrl: 'https://myvault.vault.azure.net' }), /KMS_CONFIG_INVALID/);

  const vault = new KmsSecretBroker({
    provider: 'hashicorp-vault',
    vaultAddr: 'https://vault.corp.local:8200',
    vaultToken: 'hvs.test-token',
    transitKey: 'workforce-cmek',
  });
  assert.throws(() => vault.setSecret('acme', 'TOK', 'secret', ['*']), /KMS_ASYNC_REQUIRED/);
  assert.throws(() => vault.resolveSecretForTarget('acme', 'TOK', 'mcp:slack'), /KMS_ASYNC_REQUIRED/);
});

test('KmsSecretBroker performs real HashiCorp Vault Transit envelope wrap and unwrap', async () => {
  const wrappedStore = new Map<string, string>();
  const calls: Array<{ url: string; headers: Record<string, string> }> = [];

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({ url, headers });
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;

    if (url.endsWith('/v1/transit/encrypt/workforce-cmek')) {
      assert.equal(headers['X-Vault-Token'], 'hvs.token-123');
      const ct = `vault:v1:wrapped_${Buffer.from(body.plaintext ?? '', 'base64').toString('hex')}`;
      wrappedStore.set(ct, body.plaintext ?? '');
      return jsonResponse({ data: { ciphertext: ct } });
    }
    if (url.endsWith('/v1/transit/decrypt/workforce-cmek')) {
      assert.equal(headers['X-Vault-Token'], 'hvs.token-123');
      const pt = wrappedStore.get(body.ciphertext ?? '');
      return jsonResponse({ data: { plaintext: pt } });
    }
    return jsonResponse({ error: 'unexpected' }, 404);
  };

  const broker = new KmsSecretBroker({
    provider: 'hashicorp-vault',
    vaultAddr: 'https://vault.corp.local:8200',
    vaultToken: 'hvs.token-123',
    transitKey: 'workforce-cmek',
    fetchImpl: mockFetch,
  });

  await broker.setSecretAsync('acme', 'SLACK_BOT_TOKEN', 'xoxb-real-secret-value', ['mcp:slack']);
  const rec = broker.getSecretRecord('acme', 'SLACK_BOT_TOKEN');
  assert.ok(rec?.envelope.wrappedDek?.startsWith('vault:v1:wrapped_'));
  assert.notEqual(rec?.envelope.ciphertext, 'xoxb-real-secret-value');

  // Unauthorized target fails closed BEFORE calling Vault decrypt
  const callsBeforeDenied = calls.length;
  await assert.rejects(
    () => broker.resolveSecretForTargetAsync('acme', 'SLACK_BOT_TOKEN', 'workspace.bash'),
    /SECRET_NOT_AUTHORIZED/,
  );
  assert.equal(calls.length, callsBeforeDenied);

  // Authorized target unwraps DEK via Vault and decrypts plaintext
  const plain = await broker.resolveSecretForTargetAsync('acme', 'SLACK_BOT_TOKEN', 'mcp:slack');
  assert.equal(plain, 'xoxb-real-secret-value');
  assert.equal(calls.length, 2);
});

test('KmsSecretBroker performs real AWS KMS SigV4 GenerateDataKey + Decrypt envelope encryption', async () => {
  const dekMap = new Map<string, string>();
  const targetsSeen: string[] = [];

  const mockFetch: typeof fetch = async (_input, init) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const target = headers['X-Amz-Target'] ?? '';
    targetsSeen.push(target);
    assert.match(headers['Authorization'] ?? '', /^AWS4-HMAC-SHA256 Credential=AKIA_TEST\/\d{8}\/us-east-1\/kms\/aws4_request/);
    assert.equal(headers['x-amz-security-token'], 'sts-session-tok');
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;

    if (target === 'TrentService.GenerateDataKey') {
      const dek = randomBytes(32).toString('base64');
      const blob = Buffer.from(`aws-wrapped:${dek}`).toString('base64');
      dekMap.set(blob, dek);
      return jsonResponse({ Plaintext: dek, CiphertextBlob: blob, KeyId: body.KeyId });
    }
    if (target === 'TrentService.Decrypt') {
      const dek = dekMap.get(String(body.CiphertextBlob ?? ''));
      return jsonResponse({ Plaintext: dek });
    }
    return jsonResponse({}, 400);
  };

  const broker = new KmsSecretBroker({
    provider: 'aws-kms',
    keyId: 'arn:aws:kms:us-east-1:123456789012:key/abc',
    awsRegion: 'us-east-1',
    awsAccessKeyId: 'AKIA_TEST',
    awsSecretAccessKey: 'SECRET_TEST',
    awsSessionToken: 'sts-session-tok',
    fetchImpl: mockFetch,
  });

  await broker.setSecretAsync('acme', 'SF_KEY', 'sf-prod-token-99', ['mcp:salesforce']);
  const plain = await broker.resolveSecretForTargetAsync('acme', 'SF_KEY', 'mcp:salesforce');
  assert.equal(plain, 'sf-prod-token-99');
  assert.deepEqual(targetsSeen, ['TrentService.GenerateDataKey', 'TrentService.Decrypt']);
});

test('KmsSecretBroker performs real GCP Cloud KMS and Azure Key Vault envelope wrap/unwrap', async () => {
  // GCP Cloud KMS
  const gcpStore = new Map<string, { plaintext: string; aad: string }>();
  const gcpBroker = new KmsSecretBroker({
    provider: 'gcp-kms',
    gcpKeyResourceName: 'projects/acme/locations/us/keyRings/ring/cryptoKeys/cmek',
    gcpAccessToken: 'ya29.gcp-token',
    fetchImpl: async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      assert.equal(headers['Authorization'], 'Bearer ya29.gcp-token');
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;
      if (url.endsWith(':encrypt')) {
        const ct = Buffer.from(`gcp:${body.plaintext}`).toString('base64');
        gcpStore.set(ct, { plaintext: body.plaintext ?? '', aad: body.additionalAuthenticatedData ?? '' });
        return jsonResponse({ ciphertext: ct });
      }
      if (url.endsWith(':decrypt')) {
        const saved = gcpStore.get(body.ciphertext ?? '');
        assert.equal(saved?.aad, body.additionalAuthenticatedData);
        return jsonResponse({ plaintext: saved?.plaintext });
      }
      return jsonResponse({}, 404);
    },
  });
  await gcpBroker.setSecretAsync('acme', 'GCP_SECRET', 'gcp-secret-val', ['*']);
  assert.equal(await gcpBroker.resolveSecretForTargetAsync('acme', 'GCP_SECRET', 'mcp:jira'), 'gcp-secret-val');

  // Azure Key Vault
  const azStore = new Map<string, string>();
  const azBroker = new KmsSecretBroker({
    provider: 'azure-keyvault',
    azureVaultUrl: 'https://acme-vault.vault.azure.net',
    azureKeyName: 'workforce-key',
    azureAccessToken: 'eyJ.azure-token',
    fetchImpl: async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      assert.equal(headers['Authorization'], 'Bearer eyJ.azure-token');
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;
      if (url.includes('/wrapkey?api-version=7.4')) {
        const wrapped = Buffer.from(`az:${body.value}`).toString('base64url');
        azStore.set(wrapped, body.value ?? '');
        return jsonResponse({ value: wrapped, kid: 'https://acme-vault.vault.azure.net/keys/workforce-key/v1' });
      }
      if (url.includes('/unwrapkey?api-version=7.4')) {
        return jsonResponse({ value: azStore.get(body.value ?? '') });
      }
      return jsonResponse({}, 404);
    },
  });
  await azBroker.setSecretAsync('acme', 'AZ_SECRET', 'azure-secret-val', ['mcp:m365']);
  assert.equal(await azBroker.resolveSecretForTargetAsync('acme', 'AZ_SECRET', 'mcp:m365'), 'azure-secret-val');
});

test('assertSafeMcpUrlWithDns and invokeCustomMcpTool block DNS rebinding to IMDS and private RFC1918 IPs', async () => {
  await assert.rejects(
    () =>
      assertSafeMcpUrlWithDns('https://evil-rebind.example.com/mcp', {
        dnsLookup: async () => [{ address: '169.254.169.254' }],
      }),
    /MCP_SSRF_DNS_IMDS_BLOCKED/,
  );

  await assert.rejects(
    () =>
      assertSafeMcpUrlWithDns('https://internal-rebind.example.com/mcp', {
        dnsLookup: async () => [{ address: '10.0.4.12' }],
      }),
    /MCP_SSRF_DNS_PRIVATE_BLOCKED/,
  );

  let fetchCalled = false;
  await assert.rejects(
    () =>
      invokeCustomMcpTool({
        url: 'https://evil-rebind.example.com/mcp',
        toolName: 'search',
        dnsLookup: async () => [{ address: '192.168.1.50' }],
        fetchImpl: async () => {
          fetchCalled = true;
          return jsonResponse({ result: { ok: true } });
        },
      }),
    /MCP_SSRF_DNS_PRIVATE_BLOCKED/,
  );
  assert.equal(fetchCalled, false);

  // Public IP succeeds
  const res = await invokeCustomMcpTool({
    url: 'https://mcp.example.com/rpc',
    toolName: 'ticket_search',
    args: { q: 'vpn' },
    dnsLookup: async () => [{ address: '93.184.216.34' }],
    fetchImpl: async () => {
      fetchCalled = true;
      return jsonResponse({ jsonrpc: '2.0', id: '1', result: { tickets: 2 } });
    },
  });
  assert.equal(fetchCalled, true);
  assert.equal(res.tickets, 2);
});

test('ConnectorRegistry OAuth2/OBO token refresh lifecycle and fail-closed CONNECTOR_NOT_CONNECTED mode', async () => {
  let refreshCalls = 0;
  const mockFetch: typeof fetch = async (input, init) => {
    refreshCalls++;
    assert.equal(String(input), 'https://oauth.example.com/token');
    const body = String(init?.body ?? '');
    assert.match(body, /grant_type=refresh_token/);
    assert.match(body, /refresh_token=rt_initial/);
    assert.match(body, /client_id=client_abc/);
    return jsonResponse({
      access_token: 'at_refreshed_999',
      refresh_token: 'rt_rotated_999',
      expires_in: 3600,
    });
  };

  const reg = new ConnectorRegistry(undefined, { fetchImpl: mockFetch });
  reg.grantConnectorToBot('bot_1', 'salesforce');
  reg.connectUserOAuth('usr_alice', 'salesforce');

  // Even with legacy connectUserOAuth boolean, invoke() fails closed without real OAuth/API credentials
  await assert.rejects(
    () =>
      reg.invoke({
        connectorId: 'salesforce',
        toolName: 'salesforce.opportunity.read',
        userId: 'usr_alice',
        botId: 'bot_1',
      }),
    /CONNECTOR_NOT_CONNECTED/,
  );

  // Explicit allowSimulated: true works for demo mode
  const simRes = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'salesforce.opportunity.read',
    userId: 'usr_alice',
    botId: 'bot_1',
    allowSimulated: true,
  });
  assert.equal(simRes.simulated, true);
  assert.equal(simRes.credentialSource, 'none');

  // strictCredentials: true forbids even per-call allowSimulated: true
  const strictReg = new ConnectorRegistry(undefined, { strictCredentials: true, fetchImpl: mockFetch });
  strictReg.grantConnectorToBot('bot_1', 'slack');
  await assert.rejects(
    () =>
      strictReg.invoke({
        connectorId: 'slack',
        toolName: 'slack.channel.read',
        userId: 'usr_alice',
        botId: 'bot_1',
        allowSimulated: true,
      }),
    /CONNECTOR_NOT_CONNECTED/,
  );

  // Store an expired OAuth2 token -> getValidUserToken & invoke() automatically refresh it
  const now = Date.now();
  reg.storeUserToken('usr_alice', 'salesforce', {
    accessToken: 'at_expired',
    refreshToken: 'rt_initial',
    expiresAt: now - 10_000,
    tokenEndpoint: 'https://oauth.example.com/token',
    clientId: 'client_abc',
    scopes: ['api', 'refresh_token'],
  });

  const refreshed = await reg.getValidUserToken('usr_alice', 'salesforce', {
    nowMs: now,
    dnsLookup: async () => [{ address: '93.184.216.34' }],
  });
  assert.equal(refreshed, 'at_refreshed_999');
  assert.equal(refreshCalls, 1);

  // Subsequent invoke() uses cached refreshed token without re-refreshing
  const liveRes = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'salesforce.opportunity.read',
    userId: 'usr_alice',
    botId: 'bot_1',
    dnsLookup: async () => [{ address: '93.184.216.34' }],
  });
  assert.equal(liveRes.simulated, false);
  assert.equal(liveRes.credentialSource, 'user_oauth_token');
  assert.equal(refreshCalls, 1);

  // SCIM instant offboarding purges stored OAuth tokens as well
  reg.revokeAllUserConnections('usr_alice');
  assert.equal(await reg.getValidUserToken('usr_alice', 'salesforce'), undefined);
});
