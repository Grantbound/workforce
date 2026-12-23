import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import test from 'node:test';
import {
  assertReadOnlySnowflakeSql,
  assertSafeMcpUrl,
  assertSafeMcpUrlWithDns,
  ConnectorRegistry,
  fetchAzureManagedIdentityToken,
  fetchGcpMetadataToken,
  invokeBuiltInConnector,
  invokeCustomMcpTool,
  KmsSecretBroker,
  validateKmsEndpointUrl,
} from '../src/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const publicDns = async () => [{ address: '93.184.216.34' }];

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

test('KmsSecretBroker performs real HashiCorp Vault Transit envelope wrap and unwrap with contextMac binding', async () => {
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
  assert.ok(rec?.envelope.contextMac, 'Vault Transit envelope must include contextMac AAD binding');
  assert.notEqual(rec?.envelope.ciphertext, 'xoxb-real-secret-value');

  // Unauthorized target fails closed BEFORE calling Vault decrypt
  const callsBeforeDenied = calls.length;
  await assert.rejects(
    () => broker.resolveSecretForTargetAsync('acme', 'SLACK_BOT_TOKEN', 'workspace.bash'),
    /SECRET_NOT_AUTHORIZED/,
  );
  assert.equal(calls.length, callsBeforeDenied);

  // Authorized target unwraps DEK via Vault, verifies contextMac, and decrypts plaintext
  const plain = await broker.resolveSecretForTargetAsync('acme', 'SLACK_BOT_TOKEN', 'mcp:slack');
  assert.equal(plain, 'xoxb-real-secret-value');
  assert.equal(calls.length, 2);

  // Tampering with contextMac or moving the envelope to another org/secret fails closed with KMS_AAD_MISMATCH
  broker.importSecretRecord({
    ...rec!,
    name: 'TAMPERED_MAC',
    envelope: { ...rec!.envelope, contextMac: Buffer.from('bad-mac-value-000000000000000000').toString('base64') },
  });
  await assert.rejects(
    () => broker.resolveSecretForTargetAsync('acme', 'TAMPERED_MAC', 'mcp:slack'),
    /KMS_AAD_MISMATCH/,
  );

  // Stripping contextMac on Vault Transit envelope fails closed with KMS_AAD_MISMATCH
  const { contextMac: _stripped, ...envWithoutMac } = rec!.envelope;
  broker.importSecretRecord({
    ...rec!,
    name: 'STRIPPED_MAC',
    envelope: envWithoutMac,
  });
  await assert.rejects(
    () => broker.resolveSecretForTargetAsync('acme', 'STRIPPED_MAC', 'mcp:slack'),
    /KMS_AAD_MISMATCH/,
  );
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

test('KmsSecretBroker performs real GCP Cloud KMS and Azure Key Vault envelope wrap/unwrap + AAD context binding', async () => {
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
  await gcpBroker.setSecretAsync('acme', 'GCP_SECRET', 'gcp-secret-val', ['mcp:jira']);
  assert.equal(await gcpBroker.resolveSecretForTargetAsync('acme', 'GCP_SECRET', 'mcp:jira'), 'gcp-secret-val');

  // Azure Key Vault with contextMac enforcement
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
  const azRec = azBroker.getSecretRecord('acme', 'AZ_SECRET');
  assert.ok(azRec?.envelope.contextMac);
  assert.equal(await azBroker.resolveSecretForTargetAsync('acme', 'AZ_SECRET', 'mcp:m365'), 'azure-secret-val');

  // Re-binding Azure envelope to a different orgId fails contextMac AAD check
  azBroker.importSecretRecord({ ...azRec!, orgId: 'other-org' });
  await assert.rejects(
    () => azBroker.resolveSecretForTargetAsync('other-org', 'AZ_SECRET', 'mcp:m365'),
    /KMS_AAD_MISMATCH/,
  );
});

test('KmsSecretBroker unwraps migrated envelopes using env.provider, validates KMS URL SSRF, and resolves dynamic cloud tokens', async () => {
  // 1. SSRF validation on custom KMS/Vault endpoints
  assert.throws(
    () => validateKmsEndpointUrl('http://169.254.169.254', 'vaultAddr', { allowPrivateVpc: true }),
    /KMS_SSRF_IMDS_BLOCKED/,
  );
  assert.throws(
    () => validateKmsEndpointUrl('https://metadata.google.internal', 'gcpEndpoint', { allowPrivateVpc: true }),
    /KMS_SSRF_IMDS_BLOCKED/,
  );
  assert.throws(
    () => validateKmsEndpointUrl('https://10.0.0.8:443', 'awsEndpoint', { allowPrivateVpc: false }),
    /KMS_SSRF_PRIVATE_BLOCKED/,
  );
  assert.equal(
    validateKmsEndpointUrl('https://10.20.0.5:8200/', 'vaultAddr', { allowPrivateVpc: true }),
    'https://10.20.0.5:8200',
  );
  assert.throws(
    () =>
      new KmsSecretBroker({
        provider: 'hashicorp-vault',
        vaultAddr: 'https://169.254.169.254',
        vaultToken: 'hvs.tok',
        transitKey: 'k',
      }),
    /KMS_SSRF_IMDS_BLOCKED/,
  );

  // 2. Provider migration: encrypt under HashiCorp Vault AND local-aes256, then decrypt inside an AWS KMS primary broker
  const vaultStore = new Map<string, string>();
  const awsStore = new Map<string, string>();
  const combinedFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;
    if (url.includes('/v1/transit/encrypt/')) {
      const ct = `vault:v1:${body.plaintext}`;
      vaultStore.set(ct, body.plaintext ?? '');
      return jsonResponse({ data: { ciphertext: ct } });
    }
    if (url.includes('/v1/transit/decrypt/')) {
      return jsonResponse({ data: { plaintext: vaultStore.get(body.ciphertext ?? '') } });
    }
    if (headers['X-Amz-Target'] === 'TrentService.GenerateDataKey') {
      const dek = randomBytes(32).toString('base64');
      const blob = Buffer.from(`aws:${dek}`).toString('base64');
      awsStore.set(blob, dek);
      return jsonResponse({ Plaintext: dek, CiphertextBlob: blob, KeyId: body.KeyId });
    }
    if (headers['X-Amz-Target'] === 'TrentService.Decrypt') {
      return jsonResponse({ Plaintext: awsStore.get(body.CiphertextBlob ?? '') });
    }
    return jsonResponse({}, 404);
  };

  const legacyVaultBroker = new KmsSecretBroker({
    provider: 'hashicorp-vault',
    vaultAddr: 'https://10.20.0.5:8200',
    vaultToken: 'hvs.legacy',
    transitKey: 'legacy-key',
    fetchImpl: combinedFetch,
  });
  await legacyVaultBroker.setSecretAsync('acme', 'LEGACY_VAULT_SECRET', 'from-vault-v1', ['mcp:github']);
  const legacyVaultRec = legacyVaultBroker.getSecretRecord('acme', 'LEGACY_VAULT_SECRET')!;

  const legacyLocalBroker = new KmsSecretBroker({
    provider: 'local-aes256',
    masterKey: 'old-local-master',
  });
  legacyLocalBroker.setSecret('acme', 'LEGACY_LOCAL_SECRET', 'from-local-v1', ['mcp:slack']);
  const legacyLocalRec = legacyLocalBroker.getSecretRecord('acme', 'LEGACY_LOCAL_SECRET')!;

  // Migrated broker has primary provider = aws-kms, with secondary Vault + local masterKey configured for reading older envelopes
  const migratedBroker = new KmsSecretBroker({
    provider: 'aws-kms',
    keyId: 'arn:aws:kms:us-east-1:111122223333:key/new-primary',
    awsRegion: 'us-east-1',
    awsCredentialsProvider: async () => ({
      accessKeyId: 'ASIA_DYNAMIC',
      secretAccessKey: 'SECRET_DYNAMIC',
      sessionToken: 'TOKEN_DYNAMIC',
    }),
    vaultAddr: 'https://10.20.0.5:8200',
    vaultToken: 'hvs.legacy',
    transitKey: 'legacy-key',
    masterKey: 'old-local-master',
    fetchImpl: combinedFetch,
  });
  migratedBroker.importSecretRecord(legacyVaultRec);
  migratedBroker.importSecretRecord(legacyLocalRec);

  // New writes use AWS KMS, while old Vault and local-aes256 envelopes still unwrap cleanly via env.provider!
  await migratedBroker.setSecretAsync('acme', 'NEW_AWS_SECRET', 'from-aws-v2', ['mcp:jira']);
  assert.equal(migratedBroker.getSecretRecord('acme', 'NEW_AWS_SECRET')?.envelope.provider, 'aws-kms');
  assert.equal(await migratedBroker.resolveSecretForTargetAsync('acme', 'NEW_AWS_SECRET', 'mcp:jira'), 'from-aws-v2');
  assert.equal(await migratedBroker.resolveSecretForTargetAsync('acme', 'LEGACY_VAULT_SECRET', 'mcp:github'), 'from-vault-v1');
  assert.equal(await migratedBroker.resolveSecretForTargetAsync('acme', 'LEGACY_LOCAL_SECRET', 'mcp:slack'), 'from-local-v1');

  // 3. Automatic GCP metadata token & Azure Managed Identity token resolution
  const gcpMetaToken = await fetchGcpMetadataToken({
    fetchImpl: async (input, init) => {
      assert.equal(
        String(input),
        'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
      );
      assert.equal((init?.headers as Record<string, string>)['Metadata-Flavor'], 'Google');
      return jsonResponse({ access_token: 'ya29.meta-auto', expires_in: 1800 });
    },
  });
  assert.equal(gcpMetaToken.accessToken, 'ya29.meta-auto');

  const azMiToken = await fetchAzureManagedIdentityToken({
    clientId: 'mi-client-123',
    fetchImpl: async (input, init) => {
      const u = String(input);
      assert.ok(u.startsWith('http://169.254.169.254/metadata/identity/oauth2/token?'));
      assert.ok(u.includes('client_id=mi-client-123'));
      assert.equal((init?.headers as Record<string, string>)['Metadata'], 'true');
      return jsonResponse({ access_token: 'eyJ.mi-auto', expires_in: 3600 });
    },
  });
  assert.equal(azMiToken.accessToken, 'eyJ.mi-auto');

  // Broker using useGcpMetadataToken end-to-end without static gcpAccessToken
  const gcpAutoStore = new Map<string, string>();
  const gcpAutoBroker = new KmsSecretBroker({
    provider: 'gcp-kms',
    gcpKeyResourceName: 'projects/acme/locations/us/keyRings/r/cryptoKeys/k',
    useGcpMetadataToken: true,
    fetchImpl: async (input, init) => {
      const u = String(input);
      if (u.startsWith('http://metadata.google.internal/')) {
        return jsonResponse({ access_token: 'ya29.from-metadata', expires_in: 3600 });
      }
      assert.equal((init?.headers as Record<string, string>)['Authorization'], 'Bearer ya29.from-metadata');
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;
      if (u.endsWith(':encrypt')) {
        const ct = Buffer.from(`g:${body.plaintext}`).toString('base64');
        gcpAutoStore.set(ct, body.plaintext ?? '');
        return jsonResponse({ ciphertext: ct });
      }
      if (u.endsWith(':decrypt')) {
        return jsonResponse({ plaintext: gcpAutoStore.get(body.ciphertext ?? '') });
      }
      return jsonResponse({}, 404);
    },
  });
  await gcpAutoBroker.setSecretAsync('acme', 'AUTO_GCP', 'auto-gcp-secret', ['mcp:slack']);
  assert.equal(await gcpAutoBroker.resolveSecretForTargetAsync('acme', 'AUTO_GCP', 'mcp:slack'), 'auto-gcp-secret');
});

test('assertSafeMcpUrlWithDns blocks DNS rebinding to IMDS/private IPs and fails closed on DNS errors', async () => {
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

  // Fail closed when DNS lookup errors or returns empty records (never fall open!)
  await assert.rejects(
    () =>
      assertSafeMcpUrlWithDns('https://nxdomain.example.invalid/mcp', {
        dnsLookup: async () => {
          throw new Error('ENOTFOUND');
        },
      }),
    /MCP_SSRF_DNS_RESOLUTION_FAILED/,
  );
  await assert.rejects(
    () =>
      assertSafeMcpUrlWithDns('https://empty-dns.example.invalid/mcp', {
        dnsLookup: async () => [],
      }),
    /MCP_SSRF_DNS_RESOLUTION_FAILED/,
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
    dnsLookup: publicDns,
    fetchImpl: async () => {
      fetchCalled = true;
      return jsonResponse({ jsonrpc: '2.0', id: '1', result: { tickets: 2 } });
    },
  });
  assert.equal(fetchCalled, true);
  assert.equal(res.tickets, 2);
});

test('All 7 built-in SaaS HTTP executors execute real REST requests via mocked fetchImpl and validate tenant URLs against SSRF', async () => {
  const seen: Array<{ method: string; url: string; headers: Record<string, string>; body?: string }> = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = init?.body ? String(init.body) : undefined;
    seen.push({ method, url, headers, body });

    if (url.startsWith('https://api.github.com/repos/grantbound/workforce/pulls?')) {
      return jsonResponse([{ number: 12, title: 'Add connectors' }]);
    }
    if (url === 'https://api.github.com/repos/grantbound/workforce/issues' && method === 'POST') {
      return jsonResponse({ number: 99, title: 'Track rollout' }, 201);
    }
    if (url === 'https://api.github.com/repos/grantbound/workforce/pulls/12/merge' && method === 'PUT') {
      return jsonResponse({ merged: true, sha: 'abc123' });
    }
    if (url.startsWith('https://slack.com/api/conversations.history?')) {
      return jsonResponse({ ok: true, messages: [{ text: 'hello' }] });
    }
    if (url === 'https://slack.com/api/chat.postMessage') {
      return jsonResponse({ ok: true, ts: '1700000000.000100' });
    }
    if (url.startsWith('https://acme.atlassian.net/rest/api/3/search?')) {
      return jsonResponse({ total: 1, issues: [{ key: 'ENG-101' }] });
    }
    if (url === 'https://acme.atlassian.net/rest/api/3/issue' && method === 'POST') {
      return jsonResponse({ id: '10001', key: 'ENG-102' }, 201);
    }
    if (url === 'https://acme.atlassian.net/rest/api/3/issue/ENG-101/transitions' && method === 'POST') {
      return new Response(null, { status: 204 });
    }
    if (url.startsWith('https://acme.my.salesforce.com/services/data/v60.0/query?')) {
      return jsonResponse({ totalSize: 1, records: [{ Id: '001xx000003DGbY', Name: 'Acme Corp' }] });
    }
    if (url === 'https://acme.my.salesforce.com/services/data/v60.0/sobjects/Opportunity/006xx001' && method === 'PATCH') {
      return new Response(null, { status: 204 });
    }
    if (url === 'https://acme.my.salesforce.com/services/data/v60.0/sobjects/Case' && method === 'POST') {
      return jsonResponse({ id: '500xx001', success: true }, 201);
    }
    if (url.startsWith('https://graph.microsoft.com/v1.0/me/messages?')) {
      return jsonResponse({ value: [{ id: 'msg_1', subject: 'Q4 Plan' }] });
    }
    if (url === 'https://graph.microsoft.com/v1.0/me/sendMail') {
      return new Response(null, { status: 202 });
    }
    if (url.startsWith('https://graph.microsoft.com/v1.0/me/calendarView?')) {
      return jsonResponse({ value: [{ subject: 'Board Sync' }] });
    }
    if (url === 'https://graph.microsoft.com/v1.0/search/query') {
      return jsonResponse({ value: [{ hitsContainers: [{ total: 3 }] }] });
    }
    if (url.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/messages?')) {
      return jsonResponse({ messages: [{ id: 'gm_1' }] });
    }
    if (url === 'https://gmail.googleapis.com/gmail/v1/users/me/messages/send') {
      return jsonResponse({ id: 'gm_sent_1', labelIds: ['SENT'] });
    }
    if (url.startsWith('https://www.googleapis.com/calendar/v3/calendars/primary/events?')) {
      return jsonResponse({ items: [{ summary: 'Design Review' }] });
    }
    if (url.startsWith('https://www.googleapis.com/drive/v3/files?')) {
      return jsonResponse({ files: [{ id: 'drv_1', name: 'Architecture.pdf' }] });
    }
    if (url === 'https://xy12345.us-east-1.snowflakecomputing.com/api/v2/statements') {
      const parsed = JSON.parse(body ?? '{}') as { statement?: string };
      return jsonResponse({ statementHandle: 'stmt_1', statement: parsed.statement, data: [['42']] });
    }
    return jsonResponse({ error: `unexpected ${method} ${url}` }, 404);
  };

  const vault = new KmsSecretBroker({ provider: 'local-aes256', masterKey: 'test-vault-key' });
  vault.setSecret('acme', 'SNOWFLAKE_OAUTH_TOKEN', 'sf-jwt-secret', ['mcp:snowflake']);

  const reg = new ConnectorRegistry(undefined, {
    fetchImpl: mockFetch,
    dnsLookup: publicDns,
    vault,
  });

  const future = Date.now() + 3_600_000;
  for (const id of ['github', 'slack', 'jira', 'salesforce', 'm365', 'google_workspace']) {
    reg.grantConnectorToBot('bot_exec', id);
    reg.storeUserOAuthToken('usr_1', id, {
      accessToken: `tok_${id}`,
      expiresAt: future,
      instanceUrl:
        id === 'jira'
          ? 'https://acme.atlassian.net'
          : id === 'salesforce'
            ? 'https://acme.my.salesforce.com'
            : undefined,
      scopes: ['all'],
    });
  }
  reg.grantConnectorToBot('bot_exec', 'snowflake', { enableIfDisabled: true });
  reg.setConnectorConfig('snowflake', { accountUrl: 'https://xy12345.us-east-1.snowflakecomputing.com' });

  // 1. GitHub: list_prs, create_issue, merge_pr
  const ghPrs = await reg.invoke({
    connectorId: 'github',
    toolName: 'list_prs',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { owner: 'grantbound', repo: 'workforce' },
  });
  assert.equal(ghPrs.ok, true);
  assert.equal(ghPrs.simulated, false);
  assert.equal(ghPrs.status, 200);
  assert.ok(Array.isArray(ghPrs.data));

  const ghIssue = await reg.invoke({
    connectorId: 'github',
    toolName: 'create_issue',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { owner: 'grantbound', repo: 'workforce', title: 'Track rollout', body: 'Details' },
  });
  assert.equal(ghIssue.status, 201);
  assert.equal((ghIssue.data as { number: number }).number, 99);

  const ghMerge = await reg.invoke({
    connectorId: 'github',
    toolName: 'merge_pr',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { owner: 'grantbound', repo: 'workforce', pullNumber: 12, merge_method: 'squash' },
  });
  assert.equal((ghMerge.data as { merged: boolean }).merged, true);

  // 2. Slack: read_channel, post_message
  const slRead = await reg.invoke({
    connectorId: 'slack',
    toolName: 'read_channel',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { channel: 'C012345' },
  });
  assert.equal(slRead.simulated, false);
  assert.equal((slRead.data as { messages: Array<{ text: string }> }).messages[0]?.text, 'hello');

  const slPost = await reg.invoke({
    connectorId: 'slack',
    toolName: 'post_message',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { channel: 'C012345', text: 'Ship it' },
  });
  assert.equal((slPost.data as { ok: boolean }).ok, true);

  // 3. Jira: search_issues, create_issue, transition_issue
  const jiraSearch = await reg.invoke({
    connectorId: 'jira',
    toolName: 'search_issues',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { jql: 'project = ENG' },
  });
  assert.equal((jiraSearch.data as { total: number }).total, 1);

  const jiraCreate = await reg.invoke({
    connectorId: 'jira',
    toolName: 'create_issue',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { projectKey: 'ENG', summary: 'Fix bug', description: 'Repro steps' },
  });
  assert.equal(jiraCreate.status, 201);
  assert.equal((jiraCreate.data as { key: string }).key, 'ENG-102');

  const jiraTrans = await reg.invoke({
    connectorId: 'jira',
    toolName: 'transition_issue',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { issueKey: 'ENG-101', transitionId: '31' },
  });
  assert.equal(jiraTrans.status, 204);

  // 4. Salesforce: query_accounts, update_opportunity, create_case
  const sfAcc = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'query_accounts',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { name: 'Acme' },
  });
  assert.equal((sfAcc.data as { totalSize: number }).totalSize, 1);

  const sfOpp = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'update_opportunity',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { opportunityId: '006xx001', StageName: 'Closed Won' },
  });
  assert.equal(sfOpp.status, 204);
  assert.equal((sfOpp.data as { updated: boolean }).updated, true);

  const sfCase = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'create_case',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { Subject: 'Login issue', Priority: 'High' },
  });
  assert.equal(sfCase.status, 201);

  // 5. Microsoft 365: list_messages, send_mail, read_calendar, search_sharepoint
  const m365Mail = await reg.invoke({
    connectorId: 'm365',
    toolName: 'list_messages',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { top: 5 },
  });
  assert.equal((m365Mail.data as { value: Array<{ id: string }> }).value[0]?.id, 'msg_1');

  const m365Send = await reg.invoke({
    connectorId: 'm365',
    toolName: 'send_mail',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { to: 'ceo@acme.com', subject: 'Summary', body: 'All green' },
  });
  assert.equal(m365Send.status, 202);

  const m365Cal = await reg.invoke({
    connectorId: 'm365',
    toolName: 'read_calendar',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { startDateTime: '2026-12-20T00:00:00Z', endDateTime: '2026-12-21T00:00:00Z' },
  });
  assert.equal((m365Cal.data as { value: Array<{ subject: string }> }).value[0]?.subject, 'Board Sync');

  const m365Sp = await reg.invoke({
    connectorId: 'm365',
    toolName: 'search_sharepoint',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { query: 'SOC2' },
  });
  assert.equal(m365Sp.status, 200);

  // 6. Google Workspace: list_emails, send_email, list_events, search_drive
  const gwsList = await reg.invoke({
    connectorId: 'google_workspace',
    toolName: 'list_emails',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { q: 'is:unread' },
  });
  assert.equal((gwsList.data as { messages: Array<{ id: string }> }).messages[0]?.id, 'gm_1');

  const gwsSend = await reg.invoke({
    connectorId: 'google_workspace',
    toolName: 'send_email',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { to: 'ops@acme.com', subject: 'Alert', body: 'Checked' },
  });
  assert.equal((gwsSend.data as { id: string }).id, 'gm_sent_1');

  const gwsEvents = await reg.invoke({
    connectorId: 'google_workspace',
    toolName: 'list_events',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { maxResults: 10 },
  });
  assert.equal((gwsEvents.data as { items: Array<{ summary: string }> }).items[0]?.summary, 'Design Review');

  const gwsDrive = await reg.invoke({
    connectorId: 'google_workspace',
    toolName: 'search_drive',
    userId: 'usr_1',
    botId: 'bot_exec',
    args: { query: 'Architecture' },
  });
  assert.equal((gwsDrive.data as { files: Array<{ id: string }> }).files[0]?.id, 'drv_1');

  // 7. Snowflake: run_query + list_tables resolved via KmsSecretBroker vault!
  const snowQuery = await reg.invoke({
    connectorId: 'snowflake',
    toolName: 'run_query',
    userId: 'usr_1',
    botId: 'bot_exec',
    orgId: 'acme',
    args: { statement: 'SELECT COUNT(*) FROM ORDERS', warehouse: 'COMPUTE_WH' },
  });
  assert.equal(snowQuery.simulated, false);
  assert.equal(snowQuery.credentialSource, 'brokered_bearer');
  assert.equal((snowQuery.data as { statementHandle: string }).statementHandle, 'stmt_1');

  const snowTables = await reg.invoke({
    connectorId: 'snowflake',
    toolName: 'list_tables',
    userId: 'usr_1',
    botId: 'bot_exec',
    orgId: 'acme',
    args: { database: 'ANALYTICS', schema: 'PUBLIC' },
  });
  assert.equal((snowTables.data as { statement: string }).statement, 'SHOW TABLES IN ANALYTICS.PUBLIC');

  // Verify GitHub Authorization + Accept headers were sent accurately
  const ghCall = seen.find((c) => c.url.startsWith('https://api.github.com/repos/grantbound/workforce/pulls?'));
  assert.equal(ghCall?.headers['Authorization'], 'Bearer tok_github');
  assert.equal(ghCall?.headers['Accept'], 'application/vnd.github+json');

  // Verify SSRF validation rejects malicious tenant instanceUrl/accountUrl before calling fetch
  await assert.rejects(
    () =>
      invokeBuiltInConnector({
        connectorId: 'jira',
        toolName: 'search_issues',
        accessToken: 'tok',
        instanceUrl: 'http://169.254.169.254',
        fetchImpl: mockFetch,
        dnsLookup: publicDns,
      }),
    /MCP_SSRF_IMDS_BLOCKED/,
  );
  await assert.rejects(
    () =>
      invokeBuiltInConnector({
        connectorId: 'snowflake',
        toolName: 'run_query',
        accessToken: 'tok',
        accountUrl: 'https://evil-snow.example.com',
        args: { statement: 'SELECT 1' },
        fetchImpl: mockFetch,
        dnsLookup: async () => [{ address: '10.0.0.5' }],
      }),
    /MCP_SSRF_DNS_PRIVATE_BLOCKED/,
  );
});

test('ConnectorRegistry OAuth2 Authorization Code + PKCE flow, state TTL/replay, and encrypted exportState/importState persistence', async () => {
  const startNow = Date.now();
  let capturedVerifier = '';

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url === 'https://login.salesforce.com/services/oauth2/token') {
      const form = new URLSearchParams(String(init?.body ?? ''));
      assert.equal(form.get('grant_type'), 'authorization_code');
      assert.equal(form.get('code'), 'auth_code_xyz');
      assert.equal(form.get('client_id'), 'sf_client_1');
      assert.equal(form.get('client_secret'), 'sf_secret_1');
      capturedVerifier = form.get('code_verifier') ?? '';
      assert.ok(capturedVerifier.length >= 43);
      return jsonResponse({
        access_token: 'sf_access_live_1',
        refresh_token: 'sf_refresh_live_1',
        expires_in: 3600,
        scope: 'api refresh_token',
        instance_url: 'https://acme.my.salesforce.com',
      });
    }
    if (url.startsWith('https://acme.my.salesforce.com/services/data/v60.0/query?')) {
      assert.equal((init?.headers as Record<string, string>)['Authorization'], 'Bearer sf_access_live_1');
      return jsonResponse({ totalSize: 2, records: [{ Id: '001', Name: 'Restored Corp' }] });
    }
    return jsonResponse({}, 404);
  };

  const reg = new ConnectorRegistry(undefined, { fetchImpl: mockFetch, dnsLookup: publicDns });
  reg.grantConnectorToBot('bot_crm', 'salesforce');

  const flow = reg.startOAuthFlow({
    orgId: 'acme',
    userId: 'usr_alice',
    connectorId: 'salesforce',
    redirectUri: 'https://workforce.acme.com/oauth/callback',
    clientId: 'sf_client_1',
    authorizationEndpoint: 'https://login.salesforce.com/services/oauth2/authorize',
    tokenEndpoint: 'https://login.salesforce.com/services/oauth2/token',
    scope: 'api refresh_token',
    nowMs: startNow,
  });

  const authParsed = new URL(flow.authorizeUrl);
  assert.equal(authParsed.searchParams.get('response_type'), 'code');
  assert.equal(authParsed.searchParams.get('state'), flow.state);
  assert.equal(authParsed.searchParams.get('code_challenge_method'), 'S256');
  const challenge = authParsed.searchParams.get('code_challenge') ?? '';
  assert.ok(challenge.length > 20);
  assert.equal(authParsed.searchParams.get('code_verifier'), null);

  const completed = await reg.completeOAuthCallback({
    state: flow.state,
    code: 'auth_code_xyz',
    clientSecret: 'sf_secret_1',
    nowMs: startNow + 5_000,
  });
  assert.equal(completed.ok, true);
  assert.equal(completed.userId, 'usr_alice');
  assert.equal(completed.connectorId, 'salesforce');
  assert.equal(completed.instanceUrl, 'https://acme.my.salesforce.com');
  assert.equal(reg.isUserConnected('usr_alice', 'salesforce'), true);

  // Verify S256 PKCE code_challenge === base64url(sha256(code_verifier))
  const expectedChallenge = createHash('sha256').update(capturedVerifier, 'ascii').digest('base64url');
  assert.equal(challenge, expectedChallenge);

  // Replaying consumed state fails closed
  await assert.rejects(
    () => reg.completeOAuthCallback({ state: flow.state, code: 'auth_code_xyz', nowMs: startNow + 6_000 }),
    /OAUTH_STATE_INVALID/,
  );

  // Expired state (> 10m TTL) fails closed
  const expiredFlow = reg.startOAuthFlow({
    orgId: 'acme',
    userId: 'usr_alice',
    connectorId: 'github',
    redirectUri: 'https://workforce.acme.com/oauth/callback',
    clientId: 'gh_1',
    authorizationEndpoint: 'https://github.com/login/oauth/authorize',
    tokenEndpoint: 'https://github.com/login/oauth/access_token',
    nowMs: startNow,
  });
  await assert.rejects(
    () =>
      reg.completeOAuthCallback({
        state: expiredFlow.state,
        code: 'code_late',
        nowMs: startNow + 10 * 60 * 1000 + 1,
      }),
    /OAUTH_STATE_EXPIRED/,
  );

  // Persist state with encrypted tokens and restore into a brand-new registry (simulated restart)
  const exportedEncrypted = reg.exportState({ includeTokens: true, encryptionKey: 'restart-key-256' });
  assert.ok(exportedEncrypted.encryptedUserTokens);
  assert.equal(exportedEncrypted.userTokens, undefined);

  const restoredBadKey = new ConnectorRegistry(undefined, { fetchImpl: mockFetch, dnsLookup: publicDns });
  assert.throws(
    () => restoredBadKey.importState(exportedEncrypted, { encryptionKey: 'wrong-key' }),
    /CONNECTOR_STATE_DECRYPT_FAILED/,
  );

  const restored = new ConnectorRegistry(undefined, { fetchImpl: mockFetch, dnsLookup: publicDns });
  restored.importState(exportedEncrypted, { encryptionKey: 'restart-key-256' });
  assert.equal(
    await restored.getValidUserToken('usr_alice', 'salesforce', { nowMs: startNow + 10_000 }),
    'sf_access_live_1',
  );
  // Persisted instanceUrl & token work seamlessly on live invoke after restart!
  const postRestart = await restored.invoke({
    connectorId: 'salesforce',
    toolName: 'query_accounts',
    userId: 'usr_alice',
    botId: 'bot_crm',
  });
  assert.equal(postRestart.simulated, false);
  assert.equal((postRestart.data as { totalSize: number }).totalSize, 2);

  // Also test plain serialized exportState({ includeTokens: true }) without encryptionKey
  const exportedPlain = reg.exportState({ includeTokens: true });
  assert.equal(exportedPlain.userTokens?.['usr_alice:salesforce']?.accessToken, 'sf_access_live_1');
  const restoredPlain = new ConnectorRegistry(undefined, { fetchImpl: mockFetch, dnsLookup: publicDns });
  restoredPlain.importState(exportedPlain);
  assert.equal(
    await restoredPlain.getValidUserToken('usr_alice', 'salesforce', { nowMs: startNow + 10_000 }),
    'sf_access_live_1',
  );
});

test('ConnectorRegistry resolves pending_admin_approval, enforces resolveAccessState vs invoke consistency, and rejects unknown tools', async () => {
  const reg = new ConnectorRegistry(undefined, { dnsLookup: publicDns });

  // Disabled connector -> pending_admin_approval when AccessRequest is filed -> approved -> not_connected until credentials exist
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'disabled');
  const req = reg.fileAccessRequest('acme', 'usr_alice', 'bot_1', 'snowflake', 'Need warehouse access');
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'pending_admin_approval');

  // Denying returns it to disabled
  reg.denyAccessRequest(req.id);
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'disabled');

  // Re-request & approve -> enabled + granted, but still not_connected in live mode without shared credential
  const req2 = reg.fileAccessRequest('acme', 'usr_alice', 'bot_1', 'snowflake', 'Approved Q4 read');
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'pending_admin_approval');
  reg.approveAccessRequest(req2.id);
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'not_connected');
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake', undefined, { allowSimulated: true }), 'ready');

  // Storing a shared credential makes resolveAccessState return 'ready'
  reg.storeSharedCredential('snowflake', {
    accessToken: 'snow-tok',
    accountUrl: 'https://xy12345.us-east-1.snowflakecomputing.com',
  });
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'snowflake'), 'ready');

  // Ungranted enabled connector also transitions to pending_admin_approval while AccessRequest is pending
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'github'), 'not_granted');
  const ghReq = reg.fileAccessRequest('acme', 'usr_alice', 'bot_1', 'github', 'PR triage');
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'github'), 'pending_admin_approval');
  reg.approveAccessRequest(ghReq.id);
  // Granted, but user has not completed OAuth yet -> not_connected
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'github'), 'not_connected');

  // Reject unknown tool names with CONNECTOR_TOOL_NOT_FOUND
  await assert.rejects(
    () =>
      reg.invoke({
        connectorId: 'github',
        toolName: 'github.delete_entire_org',
        userId: 'usr_alice',
        botId: 'bot_1',
        allowSimulated: true,
      }),
    /CONNECTOR_TOOL_NOT_FOUND/,
  );

  // Unknown tool on custom MCP connector with registered tools also fails with CONNECTOR_TOOL_NOT_FOUND
  reg.registerCustomMcpServer({
    id: 'linear',
    name: 'Linear MCP',
    url: 'https://mcp.linear.example.com/rpc',
    tools: [{ name: 'linear.issue.list', description: 'List issues', effect: 'read' }],
  });
  reg.grantConnectorToBot('bot_1', 'mcp:linear');
  await assert.rejects(
    () =>
      reg.invoke({
        connectorId: 'mcp:linear',
        toolName: 'linear.nonexistent',
        userId: 'usr_alice',
        botId: 'bot_1',
      }),
    /CONNECTOR_TOOL_NOT_FOUND/,
  );
});

test('ConnectorRegistry OAuth2/OBO token refresh lifecycle and fail-closed CONNECTOR_NOT_CONNECTED mode', async () => {
  let refreshCalls = 0;
  let sfApiCalls = 0;
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url === 'https://oauth.example.com/token') {
      refreshCalls++;
      const body = String(init?.body ?? '');
      assert.match(body, /grant_type=refresh_token/);
      assert.match(body, /refresh_token=rt_initial/);
      assert.match(body, /client_id=client_abc/);
      return jsonResponse({
        access_token: 'at_refreshed_999',
        refresh_token: 'rt_rotated_999',
        expires_in: 3600,
      });
    }
    if (url.startsWith('https://acme.my.salesforce.com/services/data/v60.0/query?')) {
      sfApiCalls++;
      assert.equal((init?.headers as Record<string, string>)['Authorization'], 'Bearer at_refreshed_999');
      return jsonResponse({ totalSize: 1, records: [{ Id: '006', Name: 'Renewal Q4' }] });
    }
    return jsonResponse({}, 404);
  };

  const reg = new ConnectorRegistry(undefined, { fetchImpl: mockFetch, dnsLookup: publicDns });
  reg.grantConnectorToBot('bot_1', 'salesforce');
  reg.connectUserOAuth('usr_alice', 'salesforce');

  // Even with legacy connectUserOAuth boolean, resolveAccessState and invoke() are consistent & fail closed without real OAuth/API credentials
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'salesforce'), 'not_connected');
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
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'salesforce', undefined, { allowSimulated: true }), 'ready');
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
  assert.equal(strictReg.resolveAccessState('usr_alice', 'bot_1', 'slack', undefined, { allowSimulated: true }), 'not_connected');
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

  // Store an expired OAuth2 token -> getValidUserToken & invoke() automatically refresh it and call real Salesforce REST API
  const now = Date.now();
  reg.storeUserToken('usr_alice', 'salesforce', {
    accessToken: 'at_expired',
    refreshToken: 'rt_initial',
    expiresAt: now - 10_000,
    tokenEndpoint: 'https://oauth.example.com/token',
    clientId: 'client_abc',
    instanceUrl: 'https://acme.my.salesforce.com',
    scopes: ['api', 'refresh_token'],
  });
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'salesforce'), 'ready');

  const refreshed = await reg.getValidUserToken('usr_alice', 'salesforce', {
    nowMs: now,
    dnsLookup: publicDns,
  });
  assert.equal(refreshed, 'at_refreshed_999');
  assert.equal(refreshCalls, 1);

  // Subsequent invoke() uses cached refreshed token without re-refreshing and executes real HTTP GET
  const liveRes = await reg.invoke({
    connectorId: 'salesforce',
    toolName: 'salesforce.opportunity.read',
    userId: 'usr_alice',
    botId: 'bot_1',
  });
  assert.equal(liveRes.simulated, false);
  assert.equal(liveRes.status, 200);
  assert.equal(liveRes.credentialSource, 'user_oauth_token');
  assert.equal(refreshCalls, 1);
  assert.equal(sfApiCalls, 1);

  // SCIM instant offboarding purges stored OAuth tokens as well
  reg.revokeAllUserConnections('usr_alice');
  assert.equal(await reg.getValidUserToken('usr_alice', 'salesforce'), undefined);
  assert.equal(reg.resolveAccessState('usr_alice', 'bot_1', 'salesforce'), 'not_connected');
});

test('H-5: snowflake.sql.query enforces strict single-statement read-only SQL and bounded row limits', async () => {
  const blocked = [
    'DROP TABLE customers',
    'DELETE FROM orders WHERE 1=1',
    'INSERT INTO users VALUES (1)',
    'UPDATE accounts SET balance = 0',
    'SELECT 1; DROP TABLE users',
    'SELECT 1; -- comment\nDELETE FROM users',
    '/* comment */ COPY INTO @stage FROM secret_table',
    'CALL admin_proc()',
    'EXECUTE IMMEDIATE \'DROP TABLE x\'',
    'EXPLAIN DROP TABLE x',
    'SELECT SYSTEM$GET_AWS_SNS_IAM_POLICY(\'arn\')',
    'SELECT /* nested /* */ */ 1',
    'SELECT $$hello$$',
    'PUT file:///etc/passwd @~',
    'GET @~/secret file:///tmp',
  ];
  for (const sql of blocked) {
    assert.throws(
      () => assertReadOnlySnowflakeSql(sql),
      /SNOWFLAKE_SQL_(?:WRITE_DENIED|MULTI_STATEMENT_DENIED|FORBIDDEN)/,
      `Expected Snowflake SQL to be rejected: ${sql}`,
    );
  }

  // Valid read-only queries succeed with row limit appended / clamped
  const capped = assertReadOnlySnowflakeSql('SELECT id, comment FROM tickets WHERE status = \'DELETE\' LIMIT 50000', 250);
  assert.match(capped, /LIMIT 250$/);
  const autoLimited = assertReadOnlySnowflakeSql('-- ok\nWITH cte AS (SELECT 1 AS a) SELECT * FROM cte;', 500);
  assert.match(autoLimited, /LIMIT 500$/);

  let capturedBody: { statement?: string; parameters?: { ROWS_PER_RESULTSET?: string } } | undefined;
  const res = await invokeBuiltInConnector({
    connectorId: 'snowflake',
    toolName: 'snowflake.sql.query',
    accessToken: 'sf-tok',
    accountUrl: 'https://xy12345.us-east-1.snowflakecomputing.com',
    args: { sql: 'SELECT id FROM orders', limit: 99999 },
    dnsLookup: publicDns,
    fetchImpl: async (_url, init) => {
      capturedBody = JSON.parse(String(init?.body ?? '{}'));
      return jsonResponse({ data: [] });
    },
  });
  assert.equal(res.ok, true);
  assert.equal(capturedBody?.parameters?.ROWS_PER_RESULTSET, '1000');
  assert.match(capturedBody?.statement ?? '', /LIMIT 1000$/);

  await assert.rejects(
    () =>
      invokeBuiltInConnector({
        connectorId: 'snowflake',
        toolName: 'snowflake.sql.query',
        accessToken: 'sf-tok',
        accountUrl: 'https://xy12345.us-east-1.snowflakecomputing.com',
        args: { sql: 'SELECT 1; DROP TABLE orders' },
        dnsLookup: publicDns,
        fetchImpl: async () => jsonResponse({}),
      }),
    /SNOWFLAKE_SQL_MULTI_STATEMENT_DENIED/,
  );
});

test('H-10 & M-8: custom MCP blocks loopback by default and blocks IPv6 transition ranges', async () => {
  const prev = process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
  delete process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
  try {
    assert.throws(() => assertSafeMcpUrl('http://127.0.0.1:8080/mcp'), /MCP_HTTPS_REQUIRED/);
    assert.throws(() => assertSafeMcpUrl('http://localhost:8080/mcp'), /MCP_HTTPS_REQUIRED/);
    assert.throws(() => assertSafeMcpUrl('https://127.0.0.1:8080/mcp'), /MCP_SSRF_PRIVATE_BLOCKED/);
    assert.throws(() => assertSafeMcpUrl('https://[2002:a9fe:a9fe::1]/mcp'), /MCP_SSRF_IMDS_BLOCKED|MCP_SSRF_PRIVATE_BLOCKED/);
    assert.throws(() => assertSafeMcpUrl('https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/mcp'), /MCP_SSRF_PRIVATE_BLOCKED/);
    assert.throws(() => assertSafeMcpUrl('https://[64:ff9b::169.254.169.254]/mcp'), /MCP_SSRF_IMDS_BLOCKED|MCP_SSRF_PRIVATE_BLOCKED/);

    await assert.rejects(
      () => assertSafeMcpUrlWithDns('http://127.0.0.1:8080/mcp'),
      /MCP_HTTPS_REQUIRED/,
    );

    // Explicit opt-in option or env var allows local loopback MCP for local dev/tests
    const optedIn = assertSafeMcpUrl('http://127.0.0.1:8080/mcp', { allowHttpLoopback: true });
    assert.equal(optedIn.hostname, '127.0.0.1');

    process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP = 'true';
    const envOptedIn = assertSafeMcpUrl('http://localhost:8080/mcp');
    assert.equal(envOptedIn.hostname, 'localhost');
  } finally {
    if (prev === undefined) delete process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP;
    else process.env.GRANTBOUND_ALLOW_LOCALHOST_MCP = prev;
  }
});

test('H-11: connector OAuth validates vendor endpoints, redirectUri origin, and returned instance_url', async () => {
  const reg = new ConnectorRegistry(undefined, { dnsLookup: publicDns });

  // Arbitrary attacker tokenEndpoint / authorizationEndpoint rejected
  assert.throws(
    () =>
      reg.startOAuthFlow({
        orgId: 'acme',
        userId: 'usr_1',
        connectorId: 'salesforce',
        clientId: 'c1',
        authorizationEndpoint: 'https://login.salesforce.com/services/oauth2/authorize',
        tokenEndpoint: 'https://attacker.evil.example/steal-secret',
        redirectUri: 'https://workforce.acme.com/api/v1/orgs/acme/connectors/oauth/callback',
      }),
    /OAUTH_ENDPOINT_HOST_DENIED/,
  );

  // Mismatched redirectUri origin rejected when expectedRedirectOrigin is supplied
  assert.throws(
    () =>
      reg.startOAuthFlow({
        orgId: 'acme',
        userId: 'usr_1',
        connectorId: 'slack',
        clientId: 'c1',
        authorizationEndpoint: 'https://slack.com/oauth/v2/authorize',
        tokenEndpoint: 'https://slack.com/api/oauth.v2.access',
        redirectUri: 'https://evil.example/api/v1/orgs/acme/connectors/oauth/callback',
        expectedRedirectOrigin: 'https://workforce.acme.com',
      }),
    /OAUTH_REDIRECT_URI_MISMATCH/,
  );

  // Valid flow succeeds, but malicious instance_url returned by token endpoint is blocked
  const flow = reg.startOAuthFlow({
    orgId: 'acme',
    userId: 'usr_1',
    connectorId: 'salesforce',
    clientId: 'c1',
    authorizationEndpoint: 'https://login.salesforce.com/services/oauth2/authorize',
    tokenEndpoint: 'https://login.salesforce.com/services/oauth2/token',
    redirectUri: 'https://workforce.acme.com/api/v1/orgs/acme/connectors/oauth/callback',
    expectedRedirectOrigin: 'https://workforce.acme.com',
  });
  await assert.rejects(
    () =>
      reg.completeOAuthCallback({
        state: flow.state,
        code: 'code_1',
        fetchImpl: async () =>
          jsonResponse({
            access_token: 'at_1',
            instance_url: 'http://169.254.169.254',
          }),
      }),
    /MCP_SSRF_IMDS_BLOCKED|MCP_HTTPS_REQUIRED/,
  );
});

test('M-9 & M-13: user_oauth_obo never falls back to shared/vault org secrets, and vault rejects wildcard "*"', async () => {
  const vault = new KmsSecretBroker({ provider: 'local-aes256', masterKey: 'vault-m9-m13-key' });

  // M-13: Wildcard "*" allowTargets rejected
  assert.throws(() => vault.setSecret('acme', 'BAD_WILDCARD', 'secret', ['*']), /KMS_INVALID_ALLOW_TARGET/);
  assert.throws(() => vault.setSecret('acme', 'BAD_EMPTY', 'secret', []), /KMS_INVALID_ALLOW_TARGET/);

  // Even imported legacy record with "*" cannot authorize any target
  vault.setSecret('acme', 'SF_ORG_SECRET', 'org-admin-sf-token', ['mcp:salesforce']);
  const rec = vault.getSecretRecord('acme', 'SF_ORG_SECRET')!;
  vault.importSecretRecord({ ...rec, name: 'LEGACY_STAR', allowTargets: ['*'] });
  assert.throws(
    () => vault.resolveSecretForTarget('acme', 'LEGACY_STAR', 'mcp:salesforce'),
    /SECRET_NOT_AUTHORIZED/,
  );

  // M-9: user_oauth_obo connector ('salesforce') MUST NOT fall back to sharedCredential, vault, or bearerToken
  const reg = new ConnectorRegistry(undefined, { vault, dnsLookup: publicDns });
  reg.grantConnectorToBot('bot_1', 'salesforce');
  reg.storeSharedCredential('salesforce', {
    accessToken: 'shared-admin-token',
    instanceUrl: 'https://acme.my.salesforce.com',
  });

  assert.equal(reg.resolveAccessState('usr_bob', 'bot_1', 'salesforce', undefined, { orgId: 'acme' }), 'not_connected');
  await assert.rejects(
    () =>
      reg.invoke({
        orgId: 'acme',
        connectorId: 'salesforce',
        toolName: 'salesforce.account.query',
        userId: 'usr_bob',
        botId: 'bot_1',
        bearerToken: 'org-brokered-token',
        fetchImpl: async () => jsonResponse({ records: [] }),
      }),
    /CONNECTOR_NOT_CONNECTED/,
  );
});

