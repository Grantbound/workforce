import test from 'node:test';
import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync, X509Certificate } from 'node:crypto';
import {
  EnterpriseIdentityManager,
  SCIM_SCHEMA_GROUP,
  SCIM_SCHEMA_LIST_RESPONSE,
  SCIM_SCHEMA_PATCH_OP,
  SCIM_SCHEMA_RESOURCE_TYPE,
  SCIM_SCHEMA_SCHEMA,
  SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG,
  SCIM_SCHEMA_USER,
  assertSafeOidcUrl,
  buildScimGroupResource,
  buildScimResourceTypes,
  buildScimSchemas,
  buildScimServiceProviderConfig,
  buildScimUserResource,
  filterScimResources,
  isBlockedIpAddress,
  parseScimGroupPayload,
  parseScimPatchRequest,
  parseScimUserPayload,
  signSaml2Xml,
  verifySaml2Response,
} from '../src/index.js';

// --- Pure Node.js ASN.1 DER helper to wrap an ephemeral RSA keypair in a valid self-signed X.509 PEM ---

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSeq(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value: number | Buffer): Buffer {
  let buf = typeof value === 'number' ? Buffer.from([value]) : value;
  if (buf[0]! & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(content: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), content]));
}

function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}

function derNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

function derUtf8(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function generateEphemeralRsaCert(): { privateKeyPem: string; certificatePem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
  const sigAlgSeq = derSeq([derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), derNull()]);
  // CN=test-idp.acme.example (OID 2.5.4.3 = 55 04 03)
  const nameSeq = derSeq([derSet([derSeq([derOid([0x55, 0x04, 0x03]), derUtf8('test-idp.acme.example')])])]);

  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(Date.now() + 365 * 24 * 3600_000);
  const validity = derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]);

  // TBSCertificate
  const tbs = derSeq([
    derTag(0xa0, derInt(2)), // v3
    derInt(Buffer.from([0x01, 0x02, 0x03, 0x04])), // serialNumber
    sigAlgSeq,
    nameSeq, // issuer
    validity,
    nameSeq, // subject
    spkiDer, // subjectPublicKeyInfo
  ]);

  const signer = createSign('RSA-SHA256');
  signer.update(tbs);
  signer.end();
  const signature = signer.sign(privateKeyPem);

  const certDer = derSeq([tbs, sigAlgSeq, derBitString(signature)]);
  const b64 = certDer.toString('base64').replace(/(.{64})/g, '$1\n');
  const certificatePem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;

  // Sanity check that Node's X509Certificate parses it cleanly
  new X509Certificate(certificatePem);
  return { privateKeyPem, certificatePem };
}

function buildUnsignedSamlResponse(opts: {
  responseId?: string;
  assertionId?: string;
  issuer?: string;
  audience?: string;
  destination?: string;
  email?: string;
  displayName?: string;
  groups?: string[];
  notBefore?: string;
  notOnOrAfter?: string;
  statusCode?: string;
}): string {
  const responseId = opts.responseId ?? '_resp_1001';
  const assertionId = opts.assertionId ?? '_assert_2002';
  const issuer = opts.issuer ?? 'https://idp.acme.example/saml';
  const audience = opts.audience ?? 'https://workforce.acme.example/sp';
  const destination = opts.destination ?? 'https://workforce.acme.example/acs';
  const email = opts.email ?? 'alice@acme.example';
  const displayName = opts.displayName ?? 'Alice Security';
  const groups = opts.groups ?? ['admins', 'engineering'];
  const now = Date.now();
  const notBefore = opts.notBefore ?? new Date(now - 60_000).toISOString();
  const notOnOrAfter = opts.notOnOrAfter ?? new Date(now + 5 * 60_000).toISOString();
  const statusCode = opts.statusCode ?? 'urn:oasis:names:tc:SAML:2.0:status:Success';

  const groupValues = groups.map((g) => `<saml:AttributeValue>${g}</saml:AttributeValue>`).join('');

  return (
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${responseId}" Version="2.0" IssueInstant="${new Date(now).toISOString()}" Destination="${destination}">` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="${statusCode}"/></samlp:Status>` +
    `<saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${new Date(now).toISOString()}">` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    `<saml:Subject>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${destination}"/>` +
    `</saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">` +
    `<saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction>` +
    `</saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${new Date(now).toISOString()}" SessionIndex="_sess_42">` +
    `<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>` +
    `</saml:AuthnStatement>` +
    `<saml:AttributeStatement>` +
    `<saml:Attribute Name="email"><saml:AttributeValue>${email}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="displayName"><saml:AttributeValue>${displayName}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="groups">${groupValues}</saml:Attribute>` +
    `</saml:AttributeStatement>` +
    `</saml:Assertion>` +
    `</samlp:Response>`
  );
}

// ============================================================================
// 1. OIDC DNS-Pinned SSRF Protection Tests
// ============================================================================

test('OIDC SSRF blocks loopback, RFC1918, link-local, ULA, and cloud metadata IPs by default', async () => {
  const blockedUrls = [
    'http://127.0.0.1:8080',
    'https://127.0.0.1',
    'https://localhost',
    'https://[::1]',
    'https://10.0.0.5',
    'https://172.16.4.10',
    'https://192.168.1.1',
    'https://169.254.169.254',
    'https://100.100.100.200',
    'https://[fd00::1]',
    'https://[fe80::1]',
    'https://[::ffff:169.254.169.254]',
    'https://metadata.google.internal',
  ];

  for (const url of blockedUrls) {
    await assert.rejects(() => assertSafeOidcUrl(url), /OIDC_(SSRF|HTTPS)/, `Expected ${url} to be blocked`);
  }

  // Verify DNS-pinned blocking when a public-looking hostname resolves to a private/metadata/loopback IP
  await assert.rejects(
    () =>
      assertSafeOidcUrl('https://evil-idp.example.com/.well-known/openid-configuration', {
        resolveDns: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
    /OIDC_SSRF_DNS_BLOCKED/,
  );

  await assert.rejects(
    () =>
      assertSafeOidcUrl('https://rebind-idp.example.com/token', {
        resolveDns: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '10.1.2.3', family: 4 },
        ],
      }),
    /OIDC_SSRF_DNS_BLOCKED/,
  );

  await assert.rejects(
    () =>
      assertSafeOidcUrl('https://ula-idp.example.com/jwks', {
        resolveDns: async () => [{ address: 'fd12:3456:789a::1', family: 6 }],
      }),
    /OIDC_SSRF_DNS_BLOCKED/,
  );

  // Public IP resolution succeeds and returns pinned address
  const safe = await assertSafeOidcUrl('https://idp.okta.example/.well-known/openid-configuration', {
    resolveDns: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(safe.pinnedAddress, '93.184.216.34');
  assert.equal(safe.family, 4);

  // allowLoopbackForTest permits loopback (127.0.0.1 / ::1 / localhost) while STILL blocking metadata & RFC1918
  const loopbackOk = await assertSafeOidcUrl('http://127.0.0.1:4567/.well-known/openid-configuration', {
    allowLoopbackForTest: true,
  });
  assert.equal(loopbackOk.pinnedAddress, '127.0.0.1');
  assert.equal(isBlockedIpAddress('::1', { allowLoopbackForTest: true }).blocked, false);
  assert.equal(isBlockedIpAddress('169.254.169.254', { allowLoopbackForTest: true }).blocked, true);
  assert.equal(isBlockedIpAddress('10.0.0.1', { allowLoopbackForTest: true }).blocked, true);
});

test('OIDC discovery, token exchange, JWKS, and userinfo enforce SSRF on discovered endpoints', async () => {
  const originalFetch = globalThis.fetch;
  try {
    // Discovery returns a malicious token_endpoint pointing to AWS IMDS!
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          issuer: 'https://tricky.idp.example',
          authorization_endpoint: 'https://tricky.idp.example/auth',
          token_endpoint: 'https://169.254.169.254/latest/meta-data/',
          jwks_uri: 'https://tricky.idp.example/jwks',
          userinfo_endpoint: 'https://tricky.idp.example/userinfo',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch;

    const idm = new EnterpriseIdentityManager({
      masterKey: 'test-key',
      resolveDns: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    await assert.rejects(
      () => idm.discoverOidc('https://tricky.idp.example'),
      /OIDC_SSRF_METADATA_BLOCKED/,
    );

    // Discovery returns a malicious userinfo_endpoint resolving to RFC1918
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          issuer: 'https://tricky2.idp.example',
          authorization_endpoint: 'https://tricky2.idp.example/auth',
          token_endpoint: 'https://tricky2.idp.example/token',
          jwks_uri: 'https://tricky2.idp.example/jwks',
          userinfo_endpoint: 'https://internal-ui.idp.example/userinfo',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch;

    const idm2 = new EnterpriseIdentityManager({
      masterKey: 'test-key',
      resolveDns: async (host) =>
        host === 'internal-ui.idp.example'
          ? [{ address: '192.168.10.20', family: 4 }]
          : [{ address: '93.184.216.34', family: 4 }],
    });

    await assert.rejects(
      () => idm2.discoverOidc('https://tricky2.idp.example'),
      /OIDC_SSRF_DNS_BLOCKED/,
    );

    // Valid discovery + userinfo request works when DNS resolves to public IPs
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return new Response(
          JSON.stringify({
            issuer: 'https://good.idp.example',
            authorization_endpoint: 'https://good.idp.example/auth',
            token_endpoint: 'https://good.idp.example/token',
            jwks_uri: 'https://good.idp.example/jwks',
            userinfo_endpoint: 'https://good.idp.example/userinfo',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://good.idp.example/userinfo') {
        return new Response(JSON.stringify({ sub: 'u_1', email: 'alice@acme.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const idm3 = new EnterpriseIdentityManager({
      masterKey: 'test-key',
      authorize: () => ({ allowed: true }),
      resolveDns: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    idm3.registerProvider({
      id: 'good-oidc',
      orgId: 'acme',
      name: 'Good OIDC',
      protocol: 'oidc',
      emailDomains: ['acme.com'],
      issuerUrl: 'https://good.idp.example',
      clientId: 'client-123',
    });
    const ui = await idm3.fetchOidcUserInfo('good-oidc', 'access-tok-1');
    assert.equal(ui.email, 'alice@acme.com');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ============================================================================
// 2. Grantbound `authorize` Hook & Provider CRUD Tests
// ============================================================================

test('registerProvider, updateProvider, and deleteProvider enforce Grantbound authorize hook as sole boundary', () => {
  const seenActions: string[] = [];
  let allowAction = false;

  const idm = new EnterpriseIdentityManager({
    masterKey: 'auth-master',
    authorize: (action, ctx) => {
      seenActions.push(`${action}:${String(ctx.providerId)}`);
      return allowAction ? { allowed: true } : { allowed: false, reason: 'Grantbound policy denied' };
    },
  });

  // Even if legacy actorIsAdmin: true is passed, the authorize hook MUST remain the sole boundary and deny!
  assert.throws(
    () =>
      idm.registerProvider({
        id: 'okta-1',
        orgId: 'acme',
        name: 'Okta',
        protocol: 'oidc',
        emailDomains: ['acme.com'],
        issuerUrl: 'https://acme.okta.com',
        actorIsAdmin: true,
      }),
    /IDP_AUTHORIZATION_DENIED.*Grantbound policy denied/,
  );

  // Allow via Grantbound authorize hook
  allowAction = true;
  const created = idm.registerProvider({
    id: 'okta-1',
    orgId: 'acme',
    name: 'Okta',
    protocol: 'oidc',
    emailDomains: ['acme.com'],
    issuerUrl: 'https://acme.okta.com',
    clientSecretOrCert: 'secret-v1',
  });
  assert.equal(created.name, 'Okta');
  assert.equal(idm.decryptProviderSecret('okta-1'), 'secret-v1');

  // Update provider (denied when hook denies)
  allowAction = false;
  assert.throws(
    () => idm.updateProvider('okta-1', { name: 'Okta Updated' }),
    /IDP_AUTHORIZATION_DENIED/,
  );

  // Update provider (allowed)
  allowAction = true;
  const updated = idm.updateProvider('okta-1', {
    name: 'Okta Enterprise',
    emailDomains: ['acme.com', 'acme.io'],
    clientSecretOrCert: 'secret-v2',
  });
  assert.equal(updated.name, 'Okta Enterprise');
  assert.deepEqual(updated.emailDomains, ['acme.com', 'acme.io']);
  assert.equal(idm.decryptProviderSecret('okta-1'), 'secret-v2');
  assert.ok(updated.updatedAt);

  // Delete provider (denied when hook denies)
  allowAction = false;
  assert.throws(() => idm.deleteProvider('okta-1'), /IDP_AUTHORIZATION_DENIED/);
  assert.ok(idm.getProvider('okta-1'));

  // Delete provider (allowed)
  allowAction = true;
  assert.equal(idm.deleteProvider('okta-1'), true);
  assert.equal(idm.getProvider('okta-1'), undefined);
  assert.equal(idm.deleteProvider('okta-1'), false);

  assert.ok(seenActions.includes('identity.provider.register:okta-1'));
  assert.ok(seenActions.includes('identity.provider.update:okta-1'));
  assert.ok(seenActions.includes('identity.provider.delete:okta-1'));

  // Strict mode rejects missing authorize hook even if actorIsAdmin/actorRoles are passed
  const strictIdm = new EnterpriseIdentityManager({ masterKey: 'strict-master', strictAuthorize: true });
  assert.throws(
    () =>
      strictIdm.registerProvider({
        id: 'strict-idp',
        orgId: 'acme',
        name: 'Strict',
        protocol: 'oidc',
        emailDomains: ['acme.com'],
        issuerUrl: 'https://acme.okta.com',
        actorIsAdmin: true,
        actorRoles: ['admin'],
      }),
    /IDP_AUTHORIZE_HOOK_REQUIRED/,
  );
});

// ============================================================================
// 3. SAML 2.0 XMLDSig Cryptographic Verification Tests
// ============================================================================

test('SAML 2.0 XMLDSig verifies valid RSA-SHA256 signed Assertion & Response and rejects tampered/expired/wrong-cert/SHA-1/unsigned payloads', () => {
  const { privateKeyPem, certificatePem } = generateEphemeralRsaCert();
  const otherKeyPair = generateEphemeralRsaCert();

  // 3a. Valid Assertion-signed SAML 2.0 Response (Base64 encoded)
  const unsignedXml = buildUnsignedSamlResponse({});
  const signedAssertionXml = signSaml2Xml({
    xml: unsignedXml,
    referenceId: '_assert_2002',
    privateKeyPem,
    certificatePem,
    algorithm: 'rsa-sha256',
  });
  const b64Saml = Buffer.from(signedAssertionXml, 'utf8').toString('base64');

  const verified = verifySaml2Response({
    samlResponse: b64Saml,
    idpCertificatePem: certificatePem,
    expectedIssuer: 'https://idp.acme.example/saml',
    expectedAudience: 'https://workforce.acme.example/sp',
    expectedDestination: 'https://workforce.acme.example/acs',
  });
  assert.equal(verified.email, 'alice@acme.example');
  assert.equal(verified.name, 'Alice Security');
  assert.deepEqual(verified.groups, ['admins', 'engineering']);
  assert.equal(verified.signedElement, 'Assertion');
  assert.equal(verified.signatureAlgorithm, 'RSA-SHA256');
  assert.equal(verified.digestAlgorithm, 'sha256');

  // 3b. Valid Response-signed SAML 2.0 Response
  const signedResponseXml = signSaml2Xml({
    xml: unsignedXml,
    referenceId: '_resp_1001',
    privateKeyPem,
    certificatePem,
    algorithm: 'rsa-sha256',
  });
  const verifiedResp = verifySaml2Response({
    samlResponse: signedResponseXml,
    idpCertificatePem: certificatePem,
    expectedAudience: 'https://workforce.acme.example/sp',
  });
  assert.equal(verifiedResp.email, 'alice@acme.example');
  assert.equal(verifiedResp.signedElement, 'Response');

  // 3c. Tampered email inside signed assertion MUST fail digest verification
  const tamperedXml = signedAssertionXml.replace('alice@acme.example', 'admin@acme.example');
  assert.throws(
    () => verifySaml2Response({ samlResponse: tamperedXml, idpCertificatePem: certificatePem }),
    /SAML_DIGEST_MISMATCH/,
  );

  // 3d. Tampered SignatureValue MUST fail cryptographic signature verification
  const badSigXml = signedAssertionXml.replace(
    /<ds:SignatureValue>[^<]+<\/ds:SignatureValue>/,
    `<ds:SignatureValue>${Buffer.alloc(256, 0xaa).toString('base64')}</ds:SignatureValue>`,
  );
  assert.throws(
    () => verifySaml2Response({ samlResponse: badSigXml, idpCertificatePem: certificatePem }),
    /SAML_INVALID_SIGNATURE/,
  );

  // 3e. Wrong IdP X.509 certificate MUST fail signature verification
  assert.throws(
    () => verifySaml2Response({ samlResponse: signedAssertionXml, idpCertificatePem: otherKeyPair.certificatePem }),
    /SAML_INVALID_SIGNATURE/,
  );

  // 3f. Missing signature MUST fail closed
  assert.throws(
    () => verifySaml2Response({ samlResponse: unsignedXml, idpCertificatePem: certificatePem }),
    /SAML_SIGNATURE_MISSING/,
  );

  // 3g. RSA-SHA1 MUST be rejected by default
  const sha1Signed = signSaml2Xml({
    xml: unsignedXml,
    referenceId: '_assert_2002',
    privateKeyPem,
    certificatePem,
    algorithm: 'rsa-sha1',
  });
  assert.throws(
    () => verifySaml2Response({ samlResponse: sha1Signed, idpCertificatePem: certificatePem }),
    /SAML_WEAK_SIGNATURE_ALG/,
  );

  // 3h. Expired assertion (NotOnOrAfter in the past) MUST fail
  const expiredUnsigned = buildUnsignedSamlResponse({
    notBefore: new Date(Date.now() - 3600_000).toISOString(),
    notOnOrAfter: new Date(Date.now() - 300_000).toISOString(),
  });
  const expiredSigned = signSaml2Xml({
    xml: expiredUnsigned,
    referenceId: '_assert_2002',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () => verifySaml2Response({ samlResponse: expiredSigned, idpCertificatePem: certificatePem }),
    /SAML_ASSERTION_EXPIRED/,
  );

  // 3i. Future NotBefore MUST fail
  const futureUnsigned = buildUnsignedSamlResponse({
    notBefore: new Date(Date.now() + 300_000).toISOString(),
    notOnOrAfter: new Date(Date.now() + 600_000).toISOString(),
  });
  const futureSigned = signSaml2Xml({
    xml: futureUnsigned,
    referenceId: '_assert_2002',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () => verifySaml2Response({ samlResponse: futureSigned, idpCertificatePem: certificatePem }),
    /SAML_ASSERTION_NOT_YET_VALID/,
  );

  // 3j. Audience mismatch MUST fail
  assert.throws(
    () =>
      verifySaml2Response({
        samlResponse: signedAssertionXml,
        idpCertificatePem: certificatePem,
        expectedAudience: 'https://other-sp.example',
      }),
    /SAML_AUDIENCE_MISMATCH/,
  );

  // 3k. EnterpriseIdentityManager.verifySamlResponse integrates IdP cert, domain allowlist, and deprovisioned check
  const idm = new EnterpriseIdentityManager({
    masterKey: 'saml-master',
    scimBearerToken: 'scim-tok',
    authorize: () => true,
  });
  idm.registerProvider({
    id: 'okta-saml',
    orgId: 'acme',
    name: 'Okta SAML',
    protocol: 'saml2',
    emailDomains: ['acme.example'],
    issuerUrl: 'https://idp.acme.example/saml',
    idpCertificatePem: certificatePem,
    samlAudience: 'https://workforce.acme.example/sp',
    samlAcsUrl: 'https://workforce.acme.example/acs',
  });
  const mgrClaims = idm.verifySamlResponse({ providerId: 'okta-saml', samlResponse: b64Saml });
  assert.equal(mgrClaims.email, 'alice@acme.example');
});

// ============================================================================
// 4. Full SCIM 2.0 RFC 7643 / 7644 Helpers & CRUD Tests
// ============================================================================

test('SCIM 2.0 builders/parsers expose RFC 7643/7644 ServiceProviderConfig, Schemas, ResourceTypes, Users, and Groups CRUD', async () => {
  const baseUrl = 'https://workforce.acme.example/scim/v2';

  // Discovery endpoints
  const spc = buildScimServiceProviderConfig(baseUrl);
  assert.deepEqual(spc.schemas, [SCIM_SCHEMA_SERVICE_PROVIDER_CONFIG]);
  assert.equal((spc.patch as { supported: boolean }).supported, true);

  const resourceTypes = buildScimResourceTypes(baseUrl);
  assert.deepEqual(resourceTypes.schemas, [SCIM_SCHEMA_LIST_RESPONSE]);
  assert.equal(resourceTypes.totalResults, 2);
  assert.equal(resourceTypes.Resources[0]?.schemas && (resourceTypes.Resources[0].schemas as string[])[0], SCIM_SCHEMA_RESOURCE_TYPE);

  const schemas = buildScimSchemas(baseUrl);
  assert.deepEqual(schemas.schemas, [SCIM_SCHEMA_LIST_RESPONSE]);
  assert.equal(schemas.Resources.length, 2);
  assert.equal((schemas.Resources[0]?.schemas as string[])[0], SCIM_SCHEMA_SCHEMA);
  assert.equal(schemas.Resources[0]?.id, SCIM_SCHEMA_USER);
  assert.equal(schemas.Resources[1]?.id, SCIM_SCHEMA_GROUP);

  // Manager Users + Groups lifecycle
  const idm = new EnterpriseIdentityManager({ masterKey: 'scim-master', scimBearerToken: 'scim-secret-1' });

  // POST User
  const parsedUser = parseScimUserPayload({
    schemas: [SCIM_SCHEMA_USER],
    externalId: 'ext-u1',
    userName: 'Bob@Acme.Example',
    name: { givenName: 'Bob', familyName: 'Builder' },
    active: true,
  });
  const createdUser = idm.provisionScimUser('scim-secret-1', parsedUser);
  assert.equal(createdUser.userName, 'bob@acme.example');
  assert.equal(createdUser.displayName, 'Bob Builder');

  // GET User & formatted SCIM resource
  const fetchedUser = idm.getScimUser('scim-secret-1', createdUser.id);
  assert.ok(fetchedUser);
  const scimUserJson = buildScimUserResource(fetchedUser!, baseUrl);
  assert.deepEqual(scimUserJson.schemas, [SCIM_SCHEMA_USER]);

  // PUT User (replace)
  const replacedUser = idm.replaceScimUser(
    'scim-secret-1',
    createdUser.id,
    parseScimUserPayload({ userName: 'bob@acme.example', displayName: 'Robert Builder', active: true }, createdUser.id),
  );
  assert.equal(replacedUser.displayName, 'Robert Builder');

  // POST Group
  const parsedGroup = parseScimGroupPayload({
    schemas: [SCIM_SCHEMA_GROUP],
    externalId: 'ext-g1',
    displayName: 'Deal Desk',
    members: [{ value: createdUser.id, display: 'Robert Builder' }],
  });
  const createdGroup = idm.createScimGroup('scim-secret-1', parsedGroup);
  assert.equal(createdGroup.displayName, 'Deal Desk');
  assert.equal(createdGroup.members.length, 1);
  assert.deepEqual(idm.getScimUser('scim-secret-1', createdUser.id)?.groups, ['Deal Desk']);

  const scimGroupJson = buildScimGroupResource(createdGroup, baseUrl);
  assert.deepEqual(scimGroupJson.schemas, [SCIM_SCHEMA_GROUP]);

  // GET / Query Groups with filter
  const groupQuery = idm.queryScimGroups('scim-secret-1', { filter: 'displayName eq "Deal Desk"', baseUrl });
  assert.equal(groupQuery.totalResults, 1);
  assert.equal(groupQuery.Resources[0]?.displayName, 'Deal Desk');

  // PATCH Group (add member, then remove via Entra/Okta members[value eq "..."] filter path)
  const patchAdd = parseScimPatchRequest({
    schemas: [SCIM_SCHEMA_PATCH_OP],
    Operations: [
      { op: 'Add', path: 'members', value: [{ value: 'usr_carol', display: 'Carol' }] },
      { op: 'Replace', path: 'displayName', value: 'Enterprise Deal Desk' },
    ],
  });
  const patchedGroup = idm.patchScimGroup('scim-secret-1', createdGroup.id, patchAdd);
  assert.equal(patchedGroup.displayName, 'Enterprise Deal Desk');
  assert.equal(patchedGroup.members.length, 2);

  const patchRemove = parseScimPatchRequest({
    schemas: [SCIM_SCHEMA_PATCH_OP],
    Operations: [{ op: 'remove', path: `members[value eq "${createdUser.id}"]` }],
  });
  const afterRemove = idm.patchScimGroup('scim-secret-1', createdGroup.id, patchRemove);
  assert.equal(afterRemove.members.length, 1);
  assert.equal(afterRemove.members[0]?.value, 'usr_carol');

  // PUT Group (replace)
  const replacedGroup = idm.replaceScimGroup(
    'scim-secret-1',
    createdGroup.id,
    parseScimGroupPayload({ displayName: 'Revenue Ops', members: [] }, createdGroup.id),
  );
  assert.equal(replacedGroup.displayName, 'Revenue Ops');
  assert.equal(replacedGroup.members.length, 0);

  // PATCH User to active: false triggers instant offboarding hooks
  let offboarded = false;
  const deactivatedUser = await idm.patchScimUser(
    'scim-secret-1',
    createdUser.id,
    parseScimPatchRequest({
      schemas: [SCIM_SCHEMA_PATCH_OP],
      Operations: [{ op: 'replace', value: { active: false } }],
    }),
    {
      onRevokeSessions: () => {
        offboarded = true;
      },
      onRevokeConnectorTokens: () => {},
      onStopUserBotComputers: () => {},
    },
  );
  assert.equal(deactivatedUser.active, false);
  assert.equal(offboarded, true);
  assert.equal(idm.isEmailDenied('bob@acme.example'), true);

  // Filter helper
  const filteredUsers = filterScimResources(idm.listScimUsers(), 'userName sw "bob@"');
  assert.equal(filteredUsers.length, 1);

  // DELETE Group & DELETE User
  assert.equal(idm.deleteScimGroup('scim-secret-1', createdGroup.id).deleted, true);
  assert.equal(idm.getScimGroup('scim-secret-1', createdGroup.id), undefined);
  assert.equal((await idm.deleteScimUser('scim-secret-1', createdUser.id)).deleted, true);
  assert.equal(idm.getScimUser('scim-secret-1', createdUser.id), undefined);
});
