import test from 'node:test';
import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync, X509Certificate, type KeyObject } from 'node:crypto';
import { createServer } from 'node:http';
import { inflateRawSync } from 'node:zlib';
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
  buildSamlAuthnRequest,
  buildSamlSpMetadata,
  buildScimGroupResource,
  buildScimResourceTypes,
  buildScimSchemas,
  buildScimServiceProviderConfig,
  buildScimUserResource,
  filterScimResources,
  isBlockedIpAddress,
  oidcPinnedFetch,
  parseScimGroupPayload,
  parseScimPatchRequest,
  parseScimUserPayload,
  signSaml2Xml,
  verifyJwtWithJwks,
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

function generateEphemeralRsaCert(opts: { notBefore?: Date; notAfter?: Date } = {}): {
  privateKeyPem: string;
  certificatePem: string;
} {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
  const sigAlgSeq = derSeq([derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), derNull()]);
  // CN=test-idp.acme.example (OID 2.5.4.3 = 55 04 03)
  const nameSeq = derSeq([derSet([derSeq([derOid([0x55, 0x04, 0x03]), derUtf8('test-idp.acme.example')])])]);

  const notBefore = opts.notBefore ?? new Date(Date.now() - 60_000);
  const notAfter = opts.notAfter ?? new Date(Date.now() + 365 * 24 * 3600_000);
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

function signTestRs256Jwt(payload: Record<string, unknown>, privateKey: KeyObject, kid?: string): string {
  const header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT', ...(kid ? { kid } : {}) };
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signer = createSign('RSA-SHA256');
  signer.update(`${h}.${p}`);
  signer.end();
  const sig = signer.sign(privateKey).toString('base64url');
  return `${h}.${p}.${sig}`;
}

function buildUnsignedSamlResponse(opts: {
  responseId?: string;
  assertionId?: string;
  idAttrName?: 'ID' | 'Id' | 'id';
  issuer?: string;
  audience?: string;
  destination?: string;
  responseInResponseTo?: string;
  subjectInResponseTo?: string;
  email?: string;
  displayName?: string;
  groups?: string[];
  notBefore?: string;
  notOnOrAfter?: string;
  statusCode?: string;
}): string {
  const responseId = opts.responseId ?? '_resp_1001';
  const assertionId = opts.assertionId ?? '_assert_2002';
  const idAttr = opts.idAttrName ?? 'ID';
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
  const respIrtAttr = opts.responseInResponseTo ? ` InResponseTo="${opts.responseInResponseTo}"` : '';
  const subjIrtAttr = opts.subjectInResponseTo ? ` InResponseTo="${opts.subjectInResponseTo}"` : '';

  const groupValues = groups.map((g) => `<saml:AttributeValue>${g}</saml:AttributeValue>`).join('');

  return (
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ${idAttr}="${responseId}" Version="2.0" IssueInstant="${new Date(now).toISOString()}" Destination="${destination}"${respIrtAttr}>` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="${statusCode}"/></samlp:Status>` +
    `<saml:Assertion ${idAttr}="${assertionId}" Version="2.0" IssueInstant="${new Date(now).toISOString()}">` +
    `<saml:Issuer>${issuer}</saml:Issuer>` +
    `<saml:Subject>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${destination}"${subjIrtAttr}/>` +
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

// ============================================================================
// 5. Full SAML 2.0 SP Lifecycle & Hardening Tests
// ============================================================================

test('SAML 2.0 AuthnRequest builder, SP metadata, startSamlLogin/getSamlSpMetadata, and assertion replay prevention', () => {
  const { privateKeyPem, certificatePem } = generateEphemeralRsaCert();

  // 5a. buildSamlAuthnRequest generates valid XML + HTTP-Redirect (raw DEFLATE+base64) + HTTP-POST base64
  const authnReq = buildSamlAuthnRequest({
    issuer: 'https://workforce.acme.example/sp',
    ssoUrl: 'https://idp.acme.example/saml/sso',
    acsUrl: 'https://workforce.acme.example/acs',
    relayState: '/workspace/dashboard?tab=bots',
    forceAuthn: true,
  });
  assert.match(authnReq.requestId, /^_[a-f0-9]+$/);
  assert.ok(authnReq.xml.includes('<samlp:AuthnRequest'));
  assert.ok(authnReq.xml.includes(`ID="${authnReq.requestId}"`));
  assert.ok(authnReq.xml.includes('Destination="https://idp.acme.example/saml/sso"'));
  assert.ok(authnReq.xml.includes('AssertionConsumerServiceURL="https://workforce.acme.example/acs"'));
  assert.ok(authnReq.xml.includes('ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'));
  assert.ok(authnReq.xml.includes('<saml:Issuer>https://workforce.acme.example/sp</saml:Issuer>'));
  assert.ok(authnReq.xml.includes('ForceAuthn="true"'));

  // HTTP-POST payload decodes back to exact AuthnRequest XML
  assert.equal(Buffer.from(authnReq.samlRequestBase64, 'base64').toString('utf8'), authnReq.xml);

  // HTTP-Redirect URL has DEFLATE+base64 SAMLRequest + RelayState
  const parsedRedirect = new URL(authnReq.redirectUrl);
  assert.equal(parsedRedirect.origin + parsedRedirect.pathname, 'https://idp.acme.example/saml/sso');
  assert.equal(parsedRedirect.searchParams.get('RelayState'), '/workspace/dashboard?tab=bots');
  const encodedParam = parsedRedirect.searchParams.get('SAMLRequest');
  assert.ok(encodedParam);
  const inflatedXml = inflateRawSync(Buffer.from(encodedParam!, 'base64')).toString('utf8');
  assert.equal(inflatedXml, authnReq.xml);

  // 5b. buildSamlSpMetadata generates valid EntityDescriptor & SPSSODescriptor
  const spMeta = buildSamlSpMetadata({
    entityId: 'https://workforce.acme.example/sp',
    acsUrl: 'https://workforce.acme.example/acs',
    signingCertificatePem: certificatePem,
  });
  assert.ok(spMeta.includes('<md:EntityDescriptor'));
  assert.ok(spMeta.includes('entityID="https://workforce.acme.example/sp"'));
  assert.ok(spMeta.includes('<md:SPSSODescriptor'));
  assert.ok(spMeta.includes('Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'));
  assert.ok(spMeta.includes('Location="https://workforce.acme.example/acs"'));
  assert.ok(spMeta.includes('<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>'));
  assert.ok(spMeta.includes('<md:KeyDescriptor use="signing">'));

  // 5c. EnterpriseIdentityManager.startSamlLogin, getSamlSpMetadata, InResponseTo & Replay Cache
  const idm = new EnterpriseIdentityManager({
    masterKey: 'saml-lifecycle-master',
    authorize: () => true,
  });
  idm.registerProvider({
    id: 'okta-saml-sp',
    orgId: 'acme',
    name: 'Okta SAML SP',
    protocol: 'saml2',
    emailDomains: ['acme.example'],
    issuerUrl: 'https://idp.acme.example/saml',
    samlSsoUrl: 'https://idp.acme.example/saml/sso',
    idpCertificatePem: certificatePem,
    samlAudience: 'https://workforce.acme.example/sp',
    samlAcsUrl: 'https://workforce.acme.example/acs',
  });

  const started = idm.startSamlLogin('acme', 'okta-saml-sp', 'https://workforce.acme.example/acs', 'state-42');
  assert.equal(started.ssoUrl, 'https://idp.acme.example/saml/sso');
  assert.ok(started.requestId.startsWith('_'));
  assert.ok(started.redirectUrl.startsWith('https://idp.acme.example/saml/sso?'));
  assert.ok(Buffer.from(started.samlRequestBase64, 'base64').toString('utf8').includes(started.requestId));

  const mgrMeta = idm.getSamlSpMetadata('acme', 'okta-saml-sp', 'https://workforce.acme.example/acs');
  assert.ok(mgrMeta.includes('entityID="https://workforce.acme.example/sp"'));
  assert.ok(mgrMeta.includes('Location="https://workforce.acme.example/acs"'));

  // Build signed response referencing started.requestId
  const spRespUnsigned = buildUnsignedSamlResponse({
    assertionId: '_assert_replay_1',
    responseInResponseTo: started.requestId,
    subjectInResponseTo: started.requestId,
  });
  const spRespSigned = signSaml2Xml({
    xml: spRespUnsigned,
    referenceId: '_assert_replay_1',
    privateKeyPem,
    certificatePem,
  });

  const firstClaims = idm.verifySamlResponse({
    providerId: 'okta-saml-sp',
    samlResponse: spRespSigned,
    expectedInResponseTo: started.requestId,
  });
  assert.equal(firstClaims.email, 'alice@acme.example');
  assert.equal(firstClaims.inResponseTo, started.requestId);

  // Replaying the same assertionId within its validity window MUST fail with SAML_ASSERTION_REPLAY
  assert.throws(
    () =>
      idm.verifySamlResponse({
        providerId: 'okta-saml-sp',
        samlResponse: spRespSigned,
        expectedInResponseTo: started.requestId,
      }),
    /SAML_ASSERTION_REPLAY/,
  );
});

test('SAML 2.0 hardening: dual-signature verification, IdP cert expiry dates, InResponseTo consistency, and case-insensitive ID signing', () => {
  const { privateKeyPem, certificatePem } = generateEphemeralRsaCert();

  // 5d. Dual-signed SAML Response (BOTH Assertion AND Response signed)
  const unsignedDual = buildUnsignedSamlResponse({
    responseId: '_resp_dual',
    assertionId: '_assert_dual',
  });
  const assertionSigned = signSaml2Xml({
    xml: unsignedDual,
    referenceId: '_assert_dual',
    privateKeyPem,
    certificatePem,
  });
  const dualSigned = signSaml2Xml({
    xml: assertionSigned,
    referenceId: '_resp_dual',
    privateKeyPem,
    certificatePem,
  });

  const dualClaims = verifySaml2Response({
    samlResponse: dualSigned,
    idpCertificatePem: certificatePem,
    expectedAudience: 'https://workforce.acme.example/sp',
    expectedDestination: 'https://workforce.acme.example/acs',
  });
  assert.equal(dualClaims.email, 'alice@acme.example');

  // Tampering Response-level SignatureValue MUST NOT be silently skipped even though assertionSig is valid!
  const tamperedRespSig = dualSigned.replace(
    /<ds:SignatureValue>[^<]+<\/ds:SignatureValue>/,
    `<ds:SignatureValue>${Buffer.alloc(256, 0xbb).toString('base64')}</ds:SignatureValue>`,
  );
  assert.throws(
    () => verifySaml2Response({ samlResponse: tamperedRespSig, idpCertificatePem: certificatePem }),
    /SAML_INVALID_SIGNATURE/,
  );

  // Tampering Response-level Destination attribute MUST fail responseSig digest verification!
  const tamperedRespAttr = dualSigned.replace(
    'Destination="https://workforce.acme.example/acs"',
    'Destination="https://evil.acme.example/acs"',
  );
  assert.throws(
    () => verifySaml2Response({ samlResponse: tamperedRespAttr, idpCertificatePem: certificatePem }),
    /SAML_DIGEST_MISMATCH/,
  );

  // 5e. IdP X.509 certificate validity date checks (enforced by default using nowMs; optional opt-out)
  const expiredCert = generateEphemeralRsaCert({
    notBefore: new Date('2024-01-01T00:00:00Z'),
    notAfter: new Date('2025-01-01T00:00:00Z'),
  });
  const nowForTest = Date.parse('2025-06-01T00:00:00Z');
  const certTestXml = buildUnsignedSamlResponse({
    assertionId: '_assert_cert_exp',
    notBefore: '2025-05-31T23:55:00Z',
    notOnOrAfter: '2025-06-01T00:05:00Z',
  });
  const signedWithExpiredCert = signSaml2Xml({
    xml: certTestXml,
    referenceId: '_assert_cert_exp',
    privateKeyPem: expiredCert.privateKeyPem,
    certificatePem: expiredCert.certificatePem,
  });

  assert.throws(
    () =>
      verifySaml2Response({
        samlResponse: signedWithExpiredCert,
        idpCertificatePem: expiredCert.certificatePem,
        nowMs: nowForTest,
      }),
    /SAML_IDP_CERT_EXPIRED/,
  );

  // Before cert validFrom MUST fail with SAML_IDP_CERT_NOT_YET_VALID
  const earlyNow = Date.parse('2023-06-01T00:00:00Z');
  const earlyXml = buildUnsignedSamlResponse({
    assertionId: '_assert_cert_early',
    notBefore: '2023-05-31T23:55:00Z',
    notOnOrAfter: '2023-06-01T00:05:00Z',
  });
  const signedWithEarlyCert = signSaml2Xml({
    xml: earlyXml,
    referenceId: '_assert_cert_early',
    privateKeyPem: expiredCert.privateKeyPem,
    certificatePem: expiredCert.certificatePem,
  });
  assert.throws(
    () =>
      verifySaml2Response({
        samlResponse: signedWithEarlyCert,
        idpCertificatePem: expiredCert.certificatePem,
        nowMs: earlyNow,
      }),
    /SAML_IDP_CERT_NOT_YET_VALID/,
  );

  // Explicit opt-out skipCertExpiryCheck: true permits verification with expired cert
  const bypassed = verifySaml2Response({
    samlResponse: signedWithExpiredCert,
    idpCertificatePem: expiredCert.certificatePem,
    nowMs: nowForTest,
    skipCertExpiryCheck: true,
  });
  assert.equal(bypassed.email, 'alice@acme.example');

  // 5f. InResponseTo consistency: mismatched Response@InResponseTo vs SubjectConfirmationData@InResponseTo MUST fail
  const mismatchedIrtXml = buildUnsignedSamlResponse({
    assertionId: '_assert_irt_bad',
    responseInResponseTo: '_req_A',
    subjectInResponseTo: '_req_B',
  });
  const mismatchedIrtSigned = signSaml2Xml({
    xml: mismatchedIrtXml,
    referenceId: '_assert_irt_bad',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () =>
      verifySaml2Response({
        samlResponse: mismatchedIrtSigned,
        idpCertificatePem: certificatePem,
        expectedInResponseTo: '_req_A',
      }),
    /SAML_IN_RESPONSE_TO_MISMATCH/,
  );
  // Even without expectedInResponseTo, contradictory InResponseTo values MUST fail
  assert.throws(
    () => verifySaml2Response({ samlResponse: mismatchedIrtSigned, idpCertificatePem: certificatePem }),
    /SAML_IN_RESPONSE_TO_MISMATCH/,
  );

  // 5g. signSaml2Xml handles Id= and id= case-insensitively
  for (const attrName of ['Id', 'id'] as const) {
    const lowerXml = buildUnsignedSamlResponse({
      idAttrName: attrName,
      assertionId: `_assert_${attrName}`,
    });
    const signedLower = signSaml2Xml({
      xml: lowerXml,
      referenceId: `_assert_${attrName}`,
      privateKeyPem,
      certificatePem,
    });
    const verifiedLower = verifySaml2Response({
      samlResponse: signedLower,
      idpCertificatePem: certificatePem,
    });
    assert.equal(verifiedLower.assertionId, `_assert_${attrName}`);
  }
});

// ============================================================================
// 6. OIDC JWKS Cache & JWT Hardening Tests
// ============================================================================

test('OIDC JWT hardening: rejects missing exp (JWT_MISSING_EXP), malformed base64url JSON (JWT_MALFORMED), and caches JWKS with auto-refresh on unknown kid', async () => {
  const kp1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kp2 = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk1 = { ...(kp1.publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'key-v1', use: 'sig', alg: 'RS256' };
  const jwk2 = { ...(kp2.publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'key-v2', use: 'sig', alg: 'RS256' };

  // 6a. Malformed base64url JSON in header or payload throws JWT_MALFORMED (never raw SyntaxError)
  assert.throws(
    () => verifyJwtWithJwks({ token: '!!!not-json!!!.e30.sig', jwks: { keys: [jwk1] } }),
    /^Error: JWT_MALFORMED$/,
  );
  assert.throws(
    () =>
      verifyJwtWithJwks({
        token: `${Buffer.from('{"alg":"RS256"}').toString('base64url')}.${Buffer.from('{broken').toString('base64url')}.sig`,
        jwks: { keys: [jwk1] },
      }),
    /^Error: JWT_MALFORMED$/,
  );

  // 6b. Missing exp claim MUST fail with JWT_MISSING_EXP
  const noExpJwt = signTestRs256Jwt(
    { iss: 'https://oidc.acme.example', aud: 'client-1', sub: 'u1', email: 'alice@acme.example', nonce: 'n1' },
    kp1.privateKey,
    'key-v1',
  );
  assert.throws(
    () =>
      verifyJwtWithJwks({
        token: noExpJwt,
        jwks: { keys: [jwk1] },
        expectedIssuer: 'https://oidc.acme.example',
        expectedAudience: 'client-1',
        expectedNonce: 'n1',
      }),
    /JWT_MISSING_EXP/,
  );

  // 6c. JWKS cache (10-min TTL) avoids redundant fetches and auto-refreshes once on unknown kid
  const originalFetch = globalThis.fetch;
  try {
    let jwksFetchCount = 0;
    let currentKeys = [jwk1];
    let currentPrivateKey = kp1.privateKey;
    let currentKid = 'key-v1';

    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return new Response(
          JSON.stringify({
            issuer: 'https://oidc.acme.example',
            authorization_endpoint: 'https://oidc.acme.example/authorize',
            token_endpoint: 'https://oidc.acme.example/token',
            jwks_uri: 'https://oidc.acme.example/jwks',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://oidc.acme.example/token') {
        const idToken = signTestRs256Jwt(
          {
            iss: 'https://oidc.acme.example',
            aud: 'client-1',
            sub: 'usr_oidc_1',
            email: 'alice@acme.example',
            email_verified: true,
            name: 'Alice OIDC',
            nonce: 'nonce-1',
            exp: Math.floor(Date.now() / 1000) + 300,
          },
          currentPrivateKey,
          currentKid,
        );
        return new Response(JSON.stringify({ id_token: idToken, access_token: 'tok' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://oidc.acme.example/jwks') {
        jwksFetchCount++;
        return new Response(JSON.stringify({ keys: currentKeys }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const idm = new EnterpriseIdentityManager({
      masterKey: 'oidc-cache-master',
      authorize: () => true,
      resolveDns: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    idm.registerProvider({
      id: 'oidc-acme',
      orgId: 'acme',
      name: 'Acme OIDC',
      protocol: 'oidc',
      emailDomains: ['acme.example'],
      issuerUrl: 'https://oidc.acme.example',
      clientId: 'client-1',
    });

    // Call 1: fetches JWKS (count = 1)
    const c1 = await idm.completeOidcCallback({
      providerId: 'oidc-acme',
      code: 'c1',
      redirectUri: 'https://app.acme.example/cb',
      codeVerifier: 'v1',
      expectedNonce: 'nonce-1',
    });
    assert.equal(c1.email, 'alice@acme.example');
    assert.equal(jwksFetchCount, 1);

    // Call 2: hits JWKS cache (count still 1)
    const c2 = await idm.completeOidcCallback({
      providerId: 'oidc-acme',
      code: 'c2',
      redirectUri: 'https://app.acme.example/cb',
      codeVerifier: 'v2',
      expectedNonce: 'nonce-1',
    });
    assert.equal(c2.email, 'alice@acme.example');
    assert.equal(jwksFetchCount, 1);

    // Key rotation: IdP starts signing with key-v2 and publishes jwk2
    currentKeys = [jwk1, jwk2];
    currentPrivateKey = kp2.privateKey;
    currentKid = 'key-v2';

    // Call 3: cache misses kid 'key-v2', triggers ONE refresh (count = 2) and verifies cleanly
    const c3 = await idm.completeOidcCallback({
      providerId: 'oidc-acme',
      code: 'c3',
      redirectUri: 'https://app.acme.example/cb',
      codeVerifier: 'v3',
      expectedNonce: 'nonce-1',
    });
    assert.equal(c3.email, 'alice@acme.example');
    assert.equal(jwksFetchCount, 2);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ============================================================================
// 7. SCIM 2.0 Complex Filters, Offboarding Hooks & UTF-8 Bearer Tests
// ============================================================================

test('SCIM 2.0 upgrades: UTF-8 verifyScimBearer, provisionScimUser active:false, replaceScimUser/updateScimUser offboarding hooks, and complex SCIM filters', async () => {
  const idm = new EnterpriseIdentityManager({ masterKey: 'scim-upg-master', scimBearerToken: 'abcd1234' });

  // 7a. verifyScimBearer handles multi-byte UTF-8 inputs of same UTF-16 length without throwing RangeError
  assert.equal(idm.verifyScimBearer('abcd1234'), true);
  assert.equal(idm.verifyScimBearer('éééééééé'), false); // 8 UTF-16 chars, 16 UTF-8 bytes
  assert.equal(idm.verifyScimBearer('🔑🔑🔑🔑'), false); // 8 UTF-16 code units, 16 UTF-8 bytes
  assert.equal(idm.verifyScimBearer('wrong'), false);

  // 7b. provisionScimUser respects active: false and marks email denied
  const inactiveUser = idm.provisionScimUser('abcd1234', {
    id: 'usr_inactive_1',
    userName: 'inactive@acme.example',
    displayName: 'Inactive User',
    active: false,
    groups: [],
  });
  assert.equal(inactiveUser.active, false);
  assert.equal(idm.isEmailDenied('inactive@acme.example'), true);

  // 7c. replaceScimUser and updateScimUser invoke OffboardingHooks on active: true -> false transition
  const activeUser1 = idm.provisionScimUser(
    'abcd1234',
    parseScimUserPayload({
      id: 'usr_alice',
      externalId: 'ext-alice',
      userName: 'alice@acme.example',
      name: { givenName: 'Alice', familyName: 'Smith' },
      active: true,
      groups: ['engineering'],
    }),
  );
  assert.equal(activeUser1.active, true);

  const replaceEvents: string[] = [];
  const replacedInactive = await idm.replaceScimUser(
    'abcd1234',
    activeUser1.id,
    { ...activeUser1, active: false },
    {
      onRevokeSessions: (uid) => {
        replaceEvents.push(`sessions:${uid}`);
      },
      onRevokeConnectorTokens: (uid) => {
        replaceEvents.push(`tokens:${uid}`);
      },
      onStopUserBotComputers: (uid) => {
        replaceEvents.push(`computers:${uid}`);
      },
    },
  );
  assert.equal(replacedInactive.active, false);
  assert.equal(idm.isEmailDenied('alice@acme.example'), true);
  assert.deepEqual(replaceEvents, ['sessions:usr_alice', 'tokens:usr_alice', 'computers:usr_alice']);

  // Calling replaceScimUser again while already inactive does NOT double-fire hooks
  await idm.replaceScimUser(
    'abcd1234',
    activeUser1.id,
    { ...replacedInactive, active: false },
    {
      onRevokeSessions: () => {
        replaceEvents.push('unexpected');
      },
      onRevokeConnectorTokens: () => {},
      onStopUserBotComputers: () => {},
    },
  );
  assert.equal(replaceEvents.length, 3);

  // updateScimUser active: true -> false invokes OffboardingHooks
  const activeUser2 = idm.provisionScimUser(
    'abcd1234',
    parseScimUserPayload({
      id: 'usr_bob',
      userName: 'bob@acme.example',
      name: { givenName: 'Bob', familyName: 'Jones' },
      active: true,
    }),
  );
  const updateEvents: string[] = [];
  const updatedInactive = await idm.updateScimUser(
    'abcd1234',
    activeUser2.id,
    { active: false },
    {
      onRevokeSessions: (uid) => {
        updateEvents.push(`sessions:${uid}`);
      },
      onRevokeConnectorTokens: (uid) => {
        updateEvents.push(`tokens:${uid}`);
      },
      onStopUserBotComputers: (uid) => {
        updateEvents.push(`computers:${uid}`);
      },
    },
  );
  assert.equal(updatedInactive.active, false);
  assert.equal(idm.isEmailDenied('bob@acme.example'), true);
  assert.deepEqual(updateEvents, ['sessions:usr_bob', 'tokens:usr_bob', 'computers:usr_bob']);

  // 7d. Complex RFC 7644 SCIM 2.0 filter expressions (logical and/or/not/parens, all ops, dotted & array paths)
  const sampleUsers = [
    {
      id: 'u1',
      userName: 'alice@acme.com',
      active: true,
      externalId: 'ext-1',
      score: 90,
      createdAt: '2026-01-15T10:00:00Z',
      name: { givenName: 'Alice', familyName: 'Smith' },
      emails: [
        { value: 'a@b.com', type: 'work', primary: true },
        { value: 'alice.personal@gmail.com', type: 'home', primary: false },
      ],
    },
    {
      id: 'u2',
      userName: 'bob@acme.com',
      active: false,
      score: 50,
      createdAt: '2026-06-01T10:00:00Z',
      name: { givenName: 'Bob', familyName: 'Smithton' },
      emails: [{ value: 'bob@acme.com', type: 'work', primary: true }],
    },
    {
      id: 'u3',
      userName: 'carol@partner.io',
      active: true,
      externalId: 'ext-3',
      score: 75,
      createdAt: '2026-03-10T10:00:00Z',
      name: { givenName: 'Carol', familyName: 'Zephyr' },
      emails: [{ value: 'carol@partner.io', type: 'work', primary: true }],
    },
  ];

  // Multi-valued array traversal: emails.value eq "a@b.com"
  assert.deepEqual(
    filterScimResources(sampleUsers, 'emails.value eq "a@b.com"').map((u) => u.id),
    ['u1'],
  );

  // Nested dotted path + logical and/or/not/parentheses
  assert.deepEqual(
    filterScimResources(sampleUsers, 'name.familyName sw "Smi" and active eq true').map((u) => u.id),
    ['u1'],
  );
  assert.deepEqual(
    filterScimResources(sampleUsers, '(name.familyName sw "Smi" and active eq false) or userName ew ".io"').map((u) => u.id),
    ['u2', 'u3'],
  );
  assert.deepEqual(
    filterScimResources(sampleUsers, 'not (active eq false) and externalId pr').map((u) => u.id),
    ['u1', 'u3'],
  );
  assert.deepEqual(
    filterScimResources(sampleUsers, 'userName ne "alice@acme.com" and active eq true').map((u) => u.id),
    ['u3'],
  );

  // Numeric & ISO date comparisons: gt, ge, lt, le
  assert.deepEqual(
    filterScimResources(sampleUsers, 'score gt 60 and score le 90').map((u) => u.id),
    ['u1', 'u3'],
  );
  assert.deepEqual(
    filterScimResources(sampleUsers, 'score ge 75 and score lt 90').map((u) => u.id),
    ['u3'],
  );
  assert.deepEqual(
    filterScimResources(sampleUsers, 'createdAt gt "2026-02-01T00:00:00Z" and createdAt lt "2026-05-01T00:00:00Z"').map((u) => u.id),
    ['u3'],
  );

  // ValuePath filter on multi-valued emails
  assert.deepEqual(
    filterScimResources(sampleUsers, 'emails[type eq "home" and value ew "gmail.com"]').map((u) => u.id),
    ['u1'],
  );

  // Manager queryScimUsers supports dotted paths like emails.value and name.familyName directly
  const qRes = idm.queryScimUsers('abcd1234', {
    filter: 'emails.value eq "alice@acme.example" and name.familyName sw "Smi"',
  });
  assert.equal(qRes.totalResults, 1);
  assert.equal(qRes.Resources[0]?.userName, 'alice@acme.example');

  // Invalid filter syntax throws SCIM_INVALID_FILTER
  assert.throws(() => filterScimResources(sampleUsers, 'userName eq "unterminated'), /SCIM_INVALID_FILTER/);
  assert.throws(() => filterScimResources(sampleUsers, '(active eq true'), /SCIM_INVALID_FILTER/);
  assert.throws(() => filterScimResources(sampleUsers, 'active unknownOp true'), /SCIM_INVALID_FILTER/);
});

// ============================================================================
// Wave 8 Security Hardening Regression Tests (H-2, M-8 IPv6, H-12, H-13)
// ============================================================================

test('H-2 & M-8: oidcPinnedFetch pins resolved IP against DNS rebinding and blocks IPv6 transition ranges', async () => {
  for (const addr of ['2002:0a00:0001::1', '2001:0000:4136:e378:8000:63bf:3fff:fdd2', '64:ff9b::10.0.0.1', '64:ff9b:1::10.0.0.1', 'fec0::1']) {
    assert.equal(isBlockedIpAddress(addr).blocked, true, `Expected ${addr} to be blocked`);
  }
  assert.equal(isBlockedIpAddress('2002:a9fe:a9fe::1').category, 'metadata');

  const server = createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, host: req.headers.host }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  try {
    let lookups = 0;
    const res = await oidcPinnedFetch(
      `http://localhost:${port}/.well-known/openid-configuration`,
      { method: 'GET' },
      {
        allowLoopbackForTest: true,
        forcePinnedSocket: true,
        resolveDns: async () => {
          lookups += 1;
          return lookups === 1 ? [{ address: '127.0.0.1', family: 4 }] : [{ address: '169.254.169.254', family: 4 }];
        },
      },
    );
    assert.equal(res.status, 200);
    const json = (await res.json()) as { ok: boolean; host: string };
    assert.equal(json.ok, true);
    assert.equal(json.host, `localhost:${port}`);
    assert.equal(lookups, 1);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('H-12: OIDC callback requires email_verified===true, rejects UserInfo sub mismatch, and blocks preferred_username fallback by default', async () => {
  const kp = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...(kp.publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'k1', use: 'sig', alg: 'RS256' };
  const originalFetch = globalThis.fetch;
  let tokenClaims: Record<string, unknown> = {};
  let userInfoPayload: Record<string, unknown> = {};
  try {
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return new Response(
          JSON.stringify({
            issuer: 'https://oidc.strict.example',
            authorization_endpoint: 'https://oidc.strict.example/authorize',
            token_endpoint: 'https://oidc.strict.example/token',
            jwks_uri: 'https://oidc.strict.example/jwks',
            userinfo_endpoint: 'https://oidc.strict.example/userinfo',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url === 'https://oidc.strict.example/token') {
        const idToken = signTestRs256Jwt(
          {
            iss: 'https://oidc.strict.example',
            aud: 'client-strict',
            nonce: 'n1',
            exp: Math.floor(Date.now() / 1000) + 300,
            ...tokenClaims,
          },
          kp.privateKey,
          'k1',
        );
        return new Response(JSON.stringify({ id_token: idToken, access_token: 'at-1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url === 'https://oidc.strict.example/jwks') {
        return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url === 'https://oidc.strict.example/userinfo') {
        return new Response(JSON.stringify(userInfoPayload), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const idm = new EnterpriseIdentityManager({
      masterKey: 'oidc-h12-master',
      authorize: () => true,
      resolveDns: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    idm.registerProvider({
      id: 'oidc-strict',
      orgId: 'acme',
      name: 'Strict OIDC',
      protocol: 'oidc',
      emailDomains: ['acme.example'],
      issuerUrl: 'https://oidc.strict.example',
      clientId: 'client-strict',
    });

    // 1. Unverified email rejected by default
    tokenClaims = { sub: 'u1', email: 'bob@acme.example', email_verified: false };
    userInfoPayload = { sub: 'u1', email: 'bob@acme.example', email_verified: false };
    await assert.rejects(
      () =>
        idm.completeOidcCallback({
          providerId: 'oidc-strict',
          code: 'c1',
          redirectUri: 'https://app.acme.example/cb',
          codeVerifier: 'v1',
          expectedNonce: 'n1',
        }),
      /OIDC_EMAIL_NOT_VERIFIED/,
    );

    // 2. UserInfo sub mismatch MUST fail closed before merging
    tokenClaims = { sub: 'u-victim', email: '' };
    userInfoPayload = { sub: 'u-attacker', email: 'admin@acme.example', email_verified: true };
    await assert.rejects(
      () =>
        idm.completeOidcCallback({
          providerId: 'oidc-strict',
          code: 'c2',
          redirectUri: 'https://app.acme.example/cb',
          codeVerifier: 'v2',
          expectedNonce: 'n1',
        }),
      /OIDC_USERINFO_SUB_MISMATCH/,
    );

    // 3. preferred_username must NOT be used as email fallback by default
    tokenClaims = { sub: 'u2', preferred_username: 'spoof@acme.example', email_verified: true };
    userInfoPayload = { sub: 'u2', preferred_username: 'spoof@acme.example', email_verified: true };
    await assert.rejects(
      () =>
        idm.completeOidcCallback({
          providerId: 'oidc-strict',
          code: 'c3',
          redirectUri: 'https://app.acme.example/cb',
          codeVerifier: 'v3',
          expectedNonce: 'n1',
        }),
      /OIDC_EMAIL_CLAIM_MISSING/,
    );

    // 4. Explicit opt-in allows legacy IdP behavior cleanly
    const legacyRes = await idm.completeOidcCallback({
      providerId: 'oidc-strict',
      code: 'c4',
      redirectUri: 'https://app.acme.example/cb',
      codeVerifier: 'v4',
      expectedNonce: 'n1',
      allowPreferredUsernameFallback: true,
    });
    assert.equal(legacyRes.email, 'spoof@acme.example');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('H-13: SAML rejects duplicate XML attrs, missing NotOnOrAfter, unsigned Response/Issuer fallback, forged InResponseTo, and supports persistent replay store', () => {
  const { privateKeyPem, certificatePem } = generateEphemeralRsaCert();

  // 1. Duplicate XML attribute rejected
  const dupAttrXml = buildUnsignedSamlResponse({ assertionId: '_dup_attr' }).replace(
    'Version="2.0"',
    'Version="2.0" Version="2.0"',
  );
  assert.throws(
    () => verifySaml2Response({ samlResponse: dupAttrXml, idpCertificatePem: certificatePem }),
    /SAML_XML_DUPLICATE_ATTR/,
  );

  // 2. Missing NotOnOrAfter rejected fail-closed
  const noExpiryUnsigned = buildUnsignedSamlResponse({ assertionId: '_no_exp' })
    .replace(/\s+NotOnOrAfter="[^"]+"/g, '');
  const noExpirySigned = signSaml2Xml({
    xml: noExpiryUnsigned,
    referenceId: '_no_exp',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () => verifySaml2Response({ samlResponse: noExpirySigned, idpCertificatePem: certificatePem }),
    /SAML_NOT_ON_OR_AFTER_MISSING/,
  );

  // 3. Unsigned <Response><Issuer> must NOT be used when Assertion lacks <Issuer>
  const noAssertIssuerUnsigned = buildUnsignedSamlResponse({ assertionId: '_no_assert_iss' }).replace(
    /<saml:Assertion([^>]*)>\s*<saml:Issuer>[^<]*<\/saml:Issuer>/,
    '<saml:Assertion$1>',
  );
  const noAssertIssuerSigned = signSaml2Xml({
    xml: noAssertIssuerUnsigned,
    referenceId: '_no_assert_iss',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () =>
      verifySaml2Response({
        samlResponse: noAssertIssuerSigned,
        idpCertificatePem: certificatePem,
        expectedIssuer: 'https://idp.acme.example/saml',
      }),
    /SAML_ISSUER_MISMATCH/,
  );

  // 4. Forged/unrecognized expectedInResponseTo MUST be rejected, and persistent SamlReplayStore blocks cross-instance replay
  const persisted = new Map<string, number>();
  const replayStore = {
    has: (id: string, nowMs: number) => (persisted.get(id) ?? 0) > nowMs,
    markConsumed: (id: string, expiresAtMs: number) => {
      persisted.set(id, expiresAtMs);
    },
  };
  const idm1 = new EnterpriseIdentityManager({
    masterKey: 'saml-h13-master',
    authorize: () => true,
    samlReplayStore: replayStore,
  });
  idm1.registerProvider({
    id: 'saml-h13',
    orgId: 'acme',
    name: 'H13 SAML',
    protocol: 'saml2',
    emailDomains: ['acme.example'],
    issuerUrl: 'https://idp.acme.example/saml',
    samlSsoUrl: 'https://idp.acme.example/sso',
    samlAudience: 'https://workforce.acme.example/sp',
    samlAcsUrl: 'https://workforce.acme.example/acs',
    idpCertificatePem: certificatePem,
  });

  const forgedIrtXml = signSaml2Xml({
    xml: buildUnsignedSamlResponse({
      assertionId: '_forged_irt',
      responseInResponseTo: '_never_issued_req',
      subjectInResponseTo: '_never_issued_req',
    }),
    referenceId: '_forged_irt',
    privateKeyPem,
    certificatePem,
  });
  assert.throws(
    () =>
      idm1.verifySamlResponse({
        providerId: 'saml-h13',
        samlResponse: forgedIrtXml,
        expectedInResponseTo: '_never_issued_req',
      }),
    /SAML_IN_RESPONSE_TO_UNKNOWN/,
  );

  // Valid assertion consumed by idm1 is rejected on fresh idm2 sharing persistent replayStore
  const validXml = signSaml2Xml({
    xml: buildUnsignedSamlResponse({ assertionId: '_persist_replay_1' }),
    referenceId: '_persist_replay_1',
    privateKeyPem,
    certificatePem,
  });
  const ok = idm1.verifySamlResponse({ providerId: 'saml-h13', samlResponse: validXml });
  assert.equal(ok.assertionId, '_persist_replay_1');

  const idm2 = new EnterpriseIdentityManager({
    masterKey: 'saml-h13-master',
    authorize: () => true,
    samlReplayStore: replayStore,
  });
  idm2.registerProvider({
    id: 'saml-h13',
    orgId: 'acme',
    name: 'H13 SAML',
    protocol: 'saml2',
    emailDomains: ['acme.example'],
    issuerUrl: 'https://idp.acme.example/saml',
    samlSsoUrl: 'https://idp.acme.example/sso',
    samlAudience: 'https://workforce.acme.example/sp',
    samlAcsUrl: 'https://workforce.acme.example/acs',
    idpCertificatePem: certificatePem,
  });
  assert.throws(
    () => idm2.verifySamlResponse({ providerId: 'saml-h13', samlResponse: validXml }),
    /SAML_ASSERTION_REPLAY/,
  );
});

