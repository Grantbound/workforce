/**
 * SAML 2.0 XMLDSig Cryptographic Verification & Exclusive C14N Engine (zero external dependencies).
 *
 * Security invariants:
 * - Rejects XML DOCTYPE / ENTITY declarations (XXE prevention).
 * - Rejects XML comments inside identity claim nodes (CVE-2017-11427 comment-injection prevention).
 * - Rejects duplicate ID attributes across the entire document (XML Signature Wrapping prevention).
 * - Rejects RSA-SHA1 and SHA-1 digests by default (requires RSA-SHA256 / RSA-SHA384 / RSA-SHA512).
 * - Verifies `<ds:DigestValue>` over C14N-canonicalized referenced element with enveloped-signature removal.
 * - Verifies `<ds:SignatureValue>` over C14N-canonicalized `<ds:SignedInfo>` against the configured IdP X.509 PEM cert.
 * - Enforces `NotBefore`, `NotOnOrAfter`, `AudienceRestriction`, `Issuer`, `Destination`, `InResponseTo`, and `StatusCode`.
 */

import { createHash, createSign, createVerify, randomBytes, timingSafeEqual, X509Certificate } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';

export interface VerifySaml2Options {
  /** Base64-encoded SAMLResponse or raw XML string. */
  samlResponse: string;
  /** Configured Identity Provider X.509 certificate in PEM format (fail-closed if omitted). */
  idpCertificatePem: string;
  /** Expected SP Entity ID (`<Audience>`). */
  expectedAudience?: string;
  /** Expected IdP Issuer URI (`<Issuer>`). */
  expectedIssuer?: string;
  /** Expected Assertion Consumer Service (ACS) URL (`Response/@Destination`). */
  expectedDestination?: string;
  /** Expected AuthnRequest ID (`Response/@InResponseTo` or `SubjectConfirmationData/@InResponseTo`). */
  expectedInResponseTo?: string;
  /** Allowed clock skew in seconds (default: 60). */
  clockSkewSec?: number;
  /** Override current timestamp in ms for deterministic tests. */
  nowMs?: number;
  /** Explicitly allow legacy RSA-SHA1 / SHA-1 (default: false; rejected by default). */
  allowSha1?: boolean;
  /** Skip IdP X.509 certificate validFrom/validTo date validation (default: false; enforced by default). */
  skipCertExpiryCheck?: boolean;
}

export interface SamlVerifiedClaims {
  sub: string;
  nameId: string;
  email: string;
  name: string;
  groups: string[];
  issuer: string;
  assertionId: string;
  inResponseTo?: string;
  sessionIndex?: string;
  notBefore?: string;
  notOnOrAfter?: string;
  audiences: string[];
  attributes: Record<string, string[]>;
  signedElement: 'Response' | 'Assertion';
  signatureAlgorithm: string;
  digestAlgorithm: string;
}

export interface BuildSamlAuthnRequestOptions {
  /** Service Provider Entity ID placed inside `<saml:Issuer>`. */
  issuer: string;
  /** Identity Provider Single Sign-On URL (`Destination` and base of HTTP-Redirect URL). */
  ssoUrl: string;
  /** Service Provider Assertion Consumer Service URL (`AssertionConsumerServiceURL`). */
  acsUrl: string;
  /** Optional deterministic request ID (must be a valid XML xs:ID; defaults to a random `_<hex>` ID). */
  requestId?: string;
  /** Optional ISO-8601 IssueInstant timestamp (defaults to current time). */
  issueInstant?: string;
  /** Optional ProtocolBinding URI (defaults to HTTP-POST binding). */
  protocolBinding?: string;
  /** Optional NameIDPolicy Format URI (defaults to emailAddress format). */
  nameIdFormat?: string;
  /** Optional opaque RelayState value appended to the HTTP-Redirect URL. */
  relayState?: string;
  /** Optional ForceAuthn flag on AuthnRequest. */
  forceAuthn?: boolean;
}

export interface SamlAuthnRequestResult {
  requestId: string;
  issueInstant: string;
  xml: string;
  /** Base64-encoded UTF-8 XML payload for HTTP-POST binding. */
  samlRequestBase64: string;
  /** Raw DEFLATE + Base64 encoded SAMLRequest value used in HTTP-Redirect binding. */
  samlRequestDeflateBase64: string;
  /** Full HTTP-Redirect URL containing `SAMLRequest` and optional `RelayState`. */
  redirectUrl: string;
  ssoUrl: string;
  relayState?: string;
}

export interface BuildSamlSpMetadataOptions {
  /** Service Provider Entity ID (`entityID` attribute). */
  entityId: string;
  /** Assertion Consumer Service (ACS) endpoint URL for HTTP-POST binding. */
  acsUrl: string;
  /** Optional NameIDFormat URI (defaults to emailAddress). */
  nameIdFormat?: string;
  /** Whether assertions must be signed (default: true). */
  wantAssertionsSigned?: boolean;
  /** Whether AuthnRequests are signed (default: false). */
  authnRequestsSigned?: boolean;
  /** Optional SP X.509 signing certificate PEM to embed in `<md:KeyDescriptor use="signing">`. */
  signingCertificatePem?: string;
  /** Optional ISO-8601 `validUntil` timestamp on `<md:EntityDescriptor>`. */
  validUntil?: string;
}

interface XmlAttribute {
  name: string;
  prefix: string;
  localName: string;
  value: string;
}

interface XmlTextNode {
  kind: 'text';
  value: string;
}

interface XmlCommentNode {
  kind: 'comment';
  value: string;
}

export interface XmlElementNode {
  kind: 'element';
  tagName: string;
  prefix: string;
  localName: string;
  attributes: XmlAttribute[];
  children: Array<XmlElementNode | XmlTextNode | XmlCommentNode>;
  parent?: XmlElementNode;
}

type XmlChildNode = XmlElementNode | XmlTextNode | XmlCommentNode;

function splitQName(qname: string): { prefix: string; localName: string } {
  const idx = qname.indexOf(':');
  if (idx === -1) return { prefix: '', localName: qname };
  return { prefix: qname.slice(0, idx), localName: qname.slice(idx + 1) };
}

function decodeXmlEntities(raw: string): string {
  return raw.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (m, entity: string) => {
    switch (entity) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
      default:
        if (entity.startsWith('#x')) {
          const cp = parseInt(entity.slice(2), 16);
          return Number.isInteger(cp) && cp >= 0x01 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)
            ? String.fromCodePoint(cp)
            : m;
        }
        if (entity.startsWith('#')) {
          const cp = parseInt(entity.slice(1), 10);
          return Number.isInteger(cp) && cp >= 0x01 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)
            ? String.fromCodePoint(cp)
            : m;
        }
        return m;
    }
  });
}

function escapeC14nText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r/g, '&#xD;');
}

function escapeC14nAttr(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/"/g, '&quot;')
    .replace(/\t/g, '&#x9;')
    .replace(/\n/g, '&#xA;')
    .replace(/\r/g, '&#xD;');
}

/**
 * Minimal, strict, non-backtracking XML parser for SAML 2.0 documents.
 * Rejects DOCTYPE/ENTITY declarations and malformed structures.
 */
function parseXmlDocument(xmlInput: string): XmlElementNode {
  const xml = xmlInput.replace(/^\uFEFF/, '');
  if (/<!(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('SAML_XXE_FORBIDDEN: XML DOCTYPE and ENTITY declarations are forbidden.');
  }

  let i = 0;
  const len = xml.length;
  const stack: XmlElementNode[] = [];
  let root: XmlElementNode | undefined;

  while (i < len) {
    const lt = xml.indexOf('<', i);
    if (lt === -1) {
      const trailing = xml.slice(i);
      if (trailing.trim().length > 0 && stack.length > 0) {
        stack[stack.length - 1]!.children.push({ kind: 'text', value: decodeXmlEntities(trailing) });
      }
      break;
    }

    if (lt > i && stack.length > 0) {
      const textVal = xml.slice(i, lt);
      stack[stack.length - 1]!.children.push({ kind: 'text', value: decodeXmlEntities(textVal) });
    }

    // Processing instruction <?xml ... ?>
    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) throw new Error('SAML_XML_MALFORMED: Unterminated processing instruction.');
      i = end + 2;
      continue;
    }

    // XML Comment <!-- ... -->
    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) throw new Error('SAML_XML_MALFORMED: Unterminated comment.');
      if (stack.length > 0) {
        stack[stack.length - 1]!.children.push({ kind: 'comment', value: xml.slice(lt + 4, end) });
      }
      i = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      if (end === -1) throw new Error('SAML_XML_MALFORMED: Unterminated CDATA section.');
      if (stack.length > 0) {
        stack[stack.length - 1]!.children.push({ kind: 'text', value: xml.slice(lt + 9, end) });
      }
      i = end + 3;
      continue;
    }

    // Closing tag </tag>
    if (xml.startsWith('</', lt)) {
      const gt = xml.indexOf('>', lt + 2);
      if (gt === -1) throw new Error('SAML_XML_MALFORMED: Unterminated closing tag.');
      const closeName = xml.slice(lt + 2, gt).trim();
      const top = stack.pop();
      if (!top || top.tagName !== closeName) {
        throw new Error(`SAML_XML_MALFORMED: Mismatched closing tag </${closeName}>.`);
      }
      i = gt + 1;
      continue;
    }

    // Opening tag <tag attr="val" ...> or self-closing <tag .../>
    let pos = lt + 1;
    while (pos < len && !/[\s/>]/.test(xml[pos]!)) pos++;
    const tagName = xml.slice(lt + 1, pos);
    if (!tagName || !/^[A-Za-z_][\w:.-]*$/.test(tagName)) {
      throw new Error(`SAML_XML_MALFORMED: Invalid tag name "${tagName}".`);
    }

    const attributes: XmlAttribute[] = [];
    const seenAttrNames = new Set<string>();
    let seenIdAttr = false;
    let selfClosing = false;

    while (pos < len) {
      while (pos < len && /\s/.test(xml[pos]!)) pos++;
      if (pos >= len) throw new Error('SAML_XML_MALFORMED: Unterminated opening tag.');
      if (xml[pos] === '>') {
        pos++;
        break;
      }
      if (xml[pos] === '/' && xml[pos + 1] === '>') {
        selfClosing = true;
        pos += 2;
        break;
      }

      const attrStart = pos;
      while (pos < len && !/[\s=/>]/.test(xml[pos]!)) pos++;
      const attrName = xml.slice(attrStart, pos);
      if (!attrName) throw new Error('SAML_XML_MALFORMED: Empty attribute name.');
      if (seenAttrNames.has(attrName)) {
        throw new Error(`SAML_XML_DUPLICATE_ATTR: Duplicate XML attribute "${attrName}" on <${tagName}>.`);
      }
      seenAttrNames.add(attrName);
      if (attrName === 'ID' || attrName === 'Id' || attrName === 'id') {
        if (seenIdAttr) {
          throw new Error(`SAML_XML_DUPLICATE_ATTR: Multiple ID attributes on <${tagName}>.`);
        }
        seenIdAttr = true;
      }
      while (pos < len && /\s/.test(xml[pos]!)) pos++;
      if (xml[pos] !== '=') throw new Error(`SAML_XML_MALFORMED: Missing "=" for attribute ${attrName}.`);
      pos++;
      while (pos < len && /\s/.test(xml[pos]!)) pos++;
      const quote = xml[pos];
      if (quote !== '"' && quote !== "'") {
        throw new Error(`SAML_XML_MALFORMED: Unquoted attribute value for ${attrName}.`);
      }
      pos++;
      const valStart = pos;
      const valEnd = xml.indexOf(quote, valStart);
      if (valEnd === -1) throw new Error(`SAML_XML_MALFORMED: Unterminated attribute value for ${attrName}.`);
      const attrValue = decodeXmlEntities(xml.slice(valStart, valEnd));
      pos = valEnd + 1;

      const { prefix, localName } = splitQName(attrName);
      attributes.push({ name: attrName, prefix, localName, value: attrValue });
    }

    const { prefix, localName } = splitQName(tagName);
    const parent = stack[stack.length - 1];
    const node: XmlElementNode = {
      kind: 'element',
      tagName,
      prefix,
      localName,
      attributes,
      children: [],
      parent,
    };

    if (parent) {
      parent.children.push(node);
    } else {
      if (root) throw new Error('SAML_XML_MALFORMED: Multiple root elements.');
      root = node;
    }

    if (!selfClosing) {
      if (stack.length >= 128) {
        throw new Error('SAML_XML_TOO_DEEP: XML nesting depth exceeds maximum allowed limit.');
      }
      stack.push(node);
    }
    i = pos;
  }

  if (stack.length !== 0 || !root) {
    throw new Error('SAML_XML_MALFORMED: Unclosed XML elements.');
  }
  return root;
}

function collectInScopeNamespaces(el: XmlElementNode): Map<string, string> {
  const chain: XmlElementNode[] = [];
  let cur: XmlElementNode | undefined = el;
  while (cur) {
    chain.push(cur);
    cur = cur.parent;
  }
  chain.reverse();

  const nsMap = new Map<string, string>();
  for (const node of chain) {
    for (const attr of node.attributes) {
      if (attr.name === 'xmlns') {
        nsMap.set('', attr.value);
      } else if (attr.prefix === 'xmlns') {
        nsMap.set(attr.localName, attr.value);
      }
    }
  }
  return nsMap;
}

/**
 * W3C Canonical XML 1.0 (Inclusive & Exclusive C14N) serializer.
 */
export function canonicalizeXmlElement(
  root: XmlElementNode,
  options: {
    exclusive?: boolean;
    inclusivePrefixes?: readonly string[];
    withComments?: boolean;
    omitElement?: XmlElementNode;
  } = {},
): string {
  const exclusive = options.exclusive !== false;
  const inclusiveSet = new Set(options.inclusivePrefixes ?? []);
  const withComments = Boolean(options.withComments);
  const omitElement = options.omitElement;

  const initialInScope = root.parent ? collectInScopeNamespaces(root.parent) : new Map<string, string>();

  function renderNode(
    el: XmlElementNode,
    inScopeNs: Map<string, string>,
    renderedNs: Map<string, string>,
  ): string {
    if (el === omitElement) return '';

    const currentInScope = new Map(inScopeNs);
    const localDecls = new Map<string, string>();
    const normalAttrs: XmlAttribute[] = [];

    for (const attr of el.attributes) {
      if (attr.name === 'xmlns') {
        currentInScope.set('', attr.value);
        localDecls.set('', attr.value);
      } else if (attr.prefix === 'xmlns') {
        currentInScope.set(attr.localName, attr.value);
        localDecls.set(attr.localName, attr.value);
      } else {
        normalAttrs.push(attr);
      }
    }

    const nsToRender: Array<[string, string]> = [];
    const nextRendered = new Map(renderedNs);

    if (exclusive) {
      const utilizedPrefixes = new Set<string>();
      utilizedPrefixes.add(el.prefix);
      for (const attr of normalAttrs) {
        if (attr.prefix) utilizedPrefixes.add(attr.prefix);
      }
      for (const p of inclusiveSet) {
        if (p === '#default') {
          utilizedPrefixes.add('');
        } else {
          utilizedPrefixes.add(p);
        }
      }

      for (const prefix of utilizedPrefixes) {
        if (prefix === 'xml') continue;
        const uri = currentInScope.get(prefix);
        if (uri === undefined) {
          // Default namespace undeclaration if previously rendered non-empty
          if (prefix === '' && renderedNs.get('') && !currentInScope.get('')) {
            nsToRender.push(['', '']);
            nextRendered.set('', '');
          }
          continue;
        }
        if (prefix === '' && uri === '' && !renderedNs.get('')) continue;
        if (renderedNs.get(prefix) !== uri) {
          nsToRender.push([prefix, uri]);
          nextRendered.set(prefix, uri);
        }
      }
    } else {
      // Inclusive C14N: render all in-scope namespaces not yet identically rendered
      for (const [prefix, uri] of currentInScope.entries()) {
        if (prefix === 'xml') continue;
        if (prefix === '' && uri === '' && !renderedNs.get('')) continue;
        if (renderedNs.get(prefix) !== uri) {
          nsToRender.push([prefix, uri]);
          nextRendered.set(prefix, uri);
        }
      }
      // Also preserve explicit local default undeclaration if needed
      if (localDecls.get('') === '' && renderedNs.get('')) {
        nsToRender.push(['', '']);
        nextRendered.set('', '');
      }
    }

    // Sort namespace declarations: default xmlns first, then lexicographical by prefix
    nsToRender.sort(([a], [b]) => {
      if (a === b) return 0;
      if (a === '') return -1;
      if (b === '') return 1;
      return a < b ? -1 : 1;
    });

    // Sort regular attributes by (namespaceURI, localName)
    normalAttrs.sort((a, b) => {
      const nsA = a.prefix ? (currentInScope.get(a.prefix) ?? '') : '';
      const nsB = b.prefix ? (currentInScope.get(b.prefix) ?? '') : '';
      if (nsA !== nsB) return nsA < nsB ? -1 : 1;
      if (a.localName !== b.localName) return a.localName < b.localName ? -1 : 1;
      return 0;
    });

    let out = `<${el.tagName}`;
    for (const [prefix, uri] of nsToRender) {
      const attrName = prefix === '' ? 'xmlns' : `xmlns:${prefix}`;
      out += ` ${attrName}="${escapeC14nAttr(uri)}"`;
    }
    for (const attr of normalAttrs) {
      out += ` ${attr.name}="${escapeC14nAttr(attr.value)}"`;
    }
    out += '>';

    for (const child of el.children) {
      if (child.kind === 'text') {
        out += escapeC14nText(child.value);
      } else if (child.kind === 'comment') {
        if (withComments) out += `<!--${child.value}-->`;
      } else {
        out += renderNode(child, currentInScope, nextRendered);
      }
    }

    out += `</${el.tagName}>`;
    return out;
  }

  return renderNode(root, initialInScope, new Map<string, string>());
}

function getAttr(el: XmlElementNode, name: string): string | undefined {
  return el.attributes.find((a) => a.name === name || a.localName === name)?.value;
}

function directChildrenByLocalName(el: XmlElementNode, localName: string): XmlElementNode[] {
  return el.children.filter((c): c is XmlElementNode => c.kind === 'element' && c.localName === localName);
}

function firstDirectChild(el: XmlElementNode, localName: string): XmlElementNode | undefined {
  return directChildrenByLocalName(el, localName)[0];
}

function getSafeTextContent(el: XmlElementNode, rejectComments = true): string {
  let out = '';
  for (const child of el.children) {
    if (child.kind === 'comment' && rejectComments) {
      throw new Error(`SAML_COMMENT_INJECTION: XML comment inside <${el.localName}> is forbidden.`);
    }
    if (child.kind === 'text') {
      out += child.value;
    }
  }
  return out.trim();
}

function collectElementIds(root: XmlElementNode): Map<string, XmlElementNode> {
  const byId = new Map<string, XmlElementNode>();
  function walk(el: XmlElementNode): void {
    for (const attr of el.attributes) {
      if (attr.name === 'ID' || attr.name === 'Id' || attr.name === 'id') {
        const val = attr.value.trim();
        if (val) {
          if (byId.has(val)) {
            throw new Error(`SAML_DUPLICATE_ID: Duplicate XML ID "${val}" detected (potential XSW attack).`);
          }
          byId.set(val, el);
        }
      }
    }
    for (const child of el.children) {
      if (child.kind === 'element') walk(child);
    }
  }
  walk(root);
  return byId;
}

function mapSignatureAlgorithm(uri: string, allowSha1: boolean): string {
  switch (uri) {
    case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256':
      return 'RSA-SHA256';
    case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384':
      return 'RSA-SHA384';
    case 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512':
      return 'RSA-SHA512';
    case 'http://www.w3.org/2000/09/xmldsig#rsa-sha1':
      if (!allowSha1) {
        throw new Error('SAML_WEAK_SIGNATURE_ALG: RSA-SHA1 is rejected by default; use RSA-SHA256 or stronger.');
      }
      return 'RSA-SHA1';
    default:
      throw new Error(`SAML_UNSUPPORTED_SIGNATURE_ALG: Unsupported SignatureMethod "${uri}".`);
  }
}

function mapDigestAlgorithm(uri: string, allowSha1: boolean): string {
  switch (uri) {
    case 'http://www.w3.org/2001/04/xmlenc#sha256':
      return 'sha256';
    case 'http://www.w3.org/2001/04/xmlenc#sha384':
      return 'sha384';
    case 'http://www.w3.org/2001/04/xmlenc#sha512':
      return 'sha512';
    case 'http://www.w3.org/2000/09/xmldsig#sha1':
      if (!allowSha1) {
        throw new Error('SAML_WEAK_DIGEST_ALG: SHA-1 digest is rejected by default; use SHA-256 or stronger.');
      }
      return 'sha1';
    default:
      throw new Error(`SAML_UNSUPPORTED_DIGEST_ALG: Unsupported DigestMethod "${uri}".`);
  }
}

function parseC14nMethod(uri: string): { exclusive: boolean; withComments: boolean } {
  switch (uri) {
    case 'http://www.w3.org/2001/10/xml-exc-c14n#':
      return { exclusive: true, withComments: false };
    case 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments':
      return { exclusive: true, withComments: true };
    case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315':
      return { exclusive: false, withComments: false };
    case 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments':
      return { exclusive: false, withComments: true };
    default:
      throw new Error(`SAML_UNSUPPORTED_C14N_ALG: Unsupported CanonicalizationMethod "${uri}".`);
  }
}

function extractInclusivePrefixes(el: XmlElementNode): string[] {
  const inc = firstDirectChild(el, 'InclusiveNamespaces');
  if (!inc) return [];
  const raw = getAttr(inc, 'PrefixList') ?? '';
  return raw
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function verifyXmlSignatureElement(params: {
  signatureEl: XmlElementNode;
  rootEl: XmlElementNode;
  idIndex: Map<string, XmlElementNode>;
  publicKey: ReturnType<X509Certificate['publicKey']['export']> | X509Certificate['publicKey'];
  allowSha1: boolean;
}): { referencedEl: XmlElementNode; signatureAlgorithm: string; digestAlgorithm: string } {
  const { signatureEl, rootEl, idIndex, publicKey, allowSha1 } = params;

  const signedInfoEl = firstDirectChild(signatureEl, 'SignedInfo');
  const sigValueEl = firstDirectChild(signatureEl, 'SignatureValue');
  if (!signedInfoEl || !sigValueEl) {
    throw new Error('SAML_SIGNATURE_MALFORMED: Missing SignedInfo or SignatureValue.');
  }

  const c14nMethodEl = firstDirectChild(signedInfoEl, 'CanonicalizationMethod');
  const sigMethodEl = firstDirectChild(signedInfoEl, 'SignatureMethod');
  const references = directChildrenByLocalName(signedInfoEl, 'Reference');

  if (!c14nMethodEl || !sigMethodEl || references.length === 0) {
    throw new Error('SAML_SIGNATURE_MALFORMED: Missing CanonicalizationMethod, SignatureMethod, or Reference.');
  }
  if (references.length > 1) {
    throw new Error('SAML_SIGNATURE_MALFORMED: Multiple ds:Reference elements are not permitted in SAML assertions.');
  }

  const c14nUri = getAttr(c14nMethodEl, 'Algorithm') ?? '';
  const c14nOpts = parseC14nMethod(c14nUri);
  const c14nPrefixes = extractInclusivePrefixes(c14nMethodEl);

  const sigAlgUri = getAttr(sigMethodEl, 'Algorithm') ?? '';
  const nodeSigAlg = mapSignatureAlgorithm(sigAlgUri, allowSha1);

  const refEl = references[0]!;
  const refUri = getAttr(refEl, 'URI');
  let referencedEl: XmlElementNode | undefined;
  if (refUri === '' || refUri === undefined) {
    referencedEl = rootEl;
  } else if (refUri.startsWith('#')) {
    const targetId = refUri.slice(1);
    referencedEl = idIndex.get(targetId);
  } else {
    throw new Error(`SAML_SIGNATURE_MALFORMED: Unsupported external Reference URI "${refUri}".`);
  }

  if (!referencedEl) {
    throw new Error(`SAML_REFERENCE_NOT_FOUND: Referenced XML element "${refUri ?? ''}" not found.`);
  }

  const digestMethodEl = firstDirectChild(refEl, 'DigestMethod');
  const digestValueEl = firstDirectChild(refEl, 'DigestValue');
  if (!digestMethodEl || !digestValueEl) {
    throw new Error('SAML_SIGNATURE_MALFORMED: Missing DigestMethod or DigestValue.');
  }

  const digestUri = getAttr(digestMethodEl, 'Algorithm') ?? '';
  const nodeDigestAlg = mapDigestAlgorithm(digestUri, allowSha1);

  // Inspect Transforms
  let refExclusive = true;
  let refWithComments = false;
  let refInclusivePrefixes: string[] = [];
  let omitSignature = false;

  const transformsEl = firstDirectChild(refEl, 'Transforms');
  if (transformsEl) {
    for (const tr of directChildrenByLocalName(transformsEl, 'Transform')) {
      const alg = getAttr(tr, 'Algorithm') ?? '';
      if (alg === 'http://www.w3.org/2000/09/xmldsig#enveloped-signature') {
        omitSignature = true;
      } else if (
        alg === 'http://www.w3.org/2001/10/xml-exc-c14n#' ||
        alg === 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments' ||
        alg === 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315' ||
        alg === 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments'
      ) {
        const parsed = parseC14nMethod(alg);
        refExclusive = parsed.exclusive;
        refWithComments = parsed.withComments;
        refInclusivePrefixes = extractInclusivePrefixes(tr);
      } else {
        throw new Error(`SAML_UNSUPPORTED_TRANSFORM: Unsupported XMLDSig Transform "${alg}".`);
      }
    }
  } else {
    omitSignature = signatureEl.parent === referencedEl;
  }

  // 1. Canonicalize referenced element & verify SHA-256/384/512 DigestValue
  const canonicalRef = canonicalizeXmlElement(referencedEl, {
    exclusive: refExclusive,
    withComments: refWithComments,
    inclusivePrefixes: refInclusivePrefixes,
    omitElement: omitSignature ? signatureEl : undefined,
  });

  const computedDigest = createHash(nodeDigestAlg).update(canonicalRef, 'utf8').digest();
  const expectedDigestB64 = getSafeTextContent(digestValueEl, true).replace(/\s+/g, '');
  const expectedDigest = Buffer.from(expectedDigestB64, 'base64');

  if (computedDigest.length !== expectedDigest.length || !timingSafeEqual(computedDigest, expectedDigest)) {
    throw new Error('SAML_DIGEST_MISMATCH: Referenced XML element digest does not match ds:DigestValue (tampered payload).');
  }

  // 2. Canonicalize SignedInfo & verify cryptographic SignatureValue against IdP X.509 cert public key
  const canonicalSignedInfo = canonicalizeXmlElement(signedInfoEl, {
    exclusive: c14nOpts.exclusive,
    withComments: c14nOpts.withComments,
    inclusivePrefixes: c14nPrefixes,
  });

  const sigBytes = Buffer.from(getSafeTextContent(sigValueEl, true).replace(/\s+/g, ''), 'base64');
  const verifier = createVerify(nodeSigAlg);
  verifier.update(canonicalSignedInfo, 'utf8');
  verifier.end();

  const sigOk = verifier.verify(publicKey as import('node:crypto').KeyLike, sigBytes);
  if (!sigOk) {
    throw new Error('SAML_INVALID_SIGNATURE: XMLDSig SignatureValue failed verification against IdP X.509 certificate.');
  }

  return {
    referencedEl,
    signatureAlgorithm: nodeSigAlg,
    digestAlgorithm: nodeDigestAlg,
  };
}

function parseIsoTimestamp(raw: string | undefined, label: string): number | undefined {
  if (!raw) return undefined;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new Error(`SAML_INVALID_TIMESTAMP: Invalid ${label} timestamp "${raw}".`);
  }
  return ms;
}

/**
 * Cryptographically verifies a SAML 2.0 XML Response or Assertion using Node's `node:crypto`.
 * Fails closed when `idpCertificatePem` is missing, signature is missing/invalid/tampered,
 * RSA-SHA1 is used (by default), timestamps are expired/not-yet-valid, or audience/issuer mismatches.
 */
export function verifySaml2Response(options: VerifySaml2Options): SamlVerifiedClaims {
  const certPem = options.idpCertificatePem?.trim();
  if (!certPem) {
    throw new Error('SAML_IDP_CERT_REQUIRED: IdP X.509 certificate PEM is required to verify SAML 2.0 responses.');
  }

  let cert: X509Certificate;
  try {
    cert = new X509Certificate(certPem);
  } catch (err) {
    throw new Error(
      `SAML_INVALID_IDP_CERT: Failed to parse IdP X.509 certificate PEM (${err instanceof Error ? err.message : String(err)}).`,
    );
  }

  const nowMs = options.nowMs ?? Date.now();
  if (!options.skipCertExpiryCheck) {
    const certValidFromMs = Date.parse(cert.validFrom);
    const certValidToMs = Date.parse(cert.validTo);
    if (Number.isFinite(certValidFromMs) && nowMs < certValidFromMs) {
      throw new Error(`SAML_IDP_CERT_NOT_YET_VALID: IdP X.509 certificate is not valid before ${cert.validFrom}.`);
    }
    if (Number.isFinite(certValidToMs) && nowMs > certValidToMs) {
      throw new Error(`SAML_IDP_CERT_EXPIRED: IdP X.509 certificate expired at ${cert.validTo}.`);
    }
  }

  const rawInput = options.samlResponse.trim();
  if (!rawInput) {
    throw new Error('SAML_EMPTY_RESPONSE: SAML response payload is empty.');
  }
  const xmlText = rawInput.startsWith('<') ? rawInput : Buffer.from(rawInput, 'base64').toString('utf8').trim();
  if (!xmlText.startsWith('<')) {
    throw new Error('SAML_XML_MALFORMED: Decoded SAML payload is not XML.');
  }

  const rootEl = parseXmlDocument(xmlText);
  const idIndex = collectElementIds(rootEl);
  const allowSha1 = Boolean(options.allowSha1);

  let responseEl: XmlElementNode | undefined;
  let assertionEl: XmlElementNode | undefined;
  let responseSig: XmlElementNode | undefined;
  let assertionSig: XmlElementNode | undefined;

  if (rootEl.localName === 'Response') {
    responseEl = rootEl;

    // Validate Response StatusCode if present
    const statusEl = firstDirectChild(responseEl, 'Status');
    if (statusEl) {
      const statusCodeEl = firstDirectChild(statusEl, 'StatusCode');
      const statusVal = statusCodeEl ? getAttr(statusCodeEl, 'Value') : undefined;
      if (statusVal && statusVal !== 'urn:oasis:names:tc:SAML:2.0:status:Success') {
        throw new Error(`SAML_STATUS_NOT_SUCCESS: SAML response status was "${statusVal}".`);
      }
    }

    const assertions = directChildrenByLocalName(responseEl, 'Assertion');
    if (assertions.length === 0) {
      throw new Error('SAML_ASSERTION_MISSING: SAML Response contains no Assertion element.');
    }
    if (assertions.length > 1) {
      throw new Error('SAML_MULTIPLE_ASSERTIONS: SAML Response with multiple assertions is rejected.');
    }
    assertionEl = assertions[0]!;

    responseSig = firstDirectChild(responseEl, 'Signature');
    assertionSig = firstDirectChild(assertionEl, 'Signature');

    if (!assertionSig && !responseSig) {
      throw new Error('SAML_SIGNATURE_MISSING: No ds:Signature found on SAML Response or Assertion.');
    }
  } else if (rootEl.localName === 'Assertion') {
    assertionEl = rootEl;
    assertionSig = firstDirectChild(assertionEl, 'Signature');
    if (!assertionSig) {
      throw new Error('SAML_SIGNATURE_MISSING: No ds:Signature found on SAML Assertion.');
    }
  } else {
    throw new Error(`SAML_UNEXPECTED_ROOT: Expected SAML Response or Assertion, got <${rootEl.tagName}>.`);
  }

  // Verify ALL present signatures (both Response and Assertion when both exist; never silently skip responseSig)
  let responseSigResult:
    | { referencedEl: XmlElementNode; signatureAlgorithm: string; digestAlgorithm: string }
    | undefined;
  let assertionSigResult:
    | { referencedEl: XmlElementNode; signatureAlgorithm: string; digestAlgorithm: string }
    | undefined;

  if (responseSig) {
    responseSigResult = verifyXmlSignatureElement({
      signatureEl: responseSig,
      rootEl,
      idIndex,
      publicKey: cert.publicKey,
      allowSha1,
    });
    const respCoversAssertion =
      responseSigResult.referencedEl === assertionEl ||
      (responseEl !== undefined &&
        responseSigResult.referencedEl === responseEl &&
        assertionEl.parent === responseEl);
    if (!respCoversAssertion) {
      throw new Error(
        'SAML_XSW_DETECTED: Response cryptographic signature does not cover the Assertion being consumed.',
      );
    }
  }

  if (assertionSig) {
    assertionSigResult = verifyXmlSignatureElement({
      signatureEl: assertionSig,
      rootEl,
      idIndex,
      publicKey: cert.publicKey,
      allowSha1,
    });
    if (assertionSigResult.referencedEl !== assertionEl) {
      throw new Error(
        'SAML_XSW_DETECTED: Assertion cryptographic signature does not cover the Assertion being consumed.',
      );
    }
  }

  const sigResult = assertionSigResult ?? responseSigResult!;
  const signedElement: 'Response' | 'Assertion' = assertionSigResult ? 'Assertion' : 'Response';

  const subjectEl = firstDirectChild(assertionEl, 'Subject');
  const subjectConfEl = subjectEl ? firstDirectChild(subjectEl, 'SubjectConfirmation') : undefined;
  const subjectConfDataEl = subjectConfEl ? firstDirectChild(subjectConfEl, 'SubjectConfirmationData') : undefined;

  // Destination & Recipient checks (bind Recipient inside signed Assertion when Response is unsigned)
  if (options.expectedDestination) {
    if (responseEl) {
      const dest = getAttr(responseEl, 'Destination');
      if (dest !== options.expectedDestination) {
        throw new Error(`SAML_DESTINATION_MISMATCH: Expected Destination "${options.expectedDestination}", got "${dest ?? ''}".`);
      }
    }
    const recipient = subjectConfDataEl ? getAttr(subjectConfDataEl, 'Recipient') : undefined;
    if (recipient && recipient !== options.expectedDestination) {
      throw new Error(`SAML_DESTINATION_MISMATCH: Expected SubjectConfirmationData/@Recipient "${options.expectedDestination}", got "${recipient}".`);
    }
    if (signedElement === 'Assertion' && !responseSigResult && !recipient) {
      throw new Error(
        `SAML_DESTINATION_MISMATCH: Assertion-signed response must include SubjectConfirmationData/@Recipient matching "${options.expectedDestination}".`,
      );
    }
  }

  const respIrt = responseEl ? getAttr(responseEl, 'InResponseTo') : undefined;
  const subjIrt = subjectConfDataEl ? getAttr(subjectConfDataEl, 'InResponseTo') : undefined;
  if (respIrt && subjIrt && respIrt !== subjIrt) {
    throw new Error(
      `SAML_IN_RESPONSE_TO_MISMATCH: Response/@InResponseTo ("${respIrt}") disagrees with SubjectConfirmationData/@InResponseTo ("${subjIrt}").`,
    );
  }
  if (options.expectedInResponseTo) {
    if (!respIrt && !subjIrt) {
      throw new Error('SAML_IN_RESPONSE_TO_MISMATCH: InResponseTo attribute is missing.');
    }
    if (signedElement === 'Assertion' && !responseSigResult && !subjIrt) {
      throw new Error(
        'SAML_IN_RESPONSE_TO_MISMATCH: Assertion-signed response must include SubjectConfirmationData/@InResponseTo inside the signed Assertion.',
      );
    }
    if (respIrt && respIrt !== options.expectedInResponseTo) {
      throw new Error(
        `SAML_IN_RESPONSE_TO_MISMATCH: Response/@InResponseTo ("${respIrt}") does not match expected request ID "${options.expectedInResponseTo}".`,
      );
    }
    if (subjIrt && subjIrt !== options.expectedInResponseTo) {
      throw new Error(
        `SAML_IN_RESPONSE_TO_MISMATCH: SubjectConfirmationData/@InResponseTo ("${subjIrt}") does not match expected request ID "${options.expectedInResponseTo}".`,
      );
    }
  }
  const inResponseTo = subjIrt ?? respIrt;

  // Issuer check: NEVER fall back to an unsigned <Response><Issuer> when <Assertion> lacks <Issuer>
  const assertionIssuerEl = firstDirectChild(assertionEl, 'Issuer');
  const responseIssuerEl = responseEl ? firstDirectChild(responseEl, 'Issuer') : undefined;
  const issuer = assertionIssuerEl
    ? getSafeTextContent(assertionIssuerEl, true)
    : responseSigResult && responseIssuerEl
      ? getSafeTextContent(responseIssuerEl, true)
      : '';
  if (options.expectedIssuer) {
    const normIssuer = issuer.replace(/\/$/, '');
    const normExpected = options.expectedIssuer.replace(/\/$/, '');
    if (normIssuer !== normExpected) {
      throw new Error(`SAML_ISSUER_MISMATCH: Expected issuer "${normExpected}", got "${normIssuer}".`);
    }
  }

  // Conditions (NotBefore, NotOnOrAfter, AudienceRestriction)
  const skewMs = (options.clockSkewSec ?? 60) * 1000;

  const conditionsEl = firstDirectChild(assertionEl, 'Conditions');
  const notBeforeStr = conditionsEl ? getAttr(conditionsEl, 'NotBefore') : undefined;
  const notOnOrAfterStr = conditionsEl ? getAttr(conditionsEl, 'NotOnOrAfter') : undefined;

  const notBeforeMs = parseIsoTimestamp(notBeforeStr, 'NotBefore');
  const notOnOrAfterMs = parseIsoTimestamp(notOnOrAfterStr, 'NotOnOrAfter');

  if (notBeforeMs !== undefined && nowMs + skewMs < notBeforeMs) {
    throw new Error(`SAML_ASSERTION_NOT_YET_VALID: Assertion is not valid before ${notBeforeStr}.`);
  }
  if (notOnOrAfterMs !== undefined && nowMs - skewMs >= notOnOrAfterMs) {
    throw new Error(`SAML_ASSERTION_EXPIRED: Assertion expired at ${notOnOrAfterStr}.`);
  }

  let subjNotOnOrAfterStr: string | undefined;
  let subjNotOnOrAfterMs: number | undefined;
  if (subjectConfDataEl) {
    subjNotOnOrAfterStr = getAttr(subjectConfDataEl, 'NotOnOrAfter');
    subjNotOnOrAfterMs = parseIsoTimestamp(subjNotOnOrAfterStr, 'SubjectConfirmationData/@NotOnOrAfter');
    if (subjNotOnOrAfterMs !== undefined && nowMs - skewMs >= subjNotOnOrAfterMs) {
      throw new Error(`SAML_ASSERTION_EXPIRED: SubjectConfirmationData expired at ${subjNotOnOrAfterStr}.`);
    }
  }

  // Fail closed when neither Conditions/@NotOnOrAfter nor SubjectConfirmationData/@NotOnOrAfter is present
  if (notOnOrAfterMs === undefined && subjNotOnOrAfterMs === undefined) {
    throw new Error('SAML_NOT_ON_OR_AFTER_MISSING: Verified SAML assertion must include a NotOnOrAfter expiration timestamp.');
  }
  const effectiveNotOnOrAfterStr =
    notOnOrAfterMs !== undefined && subjNotOnOrAfterMs !== undefined
      ? notOnOrAfterMs <= subjNotOnOrAfterMs
        ? notOnOrAfterStr
        : subjNotOnOrAfterStr
      : (notOnOrAfterStr ?? subjNotOnOrAfterStr);

  const audiences: string[] = [];
  if (conditionsEl) {
    for (const ar of directChildrenByLocalName(conditionsEl, 'AudienceRestriction')) {
      for (const aud of directChildrenByLocalName(ar, 'Audience')) {
        const val = getSafeTextContent(aud, true);
        if (val) audiences.push(val);
      }
    }
  }
  if (options.expectedAudience) {
    if (!audiences.includes(options.expectedAudience)) {
      throw new Error(
        `SAML_AUDIENCE_MISMATCH: Expected audience "${options.expectedAudience}", got [${audiences.join(', ')}].`,
      );
    }
  }

  // Extract NameID
  const nameIdEl = subjectEl ? firstDirectChild(subjectEl, 'NameID') : undefined;
  const nameId = nameIdEl ? getSafeTextContent(nameIdEl, true) : '';
  if (!nameId) {
    throw new Error('SAML_NAMEID_MISSING: Verified SAML assertion contains no Subject/NameID.');
  }

  // Extract Attributes
  const attributes: Record<string, string[]> = {};
  for (const attrStmt of directChildrenByLocalName(assertionEl, 'AttributeStatement')) {
    for (const attrEl of directChildrenByLocalName(attrStmt, 'Attribute')) {
      const attrName = getAttr(attrEl, 'Name') ?? getAttr(attrEl, 'FriendlyName') ?? '';
      if (!attrName) continue;
      const values = directChildrenByLocalName(attrEl, 'AttributeValue').map((v) => getSafeTextContent(v, true));
      attributes[attrName] = [...(attributes[attrName] ?? []), ...values];
    }
  }

  const pickFirstAttr = (names: string[]): string | undefined => {
    for (const n of names) {
      const found = attributes[n]?.[0];
      if (found) return found;
    }
    return undefined;
  };

  const rawEmail =
    pickFirstAttr([
      'email',
      'mail',
      'Email',
      'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
      'urn:oid:0.9.2342.19200300.100.1.3',
    ]) ?? (nameId.includes('@') ? nameId : '');
  const email = rawEmail.trim().toLowerCase();
  if (!email || !email.includes('@')) {
    throw new Error('SAML_EMAIL_MISSING: Verified SAML assertion contains no valid email claim.');
  }

  const displayName =
    pickFirstAttr([
      'displayName',
      'name',
      'cn',
      'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
      'http://schemas.microsoft.com/identity/claims/displayname',
    ]) ??
    (() => {
      const given = pickFirstAttr([
        'givenName',
        'firstName',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
      ]);
      const sn = pickFirstAttr([
        'sn',
        'lastName',
        'surname',
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
      ]);
      if (given && sn) return `${given} ${sn}`;
      return given ?? email.split('@')[0]!;
    })();

  const groups = [
    ...(attributes['groups'] ?? []),
    ...(attributes['Groups'] ?? []),
    ...(attributes['memberOf'] ?? []),
    ...(attributes['http://schemas.microsoft.com/ws/2008/06/identity/claims/groups'] ?? []),
  ];

  const authnStmtEl = firstDirectChild(assertionEl, 'AuthnStatement');
  const sessionIndex = authnStmtEl ? getAttr(authnStmtEl, 'SessionIndex') : undefined;
  const assertionId = (getAttr(assertionEl, 'ID') ?? getAttr(assertionEl, 'Id') ?? getAttr(assertionEl, 'id') ?? '').trim();
  if (!assertionId) {
    throw new Error('SAML_ASSERTION_ID_MISSING: Verified SAML assertion must contain a non-empty ID attribute.');
  }

  return {
    sub: nameId,
    nameId,
    email,
    name: displayName,
    groups: [...new Set(groups)],
    issuer,
    assertionId,
    ...(inResponseTo ? { inResponseTo } : {}),
    sessionIndex,
    notBefore: notBeforeStr,
    notOnOrAfter: effectiveNotOnOrAfterStr,
    audiences,
    attributes,
    signedElement,
    signatureAlgorithm: sigResult.signatureAlgorithm,
    digestAlgorithm: sigResult.digestAlgorithm,
  };
}

/**
 * Generates a SAML 2.0 `<samlp:AuthnRequest>` together with both:
 * - HTTP-Redirect binding URL (raw DEFLATE RFC 1951 + Base64 `SAMLRequest` + optional `RelayState`)
 * - HTTP-POST binding Base64 XML payload (`samlRequestBase64`)
 */
export function buildSamlAuthnRequest(options: BuildSamlAuthnRequestOptions): SamlAuthnRequestResult {
  const issuer = options.issuer.trim();
  const ssoUrl = options.ssoUrl.trim();
  const acsUrl = options.acsUrl.trim();
  if (!issuer) throw new Error('SAML_AUTHN_REQUEST_INVALID: issuer is required.');
  if (!ssoUrl) throw new Error('SAML_AUTHN_REQUEST_INVALID: ssoUrl is required.');
  if (!acsUrl) throw new Error('SAML_AUTHN_REQUEST_INVALID: acsUrl is required.');

  const requestId = options.requestId?.trim() || `_${randomBytes(16).toString('hex')}`;
  const issueInstant = options.issueInstant ?? new Date().toISOString();
  const protocolBinding = options.protocolBinding ?? 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
  const nameIdFormat = options.nameIdFormat ?? 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
  const forceAuthnAttr = options.forceAuthn ? ' ForceAuthn="true"' : '';

  const xml =
    `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ` +
    `xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="${escapeC14nAttr(requestId)}" ` +
    `Version="2.0" ` +
    `IssueInstant="${escapeC14nAttr(issueInstant)}" ` +
    `Destination="${escapeC14nAttr(ssoUrl)}" ` +
    `ProtocolBinding="${escapeC14nAttr(protocolBinding)}" ` +
    `AssertionConsumerServiceURL="${escapeC14nAttr(acsUrl)}"${forceAuthnAttr}>` +
    `<saml:Issuer>${escapeC14nText(issuer)}</saml:Issuer>` +
    `<samlp:NameIDPolicy Format="${escapeC14nAttr(nameIdFormat)}" AllowCreate="true"/>` +
    `</samlp:AuthnRequest>`;

  const samlRequestBase64 = Buffer.from(xml, 'utf8').toString('base64');
  const samlRequestDeflateBase64 = deflateRawSync(Buffer.from(xml, 'utf8')).toString('base64');

  const url = new URL(ssoUrl);
  url.searchParams.set('SAMLRequest', samlRequestDeflateBase64);
  if (options.relayState !== undefined && options.relayState !== '') {
    url.searchParams.set('RelayState', options.relayState);
  }

  return {
    requestId,
    issueInstant,
    xml,
    samlRequestBase64,
    samlRequestDeflateBase64,
    redirectUrl: url.toString(),
    ssoUrl,
    ...(options.relayState !== undefined && options.relayState !== '' ? { relayState: options.relayState } : {}),
  };
}

/**
 * Generates SAML 2.0 Service Provider Metadata XML (`<md:EntityDescriptor>` / `<md:SPSSODescriptor>`)
 * declaring HTTP-POST `AssertionConsumerService` and `NameIDFormat`.
 */
export function buildSamlSpMetadata(options: BuildSamlSpMetadataOptions): string {
  const entityId = options.entityId.trim();
  const acsUrl = options.acsUrl.trim();
  if (!entityId) throw new Error('SAML_SP_METADATA_INVALID: entityId is required.');
  if (!acsUrl) throw new Error('SAML_SP_METADATA_INVALID: acsUrl is required.');

  const nameIdFormat = options.nameIdFormat ?? 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
  const wantAssertionsSigned = options.wantAssertionsSigned !== false;
  const authnRequestsSigned = Boolean(options.authnRequestsSigned);
  const validUntilAttr = options.validUntil ? ` validUntil="${escapeC14nAttr(options.validUntil)}"` : '';

  const certBody = options.signingCertificatePem
    ? options.signingCertificatePem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, '')
    : '';
  const keyDescriptorXml = certBody
    ? `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${escapeC14nText(certBody)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`
    : '';

  return (
    `<?xml version="1.0" encoding="UTF-8"?>` +
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeC14nAttr(entityId)}"${validUntilAttr}>` +
    `<md:SPSSODescriptor AuthnRequestsSigned="${authnRequestsSigned ? 'true' : 'false'}" WantAssertionsSigned="${wantAssertionsSigned ? 'true' : 'false'}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
    keyDescriptorXml +
    `<md:NameIDFormat>${escapeC14nText(nameIdFormat)}</md:NameIDFormat>` +
    `<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeC14nAttr(acsUrl)}" index="0" isDefault="true"/>` +
    `</md:SPSSODescriptor>` +
    `</md:EntityDescriptor>`
  );
}

/**
 * Signs a SAML 2.0 XML element (Response or Assertion) with an enveloped XMLDSig signature.
 * Useful for SP-side tests and SAML IdP integrations.
 */
export function signSaml2Xml(params: {
  xml: string;
  referenceId: string;
  privateKeyPem: string;
  certificatePem?: string;
  algorithm?: 'rsa-sha256' | 'rsa-sha384' | 'rsa-sha512' | 'rsa-sha1';
}): string {
  const alg = params.algorithm ?? 'rsa-sha256';
  const sigAlgMap = {
    'rsa-sha256': {
      sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      digUri: 'http://www.w3.org/2001/04/xmlenc#sha256',
      nodeSig: 'RSA-SHA256',
      nodeDig: 'sha256',
    },
    'rsa-sha384': {
      sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384',
      digUri: 'http://www.w3.org/2001/04/xmlenc#sha384',
      nodeSig: 'RSA-SHA384',
      nodeDig: 'sha384',
    },
    'rsa-sha512': {
      sigUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512',
      digUri: 'http://www.w3.org/2001/04/xmlenc#sha512',
      nodeSig: 'RSA-SHA512',
      nodeDig: 'sha512',
    },
    'rsa-sha1': {
      sigUri: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
      digUri: 'http://www.w3.org/2000/09/xmldsig#sha1',
      nodeSig: 'RSA-SHA1',
      nodeDig: 'sha1',
    },
  }[alg];

  const doc = parseXmlDocument(params.xml);
  const idIndex = collectElementIds(doc);
  const targetEl = idIndex.get(params.referenceId);
  if (!targetEl) {
    throw new Error(`SAML_SIGN_TARGET_NOT_FOUND: Element with ID "${params.referenceId}" not found.`);
  }

  const canonicalTarget = canonicalizeXmlElement(targetEl, { exclusive: true });
  const digestValue = createHash(sigAlgMap.nodeDig).update(canonicalTarget, 'utf8').digest('base64');

  const signedInfoXml =
    `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="${sigAlgMap.sigUri}"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${params.referenceId}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>` +
    `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>` +
    `</ds:Transforms>` +
    `<ds:DigestMethod Algorithm="${sigAlgMap.digUri}"></ds:DigestMethod>` +
    `<ds:DigestValue>${digestValue}</ds:DigestValue>` +
    `</ds:Reference>` +
    `</ds:SignedInfo>`;

  const signedInfoNode = parseXmlDocument(signedInfoXml);
  const canonicalSignedInfo = canonicalizeXmlElement(signedInfoNode, { exclusive: true });

  const signer = createSign(sigAlgMap.nodeSig);
  signer.update(canonicalSignedInfo, 'utf8');
  signer.end();
  const signatureValue = signer.sign(params.privateKeyPem, 'base64');

  const certBody = params.certificatePem
    ? params.certificatePem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, '')
    : undefined;
  const keyInfoXml = certBody
    ? `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certBody}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
    : '';

  const signatureXml =
    `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    signedInfoXml.replace(' xmlns:ds="http://www.w3.org/2000/09/xmldsig#"', '') +
    `<ds:SignatureValue>${signatureValue}</ds:SignatureValue>` +
    keyInfoXml +
    `</ds:Signature>`;

  // Inject enveloped <ds:Signature> immediately after the opening tag of targetEl (matching ID=, Id=, or id= case-insensitively)
  const escapedTag = targetEl.tagName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedId = params.referenceId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const openTagRe = new RegExp(`(<${escapedTag}\\b[^>]*\\b[Ii][Dd]\\s*=\\s*["']${escapedId}["'][^>]*>)`);
  const match = openTagRe.exec(params.xml);
  if (!match) {
    throw new Error(`SAML_SIGN_INJECT_FAILED: Could not locate opening tag for ID "${params.referenceId}".`);
  }
  const insertAt = match.index + match[0].length;
  return params.xml.slice(0, insertAt) + signatureXml + params.xml.slice(insertAt);
}
