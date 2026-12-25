import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { encode, Tag } from '../reference/cbor.mjs';
import { certificateExtension as ext } from './pqc-certificate.mjs';
import { at, certify, DOCUMENT_EKU, extensionLength, hex, ISSUER, keys, leafOf, LIST_URI, names, outerLength, pair, plain, rootOf, SERVER_EKU,
  signed, spki, STATUS_EKU, STATUS_ISSUER, statusOf, upperOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every token is signed after the change that its case makes, so only the changed rule can refuse it.
const stateTime = at + 5, knowledgeTime = at + 10;
const list = deflateSync(Buffer.from([0b10, 0, 0, 0]));
const certificates = {}, tokens = {}, cases = [];
const save = (table, prefix) => value => {
  const text = typeof value === 'string' ? value : hex(value);
  const known = Object.keys(table).find(name => table[name] === text);
  if (known) return known;
  const name = prefix + (Object.keys(table).length + 1);
  table[name] = text;
  return name;
};
const certificate = save(certificates, 'certificate-'), token = save(tokens, 'token-');
const b64 = value => Buffer.from(value).toString('base64url');
const claimsOf = changes => Object.fromEntries(Object.entries({ iss: STATUS_ISSUER, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300,
  ...changes }).filter(([, value]) => value !== undefined));
const HEADER = '{"alg":"ML-DSA-65","typ":"statuslist+jwt"';
function jwt({ claims = {}, header = HEADER + '}', body = text => text, segment = text => text, tail = '', key = keys.status } = {}) {
  const input = segment(b64(header)) + '.' +
    b64(body(JSON.stringify({ ...claimsOf(claims), status_list: { bits: 1, lst: b64(list) } })));
  return input + '.' + b64(sign(null, Buffer.from(input), key.privateKey)) + tail;
}
const LABELS = { iss: 1, sub: 2, aud: 3, exp: 4, nbf: 5, iat: 6, ttl: 65534 };
function cwt({ claims = {}, lst = list, parts = value => value, type = 279, payload, key = keys.status } = {}) {
  const header = encode(new Map([[1, -49], [16, type]]));
  const body = payload ?? encode(new Map([...Object.entries(claimsOf(claims)).map(([name, value]) => [LABELS[name], value]),
    [65533, new Map([['bits', 1], ['lst', lst]])]]));
  return encode(new Tag(18, parts([header, new Map(), body, signed(key, header, body)])));
}
const plainJWT = jwt(), plainCWT = cwt(), statusLeaf = statusOf();
// verifier names the entry. request and external are its arguments; certificates and tokens are named, not repeated.
function add(id, status, { verifier = 'jwt', evidence = verifier === 'jwt' ? plainJWT : plainCWT, request = {}, external = {}, ...options } = {}) {
  const direct = external === null, reference = { uri: LIST_URI, idx: 0, ...request.reference };
  if (reference.certificate) reference.certificate = certificate(reference.certificate);
  const root = request.trustAnchorCertificate ?? plain.root;
  const chain = request.certificateChain;
  cases.push({ id: 'pqc-refused-status-' + id, verifier, evidence: token(evidence),
    request: { stateTime, knowledgeTime, issuer: ISSUER, ...request, reference, certificate: certificate(request.certificate ?? plain.leaf),
      trustAnchorCertificate: certificate(root), ...(chain ? { certificateChain: chain.map(certificate) } : {}) },
    options: { selectedURI: reference.uri, ...options },
    ...(direct ? {} : { external: { identity: STATUS_ISSUER, documentIssuer: ISSUER, trustAnchorCertificate: certificate(root),
      ...external, certificate: certificate(external.certificate ?? statusLeaf),
      ...(external.sharedIntermediateCertificate ? { sharedIntermediateCertificate: certificate(external.sharedIntermediateCertificate) } : {}) } }),
    status, expected: { overall: { GOOD: 'VALID', INVALID: 'INVALID', UNSUPPORTED: 'UNSUPPORTED' }[status] } });
}
const NO = 'INVALID';
add('jwt-control', 'GOOD'); add('cwt-control', 'GOOD', { verifier: 'cwt' });

// Certificate roles, names, signatures and keys. Each group changes one certificate of the paths.
const leaf = (id, changes) => add('document-signer-' + id, NO, { request: { certificate: leafOf(changes) } });
const signer = (id, changes, more = {}) => add('list-signer-' + id, NO, { ...more, external: { certificate: statusOf(changes) } });
const withRoot = (root, more = {}) => ({ ...more, request: { trustAnchorCertificate: root, ...more.request } });
add('root-not-a-ca', NO, withRoot(rootOf({ ca: false, usages: [] })));
add('root-not-self-issued', NO, withRoot(rootOf({ issuer: names.other })));
add('root-not-self-signed', NO, withRoot(rootOf({ signer: keys.other })));
const large = pair('ml-dsa-87'), underLarge = { signer: large };
add('root-ml-dsa-87', NO, withRoot(rootOf({ key: large, signer: large }), { request: { certificate: leafOf(underLarge) },
  external: { certificate: statusOf(underLarge) } }));
leaf('ml-dsa-87', { key: large }); leaf('other-issuer-name', { issuer: names.other }); leaf('other-signature', { signer: keys.other });
leaf('server-purpose-only', { usages: [SERVER_EKU] }); leaf('both-purposes', { usages: [DOCUMENT_EKU, STATUS_EKU] });
leaf('root-key', { key: keys.root });
signer('server-purpose-only', { usages: [SERVER_EKU] }); signer('both-purposes', { usages: [DOCUMENT_EKU, STATUS_EKU] });

// One shared intermediate below the root.
const documentPublicKey = hex(spki(keys.document.publicKey)), holderPublicKey = hex(spki(keys.holder.publicKey));
function shared(id, status, { upper = plain.upper, upperKey = keys.upper, leafKey = keys.leaf, statusKey = keys.status, statusCertificate, request = {}, ...more } = {}) {
  const issued = { signer: upperKey, issuer: names.upper };
  const documentLeaf = upperKey === keys.upper && leafKey === keys.leaf ? plain.chainedLeaf : leafOf({ key: leafKey, ...issued });
  add('intermediate-' + id, status, { ...more, request: { certificate: documentLeaf, certificateChain: [documentLeaf, upper],
    documentPublicKey, holderPublicKey, ...request },
  external: { certificate: statusCertificate ?? statusOf({ key: statusKey, ...issued }), sharedIntermediateCertificate: upper } });
}
shared('control', 'GOOD');
shared('ml-dsa-87', NO, { upper: upperOf({ key: large }), upperKey: large });
shared('other-issuer-name', NO, { upper: upperOf({ issuer: names.other }) });
shared('other-signature', NO, { upper: upperOf({ signer: keys.other }) });
shared('root-key', NO, { upper: upperOf({ key: keys.root }), upperKey: keys.root });
shared('document-signer-key', NO, { upper: upperOf({ key: keys.leaf }), upperKey: keys.leaf });
shared('no-document-key', NO, { request: { documentPublicKey: undefined } });
shared('no-holder-key', NO, { request: { holderPublicKey: undefined } });
shared('chain-of-three', NO, { request: { certificateChain: [plain.chainedLeaf, plain.upper, plain.root] } });
// The reference names no trust point, and the status certificate does not come from the shared intermediate.
for (const [id, changes] of [['root', {}], ['other-name', { signer: keys.upper, issuer: names.other }], ['other-key', { signer: keys.other, issuer: names.upper }]])
  shared('list-signer-from-' + id, NO, { verifier: 'cwt', statusCertificate: statusOf(changes) });
shared('chain-other-signer', NO, { request: { certificateChain: [plain.leaf, plain.upper] } });

// A trust point that the signed reference names.
const pointOf = changes => certify({ key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true, ...changes });
const pointLeaf = statusOf({ signer: keys.point, issuer: names.point });
const point = (id, status, value) => add('trust-point-' + id, status, { verifier: 'cwt', request: { reference: { certificate: value } },
  external: { certificate: pointLeaf, trustPoint: 'reference' } });
point('control', 'GOOD', pointOf());
point('other-name', NO, pointOf({ subject: names.other, issuer: names.other }));
// keyCertSign alone does not make a CA.
point('no-basic-constraints', NO, pointOf({ constraints: [] }));
point('ca-not-asserted', NO, pointOf({ constraints: [ext.basicConstraints(false)] }));
// Both are known extensions, but as critical ones they are not processed on a trust point or an intermediate.
point('critical-extended-key-usage', 'UNSUPPORTED', pointOf({ others: [ext.extendedKeyUsage(STATUS_EKU)] }));
point('critical-name-constraints', 'UNSUPPORTED', pointOf({ others: [ext.permittedDNS('status.example')] }));

// Certificates that are not DER. The trust anchor has no extension rules.
for (const [id, change, rootStatus] of [['outer-length-not-der', outerLength, NO], ['trailing-byte', der => Buffer.concat([der, Buffer.alloc(1)]), NO],
  ['extension-length-not-der', extensionLength, 'GOOD']]) {
  add('root-' + id, rootStatus, withRoot(change(plain.root, keys.root)));
  shared(id, NO, { upper: change(plain.upper, keys.root) });
  point(id, NO, change(pointOf(), keys.point));
  add('document-signer-' + id, NO, { request: { certificate: change(plain.leaf, keys.root) } });
  add('list-signer-' + id, NO, { external: { certificate: change(statusOf(), keys.root) } });
}

// The times of each certificate. The end is excluded and the start is not.
for (const [id, status, period] of [['at-end', NO, { end: knowledgeTime }], ['last-second', 'GOOD', { end: knowledgeTime + 1 }]]) {
  add('root-knowledge-time-' + id, status, withRoot(rootOf(period)));
  shared('knowledge-time-' + id, status, { upper: upperOf(period) });
  point('knowledge-time-' + id, status, pointOf(period));
  add('list-signer-knowledge-time-' + id, status, { external: { certificate: statusOf(period) } });
}
for (const [id, status, end] of [['at-end', NO, stateTime], ['last-second', 'GOOD', stateTime + 1]])
  add('document-signer-state-time-' + id, status, { request: { certificate: leafOf({ end }) } });
point('issue-time-at-end', NO, pointOf({ end: at }));
point('starts-at-issue-time', 'GOOD', pointOf({ start: at }));
add('root-starts-after-issue-time', NO, withRoot(rootOf({ start: at + 1 })));
const early = { stateTime: at - 1 };
add('root-starts-after-state-time', NO, withRoot(rootOf({ start: at }), { request: early }));
shared('starts-after-state-time', NO, { upper: upperOf({ start: at }), request: early });
// By default the document signer signs the list, and its certificate must be valid when the token is issued.
const own = jwt({ claims: { iss: LIST_URI }, key: keys.leaf });
for (const [id, status, end] of [['at-end', NO, at], ['last-second', 'GOOD', at + 1]])
  add('own-signer-issue-time-' + id, status, { evidence: own, external: null, request: { certificate: leafOf({ end }) } });

// The identities.
const URIS = { http: 'http://status.example/refusals/1', user: 'https://user@status.example/refusals/1',
  password: 'https://:secret@status.example/refusals/1', 'default-port': 'https://status.example:443/refusals/1' };
for (const [id, uri] of Object.entries(URIS)) {
  add('list-uri-' + id, NO, { evidence: jwt({ claims: { sub: uri } }), request: { reference: { uri } } });
  const identity = uri.replace('refusals', 'issuer');
  add('list-issuer-' + id, NO, { evidence: jwt({ claims: { iss: identity } }), external: { identity } });
}
add('list-issuer-is-list-uri', NO, { evidence: jwt({ claims: { iss: LIST_URI } }), external: { identity: LIST_URI } });
add('list-issuer-is-document-issuer', NO, { evidence: jwt({ claims: { iss: ISSUER } }), external: { identity: ISSUER } });
add('other-document-issuer', NO, { request: { issuer: ISSUER + 'other' } });

// The claims and the encoding of the tokens.
for (const name of ['iat', 'exp', 'ttl'])
  add('cwt-' + name + '-text', NO, { verifier: 'cwt', evidence: cwt({ claims: { [name]: String(claimsOf({})[name]) } }) });
add('cwt-not-before-negative', NO, { verifier: 'cwt', evidence: cwt({ claims: { nbf: -5 } }) });
add('cwt-audience-empty', NO, { verifier: 'cwt', evidence: cwt({ claims: { aud: [''] } }), selectedAudience: '' });
add('cwt-five-parts', NO, { verifier: 'cwt', evidence: cwt({ parts: parts => [...parts, 1] }) });
// A compressed list whose octets are all ASCII, carried as text in place of a byte string.
let ascii;
for (let value = 0; !ascii; value++) {
  const content = Buffer.alloc(4); content.writeUInt32LE(value * 2);
  for (let level = 0; level < 10 && !ascii; level++) {
    const raw = deflateSync(content, { level, strategy: 4 }), first = Buffer.concat([Buffer.from([0x78, 0x5e]), raw.subarray(2)]);
    if (first.every(octet => octet < 0x80)) ascii = first;
  }
}
add('cwt-list-bytes-ascii', 'GOOD', { verifier: 'cwt', evidence: cwt({ lst: ascii }) });
add('cwt-list-text', NO, { verifier: 'cwt', evidence: cwt({ lst: ascii.toString('latin1') }) });
const identifierList = value => encode(new Map([...Object.entries(claimsOf({})).map(([name, claim]) => [LABELS[name], claim]),
  [65530, new Map([['identifiers', value]])]]));
for (const [id, status, value] of [['control', 'GOOD', new Map()], ['array', NO, []]])
  add('identifiers-' + id, status, { verifier: 'identifier-list', request: { reference: { idx: undefined, id: hex(Buffer.alloc(1, 1)) } },
    evidence: cwt({ payload: identifierList(value), type: 'application/identifierlist+cwt' }) });

const DIGITS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
// The last digit of a two or three digit group has unused bits; a changed one decodes to the same octets.
const loose = text => text.slice(0, -1) + DIGITS[DIGITS.indexOf(text.at(-1)) + 1];
const MARK = '\ufeff', nested = '['.repeat(40) + ']'.repeat(40);
for (const [id, changes] of Object.entries({
  'base64url-unused-bits': { header: HEADER + '} ', segment: loose },
  'nested-40': { header: HEADER + ',"other":' + nested + '}' },
  'object-semicolon': { header: HEADER + ';"other":1}' },
  'array-semicolon': { header: HEADER + ',"other":[1;2]}' },
  'claims-trailing-text': { body: text => text + ' x' },
  'fourth-segment': { tail: '.' },
  'type-missing': { header: '{"alg":"ML-DSA-65"}' },
  'critical-header': { header: HEADER + ',"crit":["other"]}' },
  'header-byte-order-mark': { header: MARK + HEADER + '}' },
  'claims-byte-order-mark': { body: text => MARK + text },
})) add('jwt-' + id, NO, { evidence: jwt(changes) });

writeFileSync(new URL('../vectors/pqc-refused-status.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-refused-status',
  scope: 'Synthetic ML-DSA-65 status requests that each break one rule, with controls at the time limits; every token signature is mathematically valid for the certificate that the case selects, and authorize returns true',
  certificates, tokens, cases,
}, null, 2) + '\n');
