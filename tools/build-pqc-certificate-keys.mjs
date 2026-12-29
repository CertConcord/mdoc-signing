import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { coseKey, encode, Tag } from '../reference/cbor.mjs';
import { PQ87_PROFILE } from '../reference/profiles.mjs';
import { algorithmIdentifier, certificateExtension as ext, distinguishedName, subjectPublicKeyInfo } from './pqc-certificate.mjs';
import { at, certify, claims, credential, DOCUMENT_EKU, hex, ISSUER, keys, LIST_URI, names, pair, plain, set, signed, spki, STATUS_EKU,
  STATUS_ISSUER } from './pqc-refusal-fixtures.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus. Every signature is ML-DSA-65. A credential,
// a certificate or a token that names another algorithm has octets in place of its signature that no key of that algorithm made.
const FILLER = Buffer.alloc(64, 0x5a), OTHER = -70001, OTHER_NAME = 'EXAMPLE-SUITE';
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const EC = '1.2.840.10045.2.1', P256 = Buffer.from('06082a8648ce3d030107', 'hex'), CURVE = Buffer.from('0603883704', 'hex');
const point = Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]), short = spki(keys.leaf.publicKey).subarray(22, -1);
const generated = (type, options) => spki(generateKeyPairSync(type, options).publicKey);
// The SubjectPublicKeyInfo of each kind of key. 2.999 is the arc for examples; CURVE is 2.999.4.
const kinds = {
  unknown: subjectPublicKeyInfo(algorithmIdentifier('2.999.2'), Buffer.alloc(32, 7)),
  'ml-dsa-44': generated('ml-dsa-44'), 'slh-dsa': generated('slh-dsa-sha2-128s'), 'ml-kem': generated('ml-kem-768'),
  rsa: generated('rsa', { modulusLength: 2048 }), 'rsa-malformed': subjectPublicKeyInfo(algorithmIdentifier('1.2.840.113549.1.1.1', Buffer.from([5, 0])), Buffer.alloc(8, 7)),
  ed25519: generated('ed25519'), p384: generated('ec', { namedCurve: 'secp384r1' }), 'unknown-curve': subjectPublicKeyInfo(algorithmIdentifier(EC, CURVE), point),
  'ec-no-curve': subjectPublicKeyInfo(algorithmIdentifier(EC), point),
  'ml-dsa-65-short': subjectPublicKeyInfo(algorithmIdentifier('2.16.840.1.101.3.4.3.18'), short), 'p256-off-curve': subjectPublicKeyInfo(algorithmIdentifier(EC, P256), point),
  'ml-dsa-87-short': subjectPublicKeyInfo(algorithmIdentifier('2.16.840.1.101.3.4.3.19'), short),
  // The length of an OID in the form 81 xx, which is not DER.
  'ml-dsa-65-long-length': subjectPublicKeyInfo(Buffer.from('300c068109608648016503040312', 'hex'), short),
  'unknown-long-length': subjectPublicKeyInfo(Buffer.from('30050681028837', 'hex'), Buffer.alloc(32, 7)),
  'ml-dsa-44-parameters': subjectPublicKeyInfo(algorithmIdentifier('2.16.840.1.101.3.4.3.17', Buffer.from([5, 0])), Buffer.alloc(1312, 7)),
  'p256-long-length': subjectPublicKeyInfo(algorithmIdentifier(EC, Buffer.from('0681082a8648ce3d030107', 'hex')), point),
};
kinds['unknown-info-length'] = Buffer.concat([Buffer.from([0x30, 0x81]), kinds.unknown.subarray(1)]); // Not DER either.
const certificates = {}, cases = [];
const save = value => {
  const text = hex(value), known = Object.keys(certificates).find(name => certificates[name] === text);
  if (known) return known;
  certificates['certificate-' + (Object.keys(certificates).length + 1)] = text;
  return save(value);
};
const add = (id, entry, expected, more) => cases.push({ id: 'pqc-certificate-key-' + id, entry, ...more, expected });
const foreign = algorithmIdentifier('2.999.3'), otherSignature = { signedAlgorithm: foreign, outerAlgorithm: foreign };
const leafWith = (kind, changes) => certify({ key: keys.leaf, signer: keys.root, subject: names.leaf, issuer: names.root, subjectKeyInfo: kinds[kind], ...changes });
const upperWith = (kind, changes) => certify({ key: keys.upper, signer: keys.root, subject: names.upper, issuer: names.root, ca: true, subjectKeyInfo: kinds[kind], ...changes });
const rootWith = (kind, changes) => certify({ key: keys.root, signer: keys.root, subject: names.root, issuer: names.root, ca: true, subjectKeyInfo: kinds[kind], ...otherSignature, ...changes });

// The certificate of the issuer. `alg` is the COSE algorithm of issuerAuth.
const KEY = unsupported('MDOC_ISSUER_KEY_UNSUPPORTED'), MISMATCH = invalid('MDOC_ISSUER_ALGORITHM_MISMATCH'), MALFORMED = invalid('MDOC_CERTIFICATE');
const notSigned = parts => [...parts.slice(0, 3), FILLER];
function leaf(id, kind, expected, { alg = OTHER, entry = 'issuer', pinned, header = value => value, changes, auth = notSigned } = {}) {
  const certificate = leafWith(kind, changes);
  add(id, entry, expected, { certificate: save(pinned ?? certificate),
    credential: hex(credential({ certificate, protectedHeader: value => header(set(1, alg)(value)), auth })) });
}
add('control', 'issuer', VALID, { certificate: save(plain.leaf), credential: hex(credential()) });
for (const [kind, alg] of [['unknown', OTHER], ['ml-dsa-44', -48], ['slh-dsa', OTHER], ['ml-kem', OTHER], ['rsa', -37], ['rsa-malformed', -37],
  ['ed25519', -8], ['p384', -35], ['unknown-curve', OTHER]]) leaf('issuer-' + kind, kind, KEY, { alg });
leaf('issuer-unknown-complete', 'unknown', KEY, { entry: 'credential' });
for (const kind of ['unknown', 'unknown-curve']) leaf(`issuer-${kind}-es256`, kind, KEY, { alg: -7 });
for (const [kind, alg] of [['unknown', -49], ['unknown', -50], ['ml-dsa-44', -49]]) leaf(`issuer-${kind}-alg${alg}`, kind, MISMATCH, { alg });
for (const [kind, alg] of [['ml-dsa-65-short', -49], ['p256-off-curve', -7], ['ec-no-curve', OTHER],
  ['ml-dsa-87-short', -50], ['ml-dsa-65-long-length', -49], ['p256-long-length', -7]]) leaf('issuer-' + kind, kind, MALFORMED, { alg });
// Each has another fault beside the key, which does not need the key.
leaf('issuer-unknown-expired', 'unknown', invalid('MDOC_CERTIFICATE_VALIDITY'), { changes: { end: at } });
leaf('issuer-unknown-signature-text', 'unknown', invalid('MDOC_ISSUER_AUTH'), { auth: parts => [...parts.slice(0, 3), 'text'] });
leaf('issuer-unknown-other-pin', 'unknown', invalid('MDOC_ISSUER_PIN'), { pinned: leafWith('unknown') });
leaf('issuer-unknown-critical', 'unknown', KEY, { header: value => new Map([...value, [2, [1]]]) });

// The fields before the key are not checked in a pinned certificate, whether or not the runtime can read the key.
// The length of the subject in the form 81 xx, which is not DER and which the certificate parser accepts.
const subjectDER = distinguishedName([names.leaf]), longSubject = Buffer.concat([Buffer.from([0x30, 0x81]), subjectDER.subarray(1)]);
for (const kind of ['unknown', 'rsa']) {
  leaf(`issuer-${kind}-empty-issuer`, kind, KEY, { changes: { issuer: distinguishedName() } });
  leaf(`issuer-${kind}-two-algorithms`, kind, KEY, { changes: { outerAlgorithm: foreign } });
  leaf(`issuer-${kind}-subject-length`, kind, KEY, { changes: { subject: longSubject } });
  leaf(`issuer-${kind}-version-1`, kind, KEY, { changes: { version: null, extensions: [] } });
}
for (const kind of ['unknown-long-length', 'unknown-info-length']) leaf('issuer-' + kind, kind, MALFORMED);
leaf('issuer-ml-dsa-44-parameters', 'ml-dsa-44-parameters', KEY);

// The certificates above the issuer. The certificate below one with another key names another signature algorithm.
const PATH = unsupported('MDOC_CERTIFICATE_KEY_UNSUPPORTED'), BROKEN = invalid('MDOC_PQC_TRUST_PATH');
const below = { signer: keys.upper, issuer: names.upper }, issued = { ...below, ...otherSignature };
const leafOf = changes => certify({ key: keys.leaf, signer: keys.root, subject: names.leaf, issuer: names.root, ...changes });
function path(id, expected, { upper, root = plain.root, leaf: certificate = leafOf(upper ? issued : otherSignature), data } = {}) {
  add(id, 'credential', expected, { certificate: save(certificate), trustAnchor: save(root),
    credential: hex(credential({ certificate, ...(upper ? { chain: [upper] } : {}), ...(data ? { data } : {}) })) });
}
path('path-control', VALID, { upper: plain.upper, leaf: plain.chainedLeaf });
for (const kind of ['unknown', 'ml-dsa-44', 'slh-dsa', 'rsa', 'p384', 'unknown-curve']) path('intermediate-' + kind, PATH, { upper: upperWith(kind) });
for (const kind of ['unknown', 'rsa']) path('anchor-' + kind, PATH, { root: rootWith(kind) });
path('intermediate-unknown-ml-dsa-signature', BROKEN, { upper: upperWith('unknown'), leaf: leafOf(below) });
const named87 = algorithmIdentifier('2.16.840.1.101.3.4.3.19');
path('intermediate-unknown-ml-dsa-87-signature', BROKEN, { upper: upperWith('unknown'), leaf: leafOf({ ...below, signedAlgorithm: named87, outerAlgorithm: named87 }) });
path('anchor-unknown-ml-dsa-signature', BROKEN, { root: rootWith('unknown'), leaf: leafOf() });
const named44 = algorithmIdentifier('2.16.840.1.101.3.4.3.17');
path('anchor-unknown-ml-dsa-44-signature', PATH, { root: rootWith('unknown'), leaf: leafOf({ signedAlgorithm: named44, outerAlgorithm: named44 }) });
path('anchor-unknown-ml-dsa-self-signature', BROKEN, { root: rootWith('unknown', { signedAlgorithm: undefined, outerAlgorithm: undefined }) });
path('anchor-rsa-two-algorithms', BROKEN, { root: rootWith('rsa', { outerAlgorithm: undefined }) });
path('intermediate-ml-dsa-65-short', MALFORMED, { upper: upperWith('ml-dsa-65-short') });
path('intermediate-unknown-expired', BROKEN, { upper: upperWith('unknown', { end: at }) });
path('intermediate-unknown-not-ca', BROKEN, { upper: upperWith('unknown', { ca: false, usages: [] }) });
path('intermediate-unknown-other-name', BROKEN, { upper: upperWith('unknown', { subject: names.other }) });
path('intermediate-unknown-other-signature', BROKEN, { upper: upperWith('unknown', { signer: keys.other }) });
path('intermediate-unknown-purpose', invalid('MDOC_PURPOSE'), { upper: upperWith('unknown'), data: claims({ allowed_purposes: ['OTHER'] }) });
path('anchor-unknown-expired', BROKEN, { root: rootWith('unknown', { end: at }) });
path('anchor-unknown-critical-extension', PATH, { root: rootWith('unknown', { others: [ext.example(true)] }) });
path('intermediate-unknown-critical-extension', unsupported('MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED'),
  { upper: upperWith('unknown', { others: [ext.example(true)] }) });
// RFC 9881 section 5 forbids keyEncipherment for an ML-DSA key. For an unknown key nothing forbids it.
for (const [kind, expected] of [['unknown', PATH], ['ml-dsa-44', BROKEN]])
  path(`intermediate-${kind}-key-encipherment`, expected, { upper: upperWith(kind, { keyUsageExtension: ext.keyUsage(['keyEncipherment', 'keyCertSign']) }) });

// The profile with ML-DSA-87 in each certificate and signature.
const large = Object.fromEntries(['root', 'leaf', 'holder', 'document'].map(name => [name, pair('ml-dsa-87')]));
const with87 = data => claims({ profile_id: PQ87_PROFILE, signing_key: spki(large.document.publicKey),
  signing_key_id: createHash('sha512').update(spki(large.document.publicKey)).digest(), ...data });
function path87(id, expected, root, changes) {
  const certificate = certify({ key: large.leaf, signer: large.root, subject: names.leaf, issuer: names.root, ...changes });
  const deviceKeyInfo = new Map([['deviceKey', coseKey(large.holder.publicKey.export({ format: 'jwk' }))]]);
  add('profile-87-' + id, 'credential', expected, { profileID: PQ87_PROFILE, certificate: save(certificate), trustAnchor: save(root),
    credential: hex(credential({ certificate, signer: large.leaf, data: with87(), protectedHeader: set(1, -50), mso: set('deviceKeyInfo', deviceKeyInfo) })) });
}
path87('control', VALID, certify({ key: large.root, signer: large.root, subject: names.root, issuer: names.root, ca: true }));
path87('anchor-unknown', PATH, rootWith('unknown'), otherSignature);

// The certificates of a status token. One bit is the status of the credential.
const stateTime = at + 5, knowledgeTime = at + 10, status = value => ({ overall: { GOOD: 'VALID', REVOKED: 'INVALID' }[value] ?? value, status: value });
const lists = [0, 1].map(bit => deflateSync(Buffer.from([bit, 0, 0, 0]))), b64 = value => Buffer.from(value).toString('base64url');
// The encoder refuses a byte string as a key, so the identifier is written as text and its first octet is changed.
const LISTED = Buffer.from('listed'), asText = encode('listed');
const withBytesKey = body => { const start = body.indexOf(asText); if (start >= 0) body[start] = 0x46; return body; };
function token(form, { own = false, key = keys.status, other = false, alg = form === 'jwt' ? OTHER_NAME : OTHER, revoked = false, chain }) {
  const iss = own ? LIST_URI : STATUS_ISSUER, lst = lists[Number(revoked)];
  if (form === 'jwt') {
    const input = b64(JSON.stringify({ alg: other ? alg : 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' +
      b64(JSON.stringify({ iss, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: b64(lst) } }));
    return input + '.' + b64(other ? FILLER : sign(null, Buffer.from(input), key.privateKey));
  }
  const identifiers = form === 'identifier';
  const header = encode(new Map([[1, other ? alg : -49], [16, identifiers ? 'application/identifierlist+cwt' : 279], ...(chain ? [[33, chain]] : [])]));
  const body = withBytesKey(encode(new Map([[1, iss], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300], 
    identifiers ? [65530, new Map([['identifiers', new Map(revoked ? [['listed', new Map()]] : [])]])] : [65533, new Map([['bits', 1], ['lst', lst]])]])));
  return hex(encode(new Tag(18, [header, new Map(), body, other ? FILLER : signed(key, header, body)])));
}
const statusOf = changes => certify({ key: keys.status, signer: keys.root, subject: names.status, issuer: names.root, usages: [STATUS_EKU], ...changes });
function state(id, expected, { forms = ['jwt', 'cwt'], signer = statusOf(), root = plain.root, document = root === plain.root ? plain.leaf : leafOf(otherSignature),
  intermediate, trustPoint, own = false, source = false, idx = 0, known = knowledgeTime, algorithm, ...evidence } = {}) {
  for (const form of forms) add(`status-${id}-${form}`, form, status(expected), {
    evidence: token(form, { own, ...evidence, ...(source ? { chain: source === 1 ? signer : [signer, plain.root] } : {}) }),
    request: { ...(algorithm ? { statusAlgorithm: algorithm } : {}), stateTime, knowledgeTime: known, issuer: ISSUER, certificate: save(document), trustAnchorCertificate: save(root),
      reference: { uri: LIST_URI, ...(form === 'identifier' ? { id: hex(LISTED) } : { idx }), ...(trustPoint ? { certificate: save(trustPoint) } : {}) },
      ...(intermediate ? { certificateChain: [save(document), save(intermediate)],
        documentPublicKey: hex(spki(keys.document.publicKey)), holderPublicKey: hex(spki(keys.holder.publicKey)) } : {}) },
    ...(own ? {} : { external: { identity: STATUS_ISSUER, documentIssuer: ISSUER, trustAnchorCertificate: save(root),
      ...(source ? { certificateSource: 'x5chain' } : { certificate: save(signer) }), ...(trustPoint ? { trustPoint: 'reference' } : {}),
      ...(intermediate ? { sharedIntermediateCertificate: save(intermediate) } : {}) } }) });
}
const NO = 'UNSUPPORTED', WRONG = 'INVALID', CWT = { forms: ['cwt'] }, signerWith = (kind, changes) => statusOf({ subjectKeyInfo: kinds[kind], ...changes });
state('control', 'GOOD'); state('control-revoked', 'REVOKED', { revoked: true });
for (const kind of ['unknown', 'ml-dsa-44', 'slh-dsa', 'rsa', 'p384']) state('signer-' + kind, NO, { signer: signerWith(kind), other: true });
for (const kind of ['unknown', 'ml-dsa-44']) state(`signer-${kind}-ml-dsa-65-token`, WRONG, { signer: signerWith(kind) });
state('signer-ml-dsa-65-short', WRONG, { signer: signerWith('ml-dsa-65-short') });
state('signer-unknown-expired', WRONG, { signer: signerWith('unknown', { end: knowledgeTime }), other: true });
state('signer-unknown-document-purpose', WRONG, { signer: signerWith('unknown', { usages: [DOCUMENT_EKU] }), other: true });
// RFC 5280 section 4.2.1.9 forbids keyCertSign without cA for every key. RFC 9881 forbids keyEncipherment for ML-DSA only.
const certSign = { keyUsageExtension: ext.keyUsage(['digitalSignature', 'keyCertSign']) };
state('signer-unknown-key-cert-sign', WRONG, { signer: signerWith('unknown', certSign), other: true });
state('document-unknown-key-cert-sign', WRONG, { document: leafWith('unknown', certSign) });
state('signer-unknown-key-encipherment', NO, { signer: signerWith('unknown', { keyUsageExtension: ext.keyUsage(['digitalSignature', 'keyEncipherment']) }), other: true });
// The certificates of the signer have an unknown key, so only the header can show that the token is wrong.
const unread = (id, expected, form, alg) => state('signer-unknown-alg-' + id, expected, { forms: [form], signer: signerWith('unknown'), other: true, alg });
unread('ml-dsa-87', WRONG, 'jwt', 'ML-DSA-87'); unread('ml-dsa-87', WRONG, 'cwt', -50);
unread('number', WRONG, 'jwt', -70001); unread('null', WRONG, 'cwt', null);
unread('text', NO, 'cwt', OTHER_NAME); unread('large', NO, 'cwt', -(2n ** 60n));
// The anchor ends between the two times of the request.
const ending = rootWith(undefined, { signedAlgorithm: undefined, outerAlgorithm: undefined, end: knowledgeTime });
state('signer-unknown-anchor-expired', WRONG, { root: ending, document: plain.leaf, signer: signerWith('unknown'), other: true });
// Two keys that are not implemented are compared by their octets.
state('document-signer-unknown', NO, { document: leafWith('ml-dsa-44'), signer: signerWith('unknown'), other: true });
state('document-signer-same-unknown', WRONG, { document: leafWith('unknown'), signer: signerWith('unknown'), other: true });
state('own-control', 'GOOD', { own: true, key: keys.leaf });
state('own-unknown', NO, { own: true, document: leafWith('unknown'), other: true });
// The key is unknown, so the token is not read. A certificate that ended can belong to an old token; one that starts later cannot.
state('own-unknown-expired', NO, { own: true, document: leafWith('unknown', { end: at + 1 }), other: true });
state('own-unknown-starts-now', NO, { own: true, document: leafWith('unknown', { start: knowledgeTime }), other: true });
state('own-unknown-starts-later', WRONG, { own: true, document: leafWith('unknown', { start: knowledgeTime + 1 }), other: true });
state('own-unknown-ml-dsa-87', NO, { own: true, document: leafWith('unknown'), other: true, algorithm: 'ML-DSA-87' });
state('x5chain-control', 'GOOD', { ...CWT, source: 1 });
state('x5chain-unknown', NO, { ...CWT, source: 1, signer: signerWith('unknown'), other: true });
state('x5chain-unknown-two', NO, { ...CWT, source: 2, signer: signerWith('unknown'), other: true });
state('x5chain-unknown-two-ml-dsa-65-token', WRONG, { ...CWT, source: 2, signer: signerWith('unknown') });
const shared = (id, expected, intermediate, options = issued, more) =>
  state('intermediate-' + id, expected, { intermediate, document: leafOf(options), signer: statusOf(options), ...more });
shared('control', 'GOOD', plain.upper, below); shared('unknown', NO, upperWith('unknown'));
shared('unknown-revoked', NO, upperWith('unknown'), issued, { revoked: true });
shared('unknown-index', NO, upperWith('unknown'), issued, { idx: 32 }); // The authority of the signer is not verified, so its list is not read.
shared('unknown-ml-dsa-signature', WRONG, upperWith('unknown'), below);
state('anchor-unknown', NO, { root: rootWith('unknown'), signer: statusOf(otherSignature) });
state('anchor-unknown-revoked', NO, { root: rootWith('unknown'), signer: statusOf(otherSignature), revoked: true });
state('anchor-unknown-index', NO, { root: rootWith('unknown'), signer: statusOf(otherSignature), idx: 32 });
state('anchor-unknown-ml-dsa-signature', WRONG, { root: rootWith('unknown') });
// The certificate that the signed reference names as the trust point of the list.
const pointWith = changes => certify({ key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true, ...changes });
const fromPoint = { signer: keys.point, issuer: names.point };
const trusted = (id, expected, changes, options, more) =>
  state('trust-point-' + id, expected, { ...CWT, trustPoint: pointWith(changes), signer: statusOf({ ...fromPoint, ...options }), ...more });
trusted('control', 'GOOD');
for (const kind of ['unknown', 'rsa']) trusted(kind, NO, { subjectKeyInfo: kinds[kind], ...otherSignature }, otherSignature);
trusted('unknown-revoked', NO, { subjectKeyInfo: kinds.unknown, ...otherSignature }, otherSignature, { revoked: true });
trusted('unknown-ml-dsa-signature', WRONG, { subjectKeyInfo: kinds.unknown, ...otherSignature });
// Only a certificate of the document has the unknown key, so the authority of the token holds.
state('document-unknown', NO, { document: leafWith('unknown') });
state('document-unknown-revoked', 'REVOKED', { document: leafWith('unknown'), revoked: true });
// The list has 32 entries, and the token ends 300 seconds after `at`.
state('document-unknown-index', WRONG, { document: leafWith('unknown'), idx: 32 });
state('document-unknown-critical-extension-index', NO, { document: leafWith('unknown', { others: [ext.example(true)] }), idx: 32 });
state('document-unknown-stale', NO, { document: leafWith('unknown'), known: at + 300 });
const documentPath = { intermediate: upperWith('unknown'), document: leafOf(issued) };
trusted('document-intermediate-unknown', NO, {}, {}, documentPath);
trusted('document-intermediate-unknown-revoked', 'REVOKED', {}, {}, { ...documentPath, revoked: true });
trusted('document-anchor-unknown', NO, {}, {}, { root: rootWith('unknown') });
trusted('document-anchor-unknown-revoked', 'REVOKED', {}, {}, { root: rootWith('unknown'), revoked: true });
// The signer has an unknown key and its own trust point. The root and the intermediate of the document still have to be valid.
const strange = { signer: signerWith('unknown', fromPoint), other: true };
trusted('signer-unknown', NO, {}, {}, strange);
trusted('signer-unknown-anchor-expired', WRONG, {}, {}, { ...strange, root: ending, document: plain.leaf });
trusted('signer-unknown-intermediate-expired', WRONG, {}, {}, { ...strange, document: plain.chainedLeaf,
  intermediate: upperWith(undefined, { end: knowledgeTime }) });

// The identifier list has the same rules.
const LIST = { forms: ['identifier'] };
state('control', 'GOOD', LIST); state('document-unknown-revoked', 'REVOKED', { ...LIST, document: leafWith('unknown'), revoked: true });
state('signer-unknown', NO, { ...LIST, signer: signerWith('unknown'), other: true });
state('signer-unknown-ml-dsa-65-token', WRONG, { ...LIST, signer: signerWith('unknown') });

// Certificates for issuance, which the tests name.
const issuance = { ...Object.fromEntries(Object.keys(kinds).map(kind => ['leaf-' + kind, save(leafWith(kind))])),
  leaf: save(plain.leaf), root: save(plain.root), upper: save(plain.upper), 'chained-leaf': save(plain.chainedLeaf), 'upper-unknown': save(upperWith('unknown')),
  'upper-unknown-critical': save(upperWith('unknown', { others: [ext.example(true)] })),
  'leaf-other-signature': save(leafOf(issued)), point: save(pointWith()), 'point-unknown': save(rootWith('unknown')), 'point-rsa': save(rootWith('rsa')) };

writeFileSync(new URL('../vectors/pqc-certificate-keys.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-certificate-keys',
  scope: 'Synthetic certificates whose subject key has an algorithm that is not implemented, or a malformed key of an implemented one, at each place of the issuer path and of the status paths; and controls. Every real signature is ML-DSA-65. Where the algorithm of a signature is another one, the octets in its place are not a signature of that algorithm',
  base: { at, holderPublicKeyDER: hex(spki(keys.holder.publicKey)) }, issuance, certificates, cases,
}, null, 2) + '\n');
