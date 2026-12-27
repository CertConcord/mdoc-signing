import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, CREDENTIAL_HEADER, HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, issueIssuerSigned, PQ87_PROFILE,
  prepareDocumentSignature, SIGNING_DOCTYPE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// The cases vary the document signature. Every signature is valid for its own header and payload,
// unless the case name says otherwise.
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/hash-envelope/', listURI = issuerURI + '1';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const digest = (value, algorithm = 'sha512') => createHash(algorithm).update(value).digest();
const labels = { 65: -49, 87: -50 }, profileOf = { 65: BASE_PROFILE, 87: PQ87_PROFILE };
const pair = set => generateKeyPairSync('ml-dsa-' + set), pairs = () => ({ 65: pair(65), 87: pair(87) });
const root = pairs(), issuer = pairs(), holder = pairs(), documentKey = pairs(), otherKey = pairs();

const trust = {}, statusEvidence = {}, certificate = {};
for (const set of [65, 87]) {
  const rootName = 'Synthetic hash envelope CA ' + set;
  const certify = (subject, key, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: root[set].privateKey, subject, issuer: rootName, serial, at, ca });
  certificate[set] = certify('Synthetic hash envelope document issuer ' + set, issuer[set], set * 10 + 1, false);
  trust[profileOf[set]] = { trustAnchorCertificate: hex(certify(rootName, root[set], set * 10, true)), certificate: hex(certificate[set]) };
  const part = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
  const input = part({ alg: 'ML-DSA-' + set, typ: 'statuslist+jwt' }) + '.' + part({ iss: listURI, sub: listURI,
    iat: at - 10, exp: at + 290, ttl: 300, status_list: { bits: 1, lst: deflateSync(Buffer.alloc(2), { level: 9 }).toString('base64url') } });
  statusEvidence[profileOf[set]] = input + '.' + sign(null, Buffer.from(input), issuer[set].privateKey).toString('base64url');
}

const session = [null, null, Buffer.alloc(32, 141)], sessionTranscript = encode(session);
function device(key, set, nameSpaces = new Map()) {
  const names = embedded(nameSpaces), headers = encode(new Map([[1, labels[set]]]));
  const payload = encode(embedded(['DeviceAuthentication', session, SIGNING_DOCTYPE, names]));
  return hex(encode({ nameSpaces: names, deviceAuth: { deviceSignature: [headers, new Map(), null,
    sign(null, encode(['Signature1', headers, Buffer.alloc(0), payload]), key.privateKey)] } }));
}
const approve = tbs => map({ [HOLDER_APPROVAL_NAMESPACE]: map({ [HOLDER_APPROVAL_ELEMENT]: digest(tbs) }) });

const credentials = {}, facts = {};
function credential(name, set, documentSet = set, { seed = 142, approval = false } = {}) {
  const spki = documentKey[documentSet].publicKey.export({ type: 'spki', format: 'der' });
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 143), credential_id: Buffer.alloc(32, seed), issuer: issuerURI, signing_key: spki,
    signing_key_id: digest(spki), document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: profileOf[set], status: { status_list: { uri: listURI, idx: 1 } },
  } }, holderJWK: holder[set].publicKey.export({ format: 'jwk' }), certificate: certificate[set],
  privateKey: issuer[set].privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  if (approval) {
    const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
    get(mso, 'deviceKeyInfo').set('keyAuthorizations',
      map({ dataElements: map({ [HOLDER_APPROVAL_NAMESPACE]: [HOLDER_APPROVAL_ELEMENT] }) }));
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer[set].privateKey);
  }
  const bytes = encode(issued);
  facts[name] = { bytes, set, key: documentKey[documentSet], algorithm: labels[documentSet] };
  credentials[name] = { profileID: profileOf[set], credential: hex(bytes),
    deviceSigned: device(holder[set], set), wrongDeviceSigned: device(otherKey[set], set) };
}
credential('v3', 65);
credential('v3-other', 65, 65, { seed: 144 });
credential('v3-key-87', 65, 87);
credential('pq87', 87);
credential('v3-approval', 65, 65, { approval: true });
credential('pq87-approval', 87, 87, { approval: true });

const first = Buffer.from('Only the digest of this document is signed.\n');
const documents = { first, second: Buffer.from('Another document.\n'), empty: Buffer.alloc(0),
  'sixty-four': Buffer.from('This document has a length of sixty-four bytes, as a SHA-512 has'), 'digest-of-first': digest(first) };
if (documents['sixty-four'].length !== 64) throw new Error('The document must have 64 bytes');
const MEDIA = 'application/certconcord-mdoc-document', ENVELOPE = 'HASH_ENVELOPE', DEFAULT = null;
const prepare = (on, document, form, requiredHeaders = [], input = {}) => prepareDocumentSignature(document, { credential: facts[on].bytes,
  publicKey: facts[on].key.publicKey, requiredProtectedHeaders: new Map(requiredHeaders), ...(form ? { documentPayload: form } : {}), ...input, credentialCheck: 'NOT_CHECKED' });
const finish = (prepared, on) => prepared.finish(sign(null, prepared.tbs, facts[on].key.privateKey));

const cases = [], VALID = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const missing = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' };
const cose = invalid('MDOC_DOCUMENT_COSE'), headersWrong = invalid('MDOC_DOCUMENT_PROTECTED_HEADERS');
const signatureWrong = invalid('MDOC_DOCUMENT_SIGNATURE'), digestWrong = invalid('MDOC_DOCUMENT_DIGEST');
// documentPayload is the selected option, or null for the default form. expected is the result of the
// presentation entry and documentExpected of the document entry.
function add(name, signature, expected, { on = 'v3', document = 'first', documentPayload = ENVELOPE, documentExpected = expected, ...extra } = {}) {
  cases.push({ id: 'pqc-document-hash-envelope-' + name, credential: on, document, documentPayload, signature: hex(signature),
    ...extra, expected, documentExpected });
}
// Sign a changed protected header or payload directly.
function craft({ on = 'v3', headers = value => value, unprotected = new Map(), payload = digest(first), sent = payload,
  signer = facts[on].key, wrap = value => new Tag(18, value) } = {}) {
  const base = new Map([[1, facts[on].algorithm], [2, [CREDENTIAL_HEADER, 258]], [258, -44], [259, MEDIA],
    [CREDENTIAL_HEADER, digest(facts[on].bytes)]]);
  const selected = encode(headers(base) ?? base);
  const signature = sign(null, encode(['Signature1', selected, Buffer.alloc(0), payload ?? Buffer.alloc(0)]), signer.privateKey);
  return encode(wrap([selected, unprotected, sent, signature]));
}

const envelope = finish(prepare('v3', first, ENVELOPE), 'v3'), detached = finish(prepare('v3', first, DEFAULT), 'v3');
add('v3', envelope, VALID);
add('v3-key-87', finish(prepare('v3-key-87', first, ENVELOPE), 'v3-key-87'), VALID, { on: 'v3-key-87' });
add('pq87', finish(prepare('pq87', first, ENVELOPE), 'pq87'), VALID, { on: 'pq87' });
add('from-digest', finish(prepare('v3', undefined, ENVELOPE, [], { documentDigest: digest(first) }), 'v3'), VALID);
const requiredHeaders = [['urn:example:purpose', 'fixture'], [1000, 1]];
add('required-headers', finish(prepare('v3', first, ENVELOPE, requiredHeaders), 'v3'), VALID, { requiredHeaders });
add('required-headers-not-expected', finish(prepare('v3', first, ENVELOPE, requiredHeaders), 'v3'), headersWrong);
for (const name of ['empty', 'sixty-four', 'digest-of-first'])
  add('document-' + name, finish(prepare('v3', documents[name], ENVELOPE), 'v3'), VALID, { document: name });

// The caller selects one form and receives the other.
add('default-signature', detached, cose);
add('not-selected', envelope, cose, { documentPayload: DEFAULT });
add('default', detached, VALID, { documentPayload: DEFAULT });
add('default-tagged', encode(new Tag(18, decode(detached))), cose, { documentPayload: DEFAULT });
const inline = decode(detached); inline[2] = first;
add('default-inline', encode(inline), cose, { documentPayload: DEFAULT });
// The default form has label 3, so there the labels of RFC 9995 are only application headers.
const labelled = [[258, -44], [259, MEDIA], [260, 'https://documents.example/1']];
add('default-required-258-259-260', finish(prepare('v3', first, DEFAULT, labelled), 'v3'), VALID,
  { documentPayload: DEFAULT, requiredHeaders: labelled });

// The tag is outside the signature input.
add('no-tag', craft({ wrap: value => value }), cose);
add('tag-24', craft({ wrap: value => new Tag(24, value) }), cose);
add('tag-98', craft({ wrap: value => new Tag(98, value) }), invalid('CBOR_TAG'));
add('tag-twice', craft({ wrap: value => new Tag(18, new Tag(18, value)) }), cose);

for (const [name, payload] of [['63-bytes', digest(first).subarray(0, 63)], ['65-bytes', Buffer.concat([digest(first), Buffer.alloc(1)])],
  ['sha256', digest(first, 'sha256')], ['document', first], ['empty', Buffer.alloc(0)]]) add('payload-' + name, craft({ payload }), cose);
add('payload-detached', craft({ sent: null }), cose);
add('payload-text', craft({ sent: 'x'.repeat(64) }), cose);

const without = (...names) => value => { for (const name of names) value.delete(name); };
const set = (name, item) => value => { value.set(name, item); };
for (const [name, headers] of [
  ['258-absent', value => { value.delete(258); value.set(2, [CREDENTIAL_HEADER]); }],
  ['258-absent-in-crit', without(258)],
  ['258-sha256', set(258, -16)],
  ['258-text', set(258, 'SHA-512')],
  ['258-not-critical', set(2, [CREDENTIAL_HEADER])],
  ['crit-order', set(2, [258, CREDENTIAL_HEADER])],
  ['crit-absent', without(2)],
  ['259-absent', without(259)],
  ['259-other', set(259, 'application/octet-stream')],
  ['259-number', set(259, 42)],
  ['259-critical', set(2, [CREDENTIAL_HEADER, 258, 259])],
  ['260', set(260, 'https://documents.example/1')],
  ['label-3', set(3, MEDIA)],
  ['label-3-for-259', value => { value.delete(259); value.set(3, MEDIA); }],
  ['other-credential', set(CREDENTIAL_HEADER, digest(facts['v3-other'].bytes))],
]) add('header-' + name, craft({ headers }), headersWrong);
for (const [label, value] of [[258, -44], [259, MEDIA], [260, 'https://documents.example/1'], [3, MEDIA]])
  add('unprotected-' + label, craft({ headers: label === 258 ? without(258) : label === 259 ? without(259) : undefined,
    unprotected: new Map([[label, value]]) }), cose);
add('algorithm-other-set', craft({ headers: set(1, -50) }), invalid('MDOC_DOCUMENT_ALGORITHM_MISMATCH'));
add('algorithm-es256', craft({ headers: set(1, -7) }), unsupported('MDOC_DOCUMENT_ALGORITHM'));

// The signature is checked before the header, and the header before the digest of the document.
add('other-document', envelope, digestWrong, { document: 'second' });
add('digest-as-document', envelope, digestWrong, { document: 'digest-of-first' });
add('document-as-digest', craft({ payload: documents['sixty-four'] }), digestWrong, { document: 'sixty-four' });
add('payload-other-hash', craft({ payload: digest(first, 'sha3-512') }), digestWrong);
add('wrong-signer', craft({ signer: otherKey[65] }), signatureWrong);
add('wrong-signer-other-document', craft({ signer: otherKey[65] }), signatureWrong, { document: 'second' });
add('payload-replaced', craft({ sent: digest(documents.second) }), signatureWrong, { document: 'second' });
add('header-and-document', craft({ headers: set(258, -16) }), headersWrong, { document: 'second' });

const noStatus = { statusMissing: true };
add('status-missing', envelope, missing, noStatus);
add('status-missing-other-document', envelope, digestWrong, { ...noStatus, document: 'second' });
add('status-missing-wrong-signer', craft({ signer: otherKey[65] }), signatureWrong, noStatus);
add('status-missing-header', craft({ headers: set(258, -16) }), missing, noStatus);
add('status-missing-default-signature', detached, missing, noStatus);
const wrongHolder = invalid('MDOC_HOLDER_SIGNATURE');
add('status-missing-wrong-holder', envelope, wrongHolder, { ...noStatus, wrongHolder: true, documentExpected: missing });
add('status-missing-other-document-wrong-holder', envelope, digestWrong, { ...noStatus, document: 'second', wrongHolder: true });
add('wrong-holder', envelope, wrongHolder, { wrongHolder: true, documentExpected: VALID });

// The approval binds the signature input, which differs between the forms.
const extension = unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED');
for (const on of ['v3-approval', 'pq87-approval']) {
  const { set: parameterSet } = facts[on];
  const inputs = { envelope: prepare(on, first, ENVELOPE), default: prepare(on, first, DEFAULT) };
  const approval = form => ({ on, holderApproval: 'DOCUMENT_SIGNATURE_INPUT', documentExpected: extension,
    deviceSigned: device(holder[parameterSet], parameterSet, approve(inputs[form].tbs)) });
  const signed = { envelope: finish(inputs.envelope, on), default: finish(inputs.default, on) };
  add(on, signed.envelope, VALID, approval('envelope'));
  add(on + '-of-default', signed.envelope, invalid('MDOC_HOLDER_APPROVAL'), approval('default'));
  add(on + '-for-default', signed.default, invalid('MDOC_HOLDER_APPROVAL'), { ...approval('envelope'), documentPayload: DEFAULT });
  add(on + '-other-document', signed.envelope, digestWrong, { ...approval('envelope'), document: 'second' });
}

writeFileSync(new URL('../vectors/pqc-document-hash-envelope.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-document-hash-envelope',
  trust: { issuer: issuerURI, listURI, profiles: trust },
  base: { sessionTranscript: hex(sessionTranscript), statusEvidence, stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  documents: Object.fromEntries(Object.entries(documents).map(([name, value]) => [name, hex(value)])),
  credentials, cases,
}, null, 2) + '\n');
