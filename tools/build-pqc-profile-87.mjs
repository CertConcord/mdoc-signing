import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, issueIssuerSigned, PQ87_PROFILE,
  prepareDocumentSignature, SIGNING_DOCTYPE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// Each selected profile has complete chains and chains with one link of the other parameter set.
// Every signature is valid for the key that made it, unless the case name says otherwise.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/profile-87/', listURI = issuerURI + '1';
const statusIssuerURI = 'https://status-authority.example/pq/profile-87/';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const digest = value => createHash('sha512').update(value).digest();
const names = { 65: 'ML-DSA-65', 87: 'ML-DSA-87' }, labels = { 65: -49, 87: -50 };
const profileOf = { 65: BASE_PROFILE, 87: PQ87_PROFILE };
const pairs = () => ({ 65: generateKeyPairSync('ml-dsa-65'), 87: generateKeyPairSync('ml-dsa-87') });
const root = pairs(), intermediate = pairs(), issuer = pairs(), holder = pairs(), documentKey = pairs(),
  statusSigner = pairs(), trustPoint = pairs(), otherHolder = pairs();

const certificates = {}, der = {};
let serial = 900;
function certify(name, subjectKey, issuerName, signer, options = {}) {
  const common = value => 'Synthetic profile fixture ' + value;
  der[name] = syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject: common(name), issuer: common(issuerName), serial: ++serial, at, ca: false, ...options });
  certificates[name] = hex(der[name]);
}
for (const set of [65, 87]) {
  const other = 152 - set;
  certify('root-' + set, root[set], 'root-' + set, root[set], { ca: true });
  certify('trust-point-' + set, trustPoint[set], 'trust-point-' + set, trustPoint[set], { ca: true });
  certify('intermediate-' + set, intermediate[set], 'root-' + set, root[set], { ca: true });
  // The number after "under" is the parameter set of the certifying key.
  certify(`intermediate-${other}-under-${set}`, intermediate[other], 'root-' + set, root[set], { ca: true });
}
for (const set of [65, 87]) for (const signer of [65, 87]) {
  certify(`issuer-${set}-under-${signer}`, issuer[set], 'root-' + signer, root[signer]);
  certify(`status-${set}-under-${signer}`, statusSigner[set], 'root-' + signer, root[signer], { extendedKeyUsage: STATUS_EKU });
  certify(`listed-${set}-under-${signer}`, statusSigner[set], 'trust-point-' + signer, trustPoint[signer], { extendedKeyUsage: STATUS_EKU });
}
for (const set of [65, 87]) {
  certify(`issuer-${set}-chained`, issuer[set], 'intermediate-' + set, intermediate[set]);
  certify(`issuer-${set}-chained-mixed`, issuer[set], `intermediate-${152 - set}-under-${set}`, intermediate[152 - set]);
}

const document = Buffer.from('One parameter set for every role.\n');
const session = [null, null, Buffer.alloc(32, 131)], sessionTranscript = encode(session);
function device(key, nameSpaces = new Map()) {
  const signed = embedded(nameSpaces), set = key.publicKey.asymmetricKeyType.slice(-2);
  const headers = encode(new Map([[1, labels[set]]]));
  const payload = encode(embedded(['DeviceAuthentication', session, SIGNING_DOCTYPE, signed]));
  return encode({ nameSpaces: signed, deviceAuth: { deviceSignature: [headers, new Map(), null,
    sign(null, encode(['Signature1', headers, Buffer.alloc(0), payload]), key.privateKey)] } });
}
const wrongDevice = { 65: hex(device(otherHolder[65])), 87: hex(device(otherHolder[87])) };

const credentials = {};
// The roles name a parameter set. chain lists the certificates of the path, leaf first.
function credential(name, set, { issuerSet = set, holderKey = holder[set], documentSet = set, chain, profileID = profileOf[set],
  uri = listURI, documentKeyMode = 'INDEPENDENT_PQ', msoStatus, array = false, approval = false } = {}) {
  const path = chain ?? [`issuer-${issuerSet}-under-${set}`], signer = documentKey[documentSet];
  const spki = signer.publicKey.export({ type: 'spki', format: 'der' });
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 132), credential_id: Buffer.alloc(32, 133), issuer: issuerURI, signing_key: spki,
    signing_key_id: digest(spki), document_key_mode: documentKeyMode, allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: profileID, ...(msoStatus ? {} : { status: { status_list: { uri, idx: 1 } } }),
  } }, holderJWK: holderKey.publicKey.export({ format: 'jwk' }), certificate: der[path[0]],
  privateKey: issuer[issuerSet].privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
  if (array || path.length > 1) auth[1].set(33, path.map(value => der[value]));
  if (msoStatus) mso.set('status', msoStatus);
  if (approval) get(mso, 'deviceKeyInfo').set('keyAuthorizations',
    map({ dataElements: map({ [HOLDER_APPROVAL_NAMESPACE]: [HOLDER_APPROVAL_ELEMENT] }) }));
  auth[2] = encode(embedded(mso));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer[issuerSet].privateKey);
  const bytes = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential: bytes, publicKey: signer.publicKey, credentialCheck: 'NOT_CHECKED' });
  const approved = map({ [HOLDER_APPROVAL_NAMESPACE]: map({ [HOLDER_APPROVAL_ELEMENT]: digest(prepared.tbs) }) });
  credentials[name] = { certificate: path[0], credential: hex(bytes),
    signature: hex(prepared.finish(sign(null, prepared.tbs, signer.privateKey))),
    deviceSigned: hex(device(holderKey, approval ? approved : undefined)) };
}

const tokens = {};
const compressed = deflateSync(Buffer.alloc(2), { level: 9 });
// named is the parameter set in the protected header.
function token(name, key, set, { named = set, iss = listURI } = {}) {
  const part = value => Buffer.from(value).toString('base64url');
  const input = part(JSON.stringify({ alg: names[named], typ: 'statuslist+jwt' })) + '.' + part(JSON.stringify({
    iss, sub: listURI, iat: at - 10, exp: at + 290, ttl: 300, status_list: { bits: 1, lst: part(compressed) } }));
  tokens[name + '-jwt'] = input + '.' + part(sign(null, Buffer.from(input), key[set].privateKey));
  for (const [format, type, claim] of [
    ['cwt', 'application/statuslist+cwt', [65533, map({ bits: 1, lst: compressed })]],
    ['identifiers', 'application/identifierlist+cwt', [65530, map({ identifiers: new Map() })]]]) {
    const header = encode(new Map([[1, labels[named]], [16, type]]));
    const claims = encode(new Map([[1, iss], [2, listURI], [4, at + 290], [6, at - 10], [65534, 300], claim]));
    tokens[`${name}-${format}`] = hex(encode(new Tag(18, [header, new Map(), claims,
      sign(null, encode(['Signature1', header, Buffer.alloc(0), claims]), key[set].privateKey)])));
  }
}
for (const set of [65, 87]) {
  token('issuer-' + set, issuer, set);
  token(`issuer-${set}-named-${152 - set}`, issuer, set, { named: 152 - set });
  token('external-' + set, statusSigner, set, { iss: statusIssuerURI });
}

const cases = [];
const valid = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const authentication = invalid('MDOC_PQC_AUTHENTICATION_REQUIRED'), path = invalid('MDOC_PQC_TRUST_PATH');
const statusInvalid = invalid('MDOC_STATUS_INVALID'), profile = invalid('MDOC_PROFILE');
// expected is the result of the presentation entry and documentExpected of the document entry.
function add(set, name, fixture, expected, { format = 'jwt', evidence = 'issuer-' + set, documentExpected = expected, ...extra } = {}) {
  cases.push({ id: `pqc-profile-87-${set}-${name}`, fixture, profileID: profileOf[set], trustAnchor: 'root-' + set,
    format, ...(evidence === null ? {} : { token: `${evidence}-${format}` }), expected, documentExpected, ...extra });
}
const formats = (set, name, fixture, expected, options) => {
  for (const format of ['jwt', 'cwt']) add(set, `${name}-${format}`, fixture, expected, { ...options, format });
};
for (const set of [87, 65]) {
  const other = 152 - set, named = name => `${set}-${name}`;
  credential(named('chain'), set);
  formats(set, 'chain', named('chain'), valid);
  credential(named('chained'), set, { chain: [`issuer-${set}-chained`, 'intermediate-' + set] });
  add(set, 'intermediate', named('chained'), valid);
  // One link has the other parameter set.
  credential(named('other-root'), set, { chain: [`issuer-${set}-under-${other}`] });
  add(set, 'other-root', named('other-root'), path, { trustAnchor: 'root-' + other });
  credential(named('other-intermediate'), set, { chain: [`issuer-${set}-chained-mixed`, `intermediate-${other}-under-${set}`] });
  add(set, 'other-intermediate', named('other-intermediate'), path);
  credential(named('other-issuer'), set, { issuerSet: other });
  add(set, 'other-issuer', named('other-issuer'), authentication, { evidence: 'issuer-' + other });
  credential(named('other-holder'), set, { holderKey: holder[other] });
  add(set, 'other-holder', named('other-holder'), authentication);
  credential(named('other-document-key'), set, { documentSet: other });
  add(set, 'other-document-key', named('other-document-key'), set === 65 ? valid : invalid('MDOC_PQC_DOCUMENT_KEY_REQUIRED'));
  // The signed profile identifier and the chain disagree, or the caller selects the other profile.
  credential(named('identifier-on-other-chain'), other, { profileID: profileOf[set] });
  add(set, 'identifier-on-other-chain', named('identifier-on-other-chain'), authentication,
    { evidence: 'issuer-' + other, trustAnchor: 'root-' + other });
  add(set, 'other-credential', `${other}-chain`, profile, { evidence: 'issuer-' + other, trustAnchor: 'root-' + other });
  formats(set, 'other-status-signer', named('chain'), statusInvalid, { evidence: 'issuer-' + other });
  formats(set, 'other-status-header', named('chain'), statusInvalid, { evidence: `issuer-${set}-named-${other}` });
  const external = { evidence: 'external-' + set, statusCertificate: `status-${set}-under-${set}` };
  formats(set, 'external', named('chain'), valid, external);
  formats(set, 'external-other-leaf', named('chain'), statusInvalid,
    { evidence: 'external-' + other, statusCertificate: `status-${other}-under-${set}` });
  for (const [name, signer] of [['trust-point', set], ['other-trust-point', other]]) {
    credential(named(name), set, { msoStatus: map({ status_list: map({ uri: listURI, idx: 1, certificate: der['trust-point-' + signer] }) }) });
    // Only the CWT form accepts a trust point from the reference.
    add(set, name, named(name), signer === set ? valid : statusInvalid, { format: 'cwt', evidence: 'external-' + set,
      statusCertificate: `listed-${set}-under-${signer}`, statusReference: 'MSO', statusTrustPoint: 'MSO' });
  }
}
// The profile with ML-DSA-87 has every other rule of the post-quantum profiles.
add(87, 'default-profile', '87-chain', profile, { profileID: undefined });
credential('87-mso', 87, { msoStatus: map({ status_list: map({ uri: listURI, idx: 1 }) }) });
formats(87, 'mso-status', '87-mso', valid, { statusReference: 'MSO' });
add(87, 'mso-status-not-selected', '87-mso', unsupported('MDOC_MSO_STATUS_UNSUPPORTED'));
credential('87-identifiers', 87, { msoStatus: map({ identifier_list: map({ id: Buffer.from([1]), uri: listURI }) }) });
add(87, 'mso-identifier-list', '87-identifiers', valid, { format: 'identifiers', statusReference: 'MSO_IDENTIFIER_LIST' });
credential('87-approval', 87, { approval: true });
add(87, 'holder-approval', '87-approval', valid,
  { holderApproval: 'DOCUMENT_SIGNATURE_INPUT', documentExpected: unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED') });
credential('87-array', 87, { array: true });
add(87, 'array-of-one', '87-array', invalid('MDOC_CERTIFICATE_CHAIN'));
add(87, 'deferred-v2', '87-chain', unsupported('MDOC_HISTORICAL_S2_MODE'), { historicalS2: 'DEFERRED_V2' });
credential('87-fragment', 87, { uri: listURI + '#' });
add(87, 'status-uri-fragment', '87-fragment', invalid('MDOC_STATUS_REFERENCE'));
credential('87-holder-is-root', 87, { holderKey: root[87] });
add(87, 'holder-is-root', '87-holder-is-root', invalid('MDOC_KEY_ROLE_COLLISION'));
credential('87-device-key-mode', 87, { documentKeyMode: 'DEVICE_KEY' });
add(87, 'device-key-mode', '87-device-key-mode', invalid('MDOC_PQC_DOCUMENT_KEY_REQUIRED'), { documentKeyMode: 'DEVICE_KEY' });
const missing = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' };
add(87, 'status-missing', '87-chain', missing, { evidence: null });
add(87, 'status-missing-wrong-document-signature', '87-chain', invalid('MDOC_DOCUMENT_SIGNATURE'),
  { evidence: null, wrongDocumentSignature: true });
add(87, 'status-missing-wrong-holder', '87-chain', invalid('MDOC_HOLDER_SIGNATURE'),
  { evidence: null, wrongHolder: true, documentExpected: missing });
add(87, 'wrong-holder', '87-chain', invalid('MDOC_HOLDER_SIGNATURE'), { wrongHolder: true, documentExpected: valid });
// x5chain has at most eight certificates: the leaf and seven intermediates.
let parent = ['root-87', root[87]];
const line = [];
for (let index = 1; index <= 8; index++) {
  const pair = generateKeyPairSync('ml-dsa-87'), name = 'line-' + index;
  certify(name, pair, parent[0], parent[1], { ca: true });
  parent = [name, pair]; line.unshift(name);
  if (index < 7) continue;
  certify('issuer-87-after-' + index, issuer[87], name, pair);
  credential('87-certificates-' + (index + 1), 87, { chain: ['issuer-87-after-' + index, ...line] });
}
add(87, 'eight-certificates', '87-certificates-8', valid);
add(87, 'nine-certificates', '87-certificates-9', invalid('MDOC_CERTIFICATE_CHAIN'));
// The issuer signs a profile identifier that names an object member.
for (const profileID of ['constructor', '__proto__']) {
  credential('87-' + profileID, 87, { profileID });
  add(87, 'identifier-' + profileID.replaceAll('_', ''), '87-' + profileID, unsupported('MDOC_PROFILE_UNSUPPORTED'), { profileID });
}

writeFileSync(new URL('../vectors/pqc-profile-87.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-profile-87',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, listURI },
  base: { document: hex(document), sessionTranscript: hex(sessionTranscript), stateTime: at, knowledgeTime: at,
    documentKeyMode: 'INDEPENDENT_PQ', wrongDevice },
  certificates, fixtures: Object.entries(credentials).map(([id, value]) => ({ id, ...value })), tokens, cases,
}, null, 2) + '\n');
