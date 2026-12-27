import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary where the issuer signed the status reference and the members next to it.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000, idx = 8;
const issuerURI = 'https://issuer.example/pq/mso-status/', statusURI = issuerURI + '1';
const otherURI = issuerURI + '2';
const statusIssuerURI = 'https://status-authority.example/pq/mso-status/';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), intermediate = pair(), issuer = pair(), statusSigner = pair(),
  holder = pair(), documentKey = pair();
const rootName = 'Synthetic MSO status CA', intermediateName = 'Synthetic MSO status intermediate';
let serial = 200;
const certify = (subject, subjectKey, issuerName, signer, options = {}) =>
  syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject, issuer: issuerName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, rootName, root, { ca: true });
const intermediateDER = certify(intermediateName, intermediate, rootName, root, { ca: true });
const issuerDER = certify('Synthetic MSO status document issuer', issuer, rootName, root);
const chainedIssuerDER = certify('Synthetic MSO status chained document issuer', issuer,
  intermediateName, intermediate);
const statusDER = certify('Synthetic MSO status issuer', statusSigner, rootName, root,
  { extendedKeyUsage: STATUS_EKU });
const chainedStatusDER = certify('Synthetic MSO chained status issuer', statusSigner,
  intermediateName, intermediate, { extendedKeyUsage: STATUS_EKU });

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('PQ MSO status reference fixture.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 93)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const claims = { subject_id: Buffer.alloc(32, 93), credential_id: Buffer.alloc(32, 94),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE };

const zlib = bits => deflateSync(Buffer.from(bits), { level: 9 });
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const selection = { iss: statusURI, sub: statusURI, bits: [0, 0], signer: issuer };
function jwt(changes = {}) {
  const { iss, sub, bits, signer } = { ...selection, ...changes };
  const input = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss, sub,
    iat: at - 10, exp: at + 290, ttl: 300, status_list: { bits: 1, lst: zlib(bits).toString('base64url') } });
  return input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
}
function cwt(changes = {}) {
  const { iss, sub, bits, signer } = { ...selection, ...changes };
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt']]));
  const body = encode(new Map([[1, iss], [2, sub], [4, at + 290], [6, at - 10],
    [65533, map({ bits: 1, lst: zlib(bits) })], [65534, 300]]));
  return hex(encode(new Tag(18, [header, new Map(), body,
    sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), signer.privateKey)])));
}

const valid = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason });
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const fields = invalid('MDOC_FIELDS'), badReference = invalid('MDOC_STATUS_REFERENCE');
const notSelected = unsupported('MDOC_MSO_STATUS_UNSUPPORTED');
const duplicate = unsupported('MDOC_STATUS_REFERENCE_DUPLICATE');
const selected = { uri: statusURI, idx };
const revoked = { bits: [0, 1] }, external = { iss: statusIssuerURI, signer: statusSigner };
const tokens = Object.fromEntries([['jwt', jwt], ['cwt', cwt]].flatMap(([format, make]) => [
  [format, make()], [format + '-revoked', make(revoked)],
  [format + '-other-subject', make({ sub: otherURI })], [format + '-external', make(external)]]));
const cases = [];
// status replaces the signed MSO status; undefined leaves it out. expected is the result with the MSO
// reference selected, withoutSelection the result of the same input without that option.
function add(id, expected, { status = map({ status_list: map(selected) }), namespaceStatus,
  withoutSelection = notSelected, token = 'jwt', mode = 'default' } = {}) {
  const chained = mode === 'shared-intermediate', certificate = chained ? chainedIssuerDER : issuerDER;
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]:
    { ...claims, ...(namespaceStatus ? { status: namespaceStatus } : {}) } },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey,
  signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth');
  if (chained) auth[1].set(33, [certificate, intermediateDER]);
  if (status !== null) {
    const mso = unembed(decode(auth[2]));
    mso.set('status', status);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  }
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-mso-status-' + id, mode, token, expected, withoutSelection,
    credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) });
}
const statusList = changes => ({ status: map({ status_list: map({ ...selected, ...changes }) }) });
const without = name => {
  const info = map(selected);
  info.delete(name);
  return { status: map({ status_list: info }) };
};
const inNamespace = { status_list: selected };
const identifiers = map({ id: Buffer.alloc(16, 95), uri: issuerURI + 'identifiers' });

for (const format of ['jwt', 'cwt']) {
  add(format, valid, { token: format });
  add(format + '-revoked', invalid('MDOC_STATUS_REVOKED'), { token: format + '-revoked' });
  add(format + '-other-subject', invalid('MDOC_STATUS_INVALID'), { token: format + '-other-subject' });
  for (const mode of ['root-direct', 'shared-intermediate'])
    add(format + '-' + mode, valid, { token: format + '-external', mode });
}
add('other-list', invalid('MDOC_STATUS_INVALID'), statusList({ uri: otherURI }));
add('first-index', valid, statusList({ idx: 0 }));
add('last-index', valid, statusList({ idx: 15 }));
add('index-past-end', invalid('MDOC_STATUS_INVALID'), statusList({ idx: 16 }));

add('namespace-only', fields, { status: null, namespaceStatus: inNamespace, withoutSelection: valid });
add('no-reference', fields, { status: null, withoutSelection: fields });
add('namespace-same-reference', duplicate, { namespaceStatus: inNamespace });
add('namespace-other-reference', duplicate,
  { namespaceStatus: { status_list: { uri: otherURI, idx: 1 } } });
add('namespace-malformed-reference', duplicate, { namespaceStatus: { status_list: null } });
add('malformed-with-namespace', fields, { ...without('idx'), namespaceStatus: inNamespace });

add('identifier-list-only', notSelected, { status: map({ identifier_list: identifiers }) });
add('identifier-list-and-status-list', notSelected,
  { status: map({ identifier_list: identifiers, status_list: map(selected) }) });
add('malformed-with-identifier-list', fields,
  { status: map({ identifier_list: identifiers, ...Object.fromEntries(without('uri').status) }) });
add('identifier-list-malformed', fields,
  { status: map({ identifier_list: map({ id: 'fixture', uri: otherURI }), status_list: map(selected) }) });
add('certificate', notSelected, statusList({ certificate: rootDER }));
add('certificate-malformed', fields, statusList({ certificate: 'fixture' }));
add('status-list-unknown-member', notSelected, statusList({ other: null }));
add('status-unknown-member', notSelected, { status: map({ status_list: map(selected), other: null }) });
add('unknown-mechanism-only', notSelected, { status: map({ other: null }) });

add('status-empty', fields, { status: new Map() });
add('status-not-a-map', fields, { status: [] });
add('status-integer-label', fields, { status: new Map([['status_list', map(selected)], [1, null]]) });
add('status-list-not-a-map', fields, { status: map({ status_list: [statusURI, idx] }) });
add('status-list-integer-label', fields,
  { status: map({ status_list: new Map([...map(selected), [1, null]]) }) });
add('missing-uri', fields, without('uri'));
add('missing-index', fields, without('idx'));
for (const [id, uri] of [['uri-bytes', Buffer.from(statusURI)], ['uri-http', 'http://issuer.example/list'],
  ['uri-fragment', statusURI + '#'], ['uri-not-canonical', 'https://ISSUER.example/pq/mso-status/1'],
  ['uri-user', 'https://user@issuer.example/pq/mso-status/1']]) add(id, badReference, statusList({ uri }));
for (const [id, value] of [['index-negative', -1], ['index-text', '8'], ['index-unsafe', 2n ** 53n]])
  add(id, badReference, statusList({ idx: value }));

writeFileSync(new URL('../vectors/pqc-mso-status.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-mso-status',
  scope: 'Synthetic ML-DSA-65 credentials that vary the signed status reference; expected is the result of every complete v3 entry with the MSO reference selected, and withoutSelection the result without that option',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI,
    trustAnchorCertificate: hex(rootDER), intermediateCertificate: hex(intermediateDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  certificates: { default: { issuer: hex(issuerDER) },
    'root-direct': { issuer: hex(issuerDER), status: hex(statusDER) },
    'shared-intermediate': { issuer: hex(chainedIssuerDER), status: hex(chainedStatusDER) } },
  tokens, cases,
}, null, 2) + '\n');
