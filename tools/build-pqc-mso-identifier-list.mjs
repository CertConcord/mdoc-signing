import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary the identifier_list reference in the signed MSO and the identifier list token.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/identifier-list/', listURI = issuerURI + '1';
const statusIssuerURI = 'https://status-authority.example/pq/identifier-list/';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), intermediate = pair(), trustPoint = pair(), issuer = pair(),
  statusSigner = pair(), otherSigner = pair(), holder = pair(), documentKey = pair();
const rootName = 'Synthetic identifier list CA', intermediateName = 'Synthetic identifier list intermediate';
const trustName = 'Synthetic identifier list trust point';
let serial = 500;
const certify = (subject, subjectKey, issuerName, signer, options = {}) =>
  syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject, issuer: issuerName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, rootName, root, { ca: true });
const intermediateDER = certify(intermediateName, intermediate, rootName, root, { ca: true });
const trustDER = certify(trustName, trustPoint, trustName, trustPoint, { ca: true });
const issuerDER = certify('Synthetic identifier list document issuer', issuer, rootName, root);
const chainedIssuerDER = certify('Synthetic identifier list chained issuer', issuer, intermediateName, intermediate);
const statusLeaf = (issuerName, signer) =>
  certify('Synthetic identifier list signer', statusSigner, issuerName, signer, { extendedKeyUsage: STATUS_EKU });
const statusDER = statusLeaf(rootName, root);

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('MSO reference to an identifier list.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 101)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));

// The first bytes of these identifiers are not valid UTF-8, so both become one text.
const tail = Buffer.alloc(15, 102);
const id = Buffer.concat([Buffer.from([0xff]), tail]), similar = Buffer.concat([Buffer.from([0xfe]), tail]);
const fixtures = [];
function fixture(name, { chained = false, status, namespaceStatus } = {}) {
  const leaf = chained ? chainedIssuerDER : issuerDER;
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 103), credential_id: Buffer.alloc(32, 104),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
    ...(namespaceStatus ? { status: namespaceStatus } : {}),
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: leaf,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth');
  if (chained) auth[1].set(33, [leaf, intermediateDER]);
  if (status) {
    const mso = unembed(decode(auth[2]));
    mso.set('status', status);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  }
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  fixtures.push({ id: name, certificate: hex(leaf), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) });
}
const identifierList = (changes = {}) => {
  const info = map({ id, uri: listURI, ...changes });
  for (const [name, value] of info) if (value === undefined) info.delete(name);
  return map({ identifier_list: info });
};
const statusList = map({ uri: listURI, idx: 8 });

// The encoder refuses byte string keys, so these maps are written from encoded entries.
const rawMap = entries => {
  const n = entries.length, head = n < 24 ? [0xa0 | n] : [0xb8, n];
  return Buffer.concat([Buffer.from(head), ...entries.flat()]);
};
const encoded = entries => entries.map(([key, value]) => [encode(key), Buffer.isBuffer(value) ? value : encode(value)]);
const identifiers = (values, info = encode(new Map())) => rawMap(values.map(value => [encode(value), info]));
const listOf = (value, extra = []) => rawMap([[encode('identifiers'), value], ...extra]);
const tokens = {};
function token(name, list, { leaf = statusDER, signer = statusSigner, iss = statusIssuerURI, sub = listURI,
  type = 'application/identifierlist+cwt', iat = at - 10, ttl = 300, extra = [] } = {}) {
  const header = encode(new Map([[1, -49], ...(type === null ? [] : [[16, type]]), [33, leaf]]));
  const body = rawMap([...encoded([[1, iss], [2, sub], [4, iat + 300], [6, iat],
    ...(list === undefined ? [] : [[65530, list]]), [65534, ttl]]), ...extra]);
  tokens[name] = hex(encode(new Tag(18, [header, new Map(), body,
    sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), signer.privateKey)])));
}

const cases = [];
const result = { GOOD: { overall: 'VALID' }, STALE: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' },
  UNKNOWN: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' },
  ...Object.fromEntries(['INVALID', 'REVOKED'].map(status => [status, { overall: 'INVALID', reason: 'MDOC_STATUS_' + status }])) };
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const fields = invalid('MDOC_FIELDS'), notSelected = unsupported('MDOC_MSO_STATUS_UNSUPPORTED');
// expected is the result with the identifier list selected, and withStatusList the result of the same
// input with statusReference MSO. authorizeCalls counts the status policy calls of one evaluation.
function add(name, status, { credential = 'direct', mode = 'root-direct', evidence = name, expected = result[status],
  withStatusList = notSelected, authorizeCalls = !status || status === 'INVALID' || mode === 'default' ? 0 : 1, ...extra } = {}) {
  cases.push({ id: 'pqc-mso-identifier-list-' + name, mode, fixture: credential, token: evidence,
    ...(status ? { status } : {}), authorizeCalls, expected, withStatusList, ...extra });
}
fixture('direct', { status: identifierList() });
fixture('similar', { status: identifierList({ id: similar }) });
fixture('chained', { chained: true, status: identifierList() });
fixture('trust-point', { status: identifierList({ certificate: trustDER }) });

const none = identifiers([]), listed = identifiers([Buffer.alloc(16, 1), id, Buffer.alloc(16, 2)]);
token('empty', listOf(none)); add('empty', 'GOOD');
token('not-listed', listOf(identifiers([Buffer.alloc(16, 1), Buffer.alloc(16, 2)]))); add('not-listed', 'GOOD');
token('listed', listOf(listed)); add('listed', 'REVOKED');
token('listed-with-information', listOf(identifiers([id], encode(new Map([['reason', 'fixture'], [1, 'fixture']])))));
add('listed-with-information', 'REVOKED');
token('other-members', listOf(none, encoded([['aggregation_uri', issuerURI + 'aggregation'], ['other', null]])));
add('other-members', 'GOOD');
token('longer-and-shorter', listOf(identifiers([Buffer.concat([id, Buffer.from([0])]), id.subarray(0, 15)])));
add('longer-and-shorter', 'GOOD');
add('similar-not-listed', 'GOOD', { credential: 'similar', evidence: 'listed' });
token('both-similar', listOf(identifiers([id, similar])));
add('both-similar-first', 'REVOKED', { evidence: 'both-similar' });
add('both-similar-second', 'REVOKED', { credential: 'similar', evidence: 'both-similar' });
token('chained', listOf(listed), { leaf: statusLeaf(intermediateName, intermediate) });
add('shared-intermediate', 'REVOKED', { credential: 'chained', mode: 'shared-intermediate', evidence: 'chained' });
token('trust-point', listOf(listed), { leaf: statusLeaf(trustName, trustPoint) });
add('trust-point', 'REVOKED', { credential: 'trust-point', withStatusList: notSelected });
add('trust-point-other-ca', 'INVALID', { credential: 'trust-point', evidence: 'listed' });
const own = { leaf: issuerDER, signer: issuer, iss: listURI };
token('document-signer', listOf(none), own); add('document-signer', 'GOOD', { mode: 'default' });
token('document-signer-listed', listOf(listed), own); add('document-signer-listed', 'REVOKED', { mode: 'default' });
add('policy-denied', 'INVALID', { evidence: 'empty', authorizeCalls: 1, denyStatusIssuer: true });
token('stale', listOf(none), { ttl: 10 }); add('stale', 'STALE');
token('listed-stale', listOf(listed), { ttl: 10 }); add('listed-stale', 'STALE');
token('later', listOf(none), { iat: at + 10 }); add('later', 'UNKNOWN', { knowledgeTime: at + 20 });

token('status-list-type', listOf(none), { type: 'application/statuslist+cwt' });
token('status-list-content-format', listOf(none), { type: 279 });
token('example-type', listOf(none), { type: 'identfierlist+cwt' });
token('no-type', listOf(none), { type: null });
token('wrong-subject', listOf(none), { sub: issuerURI + '2' });
token('wrong-issuer', listOf(none), { iss: listURI });
token('wrong-signature', listOf(none), { signer: otherSigner });
const bits = encoded([[65533, map({ bits: 1, lst: deflateSync(Buffer.alloc(2), { level: 9 }) })]]);
token('status-list-token', undefined, { type: 'application/statuslist+cwt', extra: bits });
token('status-list-claim', undefined, { extra: bits });
token('both-claims', listOf(none), { extra: bits });
token('no-list-claim', undefined);
token('list-array', []);
token('list-integer-label', listOf(none, encoded([[1, null]])));
token('no-identifiers', new Map());
token('identifiers-array', listOf(encode([id])));
token('text-identifier', listOf(encode(map({ fixture: new Map() }))));
token('duplicate-identifier', listOf(identifiers([id, id])));
token('information-null', listOf(identifiers([id], encode(null))));
const byteKey = [encode(Buffer.from('fixture')), encode(null)];
token('byte-key-in-claims', listOf(none), { extra: [byteKey] });
token('byte-key-in-list', listOf(none, [byteKey]));
token('byte-key-in-information', listOf(identifiers([id], rawMap([byteKey]))));
for (const name of ['status-list-type', 'status-list-content-format', 'example-type', 'no-type', 'wrong-subject',
  'wrong-issuer', 'wrong-signature', 'status-list-token', 'status-list-claim', 'both-claims', 'no-list-claim', 'list-array',
  'list-integer-label', 'no-identifiers', 'identifiers-array', 'text-identifier', 'duplicate-identifier',
  'information-null', 'byte-key-in-claims', 'byte-key-in-list', 'byte-key-in-information']) add(name, 'INVALID');

function reference(name, expected, withStatusList, options) {
  fixture(name, options);
  add('reference-' + name, undefined, { credential: name, evidence: 'empty', expected, withStatusList });
}
const badReference = invalid('MDOC_STATUS_REFERENCE');
const inNamespace = { status_list: { uri: listURI, idx: 8 } };
reference('absent', fields, fields);
reference('namespace-only', fields, fields, { namespaceStatus: inNamespace });
reference('status-list-only', notSelected, invalid('MDOC_STATUS_INVALID'), { status: map({ status_list: statusList }) });
reference('status-list-only-malformed', fields, fields, { status: map({ status_list: map({ uri: listURI }) }) });
reference('status-list-text-index', fields, invalid('MDOC_STATUS_REFERENCE'), { status: map({ status_list: map({ uri: listURI, idx: '8' }) }) });
reference('unknown-mechanism-only', notSelected, notSelected, { status: map({ other: null }) });
reference('empty-status', fields, fields, { status: new Map() });
reference('both-lists', notSelected, notSelected, { status: map({ ...Object.fromEntries(identifierList()), status_list: statusList }) });
reference('both-lists-malformed', fields, fields, { status: map({ ...Object.fromEntries(identifierList()), status_list: map({ uri: listURI }) }) });
reference('namespace-too', unsupported('MDOC_STATUS_REFERENCE_DUPLICATE'), notSelected, { status: identifierList(), namespaceStatus: inNamespace });
reference('no-identifier', fields, fields, { status: identifierList({ id: undefined }) });
reference('no-uri', fields, fields, { status: identifierList({ uri: undefined }) });
reference('text-identifier', fields, fields, { status: identifierList({ id: 'fixture' }) });
reference('empty-identifier', badReference, notSelected, { status: identifierList({ id: Buffer.alloc(0) }) });
reference('http-uri', badReference, notSelected, { status: identifierList({ uri: 'http://issuer.example/list' }) });
reference('text-certificate', fields, fields, { status: identifierList({ certificate: 'fixture' }) });
reference('unknown-member', notSelected, notSelected, { status: identifierList({ other: null }) });

writeFileSync(new URL('../vectors/pqc-mso-identifier-list.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-mso-identifier-list',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, listURI,
    trustAnchorCertificate: hex(rootDER), intermediateCertificate: hex(intermediateDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  tokens, fixtures, cases,
}, null, 2) + '\n');
