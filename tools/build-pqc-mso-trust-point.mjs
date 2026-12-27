import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { certificateExtension, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary the certificate that the signed MSO status reference names as the trust point
// and the certificate that signs the list. Every list token names its signer in x5chain.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000, idx = 8;
const issuerURI = 'https://issuer.example/pq/trust-point/', statusURI = issuerURI + '1';
const statusIssuerURI = 'https://status-authority.example/pq/trust-point/';
const hex = value => Buffer.from(value).toString('hex');
const map = value => new Map(Object.entries(value));
const pair = (type = 'ml-dsa-65') => generateKeyPairSync(type);
const root = pair(), intermediate = pair(), trustPoint = pair(), otherCA = pair(), issuer = pair(),
  statusSigner = pair(), otherSigner = pair(), holder = pair(), documentKey = pair(), largerKey = pair('ml-dsa-87');
const rootName = 'Synthetic trust point document CA', intermediateName = 'Synthetic trust point intermediate';
const trustName = 'Synthetic list CA';
let serial = 400;
const certify = (subject, subjectKey, issuerName, signer, options = {}) =>
  syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject, issuer: issuerName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, rootName, root, { ca: true });
const intermediateDER = certify(intermediateName, intermediate, rootName, root, { ca: true });
const listCA = (key = trustPoint, options = {}) => certify(trustName, key, trustName, key, { ca: true, ...options });
const trustDER = listCA();
const issuerDER = certify('Synthetic trust point document issuer', issuer, rootName, root);
const chainedIssuerDER = certify('Synthetic trust point chained document issuer', issuer, intermediateName, intermediate);
const statusLeaf = (issuerName, signer, key = statusSigner, options = {}) =>
  certify('Synthetic trust point status issuer', key, issuerName, signer, { extendedKeyUsage: STATUS_EKU, ...options });

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('MSO status reference that names a trust point.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 98)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));

// One credential for each mode and signed trust point; undefined leaves the member out.
const fixtures = [];
function fixture(id, mode, certificate, members, issuerCertificate) {
  const chained = mode === 'shared-intermediate', leaf = issuerCertificate ?? (chained ? chainedIssuerDER : issuerDER);
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 98), credential_id: Buffer.alloc(32, 99),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: leaf,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
  if (chained) auth[1].set(33, [leaf, intermediateDER]);
  mso.set('status', map({ status_list: map({ uri: statusURI, idx,
    ...(certificate === undefined ? {} : { certificate }), ...members }) }));
  auth[2] = encode(embedded(mso));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  fixtures.push({ id, certificate: hex(leaf), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) });
}

const tokens = {};
function token(id, leaf, { signer = statusSigner, bits = [0, 0], iss = statusIssuerURI } = {}) {
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt'], [33, leaf]]));
  const body = encode(new Map([[1, iss], [2, statusURI], [4, at + 290], [6, at - 10],
    [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from(bits), { level: 9 })]])], [65534, 300]]));
  tokens[id] = hex(encode(new Tag(18, [header, new Map(), body,
    sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), signer.privateKey)])));
}
const listDER = statusLeaf(trustName, trustPoint);
token('list-ca', listDER);
token('list-ca-revoked', listDER, { bits: [0, 1] });
token('list-ca-wrong-signature', listDER, { signer: otherSigner });
token('root', statusLeaf(rootName, root));
token('intermediate', statusLeaf(intermediateName, intermediate));
token('document-signer', issuerDER, { signer: issuer, iss: statusURI });

const cases = [];
const result = { GOOD: { overall: 'VALID' }, UNSUPPORTED: { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' },
  ...Object.fromEntries(['INVALID', 'REVOKED'].map(status => [status, { overall: 'INVALID', reason: 'MDOC_STATUS_' + status }])) };
const notSelected = { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_STATUS_UNSUPPORTED' };
// expected is the result with both options selected, and withoutSelection the result with only the
// MSO reference selected. authorizeCalls counts the status policy calls of one evaluation.
function add(id, status, { certificate, mode = 'root-direct', name = id, evidence = 'list-ca', members, issuerCertificate,
  expected = result[status], withoutSelection = certificate === undefined ? expected : notSelected,
  authorizeCalls = ['GOOD', 'REVOKED'].includes(status) ? 1 : 0, ...extra } = {}) {
  if (!fixtures.some(value => value.id === name)) fixture(name, mode, certificate, members, issuerCertificate);
  cases.push({ id: 'pqc-mso-trust-point-' + id, mode, fixture: name, token: evidence,
    ...(status ? { status } : {}), authorizeCalls, expected, withoutSelection, ...extra });
}
const shared = { mode: 'shared-intermediate' };
const direct = { certificate: trustDER, name: 'list-ca' }, chained = { ...shared, certificate: trustDER, name: 'list-ca-chained' };

add('root-direct', 'GOOD', direct);
add('shared-intermediate', 'GOOD', chained);
add('not-self-signed', 'GOOD', { certificate: certify(trustName, trustPoint, 'Synthetic other CA', otherCA, { ca: true }) });
add('selected-root', 'GOOD', { certificate: rootDER, evidence: 'root' });
add('selected-root-shared-intermediate', 'GOOD', { ...shared, certificate: rootDER, evidence: 'root' });
add('selected-intermediate', 'GOOD', { ...shared, certificate: intermediateDER, evidence: 'intermediate' });
add('absent', 'GOOD', { evidence: 'root' });
add('absent-shared-intermediate', 'GOOD', { ...shared, evidence: 'intermediate' });
add('revoked', 'REVOKED', { ...direct, evidence: 'list-ca-revoked' });
add('policy-denied', 'INVALID', { ...direct, authorizeCalls: 1, denyStatusIssuer: true });

add('absent-other-ca', 'INVALID', { name: 'absent' });
add('leaf-from-root', 'INVALID', { ...direct, evidence: 'root' });
add('leaf-from-intermediate', 'INVALID', { ...chained, evidence: 'intermediate' });
add('wrong-signature', 'INVALID', { ...direct, evidence: 'list-ca-wrong-signature' });
add('same-name-other-key', 'INVALID', { certificate: listCA(otherCA) });
add('root-key-other-certificate', 'INVALID', { evidence: 'root',
  certificate: certify(rootName, root, rootName, root, { ca: true }) });
add('intermediate-key-other-certificate', 'INVALID', { ...shared, evidence: 'intermediate',
  certificate: certify(intermediateName, intermediate, rootName, root, { ca: true }) });
token('indirect', statusLeaf('Synthetic list intermediate', otherCA));
add('leaf-below-another-ca', 'INVALID', { ...direct, evidence: 'indirect' });

const usage = certificateExtension;
add('not-a-ca', 'INVALID', { certificate: listCA(trustPoint,
  { extensions: [usage.basicConstraints(false), usage.digitalSignature] }) });
add('no-certificate-signing-usage', 'INVALID', { certificate: listCA(trustPoint,
  { extensions: [usage.basicConstraints(true), usage.digitalSignature] }) });
add('critical-extension', 'UNSUPPORTED', { certificate: listCA(trustPoint,
  { extensions: [usage.basicConstraints(true), usage.keyCertSign, usage.example(true)] }) });
add('expired', 'INVALID', { certificate: listCA(trustPoint, { at: at - 86405 }) });
add('not-yet-valid', 'INVALID', { certificate: listCA(trustPoint, { at: at + 55 }) });
add('empty', 'INVALID', { certificate: Buffer.alloc(0) });
add('trailing-byte', 'INVALID', { certificate: Buffer.concat([trustDER, Buffer.from([0])]) });
for (const [id, key] of [['larger-parameter-set', largerKey], ['document-signer-key', issuer],
  ['status-signer-key', statusSigner], ['document-key', documentKey], ['holder-key', holder]]) {
  token(id, statusLeaf(trustName, key));
  add(id, 'INVALID', { certificate: listCA(key), evidence: id });
}

add('document-signer-list', 'INVALID', { ...direct, mode: 'default', evidence: 'document-signer' });
add('absent-document-signer-list', 'GOOD', { mode: 'default', name: 'absent', evidence: 'document-signer', authorizeCalls: 0 });
const fields = { overall: 'INVALID', reason: 'MDOC_FIELDS' };
add('text', undefined, { certificate: 'fixture', expected: fields, withoutSelection: fields });
add('unknown-member', undefined, { certificate: trustDER, members: { other: null }, expected: notSelected });
add('document-issuer-below-trust-point', undefined, { certificate: trustDER,
  issuerCertificate: certify('Synthetic trust point document issuer', issuer, trustName, trustPoint),
  expected: { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' },
  withoutSelection: { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' } });

writeFileSync(new URL('../vectors/pqc-mso-trust-point.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-mso-trust-point',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI,
    trustAnchorCertificate: hex(rootDER), intermediateCertificate: hex(intermediateDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  tokens, fixtures, cases,
}, null, 2) + '\n');
