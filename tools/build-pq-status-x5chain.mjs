import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, Tag } from '../reference/cbor.mjs';
import { certificateExtension, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary the certificate that a CWT status list token names in its x5chain header.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000, idx = 8;
const issuerURI = 'https://issuer.example/pq/status-x5chain/', statusURI = issuerURI + '1';
const statusIssuerURI = 'https://status-authority.example/pq/status-x5chain/';
const hex = value => Buffer.from(value).toString('hex');
const pair = (type = 'ml-dsa-65') => generateKeyPairSync(type);
const root = pair(), intermediate = pair(), issuer = pair(), statusSigner = pair(), otherCA = pair(),
  otherSigner = pair(), holder = pair(), documentKey = pair(), largerKey = pair('ml-dsa-87');
const rootName = 'Synthetic x5chain CA', intermediateName = 'Synthetic x5chain intermediate';
let serial = 300;
const certify = (subject, subjectKey, issuerName, signer, options = {}) =>
  syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject, issuer: issuerName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, rootName, root, { ca: true });
const intermediateDER = certify(intermediateName, intermediate, rootName, root, { ca: true });
const issuerDER = certify('Synthetic x5chain document issuer', issuer, rootName, root);
const chainedIssuerDER = certify('Synthetic x5chain chained document issuer', issuer,
  intermediateName, intermediate);
const statusCertificate = (key, options = {}, issuerName = rootName, signer = root) =>
  certify('Synthetic x5chain status issuer', key, issuerName, signer,
    { extendedKeyUsage: STATUS_EKU, ...options });
const statusDER = statusCertificate(statusSigner);
const chainedStatusDER = statusCertificate(statusSigner, {}, intermediateName, intermediate);

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('CWT status token that names its own certificate.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 96)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
function fixture(id, certificate, chain) {
  let credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 96), credential_id: Buffer.alloc(32, 97),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx } },
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
  if (chain) {
    const decoded = decode(credential);
    decoded.get('issuerAuth')[1].set(33, [certificate, ...chain]);
    credential = encode(decoded);
  }
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) };
}

const X5CHAIN = 33, X5T = 34;
function token(chain, { signer = statusSigner, bits = [0, 0], iss = statusIssuerURI, sub = statusURI,
  header = [], unprotected = [] } = {}) {
  const protectedBytes = encode(new Map([[1, -49], [16, 'application/statuslist+cwt'],
    ...(chain === undefined ? [] : [[X5CHAIN, chain]]), ...header]));
  const body = encode(new Map([[1, iss], [2, sub], [4, at + 290], [6, at - 10],
    [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from(bits), { level: 9 })]])], [65534, 300]]));
  return encode(new Tag(18, [protectedBytes, new Map(unprotected), body,
    sign(null, encode(['Signature1', protectedBytes, Buffer.alloc(0), body]), signer.privateKey)]));
}
const overall = { REVOKED: 'INVALID', INVALID: 'INVALID', UNSUPPORTED: 'UNSUPPORTED' };
const cases = [];
// authorizeCalls counts the policy calls of one evaluation; a refusal before the policy records none.
function add(id, status, evidence, { mode = 'root-direct', authorizeCalls = 0, ...extra } = {}) {
  cases.push({ id: 'pq-status-x5chain-' + id, mode,
    fixture: mode === 'root-direct' ? 'direct-issuer' : 'chained-issuer', status, authorizeCalls,
    expected: status === 'GOOD' ? { overall: 'VALID' } :
      { overall: overall[status], reason: 'MDOC_STATUS_' + status }, ...extra, statusEvidence: hex(evidence) });
}
const called = { authorizeCalls: 1 }, shared = { mode: 'shared-intermediate' };

add('root-direct', 'GOOD', token(statusDER), called);
add('shared-intermediate', 'GOOD', token(chainedStatusDER), { ...called, ...shared });
add('revoked', 'REVOKED', token(statusDER, { bits: [0, 1] }), called);
add('policy-denied', 'INVALID', token(statusDER), { ...called, denyStatusIssuer: true });
add('other-thumbprint', 'GOOD', token(statusDER,
  { header: [[X5T, [-16, createHash('sha256').update(rootDER).digest()]]] }), called);

add('missing', 'INVALID', token(undefined));
add('unprotected-only', 'INVALID', token(undefined, { unprotected: [[X5CHAIN, statusDER]] }));
add('both-buckets', 'INVALID', token(statusDER, { unprotected: [[X5CHAIN, statusDER]] }));
add('text-value', 'INVALID', token(statusDER.toString('base64')));
add('empty-certificate', 'INVALID', token(Buffer.alloc(0)));
add('trailing-byte', 'INVALID', token(Buffer.concat([statusDER, Buffer.from([0])])));
add('array-of-one', 'INVALID', token([statusDER]));
add('empty-array', 'INVALID', token([]));
add('array-with-text', 'INVALID', token([statusDER, 'fixture']));
add('array-with-malformed-certificate', 'INVALID', token([statusDER, Buffer.from([0x30, 0])]));
add('leaf-and-root', 'UNSUPPORTED', token([statusDER, rootDER]));
add('leaf-and-intermediate', 'UNSUPPORTED', token([chainedStatusDER, intermediateDER]), shared);
add('array-wrong-signature', 'INVALID', token([statusDER, rootDER], { signer: otherSigner }));

add('wrong-signature', 'INVALID', token(statusDER, { signer: otherSigner }));
add('wrong-issuer', 'INVALID', token(statusDER, { iss: statusURI }));
add('wrong-subject', 'INVALID', token(statusDER, { sub: issuerURI + '2' }));

add('forged-issuer-name', 'INVALID', token(statusCertificate(statusSigner, {}, rootName, otherCA)));
add('other-issuer', 'INVALID', token(statusCertificate(statusSigner, {}, 'Synthetic other CA', otherCA)));
add('issued-by-intermediate', 'INVALID', token(chainedStatusDER));
add('issued-by-root', 'INVALID', token(statusDER), shared);
add('document-signing-usage', 'INVALID', token(certify('Synthetic x5chain status issuer', statusSigner, rootName, root)));
add('certificate-authority', 'INVALID', token(statusCertificate(statusSigner, { extensions: [
  certificateExtension.basicConstraints(true), certificateExtension.keyCertSign,
  certificateExtension.extendedKeyUsage(STATUS_EKU)] })));
add('critical-extension', 'UNSUPPORTED', token(statusCertificate(statusSigner, { extensions: [
  certificateExtension.basicConstraints(false), certificateExtension.digitalSignature,
  certificateExtension.extendedKeyUsage(STATUS_EKU), certificateExtension.example(true)] })));
add('expired', 'INVALID', token(statusCertificate(statusSigner, { at: at - 86405 })));
add('not-yet-valid', 'INVALID', token(statusCertificate(statusSigner, { at: at + 55 })));
add('larger-parameter-set', 'INVALID', token(statusCertificate(largerKey), { signer: largerKey }));
for (const [id, key] of [['document-signer', issuer], ['document', documentKey], ['holder', holder], ['root', root]])
  add('reused-' + id + '-key', 'INVALID', token(statusCertificate(key), { signer: key }));
add('reused-intermediate-key', 'INVALID',
  token(statusCertificate(intermediate, {}, intermediateName, intermediate), { signer: intermediate }), shared);

writeFileSync(new URL('../vectors/pq-status-x5chain.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pq-status-x5chain',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI,
    trustAnchorCertificate: hex(rootDER), intermediateCertificate: hex(intermediateDER) },
  statusCertificates: { 'root-direct': hex(statusDER), 'shared-intermediate': hex(chainedStatusDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  fixtures: [fixture('direct-issuer', issuerDER), fixture('chained-issuer', chainedIssuerDER, [intermediateDER])],
  cases,
}, null, 2) + '\n');
