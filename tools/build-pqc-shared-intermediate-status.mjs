import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned,
  prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode, decode } from '../reference/cbor.mjs';

const DOC_EKU = '1.0.18013.5.1.2';
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000;
const statusURI = 'https://issuer.example/pq/same-root-status/1';
const issuerURI = 'https://issuer.example/pq/same-root/';
const statusIssuerURI = 'https://status-authority.example/pq/same-root/';
const b = value => Buffer.from(value);
const length = size => size < 128 ? b([size]) : (() => {
  const bytes = [];
  for (let n = size; n; n = Math.floor(n / 256)) bytes.unshift(n & 255);
  return b([0x80 | bytes.length, ...bytes]);
})();
const tlv = (tag, value) => Buffer.concat([b([tag]), length(value.length), value]);
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const set = (...values) => tlv(0x31, Buffer.concat(values));
const octet = value => tlv(0x04, value);
const bitString = (value, unused = 0) => tlv(0x03, Buffer.concat([b([unused]), value]));
const utf8 = value => tlv(0x0c, Buffer.from(value));
const bool = value => tlv(0x01, b([value ? 0xff : 0]));
const integer = value => {
  const bytes = [];
  for (let n = value; n; n = Math.floor(n / 256)) bytes.unshift(n & 255);
  if (!bytes.length || bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, b(bytes));
};
const oid = dotted => {
  const arcs = dotted.split('.').map(Number);
  const arc = number => {
    const bytes = [number & 127];
    for (let n = Math.floor(number / 128); n; n = Math.floor(n / 128))
      bytes.unshift((n & 127) | 0x80);
    return bytes;
  };
  return tlv(0x06, b([...arc(arcs[0] * 40 + arcs[1]), ...arcs.slice(2).flatMap(arc)]));
};
const name = value => seq(set(seq(oid('2.5.4.3'), utf8(value))));
const utc = seconds => {
  const date = new Date(seconds * 1000).toISOString();
  return tlv(0x17, Buffer.from(date.slice(2, 4) + date.slice(5, 7) + date.slice(8, 10) +
    date.slice(11, 13) + date.slice(14, 16) + date.slice(17, 19) + 'Z'));
};
const extension = (id, value) => seq(oid(id), bool(true), octet(value));
const ML_DSA_65_OID = '2.16.840.1.101.3.4.3.18';
function certificate({ subjectKey, signerKey, subject, issuer, serial, ca, eku, from = at - 60, until = at + 86400 }) {
  const signatureAlgorithm = seq(oid(ML_DSA_65_OID));
  const extensions = [
    extension('2.5.29.19', ca ? seq(bool(true)) : seq()),
    extension('2.5.29.15', ca ? bitString(b([0x06]), 1) : bitString(b([0x80]), 7)),
  ];
  if (eku) extensions.push(extension('2.5.29.37', seq(oid(eku))));
  const tbs = seq(tlv(0xa0, integer(2)), integer(serial), signatureAlgorithm,
    name(issuer), seq(utc(from), utc(until)), name(subject),
    subjectKey.export({ type: 'spki', format: 'der' }), tlv(0xa3, seq(...extensions)));
  const der = seq(tbs, signatureAlgorithm, bitString(sign(null, tbs, signerKey)));
  assert(new X509Certificate(der).verify(createPublicKey(signerKey)));
  return der;
}

const root = generateKeyPairSync('ml-dsa-65');
const intermediate = generateKeyPairSync('ml-dsa-65');
const issuer = generateKeyPairSync('ml-dsa-65');
const statusSigner = generateKeyPairSync('ml-dsa-65');
const holder = generateKeyPairSync('ml-dsa-65');
const documentKey = generateKeyPairSync('ml-dsa-65');
const rootName = 'Same Root PQ CA';
const intermediateName = 'Intermediate PQ CA';
const rootDER = certificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
  subject: rootName, issuer: rootName, serial: 8001, ca: true });
const intermediateDER = certificate({ subjectKey: intermediate.publicKey, signerKey: root.privateKey,
  subject: intermediateName, issuer: rootName, serial: 8010, ca: true });
const issuerDER = certificate({ subjectKey: issuer.publicKey, signerKey: intermediate.privateKey,
  subject: 'Document Issuer', issuer: intermediateName, serial: 8002, ca: false, eku: DOC_EKU });
const statusDER = certificate({ subjectKey: statusSigner.publicKey, signerKey: intermediate.privateKey,
  subject: 'Status Issuer', issuer: intermediateName, serial: 8003, ca: false, eku: STATUS_EKU });
const rootCert = new X509Certificate(rootDER);
const issuerCert = new X509Certificate(issuerDER);
const statusCert = new X509Certificate(statusDER);
assert(rootCert.ca && rootCert.verify(rootCert.publicKey));
const intermediateCert = new X509Certificate(intermediateDER);
assert(intermediateCert.ca && intermediateCert.verify(rootCert.publicKey));
assert(!issuerCert.ca && issuerCert.verify(intermediateCert.publicKey));
assert(!statusCert.ca && statusCert.verify(intermediateCert.publicKey));
assert(issuerCert.keyUsage.includes(DOC_EKU) && !issuerCert.keyUsage.includes(STATUS_EKU));
assert(statusCert.keyUsage.includes(STATUS_EKU) && !statusCert.keyUsage.includes(DOC_EKU));
assert(!issuerDER.equals(statusDER));

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const claims = {
  subject_id: Buffer.alloc(32, 81), credential_id: Buffer.alloc(32, 82),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
};
const document = Buffer.from('Separate ML-DSA-65 document and status roles under one PQ CA.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 81)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs, holder.privateKey));
function signedCredential(certDER, signingPrivate) {
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: certDER,
    privateKey: signingPrivate, signed: at, validFrom: at, validUntil: at + 3600 });
  const decoded = decode(credential);
  decoded.get('issuerAuth')[1].set(33, [certDER, intermediateDER]);
  const chainedCredential = encode(decoded);
  const prepared = prepareDocumentSignature(document,
    { credential: chainedCredential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { credential: chainedCredential, signature: prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)) };
}


const validDocument = signedCredential(issuerDER, issuer.privateKey);
const roleDocument = signedCredential(statusDER, statusSigner.privateKey);
const directIssuerDER = certificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Direct Document Issuer',
  issuer: rootName, serial: 8020, ca: false, eku: DOC_EKU });
const directCredential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }),
  certificate: directIssuerDER, privateKey: issuer.privateKey,
  signed: at, validFrom: at, validUntil: at + 3600 });
const directPrepared = prepareDocumentSignature(document,
  { credential: directCredential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
const directDocumentSignature = directPrepared.finish(
  sign(null, directPrepared.tbs, documentKey.privateKey));
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })).toString('base64url');
const tokenClaims = { iss: statusIssuerURI, sub: statusURI,
  iat: at - 10, exp: at + 290, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } };
function token(privateKey, changes = {}) {
  const input = header + '.' + Buffer.from(JSON.stringify({ ...tokenClaims, ...changes })).toString('base64url');
  return input + '.' + sign(null, Buffer.from(input), privateKey).toString('base64url');
}
const goodToken = token(statusSigner.privateKey);
const rootAliasDER = certificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
  subject: rootName, issuer: rootName, serial: 8011, ca: true });
const intermediateAliasDER = certificate({ subjectKey: intermediate.publicKey,
  signerKey: root.privateKey, subject: intermediateName, issuer: rootName,
  serial: 8012, ca: true });
const directStatusDER = certificate({ subjectKey: statusSigner.publicKey,
  signerKey: root.privateKey, subject: 'Status Issuer Direct', issuer: rootName,
  serial: 8013, ca: false, eku: STATUS_EKU });
const wrongEkuStatusDER = certificate({ subjectKey: statusSigner.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Wrong EKU',
  issuer: intermediateName, serial: 8014, ca: false, eku: DOC_EKU });
const reusedIntermediateKeyStatusDER = certificate({ subjectKey: intermediate.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Reused CA Key',
  issuer: intermediateName, serial: 8015, ca: false, eku: STATUS_EKU });
const reusedDocumentKeyStatusDER = certificate({ subjectKey: documentKey.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Reused Document Key',
  issuer: intermediateName, serial: 8021, ca: false, eku: STATUS_EKU });
const reusedHolderKeyStatusDER = certificate({ subjectKey: holder.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Reused Holder Key',
  issuer: intermediateName, serial: 8022, ca: false, eku: STATUS_EKU });
const directDocumentKeyStatusDER = certificate({ subjectKey: documentKey.publicKey,
  signerKey: root.privateKey, subject: 'Direct Status Issuer Reused Document Key',
  issuer: rootName, serial: 8023, ca: false, eku: STATUS_EKU });
const directHolderKeyStatusDER = certificate({ subjectKey: holder.publicKey,
  signerKey: root.privateKey, subject: 'Direct Status Issuer Reused Holder Key',
  issuer: rootName, serial: 8024, ca: false, eku: STATUS_EKU });
const directRootKeyStatusDER = certificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: 'Direct Status Issuer Reused Root CA Key',
  issuer: rootName, serial: 8025, ca: false, eku: STATUS_EKU });
const lateIntermediateDER = certificate({ subjectKey: intermediate.publicKey,
  signerKey: root.privateKey, subject: intermediateName, issuer: rootName,
  serial: 8016, ca: true, from: at - 5 });
const futureIntermediateDER = certificate({ subjectKey: intermediate.publicKey,
  signerKey: root.privateKey, subject: intermediateName, issuer: rootName,
  serial: 8017, ca: true, from: at + 1 });
const nonCAIntermediateDER = certificate({ subjectKey: intermediate.publicKey,
  signerKey: root.privateKey, subject: intermediateName, issuer: rootName,
  serial: 8018, ca: false });
const shortStatusDER = certificate({ subjectKey: statusSigner.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Short',
  issuer: intermediateName, serial: 8019, ca: false, eku: STATUS_EKU,
  until: at + 1 });
function replaceIntermediate(value) {
  const decoded = decode(validDocument.credential);
  decoded.get('issuerAuth')[1].set(33, [issuerDER, value]);
  const credential = encode(decoded);
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { credential: credential.toString('hex'),
    signature: prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)).toString('hex') };
}
const hex = value => value.toString('hex');
const invalidStatus = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
const invalidPath = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' };
const vectors = {
  schemaVersion: 1,
  profile: 'mdoc-signing-draft-03-shared-intermediate-pq-status-issuer-opt-in',
  sourceMaturity: 'Experimental profile; Token Status List draft-21 is public working text; RFC 5280 and RFC 9881 are published',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI,
    documentSigningEKU: DOC_EKU, statusSigningEKU: STATUS_EKU },
  base: {
    certificate: hex(issuerDER), intermediateCertificate: hex(intermediateDER),
    trustAnchorCertificate: hex(rootDER), statusCertificate: hex(statusDER),
    credential: hex(validDocument.credential), document: hex(document),
    documentPublicKey: hex(documentSPKI),
    signature: hex(validDocument.signature), deviceSigned: hex(deviceSigned),
    sessionTranscript: hex(sessionTranscript), statusEvidence: goodToken,
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
    stateTime: at, knowledgeTime: at,
  },
  cases: [
    { id: 'shared-intermediate-correct-roles', expected: { overall: 'VALID' } },
    { id: 'shared-intermediate-not-selected', expected: invalidStatus,
      policy: 'root-direct' },
    { id: 'shared-intermediate-default-status', expected: { overall: 'VALID' },
      policy: 'default-status', statusEvidence: token(issuer.privateKey,
        { iss: statusURI }) },
    { id: 'shared-intermediate-direct-status-leaf', expected: invalidStatus,
      statusCertificate: hex(directStatusDER) },
    { id: 'shared-intermediate-alias-certificate', expected: invalidStatus,
      selectedIntermediateCertificate: hex(intermediateAliasDER) },
    { id: 'shared-intermediate-alias-root', expected: invalidStatus,
      statusTrustAnchorCertificate: hex(rootAliasDER) },
    { id: 'shared-intermediate-wrong-status-eku', expected: invalidStatus,
      statusCertificate: hex(wrongEkuStatusDER) },
    { id: 'shared-intermediate-ca-key-as-status-key', expected: invalidStatus,
      statusCertificate: hex(reusedIntermediateKeyStatusDER),
      statusEvidence: token(intermediate.privateKey) },
    { id: 'shared-intermediate-document-key-as-status-key', expected: invalidStatus,
      statusCertificate: hex(reusedDocumentKeyStatusDER),
      statusEvidence: token(documentKey.privateKey) },
    { id: 'shared-intermediate-holder-key-as-status-key', expected: invalidStatus,
      statusCertificate: hex(reusedHolderKeyStatusDER),
      statusEvidence: token(holder.privateKey) },
    { id: 'root-direct-document-key-as-status-key', expected: invalidStatus,
      policy: 'root-direct-role', certificate: hex(directIssuerDER),
      credential: hex(directCredential), signature: hex(directDocumentSignature),
      statusCertificate: hex(directDocumentKeyStatusDER),
      statusEvidence: token(documentKey.privateKey) },
    { id: 'root-direct-holder-key-as-status-key', expected: invalidStatus,
      policy: 'root-direct-role', certificate: hex(directIssuerDER),
      credential: hex(directCredential), signature: hex(directDocumentSignature),
      statusCertificate: hex(directHolderKeyStatusDER),
      statusEvidence: token(holder.privateKey) },
    { id: 'root-direct-ca-key-as-status-key', expected: invalidStatus,
      policy: 'root-direct-role', certificate: hex(directIssuerDER),
      credential: hex(directCredential), signature: hex(directDocumentSignature),
      statusCertificate: hex(directRootKeyStatusDER),
      statusEvidence: token(root.privateKey) },
    { id: 'shared-intermediate-denied-list-authority', expected: invalidStatus,
      policy: 'deny-list' },
    { id: 'shared-intermediate-missing-list-authority', expected: invalidStatus,
      policy: 'omit-authorization' },
    { id: 'shared-intermediate-status-issued-before-ca-valid', expected: invalidStatus,
      intermediateCertificate: hex(lateIntermediateDER),
      ...replaceIntermediate(lateIntermediateDER) },
    { id: 'shared-intermediate-state-before-ca-valid', expected: invalidPath,
      intermediateCertificate: hex(futureIntermediateDER),
      ...replaceIntermediate(futureIntermediateDER) },
    { id: 'shared-intermediate-non-ca-signer', expected: invalidPath,
      intermediateCertificate: hex(nonCAIntermediateDER),
      ...replaceIntermediate(nonCAIntermediateDER) },
    { id: 'shared-intermediate-status-cert-expired-at-knowledge', expected: invalidStatus,
      statusCertificate: hex(shortStatusDER), knowledgeTime: at + 2 },
    { id: 'shared-intermediate-history-uncovered',
      expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' },
      statusEvidence: token(statusSigner.privateKey, { iat: at + 10, exp: at + 300 }),
      knowledgeTime: at + 10 },
    { id: 'shared-intermediate-status-leaf-used-for-document',
      expected: { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION' },
      certificate: hex(statusDER), credential: hex(roleDocument.credential),
      signature: hex(roleDocument.signature) },
    { id: 'shared-intermediate-wrong-status-identity', expected: invalidStatus,
      statusEvidence: token(statusSigner.privateKey,
        { iss: 'https://other-status.example/issuer' }) },
  ],
};
writeFileSync(new URL('../vectors/pqc-shared-intermediate-status.json', import.meta.url),
  JSON.stringify(vectors, null, 2) + '\n');
const audience = 'https://relying-party.example/mdoc';
const before = token(statusSigner.privateKey, { iat: at - 20, exp: at + 280 });
const after = token(statusSigner.privateKey, { iat: at - 10, exp: at + 290 });
const withNbf = token(statusSigner.privateKey,
  { iat: at - 20, exp: at + 280, nbf: at - 5, aud: audience });
const wrongAudience = token(statusSigner.privateKey,
  { iat: at - 20, exp: at + 280, aud: 'https://other.example/mdoc' });
const futureNbf = token(statusSigner.privateKey,
  { iat: at - 20, exp: at + 280, nbf: at + 3 });
const wrongIssuer = token(statusSigner.privateKey,
  { iat: at - 20, exp: at + 280, iss: 'https://other.example/status-issuer' });
const futureIssue = token(statusSigner.privateKey,
  { iat: at + 3, exp: at + 303 });
const lateSharedStatusDER = certificate({ subjectKey: statusSigner.publicKey,
  signerKey: intermediate.privateKey, subject: 'Status Issuer Late',
  issuer: intermediateName, serial: 8026, ca: false, eku: STATUS_EKU,
  from: at - 5 });
const lateDirectStatusDER = certificate({ subjectKey: statusSigner.publicKey,
  signerKey: root.privateKey, subject: 'Status Issuer Direct Late',
  issuer: rootName, serial: 8027, ca: false, eku: STATUS_EKU,
  from: at - 5 });
const parts = before.split('.');
const damaged = Buffer.from(parts[2], 'base64url');
damaged[0] ^= 1;
const badSignature = parts[0] + '.' + parts[1] + '.' + damaged.toString('base64url');
const authorityTimes = {
  schemaVersion: 1,
  profile: 'mdoc-signing-draft-03-external-pq-status-authority-times',
  sourceMaturity: 'Experimental profile; RFC 7519 is published and Token Status List draft-21 is public working text',
  trust: { ...vectors.trust, selectedAudience: audience, authorizationCutoff: at - 15 },
  base: { ...vectors.base, knowledgeTime: at + 2,
    holderPublicKey: hex(holder.publicKey.export({ type: 'spki', format: 'der' })) },
  modes: {
    sharedIntermediate: { statusCertificate: hex(statusDER) },
    rootDirect: { certificate: hex(directIssuerDER),
      statusCertificate: hex(directStatusDER), credential: hex(directCredential),
      signature: hex(directDocumentSignature) },
  },
  cases: ['shared-intermediate', 'root-direct'].flatMap(mode => [
    { id: mode + '-authority-before-cutoff', mode, statusEvidence: before,
      expected: { overall: 'VALID' }, status: 'GOOD', authorizationCalls: 1 },
    { id: mode + '-authority-after-cutoff', mode, statusEvidence: after,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 1 },
    { id: mode + '-authority-nbf-and-audience', mode, statusEvidence: withNbf,
      expected: { overall: 'VALID' }, status: 'GOOD', authorizationCalls: 1 },
    { id: mode + '-authority-wrong-audience', mode, statusEvidence: wrongAudience,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
    { id: mode + '-authority-future-nbf', mode, statusEvidence: futureNbf,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
    { id: mode + '-authority-wrong-issuer', mode, statusEvidence: wrongIssuer,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
    { id: mode + '-authority-future-issue', mode, statusEvidence: futureIssue,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
    { id: mode + '-authority-status-leaf-before-valid', mode, statusEvidence: before,
      statusCertificate: hex(mode === 'root-direct' ? lateDirectStatusDER :
        lateSharedStatusDER),
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
    { id: mode + '-authority-bad-signature', mode, statusEvidence: badSignature,
      expected: invalidStatus, status: 'INVALID', authorizationCalls: 0 },
  ]),
};
writeFileSync(new URL('../vectors/pqc-status-authority-times.json', import.meta.url),
  JSON.stringify(authorityTimes, null, 2) + '\n');
console.log(JSON.stringify({ cases: vectors.cases.map(value => value.id),
  authorityTimeCases: authorityTimes.cases.map(value => value.id),
  root: rootCert.fingerprint256, intermediate: intermediateCert.fingerprint256 }));
