import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const at = 1795710000;
const selectedURI = 'https://issuer.example/pq/list-validity-priority/1';
const root = generateKeyPairSync('ml-dsa-65');
const issuer = generateKeyPairSync('ml-dsa-65');
const holder = generateKeyPairSync('ml-dsa-65');
const documentKey = generateKeyPairSync('ml-dsa-65');
const rootName = 'Synthetic list validity CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName,
  serial: 101, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic list validity signer',
  issuer: rootName, serial: 102, at, ca: false });
const signer = new X509Certificate(certificate).publicKey;
const issuerURI = 'https://issuer.example/pq/list-validity-priority/';
const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const claims = {
  subject_id: Buffer.alloc(32, 101), credential_id: Buffer.alloc(32, 102),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: selectedURI, idx: 1 } },
};
const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
const document = Buffer.from('Authenticated status list validity before freshness.\n');
const preparedDocument = prepareDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
const documentSignature = preparedDocument.finish(sign(null, preparedDocument.tbs,
  documentKey.privateKey));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 101)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs,
  holder.privateKey));
const goodList = deflateSync(Buffer.alloc(16)).toString('base64url');
const badZlib = Buffer.from([1, 2, 3]).toString('base64url');
const shortList = deflateSync(Buffer.alloc(0)).toString('base64url');
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65',
  typ: 'statuslist+jwt' })).toString('base64url');
const token = (expiration, ttl, statusList) => {
  const payload = Buffer.from(JSON.stringify({ iss: selectedURI, sub: selectedURI,
    iat: at - 10, exp: expiration, ttl, status_list: statusList })).toString('base64url');
  const input = Buffer.from(header + '.' + payload);
  const signature = sign(null, input, issuer.privateKey);
  if (!verify(null, input, signer, signature)) throw new Error('Status signature failed');
  return input.toString() + '.' + signature.toString('base64url');
};
const valid = { bits: 1, lst: goodList };
const alternatives = [
  ['valid', valid, 'GOOD', { overall: 'VALID' }],
  ['bits-two', { bits: 2, lst: goodList }, 'INVALID',
    { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }],
  ['invalid-zlib', { bits: 1, lst: badZlib }, 'INVALID',
    { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }],
  ['index-outside-list', { bits: 1, lst: shortList }, 'INVALID',
    { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }],
];
const cases = [];
for (const [window, expiration, ttl, knowledgeTime] of [
  ['current', at + 200, 300, at],
  ['ttl-cutoff', at + 290, 60, at + 50],
  ['exp-cutoff', at + 200, 300, at + 200],
]) for (const [kind, list, selectedStatus, selectedExpected] of alternatives) {
  const stale = kind === 'valid' && window !== 'current';
  cases.push({ id: 'pq-status-list-' + window + '-' + kind,
    evidence: token(expiration, ttl, list), knowledgeTime,
    expected: stale ? { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' } : selectedExpected,
    status: stale ? 'STALE' : selectedStatus, nativeMath: true });
}
writeFileSync(new URL('../vectors/pq-status-validity-priority.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1,
    profile: 'mdoc-signing-draft-03-selected-status-list-validity',
    rootCertificate: rootCertificate.toString('hex'),
    certificate: certificate.toString('hex'), selectedURI,
    reference: { uri: selectedURI, idx: 1 }, stateTime: at, knowledgeTime: at,
    base: { credential: credential.toString('hex'), document: document.toString('hex'),
      signature: documentSignature.toString('hex'), deviceSigned: deviceSigned.toString('hex'),
      sessionTranscript: sessionTranscript.toString('hex'),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ', issuerURI },
    cases }, null, 2) + '\n');
