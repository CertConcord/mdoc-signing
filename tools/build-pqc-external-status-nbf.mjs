import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/external-nbf/';
const statusIssuer = 'https://status.example/pq/external-nbf/';
const selectedURI = 'https://issuer.example/pq/external-nbf/list/1';
const statusSigningEKU = '1.3.6.1.5.5.7.3.45';
const root = generateKeyPairSync('ml-dsa-65');
const issuer = generateKeyPairSync('ml-dsa-65');
const status = generateKeyPairSync('ml-dsa-65');
const holder = generateKeyPairSync('ml-dsa-65');
const documentKey = generateKeyPairSync('ml-dsa-65');
const rootName = 'Synthetic external NBF PQ CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName,
  serial: 81, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic external NBF document issuer',
  issuer: rootName, serial: 82, at, ca: false });
const statusCertificate = syntheticPqcCertificate({ subjectKey: status.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic external NBF status issuer',
  issuer: rootName, serial: 83, at, ca: false,
  extendedKeyUsage: statusSigningEKU });
const statusSigner = new X509Certificate(statusCertificate).publicKey;
const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const holderSPKI = holder.publicKey.export({ type: 'spki', format: 'der' });
const claims = {
  subject_id: Buffer.alloc(32, 81), credential_id: Buffer.alloc(32, 82),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: selectedURI, idx: 1 } },
};
const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
const document = Buffer.from('External PQ status issuer with a historical NBF boundary.\n');
const preparedDocument = prepareDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
const documentSignature = preparedDocument.finish(sign(null, preparedDocument.tbs,
  documentKey.privateKey));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 81)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs,
  holder.privateKey));
const list = deflateSync(Buffer.alloc(16)).toString('base64url');
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }))
  .toString('base64url');
const payload = { iss: statusIssuer, sub: selectedURI, iat: at - 10,
  exp: at + 290, ttl: 300, status_list: { bits: 1, lst: list } };
function token(claims) {
  const input = Buffer.from(header + '.' + Buffer.from(JSON.stringify(claims)).toString('base64url'));
  const signature = sign(null, input, status.privateKey);
  if (!verify(null, input, statusSigner, signature))
    throw new Error('External status JWT signature did not verify');
  return input.toString() + '.' + signature.toString('base64url');
}
const withNbf = token({ ...payload, nbf: at + 1 });
const withoutNbf = token(payload);
const cases = [
  { id: 'external-nbf-before-knowledge', evidence: withNbf, knowledgeTime: at,
    status: 'INVALID', expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
  { id: 'external-nbf-at-knowledge', evidence: withNbf, knowledgeTime: at + 1,
    status: 'GOOD', expected: { overall: 'VALID' } },
  { id: 'external-nbf-after-knowledge', evidence: withNbf, knowledgeTime: at + 2,
    status: 'GOOD', expected: { overall: 'VALID' } },
  { id: 'external-no-nbf-before', evidence: withoutNbf, knowledgeTime: at,
    status: 'GOOD', expected: { overall: 'VALID' } },
  { id: 'external-no-nbf-at', evidence: withoutNbf, knowledgeTime: at + 1,
    status: 'GOOD', expected: { overall: 'VALID' } },
  { id: 'external-no-nbf-after', evidence: withoutNbf, knowledgeTime: at + 2,
    status: 'GOOD', expected: { overall: 'VALID' } },
];
writeFileSync(new URL('../vectors/pqc-external-status-nbf.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-external-status-nbf',
    sourceMaturity: 'experimental PQ profile using RFC 7519 and Token Status List draft-21',
    trust: { issuerURI, statusIssuer, selectedURI,
      documentSigningEKU: '1.0.18013.5.1.2', statusSigningEKU },
    rootCertificate: rootCertificate.toString('hex'),
    certificate: certificate.toString('hex'),
    statusCertificate: statusCertificate.toString('hex'),
    reference: { uri: selectedURI, idx: 1 }, stateTime: at,
    base: { credential: credential.toString('hex'),
      document: document.toString('hex'), signature: documentSignature.toString('hex'),
      deviceSigned: deviceSigned.toString('hex'),
      sessionTranscript: sessionTranscript.toString('hex'),
      documentPublicKey: documentSPKI.toString('hex'),
      holderPublicKey: holderSPKI.toString('hex'),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
    cases }, null, 2) + '\n');
