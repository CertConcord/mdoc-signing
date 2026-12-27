import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const at = 1795710000;
const later = at + 60;
const root = generateKeyPairSync('ml-dsa-65');
const issuer = generateKeyPairSync('ml-dsa-65');
const holder = generateKeyPairSync('ml-dsa-65');
const documentKey = generateKeyPairSync('ml-dsa-65');
const rootName = 'Synthetic PQ status history CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName,
  serial: 41, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ status history signer',
  issuer: rootName, serial: 42, at, ca: false });
const issuerURI = 'https://issuer.example/pq/history/';
const statusURI = 'https://issuer.example/pq/history/status/1';
const spki = key => key.export({ type: 'spki', format: 'der' });
const claims = {
  subject_id: Buffer.alloc(32, 41), credential_id: Buffer.alloc(32, 42),
  issuer: issuerURI, signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
};
const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at,
  validUntil: at + 3600 });
const document = Buffer.from('PQ document with a later status-list token.\n');
const preparedDocument = prepareDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
const signature = preparedDocument.finish(sign(null, preparedDocument.tbs,
  documentKey.privateKey));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 41)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs,
  holder.privateKey));
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }))
  .toString('base64url');
const statusToken = bits => {
  const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI,
    iat: later, exp: later + 300, ttl: 300,
    status_list: { bits, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } }))
    .toString('base64url');
  const input = Buffer.from(header + '.' + payload);
  const signature = sign(null, input, issuer.privateKey);
  if (!verify(null, input, new X509Certificate(certificate).publicKey, signature))
    throw new Error('Status signature did not verify under the pinned leaf');
  return header + '.' + payload + '.' + signature.toString('base64url');
};
const goodToken = statusToken(1), unselectedBitsToken = statusToken(2);
const hex = value => Buffer.from(value).toString('hex');
const trust = { rootCertificate: hex(rootCertificate), issuer: issuerURI, statusURI };
const base = { trust, credential: hex(credential), certificate: hex(certificate),
  document: hex(document), signature: hex(signature), deviceSigned: hex(deviceSigned),
  sessionTranscript: hex(sessionTranscript), profileID: BASE_PROFILE,
  documentKeyMode: 'INDEPENDENT_PQ', stateTime: at, knowledgeTime: later,
  statusEvidence: goodToken };
const cases = [
  { id: 'pqc-status-token-issued-after-state',
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' } },
  { id: 'pqc-status-token-covers-state', stateTime: later,
    expected: { overall: 'VALID' } },
  { id: 'pqc-status-token-unselected-bits-outside-state',
    statusEvidence: unselectedBitsToken,
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
];
writeFileSync(new URL('../vectors/pqc-status-history.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-status-history',
    trust, base, cases }, null, 2) + '\n');
