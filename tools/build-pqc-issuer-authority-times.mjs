import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';
import { encode } from '../reference/cbor.mjs';

// Synthetic signing material is generated only for the fixed vector corpus.
const key = () => generateKeyPairSync('ml-dsa-65');
const root = key(), issuer = key(), holder = key(), documentKey = key();
const at = 1795710000;
const issuerID = 'https://issuer.example/pq/';
const statusURI = 'https://issuer.example/pq/status/authority-times';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: 'PQ authority-time root CA',
  issuer: 'PQ authority-time root CA', serial: 61, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'PQ authority-time document issuer',
  issuer: 'PQ authority-time root CA', serial: 62, at, ca: false });
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const document = Buffer.from('PQ issuer authority-time document.\n');
const transcript = encode([null, null, ['pq-authority-time-challenge']]);
const holderPreparation = prepareHolderAuthentication(transcript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs,
  holder.privateKey));
const documentKeyDER = spki(documentKey.publicKey);
const claims = {
  subject_id: Buffer.alloc(32, 0x71), credential_id: Buffer.alloc(32, 0x72),
  issuer: issuerID, signing_key: documentKeyDER,
  signing_key_id: createHash('sha512').update(documentKeyDER).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
};
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65',
  typ: 'statuslist+jwt' })).toString('base64url');
const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI,
  iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1,
    lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
const jwtInput = header + '.' + payload;
const statusEvidence = jwtInput + '.' + sign(null, Buffer.from(jwtInput),
  issuer.privateKey).toString('base64url');
const validFrom = at + 5, validUntil = at + 3500;
function signedCase(id, signed, overall, reason) {
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
    privateKey: issuer.privateKey, signed, validFrom, validUntil });
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  return { id, credential: hex(credential), signature: hex(signature),
    msoValidity: { signed, validFrom, validUntil },
    expected: { overall, ...(reason ? { reason } : {}) } };
}
writeFileSync(new URL('../vectors/pqc-issuer-authority-times.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1,
    profile: 'mdoc-signing-draft-03-pqc-issuer-authority-times',
    scope: 'Synthetic ML-DSA-65 root and document issuer, signed MSO time claims, external issuer authority window, detached document and holder proofs',
    trust: { rootCertificate: hex(rootCertificate), issuer: issuerID, statusURI,
      issuerAuthorityWindow: { start: at - 35, end: at - 20 } },
    base: { certificate: hex(certificate), document: hex(document),
      deviceSigned: hex(deviceSigned), transcript: hex(transcript), statusEvidence,
      stateTime: at + 20, knowledgeTime: at + 40,
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
    cases: [
      signedCase('pqc-issuer-authority-signed-within-window', at - 30, 'VALID'),
      signedCase('pqc-issuer-authority-signed-after-window', at - 10,
        'INVALID', 'MDOC_ISSUER_AUTHORIZATION'),
      signedCase('pqc-issuer-authority-no-earlier-record', at - 50,
        'INDETERMINATE', 'MDOC_ISSUER_AUTHORIZATION'),
    ],
  }, null, 2) + '\n');
