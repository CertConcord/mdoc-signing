import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// All private keys are ephemeral and exist only while building this signed corpus.
const pair = () => generateKeyPairSync('ml-dsa-65');
const hex = value => Buffer.from(value).toString('hex');
const spki = key => key.export({ format: 'der', type: 'spki' });
const at = 1796990000;
const root = pair(), issuer = pair(), holder = pair(), documentKey = pair();
const rootName = 'Synthetic PQ holder-document root CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName,
  serial: 171, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ holder-document issuer',
  issuer: rootName, serial: 172, at, ca: false });
const issuerURI = 'https://issuer.example/pq/';
const statusURI = 'https://issuer.example/pq/holder-document-status/1';

function credentialFor(publicKey, identifier) {
  const signingKey = spki(publicKey);
  const claims = { subject_id: Buffer.alloc(32, identifier),
    credential_id: Buffer.alloc(32, identifier + 1), issuer: issuerURI,
    signing_key: signingKey,
    signing_key_id: createHash('sha512').update(signingKey).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
  return issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
    privateKey: issuer.privateKey, signed: at, validFrom: at,
    validUntil: at + 3600 });
}
function signatureFor(credential, document, key) {
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey: key.publicKey, credentialCheck: 'NOT_CHECKED' });
  return prepared.finish(sign(null, prepared.tbs, key.privateKey));
}

const credential = credentialFor(documentKey.publicKey, 0x71);
const collisionCredential = credentialFor(holder.publicKey, 0x73);
const documentA = Buffer.from('First document signed by the independent PQ document key.\n');
const documentB = Buffer.from('Second document signed by the same independent PQ document key.\n');
const collisionDocument = Buffer.from('Mathematically signed with the holder key as document key.\n');
const signatureA = signatureFor(credential, documentA, documentKey);
const signatureB = signatureFor(credential, documentB, documentKey);
const collisionSignature = signatureFor(collisionCredential, collisionDocument, holder);
const sessionTranscript = encode([null, null, Buffer.alloc(32, 0x71)]);
const holderPreparation = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs,
  holder.privateKey));
const statusHeader = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65',
  typ: 'statuslist+jwt' })).toString('base64url');
const statusPayload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI,
  iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1,
    lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
const statusInput = `${statusHeader}.${statusPayload}`;
const statusEvidence = `${statusInput}.` + sign(null, Buffer.from(statusInput),
  issuer.privateKey).toString('base64url');

writeFileSync(new URL('../vectors/pqc-holder-document-relation.json', import.meta.url),
  JSON.stringify({
    schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-holder-document-relation',
    trust: { rootCertificate: hex(rootCertificate), issuer: issuerURI, statusURI },
    base: { certificate: hex(certificate), credential: hex(credential),
      deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
      holderPublicKeyDER: hex(spki(holder.publicKey)),
      documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
      stateTime: at, knowledgeTime: at },
    cases: [
      { id: 'pqc-holder-document-a', document: hex(documentA),
        signature: hex(signatureA), expected: { overall: 'VALID' } },
      { id: 'pqc-holder-document-b-shared-session', document: hex(documentB),
        signature: hex(signatureB), expected: { overall: 'VALID' } },
      { id: 'pqc-holder-document-signature-swapped', document: hex(documentB),
        signature: hex(signatureA), expected: { overall: 'INVALID',
          reason: 'MDOC_DOCUMENT_SIGNATURE' } },
      { id: 'pqc-holder-document-key-collision', credential: hex(collisionCredential),
        document: hex(collisionDocument), signature: hex(collisionSignature),
        expected: { overall: 'INVALID', reason: 'DOCUMENT_INDEPENDENT_PQ_KEY' } },
    ],
  }, null, 2) + '\n');
