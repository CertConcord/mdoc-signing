import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// These synthetic private keys exist only while building the saved signed corpus.
const ml = () => generateKeyPairSync('ml-dsa-65');
const hex = bytes => Buffer.from(bytes).toString('hex');
const spki = key => key.export({ type: 'spki', format: 'der' });
const at = 1795740000;
const root = ml(), issuer = ml(), holder = ml(), documentKey = ml();
const rootName = 'Synthetic PQ device-key root CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName, serial: 151, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ device-key issuer',
  issuer: rootName, serial: 152, at, ca: false });
const statusURI = 'https://issuer.example/pq/status/device-key-kid';
const issuerURI = 'https://issuer.example/pq/';
const documentSPKI = spki(documentKey.publicKey);
const claims = {
  subject_id: Buffer.alloc(32, 0x51), credential_id: Buffer.alloc(32, 0x52),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
};
const plainCredential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });

// Keep the signed namespaces, issuer certificate, holder public key and issuerAuth
// protected bytes unchanged. The issuer signs a second original MSO carrying kid.
const withKid = decode(plainCredential), issuerAuth = get(withKid, 'issuerAuth');
const mso = unembed(decode(issuerAuth[2]));
const deviceKey = get(get(mso, 'deviceKeyInfo'), 'deviceKey');
deviceKey.set(2, Buffer.from('holder-1'));
issuerAuth[2] = encode(embedded(mso));
issuerAuth[3] = sign(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]),
  issuer.privateKey);
const kidCredential = encode(withKid);

const document = Buffer.from('Issuer-signed device key selection with a detached PQ document signature.\n');
const documentSignature = credential => {
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
};
const sessionTranscript = encode([null, null, Buffer.alloc(32, 0x53)]);
const holderPreparation = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs, holder.privateKey));
const list = Buffer.alloc(16);
const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })).toString('base64url');
const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI,
  iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(list).toString('base64url') } })).toString('base64url');
const statusEvidence = `${header}.${payload}.` +
  sign(null, Buffer.from(`${header}.${payload}`), issuer.privateKey).toString('base64url');

writeFileSync(new URL('../vectors/pqc-device-key-kid.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-device-key',
  trust: { rootCertificate: hex(rootCertificate), issuer: issuerURI, statusURI },
  base: { credential: hex(plainCredential), certificate: hex(certificate),
    signature: hex(documentSignature(plainCredential)), document: hex(document),
    deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    holderPublicKeyDER: hex(spki(holder.publicKey)),
    documentPublicKeyDER: hex(documentSPKI), statusEvidence,
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
    stateTime: at, knowledgeTime: at },
  cases: [
    { id: 'pqc-device-key-bare-public-key', expected: { overall: 'VALID' } },
    { id: 'pqc-device-key-signed-kid-rejected', credential: hex(kidCredential),
      signature: hex(documentSignature(kidCredential)),
      expected: { overall: 'INVALID', reason: 'COSE_KEY' } },
  ],
}, null, 2) + '\n');
