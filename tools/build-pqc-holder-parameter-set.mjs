import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, SIGNING_DOCTYPE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// Each DeviceSigned proof is a mathematically valid COSE_Sign1 by the MSO device key.
const key = type => generateKeyPairSync(type);
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const transcript = encode([null, null, ['holder-parameter-set-challenge']]);
const coseAlgorithm = { 'ml-dsa-44': -48, 'ml-dsa-65': -49, 'ml-dsa-87': -50 };
const root = key('ml-dsa-65'), leaf = key('ml-dsa-65'), documentKey = key('ml-dsa-65');
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
  subject: 'PQ holder-set root CA', issuer: 'PQ holder-set root CA', serial: 95, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: leaf.publicKey, signerKey: root.privateKey,
  subject: 'PQ holder-set issuer', issuer: 'PQ holder-set root CA', serial: 96, at, ca: false });
const claims = { subject_id: Buffer.alloc(32, 0xa1), credential_id: Buffer.alloc(32, 0xa2),
  issuer: 'https://issuer.example/pq/', signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
  status: { status_list: { uri: 'https://issuer.example/pq/status/holder-parameter-set', idx: 1 } } };

function credentialFor(holder) {
  const type = holder.publicKey.asymmetricKeyType;
  const holderJWK = (type === 'ml-dsa-44' ? key('ml-dsa-65') : holder).publicKey.export({ format: 'jwk' });
  const issued = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK, certificate,
    privateKey: leaf.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
  if (type !== 'ml-dsa-44') return issued;
  // The issuance helper encodes only selected AKP keys; place the ML-DSA-44 key and re-sign issuerAuth.
  const issuerSigned = decode(issued), auth = get(issuerSigned, 'issuerAuth');
  const mso = unembed(decode(auth[2]));
  get(mso, 'deviceKeyInfo').set('deviceKey', new Map([[1, 7], [3, -48],
    [-1, Buffer.from(holder.publicKey.export({ format: 'jwk' }).pub, 'base64url')]]));
  auth[2] = encode(embedded(mso));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.privateKey);
  return encode(issuerSigned);
}
function deviceSigned(holder) {
  const nameSpaces = embedded(new Map());
  const headers = encode(new Map([[1, coseAlgorithm[holder.publicKey.asymmetricKeyType]]]));
  const payload = encode(embedded(['DeviceAuthentication', decode(transcript), SIGNING_DOCTYPE, nameSpaces]));
  const signature = sign(null, encode(['Signature1', headers, Buffer.alloc(0), payload]), holder.privateKey);
  return encode({ nameSpaces, deviceAuth: { deviceSignature: [headers, new Map(), null, signature] } });
}
function signedCase(id, type, expected) {
  const holder = key(type);
  return { id, credential: hex(credentialFor(holder)), deviceSigned: hex(deviceSigned(holder)),
    holderPublicKeyDER: hex(spki(holder.publicKey)), expected };
}

writeFileSync(new URL('../vectors/pqc-holder-parameter-set.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-holder-parameter-set',
  scope: 'Synthetic PQ issuer credentials and DeviceSigned proofs by the MSO device key; the holder primitive alone',
  base: { rootCertificate: hex(rootCertificate), certificate: hex(certificate),
    transcript: hex(transcript), stateTime: at, profileID: BASE_PROFILE },
  cases: [
    signedCase('pqc-holder-proof-ml-dsa-65', 'ml-dsa-65', { overall: 'VALID' }),
    signedCase('pqc-reject-holder-proof-ml-dsa-87', 'ml-dsa-87',
      { overall: 'INVALID', reason: 'MDOC_HOLDER_PQC_REQUIRED' }),
    signedCase('pqc-reject-holder-proof-ml-dsa-44', 'ml-dsa-44',
      { overall: 'INVALID', reason: 'COSE_KEY' }),
  ],
}, null, 2) + '\n');
