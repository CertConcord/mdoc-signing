import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, CREDENTIAL_HEADER, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// Every signature in every case is mathematically valid; each rejected case
// replaces one link of the selected ML-DSA-65 chain with another ML-DSA parameter set.
const key = type => generateKeyPairSync(type);
const at = 1795720000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const sha256 = value => createHash('sha256').update(value).digest();
const sha512 = value => createHash('sha512').update(value).digest();
const statusURI = 'https://issuer.example/pq/status/parameter-sets';
const transcript = encode([null, null, ['parameter-set-challenge']]);
const document = Buffer.from('PQ parameter-set boundary fixture.\n');
const jwsName = { 'ml-dsa-65': 'ML-DSA-65', 'ml-dsa-87': 'ML-DSA-87' };

function path(rootType, leafType, serial) {
  const root = key(rootType), leaf = key(leafType);
  const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
    signerKey: root.privateKey, subject: 'PQ parameter-set root CA ' + serial,
    issuer: 'PQ parameter-set root CA ' + serial, serial, at, ca: true });
  const certificate = syntheticPqcCertificate({ subjectKey: leaf.publicKey,
    signerKey: root.privateKey, subject: 'PQ parameter-set issuer ' + serial,
    issuer: 'PQ parameter-set root CA ' + serial, serial: serial + 1, at, ca: false });
  return { leaf, rootCertificate, certificate };
}
function claims(documentPublicKey) {
  return { subject_id: Buffer.alloc(32, 0x81), credential_id: Buffer.alloc(32, 0x82),
    issuer: 'https://issuer.example/pq/', signing_key: spki(documentPublicKey),
    signing_key_id: sha512(spki(documentPublicKey)),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
}
function statusEvidence(leaf) {
  const header = Buffer.from(JSON.stringify({ alg: jwsName[leaf.publicKey.asymmetricKeyType],
    typ: 'statuslist+jwt' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI, iat: at,
    exp: at + 300, ttl: 300, status_list: { bits: 1,
      lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
  return header + '.' + payload + '.' +
    sign(null, Buffer.from(header + '.' + payload), leaf.privateKey).toString('base64url');
}
function issue({ chain, holderPublicKey, documentPublicKey }) {
  return issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims(documentPublicKey) },
    holderJWK: holderPublicKey.export({ format: 'jwk' }), certificate: chain.certificate,
    privateKey: chain.leaf.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
}
// Replace the MSO device key and re-sign issuerAuth with the selected ML-DSA-65 leaf key.
function withDeviceKey(credential, chain, deviceKey) {
  const issuerSigned = decode(credential), auth = get(issuerSigned, 'issuerAuth');
  const mso = unembed(decode(auth[2]));
  get(mso, 'deviceKeyInfo').set('deviceKey', deviceKey);
  const payload = encode(embedded(mso));
  auth[2] = payload;
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), payload]), chain.leaf.privateKey);
  return encode(issuerSigned);
}
// Detached COSE_Sign1 with the selected header layout under an ML-DSA-44 key.
function mlDsa44DocumentSignature(credential, documentKey) {
  const protectedBytes = encode(new Map([[1, -48], [2, [CREDENTIAL_HEADER]],
    [3, 'application/certconcord-mdoc-document'], [CREDENTIAL_HEADER, sha512(credential)]]));
  const tbs = encode(['Signature1', protectedBytes, Buffer.alloc(0), document]);
  return encode([protectedBytes, new Map(), null, sign(null, tbs, documentKey.privateKey)]);
}
function documentSignature(credential, documentKey) {
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
}
function holderProof(holder) {
  const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
  return proof.finish(sign(null, proof.tbs, holder.privateKey));
}
function serialize(id, chain, { credential, signature, deviceSigned, documentKey, holder }, overall, reason) {
  return { id, rootCertificate: hex(chain.rootCertificate), certificate: hex(chain.certificate),
    credential: hex(credential), signature: hex(signature),
    ...(deviceSigned ? { deviceSigned: hex(deviceSigned) } : {}),
    holderPublicKeyDER: hex(spki(holder.publicKey)),
    documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    statusEvidence: statusEvidence(chain.leaf), expected: { overall, ...(reason ? { reason } : {}) } };
}
// The holder primitive prepares proofs only for the selected ML-DSA-65 holder key.
function standard(id, chain, holder, documentKey, overall, reason) {
  const credential = issue({ chain, holderPublicKey: holder.publicKey, documentPublicKey: documentKey.publicKey });
  const deviceSigned = holder.publicKey.asymmetricKeyType === 'ml-dsa-65' ? holderProof(holder) : undefined;
  return serialize(id, chain, { credential, signature: documentSignature(credential, documentKey),
    deviceSigned, documentKey, holder }, overall, reason);
}

const cases = [];
{
  const chain = path('ml-dsa-65', 'ml-dsa-65', 70);
  cases.push(standard('pqc-parameter-set-selected-chain', chain, key('ml-dsa-65'), key('ml-dsa-65'), 'VALID'));
}
{
  const chain = path('ml-dsa-65', 'ml-dsa-65', 72);
  cases.push(standard('pqc-reject-ml-dsa-87-holder-key', chain, key('ml-dsa-87'), key('ml-dsa-65'),
    'INVALID', 'MDOC_PQC_AUTHENTICATION_REQUIRED'));
}
{
  const chain = path('ml-dsa-65', 'ml-dsa-65', 74), holder = key('ml-dsa-44'), documentKey = key('ml-dsa-65');
  const issued = issue({ chain, holderPublicKey: key('ml-dsa-65').publicKey, documentPublicKey: documentKey.publicKey });
  const pub = Buffer.from(holder.publicKey.export({ format: 'jwk' }).pub, 'base64url');
  const credential = withDeviceKey(issued, chain, new Map([[1, 7], [3, -48], [-1, pub]]));
  cases.push(serialize('pqc-reject-ml-dsa-44-holder-key', chain, { credential,
    signature: documentSignature(credential, documentKey), documentKey, holder }, 'INVALID', 'COSE_KEY'));
}
{
  const chain = path('ml-dsa-65', 'ml-dsa-87', 76);
  cases.push(standard('pqc-reject-ml-dsa-87-issuer-certificate', chain, key('ml-dsa-65'), key('ml-dsa-65'),
    'INVALID', 'MDOC_PQC_AUTHENTICATION_REQUIRED'));
}
{
  const chain = path('ml-dsa-87', 'ml-dsa-65', 78);
  cases.push(standard('pqc-reject-ml-dsa-87-root', chain, key('ml-dsa-65'), key('ml-dsa-65'),
    'INVALID', 'MDOC_PQC_TRUST_PATH'));
}
{
  const chain = path('ml-dsa-65', 'ml-dsa-65', 80), holder = key('ml-dsa-65'), documentKey = key('ml-dsa-44');
  const credential = issue({ chain, holderPublicKey: holder.publicKey, documentPublicKey: documentKey.publicKey });
  cases.push(serialize('pqc-reject-ml-dsa-44-document-key', chain, { credential,
    signature: mlDsa44DocumentSignature(credential, documentKey), deviceSigned: holderProof(holder),
    documentKey, holder }, 'INVALID', 'DOCUMENT_INDEPENDENT_PQ_KEY'));
}

writeFileSync(new URL('../vectors/pqc-parameter-sets.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-parameter-sets',
  scope: 'Synthetic PQ paths, issuer, holder, status and detached document signatures; each case admits only its own root',
  base: { document: hex(document), transcript: hex(transcript), statusURI, stateTime: at,
    knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases,
}, null, 2) + '\n');
