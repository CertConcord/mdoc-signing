import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// Both cases use an ML-DSA-65 root, issuer, holder and document key; only the
// intermediate CA parameter set differs, and every signature is mathematically valid.
const key = type => generateKeyPairSync(type);
const at = 1795730000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const statusURI = 'https://issuer.example/pq/status/intermediate-parameter-set';
const transcript = encode([null, null, ['intermediate-parameter-set-challenge']]);
const document = Buffer.from('PQ intermediate parameter-set fixture.\n');

function signedCase(id, intermediateType, serial, overall, reason) {
  const root = key('ml-dsa-65'), intermediate = key(intermediateType), leaf = key('ml-dsa-65');
  const holder = key('ml-dsa-65'), documentKey = key('ml-dsa-65');
  const rootName = 'PQ intermediate-set root CA ' + serial, intermediateName = 'PQ intermediate-set CA ' + serial;
  const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
    subject: rootName, issuer: rootName, serial, at, ca: true });
  const intermediateCertificate = syntheticPqcCertificate({ subjectKey: intermediate.publicKey,
    signerKey: root.privateKey, subject: intermediateName, issuer: rootName, serial: serial + 1, at, ca: true });
  const certificate = syntheticPqcCertificate({ subjectKey: leaf.publicKey, signerKey: intermediate.privateKey,
    subject: 'PQ intermediate-set issuer ' + serial, issuer: intermediateName, serial: serial + 2, at, ca: false });
  const claims = { subject_id: Buffer.alloc(32, 0x91), credential_id: Buffer.alloc(32, 0x92),
    issuer: 'https://issuer.example/pq/', signing_key: spki(documentKey.publicKey),
    signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
  const issued = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: leaf.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 });
  const issuerSigned = decode(issued);
  get(issuerSigned, 'issuerAuth')[1].set(33, [certificate, intermediateCertificate]);
  const credential = encode(issuerSigned);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
  const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
  const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI, iat: at, exp: at + 300, ttl: 300,
    status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
  const statusEvidence = header + '.' + payload + '.' +
    sign(null, Buffer.from(header + '.' + payload), leaf.privateKey).toString('base64url');
  return { id, rootCertificate: hex(rootCertificate), intermediateCertificate: hex(intermediateCertificate),
    certificate: hex(certificate), credential: hex(credential), signature: hex(signature),
    deviceSigned: hex(deviceSigned), holderPublicKeyDER: hex(spki(holder.publicKey)),
    documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
    expected: { overall, ...(reason ? { reason } : {}) } };
}

writeFileSync(new URL('../vectors/pqc-intermediate-parameter-set.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-intermediate-parameter-set',
  scope: 'Synthetic three-certificate PQ paths, issuer, holder, status and detached document signatures; each case admits only its own root',
  base: { document: hex(document), transcript: hex(transcript), statusURI, stateTime: at,
    knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-ml-dsa-65-intermediate-path', 'ml-dsa-65', 90, 'VALID'),
    signedCase('pqc-reject-ml-dsa-87-intermediate', 'ml-dsa-87', 93, 'INVALID', 'MDOC_PQC_TRUST_PATH'),
  ],
}, null, 2) + '\n');
