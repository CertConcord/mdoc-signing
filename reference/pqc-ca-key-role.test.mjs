import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE, evaluateSignedDocument, verifyIssuerSigned } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-ca-key-role.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.trust.rootCertificate));
const intermediate = new X509Certificate(bytes(vectors.trust.intermediateCertificate));
const leaf = new X509Certificate(bytes(vectors.base.certificate));
const spki = key => key.export({ format: 'der', type: 'spki' });
function statusDecision(request) {
  return verifyPqStatusToken(request, { selectedURI: vectors.trust.statusURI });
}
function options(entry, calls) {
  return { certificate: bytes(vectors.base.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(vectors.trust.rootCertificate),
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
    stateTime: vectors.base.stateTime,
    knowledgeTime: entry.knowledgeTime ?? vectors.base.knowledgeTime,
    statusEvidence: entry.statusEvidence ?? vectors.base.statusEvidence,
    authorizeIssuer: context => {
      calls.issuer++;
      assert.deepEqual(context.trustAnchorCertificate, root.raw);
      assert.equal(context.certificateChain.length, 2);
      assert.deepEqual(context.certificateChain[1], intermediate.raw);
      assert(root.ca && intermediate.ca && !leaf.ca);
      assert(root.verify(root.publicKey) && intermediate.verify(root.publicKey) &&
        leaf.verify(intermediate.publicKey));
      return { overall: 'VALID' };
    }, resolveStatus: request => {
      calls.status++;
      return statusDecision(request);
    } };
}
for (const entry of vectors.cases) test('serialized PQ CA key-role separation: ' + entry.id, () => {
  const credential = bytes(entry.credential), signature = bytes(entry.signature);
  const documentKey = createPublicKey({ key: bytes(entry.documentPublicKeyDER),
    type: 'spki', format: 'der' });
  assert(root.ca && intermediate.ca && !leaf.ca);
  assert(root.verify(root.publicKey) && intermediate.verify(root.publicKey) &&
    leaf.verify(intermediate.publicKey));
  assert.equal(spki(documentKey).equals(spki(root.publicKey)),
    entry.id === 'pqc-reject-root-ca-document-key');
  assert.equal(spki(documentKey).equals(spki(intermediate.publicKey)),
    entry.id === 'pqc-reject-intermediate-ca-document-key');
  const issuerAuth = get(decode(credential), 'issuerAuth');
  const selectedIntermediate = new X509Certificate(issuerAuth[1].get(33)[1]);
  assert.equal(selectedIntermediate.verify(root.publicKey),
    entry.id !== 'pqc-reject-broken-intermediate-ca-signature');
  assert.deepEqual(spki(selectedIntermediate.publicKey), spki(intermediate.publicKey));
  if (entry.id === 'pqc-reject-broken-intermediate-ca-signature') {
    assert.equal(selectedIntermediate.raw.length, intermediate.raw.length);
    assert.deepEqual(selectedIntermediate.raw.subarray(0, -1),
      intermediate.raw.subarray(0, -1));
    assert.equal(selectedIntermediate.raw.at(-1) ^ intermediate.raw.at(-1), 1);
  }
  assert.equal(decode(issuerAuth[0]).get(1), -49);
  assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]),
    leaf.publicKey, issuerAuth[3]));
  assert.deepEqual(issuerAuth[1].get(33)[1],
    bytes(entry.intermediateCertificate ?? vectors.trust.intermediateCertificate));
  const documentCose = decode(signature);
  assert.equal(decode(documentCose[0]).get(1), -49);
  assert(verify(null, encode(['Signature1', documentCose[0], Buffer.alloc(0),
    bytes(vectors.base.document)]), documentKey, documentCose[3]));
  verifyIssuerSigned(credential, { issuerKey: leaf.publicKey,
    certificate: bytes(vectors.base.certificate), at: vectors.base.stateTime });
  assert(verifyHolderAuthentication(bytes(vectors.base.deviceSigned), credential, {
    issuerKey: leaf.publicKey, certificate: bytes(vectors.base.certificate),
    at: vectors.base.stateTime, sessionTranscript: bytes(vectors.base.transcript),
  }).holderProof);
  const calls = { issuer: 0, status: 0 }, selected = options(entry, calls);
  for (const actual of [
    evaluateSignedDocument(bytes(vectors.base.document), signature,
      credential, selected),
    evaluatePresentedSignedDocument(bytes(vectors.base.document), signature,
      credential, bytes(vectors.base.deviceSigned), bytes(vectors.base.transcript),
      selected),
  ]) assert.deepEqual({ overall: actual.overall,
    ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
  assert.deepEqual(calls, ['MDOC_KEY_ROLE_COLLISION', 'MDOC_PQC_TRUST_PATH'].includes(entry.expected.reason) ?
    { issuer: 0, status: 0 } : { issuer: 2, status: 2 });
  const evidence = entry.statusEvidence ?? vectors.base.statusEvidence;
  const parts = evidence.split('.');
  assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]), leaf.publicKey,
    Buffer.from(parts[2], 'base64url')));
  if (entry.statusEvidence)
    assert(JSON.parse(Buffer.from(parts[1], 'base64url')).iat > vectors.base.stateTime);
  assert.equal(statusDecision({ evidence,
    reference: { uri: vectors.trust.statusURI, idx: 1 },
    certificate: bytes(vectors.base.certificate), stateTime: vectors.base.stateTime,
    knowledgeTime: entry.knowledgeTime ?? vectors.base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65' }).status, entry.status ?? 'GOOD');
});
