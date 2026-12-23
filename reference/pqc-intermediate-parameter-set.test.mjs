import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { BASE_PROFILE, evaluateSignedDocument, verifyIssuerSigned } from './base.mjs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-intermediate-parameter-set.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const spki = key => key.export({ format: 'der', type: 'spki' });
const intermediateTypes = { 'pqc-ml-dsa-65-intermediate-path': 'ml-dsa-65', 'pqc-reject-ml-dsa-87-intermediate': 'ml-dsa-87' };

function statusDecision({ evidence, reference, certificate, knowledgeTime, statusAlgorithm }) {
  const [header64, payload64, signature64] = evidence.split('.');
  const header = JSON.parse(Buffer.from(header64, 'base64url'));
  const claims = JSON.parse(Buffer.from(payload64, 'base64url'));
  assert.equal(header.alg, 'ML-DSA-65');
  assert.equal(header.alg, statusAlgorithm);
  assert.equal(header.typ, 'statuslist+jwt');
  assert(verify(null, Buffer.from(header64 + '.' + payload64), new X509Certificate(certificate).publicKey,
    Buffer.from(signature64, 'base64url')));
  assert.equal(reference.uri, vectors.base.statusURI);
  assert.equal(claims.iss, reference.uri);
  assert.equal(claims.sub, reference.uri);
  assert(claims.iat <= knowledgeTime && knowledgeTime < claims.exp && knowledgeTime < claims.iat + claims.ttl);
  const list = inflateSync(Buffer.from(claims.status_list.lst, 'base64url'), { maxOutputLength: 1048576 });
  assert.equal(list[reference.idx >> 3] & (1 << (reference.idx & 7)), 0);
  return { status: 'GOOD', overall: 'VALID', algorithm: header.alg };
}

test('intermediate parameter-set vectors cover the selected and replaced intermediate', () => {
  assert.deepEqual(vectors.cases.map(entry => entry.id), Object.keys(intermediateTypes));
  assert.equal(vectors.base.profileID, BASE_PROFILE);
});

for (const entry of vectors.cases) test('serialized PQ intermediate parameter set: ' + entry.id, () => {
  const root = new X509Certificate(bytes(entry.rootCertificate));
  const intermediate = new X509Certificate(bytes(entry.intermediateCertificate));
  const leaf = new X509Certificate(bytes(entry.certificate));
  const holderKey = createPublicKey({ key: bytes(entry.holderPublicKeyDER), type: 'spki', format: 'der' });
  const documentKey = createPublicKey({ key: bytes(entry.documentPublicKeyDER), type: 'spki', format: 'der' });
  assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(intermediate.publicKey.asymmetricKeyType, intermediateTypes[entry.id]);
  for (const key of [leaf.publicKey, holderKey, documentKey]) assert.equal(key.asymmetricKeyType, 'ml-dsa-65');
  assert(root.ca && intermediate.ca && !leaf.ca);
  assert(root.verify(root.publicKey) && intermediate.verify(root.publicKey) && leaf.verify(intermediate.publicKey));
  for (const key of [root.publicKey, intermediate.publicKey, leaf.publicKey, holderKey])
    assert(!spki(documentKey).equals(spki(key)));

  const credential = bytes(entry.credential), signature = bytes(entry.signature);
  const issuerAuth = get(decode(credential), 'issuerAuth');
  assert.equal(decode(issuerAuth[0]).get(1), -49);
  assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]), leaf.publicKey, issuerAuth[3]));
  assert.deepEqual(issuerAuth[1].get(33)[1], intermediate.raw);
  const documentCose = decode(signature);
  assert.equal(decode(documentCose[0]).get(1), -49);
  assert(verify(null, encode(['Signature1', documentCose[0], Buffer.alloc(0), bytes(vectors.base.document)]),
    documentKey, documentCose[3]));
  verifyIssuerSigned(credential, { issuerKey: leaf.publicKey, certificate: bytes(entry.certificate), at: vectors.base.stateTime });
  const proof = verifyHolderAuthentication(bytes(entry.deviceSigned), credential, {
    issuerKey: leaf.publicKey, certificate: bytes(entry.certificate), at: vectors.base.stateTime,
    sessionTranscript: bytes(vectors.base.transcript) });
  assert(proof.holderProof);

  const actual = evaluateSignedDocument(bytes(vectors.base.document), signature, credential, {
    certificate: bytes(entry.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(entry.rootCertificate), profileID: vectors.base.profileID,
    documentKeyMode: vectors.base.documentKeyMode, stateTime: vectors.base.stateTime,
    knowledgeTime: vectors.base.knowledgeTime, statusEvidence: entry.statusEvidence,
    authorizeIssuer: context => {
      assert.deepEqual(context.trustAnchorCertificate, root.raw);
      assert.deepEqual(context.certificateChain[1], intermediate.raw);
      return { overall: 'VALID' };
    }, resolveStatus: statusDecision });
  assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
});
