import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE, evaluateSignedDocument, inspectIssuerSigned, SIGNING_NAMESPACE,
  verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-status-list-info.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.rootCertificate));
const leaf = new X509Certificate(bytes(vectors.certificate));
const statusLeaf = new X509Certificate(bytes(vectors.statusCertificate));
const listURI = 'https://issuer.example/pq/status/info';
const signedInfo = {
  'pqc-status-list-info-exact-valid': [['uri', listURI], ['idx', 1]],
  'pqc-status-list-info-additional-field-valid':
    [['uri', listURI], ['idx', 1], ['extension', 'additional StatusListInfo field']],
  'pqc-status-list-info-missing-uri-rejected': [['idx', 1]],
  'pqc-status-list-info-missing-idx-rejected': [['uri', listURI]],
};

test('signed StatusListInfo fixtures retain valid PQ issuer, document and status mathematics', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify(root.publicKey));
  assert(!statusLeaf.ca && statusLeaf.verify(root.publicKey));
  assert.equal(vectors.selectedURI, listURI);
  assert.deepEqual(vectors.cases.map(entry => entry.id), Object.keys(signedInfo));
  for (const entry of vectors.cases) {
    const credential = get(decode(bytes(entry.credential)), 'issuerAuth');
    assert(verify(null, encode(['Signature1', credential[0], Buffer.alloc(0), credential[2]]),
      leaf.publicKey, credential[3]));
    const claims = inspectIssuerSigned(bytes(entry.credential),
      { certificate: bytes(vectors.certificate), issuerKey: leaf.publicKey }).claims.get(SIGNING_NAMESPACE);
    const info = claims.get('status').get('status_list');
    assert.deepEqual([...info].sort(), [...signedInfo[entry.id]].sort());
    const documentProof = decode(bytes(entry.signature));
    const key = createPublicKey({ key: Buffer.from(claims.get('signing_key')), format: 'der', type: 'spki' });
    assert(verify(null, encode(['Signature1', documentProof[0], Buffer.alloc(0),
      bytes(vectors.document)]), key, documentProof[3]));
    const [header, payload, signature] = entry.statusEvidence.split('.');
    assert(verify(null, Buffer.from(header + '.' + payload), statusLeaf.publicKey,
      Buffer.from(signature, 'base64url')));
    assert.equal(JSON.parse(Buffer.from(payload, 'base64url')).sub, listURI);
  }
});

for (const entry of vectors.cases) test('signed PQ StatusListInfo: ' + entry.id, () => {
  const credential = bytes(entry.credential), certificate = bytes(vectors.certificate);
  let issuerCalls = 0, statusCalls = 0, statusAuthorizationCalls = 0;
  const selection = { selectedURI: entry.selectedURI, externalStatusIssuer: {
    identity: entry.selectedStatusIssuer, documentIssuer: vectors.issuerURI,
    certificate: bytes(vectors.statusCertificate),
    trustAnchorCertificate: bytes(vectors.rootCertificate),
    authorize(facts) {
      statusAuthorizationCalls++;
      assert.equal(facts.statusIssuer, entry.selectedStatusIssuer);
      assert.equal(facts.statusURI, listURI);
      return true;
    },
  } };
  const options = { certificate, issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(vectors.rootCertificate), profileID: BASE_PROFILE,
    documentKeyMode: 'INDEPENDENT_PQ', stateTime: vectors.stateTime,
    knowledgeTime: vectors.knowledgeTime, statusEvidence: entry.statusEvidence,
    authorizeIssuer() { issuerCalls++; return { overall: 'VALID' }; },
    resolveStatus(request) {
      statusCalls++;
      assert.deepEqual(request.reference, { uri: listURI, idx: 1 });
      return verifyPqStatusToken(request, selection);
    } };
  const document = evaluateSignedDocument(bytes(vectors.document), bytes(entry.signature), credential, options);
  const presented = evaluatePresentedSignedDocument(bytes(vectors.document), bytes(entry.signature),
    credential, bytes(vectors.deviceSigned), bytes(vectors.sessionTranscript), options);
  for (const actual of [document, presented]) {
    assert.deepEqual({ overall: actual.overall,
      ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
  }
  if (entry.expected.overall === 'VALID') {
    assert.equal(verifySigningCredential(credential, options).overall, 'VALID');
    assert.equal(issuerCalls, 3);
    assert.equal(statusCalls, 3);
    assert.equal(statusAuthorizationCalls, 3);
  } else {
    assert.throws(() => verifySigningCredential(credential, options), { code: entry.expected.reason });
    assert.equal(issuerCalls, 0);
    assert.equal(statusCalls, 0);
    assert.equal(statusAuthorizationCalls, 0);
  }
});
