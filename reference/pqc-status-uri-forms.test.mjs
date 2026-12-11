import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE, evaluateSignedDocument, inspectIssuerSigned, SIGNING_NAMESPACE } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-status-uri-forms.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.rootCertificate));
const leaf = new X509Certificate(bytes(vectors.certificate));

test('signed status URI form fixtures retain valid PQ issuer and document mathematics', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify(root.publicKey));
  for (const entry of vectors.cases) {
    const credential = get(decode(bytes(entry.credential)), 'issuerAuth');
    assert(verify(null, encode(['Signature1', credential[0], Buffer.alloc(0), credential[2]]),
      leaf.publicKey, credential[3]));
    const documentProof = decode(bytes(entry.signature));
    assert.equal(documentProof[3].length, 3309);
    const facts = inspectIssuerSigned(bytes(entry.credential),
      { certificate: bytes(vectors.certificate), issuerKey: leaf.publicKey });
    const publicKey = Buffer.from(facts.claims.get(SIGNING_NAMESPACE).get('signing_key'));
    const key = createPublicKey({ key: publicKey, format: 'der', type: 'spki' });
    assert(verify(null, encode(['Signature1', documentProof[0], Buffer.alloc(0),
      bytes(vectors.document)]), key, documentProof[3]));
  }
});

for (const entry of vectors.cases) test('signed PQ status URI form: ' + entry.id, () => {
  const credential = bytes(entry.credential), certificate = bytes(vectors.certificate);
  let issuerCalls = 0, statusCalls = 0;
  const options = { certificate, issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(vectors.rootCertificate), profileID: BASE_PROFILE,
    documentKeyMode: 'INDEPENDENT_PQ', stateTime: vectors.stateTime,
    knowledgeTime: vectors.knowledgeTime, statusEvidence: null,
    authorizeIssuer() { issuerCalls++; return { overall: 'VALID' }; },
    resolveStatus(request) { statusCalls++; return verifyPqStatusToken(request,
      { selectedURI: entry.selectedURI }); } };
  const direct = verifyPqStatusToken({ evidence: null,
    reference: { uri: entry.selectedURI, idx: 1 }, stateTime: vectors.stateTime,
    knowledgeTime: vectors.knowledgeTime, statusAlgorithm: 'ML-DSA-65' },
  { selectedURI: entry.selectedURI });
  assert.deepEqual(direct,
    entry.expected.reason === 'MDOC_STATUS_REFERENCE' ?
      { status: 'INVALID', overall: 'INVALID' } :
      { status: 'MISSING', overall: 'INDETERMINATE' });
  const document = evaluateSignedDocument(bytes(vectors.document), bytes(entry.signature), credential, options);
  const presented = evaluatePresentedSignedDocument(bytes(vectors.document), bytes(entry.signature),
    credential, bytes(vectors.deviceSigned), bytes(vectors.sessionTranscript), options);
  for (const actual of [document, presented]) {
    assert.deepEqual({ overall: actual.overall, reason: actual.reason }, entry.expected);
  }
  if (entry.expected.reason === 'MDOC_STATUS_REFERENCE') {
    assert.equal(issuerCalls, 0);
    assert.equal(statusCalls, 0);
  } else {
    assert.equal(issuerCalls, 2);
    assert.equal(statusCalls, 2);
  }
});
