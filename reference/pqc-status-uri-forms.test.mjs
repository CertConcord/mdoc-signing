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
const statusLeaf = new X509Certificate(bytes(vectors.statusCertificate));
const canonicalStatusIssuer = 'https://status.example/pq/signer';
const canonicalListURI = 'https://issuer.example/pq/status/uri';

test('signed status URI form fixtures retain valid PQ issuer and document mathematics', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify(root.publicKey));
  assert(!statusLeaf.ca && statusLeaf.verify(root.publicKey));
  assert(statusLeaf.keyUsage.includes('1.3.6.1.5.5.7.3.45'));
  assert.equal(vectors.statusIssuer, canonicalStatusIssuer);
  assert.equal(vectors.selectedURI, canonicalListURI);
  for (const entry of vectors.cases) {
    const credential = get(decode(bytes(entry.credential)), 'issuerAuth');
    assert(verify(null, encode(['Signature1', credential[0], Buffer.alloc(0), credential[2]]),
      leaf.publicKey, credential[3]));
    const documentProof = decode(bytes(entry.signature));
    assert.equal(documentProof[3].length, 3309);
    const facts = inspectIssuerSigned(bytes(entry.credential),
      { certificate: bytes(vectors.certificate), issuerKey: leaf.publicKey });
    const claims = facts.claims.get(SIGNING_NAMESPACE);
    const signedReference = claims.get('status').get('status_list');
    const expectedURI = entry.id === 'pqc-status-uri-empty-fragment-rejected' ?
      canonicalListURI + '#' : canonicalListURI;
    assert.equal(signedReference.get('uri'), expectedURI);
    assert.equal(signedReference.get('idx'), 1);
    assert.equal(entry.selectedURI, expectedURI);
    const publicKey = Buffer.from(claims.get('signing_key'));
    const key = createPublicKey({ key: publicKey, format: 'der', type: 'spki' });
    assert(verify(null, encode(['Signature1', documentProof[0], Buffer.alloc(0),
      bytes(vectors.document)]), key, documentProof[3]));
    const signedIssuerCase = entry.id === 'pqc-status-issuer-canonical-valid' ||
      entry.id === 'pqc-status-issuer-empty-fragment-rejected';
    if (signedIssuerCase) {
      assert.equal(typeof entry.selectedStatusIssuer, 'string');
      assert.equal(typeof entry.statusEvidence, 'string');
      const expectedIssuer = entry.id === 'pqc-status-issuer-empty-fragment-rejected' ?
        canonicalStatusIssuer + '#' : canonicalStatusIssuer;
      assert.equal(entry.selectedStatusIssuer, expectedIssuer);
      const [header, payload, signature] = entry.statusEvidence.split('.');
      const statusClaims = JSON.parse(Buffer.from(payload, 'base64url'));
      assert.equal(statusClaims.iss, expectedIssuer);
      assert.equal(statusClaims.sub, canonicalListURI);
      assert(verify(null, Buffer.from(header + '.' + payload), statusLeaf.publicKey,
        Buffer.from(signature, 'base64url')));
    } else {
      assert.equal(entry.selectedStatusIssuer, undefined);
      assert.equal(entry.statusEvidence, undefined);
    }
  }
});

for (const entry of vectors.cases) test('signed PQ status URI form: ' + entry.id, () => {
  const credential = bytes(entry.credential), certificate = bytes(vectors.certificate);
  const claims = inspectIssuerSigned(credential,
    { certificate, issuerKey: leaf.publicKey }).claims.get(SIGNING_NAMESPACE);
  const signedReference = claims.get('status').get('status_list');
  let issuerCalls = 0, statusCalls = 0, statusAuthorizationCalls = 0;
  const selection = { selectedURI: entry.selectedURI };
  if (entry.selectedStatusIssuer) selection.externalStatusIssuer = {
    identity: entry.selectedStatusIssuer, documentIssuer: vectors.issuerURI,
    certificate: bytes(vectors.statusCertificate),
    trustAnchorCertificate: bytes(vectors.rootCertificate),
    authorize(facts) {
      statusAuthorizationCalls++;
      assert.equal(facts.statusIssuer, entry.selectedStatusIssuer);
      assert.equal(facts.statusURI, vectors.selectedURI);
      return true;
    },
  };
  const options = { certificate, issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(vectors.rootCertificate), profileID: BASE_PROFILE,
    documentKeyMode: 'INDEPENDENT_PQ', stateTime: vectors.stateTime,
    knowledgeTime: vectors.knowledgeTime, statusEvidence: entry.statusEvidence ?? null,
    authorizeIssuer() { issuerCalls++; return { overall: 'VALID' }; },
    resolveStatus(request) { statusCalls++; return verifyPqStatusToken(request,
      selection); } };
  const direct = verifyPqStatusToken({ evidence: entry.statusEvidence ?? null,
    reference: { uri: signedReference.get('uri'), idx: signedReference.get('idx') },
    issuer: vectors.issuerURI, certificate,
    trustAnchorCertificate: bytes(vectors.rootCertificate),
    stateTime: vectors.stateTime, knowledgeTime: vectors.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65' }, selection);
  const expectedDirect = entry.expected.reason === 'MDOC_STATUS_MISSING' ?
    { status: 'MISSING', overall: 'INDETERMINATE' } :
    entry.expected.overall === 'VALID' ?
      { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' } :
      { status: 'INVALID', overall: 'INVALID' };
  assert.deepEqual(direct, expectedDirect);
  const document = evaluateSignedDocument(bytes(vectors.document), bytes(entry.signature), credential, options);
  const presented = evaluatePresentedSignedDocument(bytes(vectors.document), bytes(entry.signature),
    credential, bytes(vectors.deviceSigned), bytes(vectors.sessionTranscript), options);
  for (const actual of [document, presented]) {
    assert.deepEqual({ overall: actual.overall,
      ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
  }
  if (entry.expected.reason === 'MDOC_STATUS_REFERENCE') {
    assert.equal(issuerCalls, 0);
    assert.equal(statusCalls, 0);
  } else {
    assert.equal(issuerCalls, 2);
    assert.equal(statusCalls, 2);
  }
  assert.equal(statusAuthorizationCalls,
    entry.id === 'pqc-status-issuer-canonical-valid' ? 3 : 0);
});
