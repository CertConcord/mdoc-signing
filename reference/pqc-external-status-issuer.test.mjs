import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-external-status-issuer.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.base.trustAnchorCertificate));
const documentLeaf = new X509Certificate(bytes(vectors.base.certificate));
const statusLeaf = new X509Certificate(bytes(vectors.base.statusCertificate));

test('the selected PQ CA certifies distinct document and status signing roles', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!documentLeaf.ca && documentLeaf.verify(root.publicKey));
  assert(!statusLeaf.ca && statusLeaf.verify(root.publicKey));
  assert(documentLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  assert(!documentLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(statusLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(!statusLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  assert(!documentLeaf.publicKey.export({ type: 'spki', format: 'der' }).equals(
    statusLeaf.publicKey.export({ type: 'spki', format: 'der' })));
  const aliasCase = vectors.cases.find(entry =>
    entry.id === 'external-status-root-certificate-alias');
  const aliasRoot = new X509Certificate(bytes(aliasCase.statusTrustAnchorCertificate));
  assert(!root.raw.equals(aliasRoot.raw));
  assert(root.publicKey.export({ type: 'spki', format: 'der' }).equals(
    aliasRoot.publicKey.export({ type: 'spki', format: 'der' })));
  assert(aliasRoot.ca && aliasRoot.verify(aliasRoot.publicKey));
  assert(documentLeaf.verify(aliasRoot.publicKey));
  assert(statusLeaf.verify(aliasRoot.publicKey));
});

function options(vector) {
  const certificate = bytes(vector.certificate);
  const selectedLeaf = new X509Certificate(certificate);
  const statusCertificate = bytes(vector.statusCertificate);
  return {
    certificate, issuerKey: selectedLeaf.publicKey,
    trustAnchorCertificate: bytes(vector.trustAnchorCertificate),
    profileID: vector.profileID, documentKeyMode: vector.documentKeyMode,
    stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
    statusEvidence: vector.statusEvidence,
    authorizeIssuer: context => ({ overall:
      context.certificate.equals(bytes(vectors.base.certificate)) &&
      context.issuer === vectors.trust.issuer &&
      context.purpose === 'DOCUMENT_SIGN' &&
      documentLeaf.keyUsage.includes(vectors.trust.documentSigningEKU)
        ? 'VALID' : 'INVALID' }),
    resolveStatus: request => vector.policy === 'default-status-issuer' ?
      verifyPqStatusToken(request, { selectedURI: vectors.trust.statusURI }) :
      verifyPqStatusToken(request, {
        selectedURI: vectors.trust.statusURI,
        externalStatusIssuer: {
          identity: vectors.trust.statusIssuer,
          documentIssuer: vectors.trust.issuer,
          certificate: statusCertificate,
          trustAnchorCertificate: bytes(vector.statusTrustAnchorCertificate ??
            vector.trustAnchorCertificate),
          authorize: vector.policy === 'omit-status-authorization' ? undefined : facts =>
            vector.policy !== 'deny-status-list' &&
            facts.documentIssuer === vectors.trust.issuer &&
            facts.statusIssuer === vectors.trust.statusIssuer &&
            facts.statusURI === vectors.trust.statusURI &&
            facts.documentCertificate.equals(bytes(vectors.base.certificate)) &&
            facts.statusCertificate.equals(statusCertificate),
        },
      }),
  };
}

for (const entry of vectors.cases) test('external PQ status issuer: ' + entry.id, () => {
  const vector = { ...vectors.base, ...entry };
  const statusParts = vector.statusEvidence.split('.');
  const payload = JSON.parse(Buffer.from(statusParts[1], 'base64url'));
  const signed = Buffer.from(statusParts[0] + '.' + statusParts[1]);
  const signature = Buffer.from(statusParts[2], 'base64url');
  const signer = new X509Certificate(bytes(vector.statusCertificate));
  const documentSigner = new X509Certificate(bytes(vector.certificate));
  assert.equal(statusParts.length, 3);
  assert.equal(payload.sub === vectors.trust.statusURI,
    entry.id !== 'external-status-wrong-subject');
  assert.equal(verify(null, signed, signer.publicKey, signature),
    !['external-status-wrong-token-signer', 'external-status-legacy-default'].includes(entry.id));
  if (['external-status-wrong-token-signer', 'external-status-legacy-default'].includes(entry.id))
    assert(verify(null, signed, documentSigner.publicKey, signature));
  const selected = options(vector);
  for (const actual of [
    evaluateSignedDocument(bytes(vector.document), bytes(vector.signature),
      bytes(vector.credential), selected),
    evaluatePresentedSignedDocument(bytes(vector.document), bytes(vector.signature),
      bytes(vector.credential), bytes(vector.deviceSigned),
      bytes(vector.sessionTranscript), selected),
  ]) assert.deepEqual({ overall: actual.overall,
    ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
});

test('external status policy may use an inherited authorization method', () => {
  class StatusPolicy {
    constructor() { this.statusURI = vectors.trust.statusURI; }
    authorize(facts) {
      assert.equal(facts.statusURI, this.statusURI);
      facts.statusCertificate.fill(0);
      return true;
    }
  }
  const policy = new StatusPolicy();
  policy.identity = vectors.trust.statusIssuer;
  policy.documentIssuer = vectors.trust.issuer;
  policy.certificate = bytes(vectors.base.statusCertificate);
  policy.trustAnchorCertificate = bytes(vectors.base.trustAnchorCertificate);
  const result = verifyPqStatusToken({
    evidence: vectors.base.statusEvidence,
    reference: { uri: vectors.trust.statusURI, idx: 1 },
    certificate: bytes(vectors.base.certificate), issuer: vectors.trust.issuer,
    trustAnchorCertificate: bytes(vectors.base.trustAnchorCertificate),
    stateTime: vectors.base.stateTime, knowledgeTime: vectors.base.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  }, { selectedURI: vectors.trust.statusURI, externalStatusIssuer: policy });
  assert.deepEqual(result, { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' });
  assert.deepEqual(policy.certificate, bytes(vectors.base.statusCertificate));
});
