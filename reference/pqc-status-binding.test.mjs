import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE, evaluateSignedDocument, verifySignedDocument } from './base.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-status-binding.json', import.meta.url)));
const historicalStatusVectors = JSON.parse(readFileSync(new URL('../vectors/pqc-status-history.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const parse = part => {
  const value = Buffer.from(part, 'base64url');
  assert.equal(value.toString('base64url'), part);
  return value;
};
const result = (status, algorithm) => ({ status,
  overall: { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
    STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE' }[status],
  ...(algorithm ? { algorithm } : {}) });
const statusDecision = (request, trust) =>
  verifyPqStatusToken(request, { selectedURI: trust.statusURI });
function parameters(vector, trust = vectors.trust) {
  const certificate = bytes(vector.certificate);
  const root = new X509Certificate(bytes(trust.rootCertificate));
  return { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: bytes(trust.rootCertificate),
    profileID: vector.profileID, documentKeyMode: vector.documentKeyMode,
    stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
    statusEvidence: vector.statusEvidence,
    authorizeIssuer: context => {
      const leaf = new X509Certificate(context.certificate);
      const admitted = root.ca && root.verify(root.publicKey) && !leaf.ca &&
        leaf.verify(root.publicKey) && leaf.issuer === root.subject &&
        leaf.keyUsage.includes('1.0.18013.5.1.2') &&
        context.issuer === trust.issuer && context.purpose === 'DOCUMENT_SIGN' &&
        context.statusAlgorithm === 'ML-DSA-65' && context.profileID === BASE_PROFILE;
      return { overall: admitted ? 'VALID' : 'INVALID' };
    }, resolveStatus: request => statusDecision(request, trust),
  };
}
for (const entry of vectors.cases) test('serialized complete PQ status binding: ' + entry.id, () => {
  const vector = { ...vectors.base, ...entry };
  const certificate = new X509Certificate(bytes(vector.certificate));
  const parts = entry.statusEvidence.split('.');
  const input = Buffer.from(parts[0] + '.' + parts[1]), signature = parse(parts[2]);
  assert.equal(verify(null, input, certificate.publicKey, signature), entry.nativeMathUnderPinnedKey);
  if (entry.alternateStatusPublicKeyDER) {
    const alternate = createPublicKey({ key: bytes(entry.alternateStatusPublicKeyDER),
      type: 'spki', format: 'der' });
    assert.equal(alternate.asymmetricKeyType, 'ml-dsa-65');
    assert.equal(verify(null, input, alternate, signature), entry.nativeMathUnderAlternateKey);
  }
  const options = parameters(vector);
  if (entry.omitKnowledgeTime) delete options.knowledgeTime;
  const actual = evaluateSignedDocument(bytes(vector.document), bytes(vector.signature),
    bytes(vector.credential), options);
  assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
});

for (const entry of historicalStatusVectors.cases.slice(0, 2))
  test('status-binding adapter historical window: ' + entry.id, () => {
    const vector = { ...historicalStatusVectors.base, ...entry };
    const actual = evaluateSignedDocument(bytes(vector.document), bytes(vector.signature),
      bytes(vector.credential), parameters(vector, historicalStatusVectors.trust));
    assert.deepEqual({ overall: actual.overall,
      ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
  });

test('valid status-bound PQ path still uses a distinct document key', () => {
  const vector = { ...vectors.base, ...vectors.cases[0] };
  const signed = verifySignedDocument(bytes(vector.document), bytes(vector.signature),
    bytes(vector.credential), parameters(vector));
  assert.equal(signed.overall, 'VALID');
  assert.equal(signed.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(signed.holderPublicKey.asymmetricKeyType, 'ml-dsa-65');
  assert.notDeepEqual(signed.publicKey.export({ type: 'spki', format: 'der' }),
    signed.holderPublicKey.export({ type: 'spki', format: 'der' }));
});
