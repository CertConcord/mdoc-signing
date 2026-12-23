import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, verifyDocumentSignature } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const suites = ['pqc-root-issuer-key-role', 'pqc-intermediate-issuer-key-role'].map(name =>
  JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url))));
const bytes = value => Buffer.from(value, 'hex');
const spki = key => key.export({ type: 'spki', format: 'der' });

for (const [vectors, entry] of suites.flatMap(vectors =>
  vectors.cases.map(entry => [vectors, entry]))) test('PQ issuer CA key role: ' + entry.id, () => {
  const vector = { ...vectors.base, ...entry };
  const root = new X509Certificate(bytes(vector.trustAnchorCertificate));
  const intermediate = vector.intermediateCertificate &&
    new X509Certificate(bytes(vector.intermediateCertificate));
  const leaf = new X509Certificate(bytes(vector.certificate));
  assert(root.ca && root.verify(root.publicKey));
  if (intermediate) assert(intermediate.ca && intermediate.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify((intermediate ?? root).publicKey));
  assert(leaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  assert.equal(spki(leaf.publicKey).equals(spki(root.publicKey)),
    entry.issuerEqualsRoot ?? false);
  if (intermediate) assert.equal(spki(leaf.publicKey).equals(spki(intermediate.publicKey)),
    entry.issuerEqualsIntermediate);
  const parts = vector.statusEvidence.split('.');
  assert.equal(parts.length, 3);
  assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]), leaf.publicKey,
    Buffer.from(parts[2], 'base64url')));
  const credential = bytes(vector.credential);
  const document = bytes(vector.document);
  const signature = bytes(vector.signature);
  const documentKey = createPublicKey({ key: bytes(vector.documentPublicKey),
    type: 'spki', format: 'der' });
  for (const key of [root.publicKey, ...(intermediate ? [intermediate.publicKey] : []),
    leaf.publicKey]) assert(!spki(documentKey).equals(spki(key)));
  assert(verifyDocumentSignature(signature, document, { credential,
    publicKey: documentKey }));
  const holder = verifyHolderAuthentication(bytes(vector.deviceSigned), credential,
    { issuerKey: leaf.publicKey, certificate: bytes(vector.certificate),
      at: vector.stateTime, sessionTranscript: bytes(vector.sessionTranscript) });
  for (const key of [root.publicKey, ...(intermediate ? [intermediate.publicKey] : []),
    leaf.publicKey, documentKey])
    assert(!spki(holder.issuerFacts.holderPublicKey).equals(spki(key)));
  const options = {
    issuerKey: leaf.publicKey, certificate: bytes(vector.certificate),
    trustAnchorCertificate: bytes(vector.trustAnchorCertificate),
    profileID: vector.profileID, documentKeyMode: vector.documentKeyMode,
    stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
    statusEvidence: vector.statusEvidence,
    authorizeIssuer: facts => ({ overall:
      facts.issuer === vectors.trust.issuer &&
      facts.certificate.equals(bytes(vector.certificate)) &&
      facts.trustAnchorCertificate.equals(bytes(vector.trustAnchorCertificate)) &&
      facts.certificateChain.length === (intermediate ? 2 : 1) &&
      (!intermediate || facts.certificateChain[1].equals(bytes(vector.intermediateCertificate))) &&
      facts.purpose === 'DOCUMENT_SIGN' ? 'VALID' : 'INVALID' }),
    resolveStatus: request => verifyPqStatusToken(request,
      { selectedURI: vectors.trust.statusURI }),
  };
  for (const actual of [
    evaluateSignedDocument(document, signature, credential, options),
    evaluatePresentedSignedDocument(document, signature, credential,
      bytes(vector.deviceSigned), bytes(vector.sessionTranscript), options),
  ]) assert.deepEqual({ overall: actual.overall,
    ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
});
