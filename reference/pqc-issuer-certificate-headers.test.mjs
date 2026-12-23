import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, verifyDocumentSignature, verifyIssuerSigned,
  verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const { base, trust, certificates, cases } = load('pqc-issuer-certificate-headers.json');
const bytes = hex => Buffer.from(hex, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-certificate-headers-' + id);
function outcome(run) {
  try { run(); return { outcome: 'RETURNED' }; }
  catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
}
function standalone(credential, name) {
  const certificate = bytes(certificates[name]), issuerKey = new X509Certificate(certificate).publicKey;
  return [
    () => verifyIssuerSigned(credential, { issuerKey, certificate, at: base.stateTime }),
    () => inspectIssuerSigned(credential, { issuerKey, certificate }),
    () => verifyHolderAuthentication(bytes(base.deviceSigned), credential,
      { issuerKey, certificate, at: base.stateTime, sessionTranscript: bytes(base.transcript) }),
  ].map(outcome);
}

for (const entry of cases) test('PQ issuer certificate headers: ' + entry.id, () => {
  const certificate = bytes(certificates[entry.certificate]), leaf = new X509Certificate(certificate);
  const root = new X509Certificate(bytes(certificates.root));
  const parent = entry.certificate === 'below' ? new X509Certificate(bytes(certificates.intermediate)) : root;
  assert(leaf.verify(parent.publicKey) && parent.verify(root.publicKey) && root.verify(root.publicKey));
  const credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  assert.equal(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.publicKey, auth[3]),
    entry.issuerSignatureValid);
  const document = bytes(base.document), signature = bytes(entry.signature);
  const publicKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), type: 'spki', format: 'der' });
  assert(verifyDocumentSignature(signature, document, { credential, publicKey }));

  let authorizations = 0;
  const options = { certificate, issuerKey: leaf.publicKey, trustAnchorCertificate: root.raw,
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => { authorizations++; return { overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }; },
    resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.statusURI }) };
  for (const evaluate of [
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential,
      bytes(base.deviceSigned), bytes(base.transcript), options),
  ]) {
    authorizations = 0;
    const { overall, reason } = evaluate();
    assert.deepEqual({ overall, ...(reason ? { reason } : {}) }, entry.expected);
    assert.equal(authorizations, entry.expected.overall === 'VALID' ? 1 : 0);
  }
  for (const actual of standalone(credential, entry.certificate)) assert.deepEqual(actual, entry.standalone);
});

// The header structure is checked before the signature, so these inputs need no new signature.
const withHeaders = change => {
  const value = decode(bytes(find('single-byte-string').credential)), auth = get(value, 'issuerAuth');
  const headers = decode(auth[0]);
  change(headers, auth[1]);
  auth[0] = encode(headers);
  return encode(value);
};

test('malformed x5t values are invalid for every algorithm', () => {
  const digest = Buffer.alloc(48, 1), expected = { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_THUMBPRINT' };
  for (const x5t of [digest, [], [-43], [-43, digest, digest], [null, digest], [true, digest],
    [digest, digest], [-43, null], [-43, [digest]], [-16, digest]])
    for (const actual of standalone(withHeaders(headers => headers.set(34, x5t)), 'direct'))
      assert.deepEqual(actual, expected);
});

test('empty and oversized x5chain arrays are invalid in the standalone entries', () => {
  const certificate = bytes(certificates.direct);
  for (const x5chain of [[], Array(9).fill(certificate)])
    for (const actual of standalone(withHeaders((_, unprotected) => unprotected.set(33, x5chain)), 'direct'))
      assert.deepEqual(actual, { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
});

test('an array of one certificate remains accepted for a historical v2 credential', () => {
  const source = load('base.json').cases.find(entry => entry.id === load('legacy-classical-selection.json').documentSource.id);
  const certificate = bytes(source.certificate), issuerKey = new X509Certificate(certificate).publicKey;
  const value = decode(bytes(source.credential)), unprotected = get(value, 'issuerAuth')[1];
  // The unprotected header is outside the issuer signature, so the saved signature still verifies.
  assert.deepEqual(unprotected.get(33), certificate);
  unprotected.set(33, [certificate]);
  const credential = encode(value);
  verifyIssuerSigned(credential, { certificate, issuerKey, at: source.stateTime });
  const result = verifySigningCredential(credential, { certificate, issuerKey, profileID: source.profileID,
    documentKeyMode: source.documentKeyMode, allowLegacyClassical: true, stateTime: source.stateTime,
    knowledgeTime: source.knowledgeTime, statusEvidence: source.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }) });
  assert.equal(result.overall, 'VALID');
});
