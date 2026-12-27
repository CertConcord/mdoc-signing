import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, verifyDocumentSignature, verifyIssuerSigned,
  verifyIssuerSignedForApproval, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const { base, trust, certificates, cases } = load('pqc-issuer-certificate-headers.json');
// The results of these cases that a later rule changed. Each names the earlier result, so that a wrong entry fails.
const superseded = load('../superseded.json').entries
  .filter(value => value.file === 'vectors/pqc-issuer-certificate-headers.json' && value.array === '/cases');
function current(entry, member) {
  const [change, ...more] = superseded.filter(value => value.id === entry.id && (Object.hasOwn(value.earlier, member) || Object.hasOwn(value.now, member)));
  assert.equal(more.length, 0);
  if (!change) return entry[member];
  assert(Object.hasOwn(change.now, member), 'this test gives a result for ' + member);
  assert.deepEqual(entry[member], change.earlier[member]);
  assert.notDeepEqual(change.now[member], change.earlier[member]);
  return change.now[member];
}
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
  for (const actual of standalone(credential, entry.certificate)) assert.deepEqual(actual, current(entry, 'standalone'));
});
test('every superseded result names a case of this file', () => {
  assert.deepEqual(superseded.map(({ id, now }) => [id, Object.keys(now)]), ['before-critical', 'before-thumbprint', 'protected', 'unprotected']
    .map(name => [find('single-array-' + name)?.id, ['standalone']]));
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

test('empty and oversized x5chain arrays are invalid in the standalone and complete entries', () => {
  const certificate = bytes(certificates.direct), signed = find('single-byte-string'), reached = [];
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(certificates.root), profileID: base.profileID,
    documentKeyMode: base.documentKeyMode, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: () => { reached.push('issuer'); return { overall: 'VALID' }; }, resolveStatus: () => { reached.push('status'); return { overall: 'VALID', status: 'GOOD' }; } };
  for (const x5chain of [[], Array(9).fill(certificate)]) {
    const credential = withHeaders((_, unprotected) => unprotected.set(33, x5chain));
    for (const { overall, reason } of [evaluateSignedDocument(bytes(base.document), bytes(signed.signature), credential, options),
      evaluatePresentedSignedDocument(bytes(base.document), bytes(signed.signature), credential, bytes(base.deviceSigned), bytes(base.transcript), options)])
      assert.deepEqual({ overall, reason }, { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
  }
  assert.deepEqual(reached, []);
  for (const x5chain of [[], Array(9).fill(certificate)])
    for (const actual of standalone(withHeaders((_, unprotected) => unprotected.set(33, x5chain)), 'direct'))
      assert.deepEqual(actual, { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
});

test('an array of one certificate is refused before the holder approval, and after a repeated x5chain', () => {
  const certificate = bytes(certificates.direct), issuerKey = new X509Certificate(certificate).publicKey;
  const approval = change => outcome(() => {
    const { overall, reason } = verifyIssuerSignedForApproval(withHeaders(change), { issuerKey, certificate, at: base.stateTime });
    assert.deepEqual({ overall, reason }, { overall: 'INDETERMINATE', reason: 'MDOC_HOLDER_APPROVAL_PENDING' });
  });
  assert.deepEqual(approval(() => {}), { outcome: 'RETURNED' });
  assert.deepEqual(approval((_, unprotected) => unprotected.set(33, [certificate])), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
  for (const actual of standalone(withHeaders(headers => headers.set(33, [certificate])), 'direct'))
    assert.deepEqual(actual, { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_LOCATION' });
});

test('an array of one certificate is refused for a historical v2 credential', () => {
  const source = load('base.json').cases.find(entry => entry.id === load('legacy-classical-selection.json').documentSource.id);
  const certificate = bytes(source.certificate), issuerKey = new X509Certificate(certificate).publicKey;
  const value = decode(bytes(source.credential)), unprotected = get(value, 'issuerAuth')[1];
  // The unprotected header is outside the issuer signature, so the saved signature still verifies.
  assert.deepEqual(unprotected.get(33), certificate);
  const complete = credential => verifySigningCredential(credential, { certificate, issuerKey, profileID: source.profileID,
    documentKeyMode: source.documentKeyMode, allowLegacyClassical: true, stateTime: source.stateTime,
    knowledgeTime: source.knowledgeTime, statusEvidence: source.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }) });
  assert.equal(complete(encode(value)).overall, 'VALID');
  unprotected.set(33, [certificate]);
  const credential = encode(value);
  for (const run of [() => complete(credential),
    () => verifyIssuerSigned(credential, { certificate, issuerKey, at: source.stateTime }),
    () => inspectIssuerSigned(credential, { certificate, issuerKey })])
    assert.deepEqual(outcome(run), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
});
