import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifySignedDocument } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPresentedSignedDocument } from './holder-auth.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';

// The saved historical v2 evidence with other options. No ES256 signature is made here.
const { base } = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), issuerKey = new X509Certificate(certificate).publicKey;
const signedDocument = [base.document, base.signature, base.credential].map(bytes);
const presentation = [...signedDocument, bytes(base.deviceSigned), bytes(base.sessionTranscript)];
const optionsOf = changes => ({ certificate, issuerKey, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
  stateTime: base.stateTime, knowledgeTime: base.stateTime, allowLegacyClassical: true,
  classicalDeadlines: { 'ecdsa-p256': base.stateTime + 1 }, authorizeIssuer: () => ({ overall: 'VALID' }),
  resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }), ...changes });
const reasonOf = run => {
  try { run(); } catch (error) { return validationFailure(error)?.reason ?? error; }
  return 'VALID';
};

test('v2 presentation: classical coverage is asked once for each signature and returned for each', () => {
  const asked = [], result = verifyPresentedSignedDocument(...presentation, optionsOf({
    classicalDeadlines: { 'ecdsa-p256': base.stateTime },
    classicalCoverage: ({ role }) => { asked.push(role); return { coverUpperBound: base.stateTime - 1 }; } }));
  assert.equal(result.overall, 'VALID');
  assert.deepEqual(asked, ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'HOLDER_SIGNATURE']);
  assert.deepEqual(result.classicalCoverage.map(item => item.role), ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
  assert.equal(result.holderProof.classicalCoverage.role, 'HOLDER_SIGNATURE');
});
test('v2 document: the status request has no post-quantum path members', () => {
  let request;
  const resolveStatus = value => { request = value; return { overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }; };
  assert.equal(verifySignedDocument(...signedDocument, optionsOf({ resolveStatus })).overall, 'VALID');
  for (const name of ['documentPublicKey', 'holderPublicKey', 'certificateChain', 'trustAnchorCertificate'])
    assert.equal(Object.hasOwn(request, name), false, name);
});
test('v2 document: missing status evidence is reported before a wrong document', () => {
  const options = optionsOf({ resolveStatus: () => ({ overall: 'INDETERMINATE', status: 'MISSING' }) });
  assert.equal(reasonOf(() => verifySignedDocument(Buffer.from('other'), ...signedDocument.slice(1), options)), 'MDOC_STATUS_MISSING');
  assert.equal(reasonOf(() => verifySignedDocument(Buffer.from('other'), ...signedDocument.slice(1), optionsOf({}))), 'MDOC_DOCUMENT_SIGNATURE');
});
test('v2 entries read authorizeStatusIssuer only in the historical mode', () => {
  for (const run of [options => verifySignedDocument(...signedDocument, options), options => verifyPresentedSignedDocument(...presentation, options)])
    for (const [historicalS2, expected] of [[undefined, 0], ['DEFERRED_V2', 1]]) {
      let reads = 0;
      const options = optionsOf({ historicalS2, resolveStatus: undefined });
      Object.defineProperty(options, 'authorizeStatusIssuer', { enumerable: true, get() { reads++; return undefined; } });
      reasonOf(() => run(options));
      assert.equal(reads, expected);
    }
});
test('v2 status: a reference that is a function is refused', () => {
  const claims = JSON.parse(Buffer.from(base.statusEvidence.split('.')[1], 'base64url')), reference = { uri: claims.sub, idx: 0 };
  const status = value => verifyLegacyStatusToken({ evidence: base.statusEvidence, reference: value, certificate,
    stateTime: claims.iat, knowledgeTime: claims.iat }).status;
  assert.equal(status(reference), 'GOOD');
  assert.equal(status(Object.assign(() => {}, reference)), 'INVALID');
});
