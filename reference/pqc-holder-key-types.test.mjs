import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, prepareDocumentSignature, readCertifiedKeys, verifyDocumentSignature, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { validationFailure } from './errors.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-holder-key-types.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), { at } = base;
const find = name => cases.find(entry => entry.id === 'pqc-holder-key-type-' + name);
const REQUIRED = { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' };
const UNSUPPORTED = { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_KEY_UNSUPPORTED' };
function outcome(run) {
  try { run(); return { outcome: 'RETURNED' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
}
const pinned = entry => {
  const certificate = bytes(entry.certificate ?? base.certificate);
  return { certificate, issuerKey: new X509Certificate(certificate).publicKey };
};
const anchor = entry => ({ trustAnchorCertificate: bytes(entry.trustAnchor ?? base.trustAnchor), profileID: entry.profileID ?? base.profileID });
// The complete entries. `asked` lists the policy callbacks that ran.
function complete(entry, changes = {}, asked = []) {
  const options = { ...pinned(entry), ...anchor(entry), stateTime: at, knowledgeTime: at,
    authorizeIssuer: () => { asked.push('issuer'); return { overall: entry.authorization ?? 'VALID' }; },
    resolveStatus: request => { asked.push('status'); return entry.status ? { overall: 'INVALID', status: entry.status } :
      { overall: 'VALID', status: 'GOOD', algorithm: request.statusAlgorithm }; }, ...changes };
  const proofs = [bytes(base.document), bytes(entry.signature), bytes(entry.credential)];
  return [
    evaluateSignedDocument(...proofs, options),
    evaluatePresentedSignedDocument(...proofs, bytes(entry.deviceSigned ?? base.deviceSigned), bytes(base.transcript), options),
  ].map(({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) }));
}
for (const entry of cases) test('PQ holder key type: ' + entry.id, () => {
  const asked = [], credential = bytes(entry.credential);
  for (const actual of complete(entry, {}, asked)) assert.deepEqual(actual, entry.expected);
  if (entry.expected.reason === REQUIRED.reason) assert.deepEqual(asked, []);
  assert.deepEqual(outcome(() => verifyIssuerSigned(credential, { ...pinned(entry), at })), entry.standalone);
  assert.deepEqual(outcome(() => inspectIssuerSigned(credential, pinned(entry))), entry.inspection ?? entry.standalone);
  assert.deepEqual(outcome(() => verifyHolderAuthentication(bytes(entry.deviceSigned ?? base.deviceSigned), credential,
    { ...pinned(entry), at, profileID: entry.profileID ?? base.profileID, sessionTranscript: bytes(base.transcript) })), entry.holder);
});

const classical = ['okp', 'rsa', 'ec2-p-384', 'ec2-curve-text', 'ml-dsa-87-okp'];
test('PQ holder key type: the credential check of a preparation and the key reader select a profile', () => {
  for (const [name, expected] of [...classical.map(name => [name, REQUIRED]), ['control', { outcome: 'RETURNED' }]]) {
    const entry = find(name), check = { ...pinned(entry), ...anchor(entry), at };
    assert.deepEqual(outcome(() => readCertifiedKeys({ ...check, credential: bytes(entry.credential) })), expected, name);
    if (name === 'control') continue;
    // The key of the caller is compared with that of the credential later. It only has to be one of the profile.
    const holderPublicKey = new X509Certificate(check.trustAnchorCertificate).publicKey;
    assert.deepEqual(outcome(() => prepareDocumentSignature(bytes(base.document), { credential: bytes(entry.credential),
      publicKey: holderPublicKey, credentialCheck: check })), expected, name);
    assert.deepEqual(outcome(() => prepareHolderAuthentication(bytes(base.transcript), { holderPublicKey, profileID: check.profileID,
      credentialCheck: { ...check, credential: bytes(entry.credential) } })), expected, name);
  }
});
test('PQ holder key type: a historical or unknown profile keeps UNSUPPORTED', () => {
  for (const profileID of ['MDOC-SIGNING-PERSON-PQ-v2', 'MDOC-SIGNING-PERSON-DEVICE-v2', 'MDOC-SIGNING-PERSON-ASSOCIATED-v2', 'EXAMPLE']) for (const name of classical) {
    const entry = find(name), options = { ...pinned(entry), profileID, allowLegacyClassical: true };
    for (const actual of complete(entry, { profileID, allowLegacyClassical: true })) assert.deepEqual(actual, UNSUPPORTED, name);
    assert.deepEqual(outcome(() => verifyHolderAuthentication(bytes(base.deviceSigned), bytes(entry.credential),
      { ...options, at, sessionTranscript: bytes(base.transcript) })), UNSUPPORTED, name);
  }
});
test('PQ holder key type: a case with a later fault has the fault of the case beside it', () => {
  for (const name of ['revoked', 'other-anchor', 'issuer-not-authorized', 'document-signature']) {
    const [alone, both] = [find(name + '-only'), find('okp-' + name)];
    for (const member of ['status', 'trustAnchor', 'authorization']) assert.equal(both[member], alone[member], name);
    const options = entry => ({ credential: bytes(entry.credential), publicKey: createPublicKey({ key: bytes(base.documentPublicKeyDER), format: 'der', type: 'spki' }) });
    for (const entry of [alone, both]) assert.deepEqual(outcome(() => verifyDocumentSignature(bytes(entry.signature), bytes(base.document), options(entry))),
      name === 'document-signature' ? { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } : { outcome: 'RETURNED' }, entry.id);
  }
});
test('PQ holder key type: without a profileID the complete entries select v3', () => {
  const entry = find('okp');
  assert.deepEqual(outcome(() => verifySigningCredential(bytes(entry.credential), { ...pinned(entry), stateTime: at, knowledgeTime: at,
    trustAnchorCertificate: bytes(base.trustAnchor) })), REQUIRED);
  for (const actual of complete(entry, { profileID: undefined })) assert.deepEqual(actual, REQUIRED);
});
