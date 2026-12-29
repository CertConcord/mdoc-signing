import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-refused-credentials.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
// superseded.json has the results of these cases that a later rule changed.
const changed = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries.filter(value => value.file === 'vectors/pqc-refused-credentials.json');
const expectedOf = entry => changed.find(value => value.id === entry.id)?.now.expected ?? entry.expected;

for (const entry of cases) test('PQ refused credential: ' + entry.id, () => {
  const certificate = bytes(certificates[entry.certificate]);
  const pinned = { certificate, issuerKey: new X509Certificate(certificate).publicKey };
  let calls = 0;
  const run = entry.entry === 'issuer' ?
    () => verifyIssuerSigned(bytes(entry.credential), { ...pinned, at: base.stateTime, docType: entry.docType }) :
    () => verifySigningCredential(bytes(entry.credential), { ...pinned, ...base,
      trustAnchorCertificate: bytes(certificates[entry.trustAnchorCertificate]), profileID: entry.profileID,
      documentKeyMode: entry.documentKeyMode, allowLegacyClassical: entry.allowLegacyClassical,
      authorizeIssuer: () => { calls++; return { overall: 'VALID' }; },
      resolveStatus: () => { calls++; return { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }; } });
  let result = { overall: 'VALID' };
  try { run(); } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    result = { overall: failure.overall, reason: failure.reason };
  }
  assert.deepEqual(result, expectedOf(entry));
  // verifyIssuerSigned has no policy, and no refused credential reaches one.
  assert.equal(calls, entry.entry !== 'issuer' && result.overall === 'VALID' ? 2 : 0);
});
