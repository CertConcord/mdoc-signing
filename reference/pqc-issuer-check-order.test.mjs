import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-issuer-check-order.json', import.meta.url)));
// superseded.json has the results of the complete entry that a later rule changed.
const changed = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries.filter(value => value.file === 'vectors/pqc-issuer-check-order.json');
const completeOf = entry => changed.find(value => value.id === entry.id)?.now.expected ?? entry.expected;
const bytes = value => Buffer.from(value, 'hex'), { at } = base;
const outcome = run => {
  try {
    const { overall } = run();
    assert(overall === undefined || overall === 'VALID');
    return { overall: 'VALID' };
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { ...failure };
  }
};
const pinned = entry => {
  const certificate = bytes(certificates[entry.certificate ?? 'leaf']);
  return { certificate, issuerKey: new X509Certificate(certificate).publicKey, at };
};
for (const entry of cases) test(entry.id, () => {
  const credential = bytes(entry.credential), options = pinned(entry);
  assert.deepEqual(outcome(() => inspectIssuerSigned(credential, options)), entry.expected);
  assert.deepEqual(outcome(() => verifyIssuerSigned(credential, options)), entry.expected);
  if (entry.entry !== 'issuer') assert.deepEqual(outcome(() => verifySigningCredential(credential, { ...options,
    trustAnchorCertificate: bytes(certificates.root), stateTime: at, knowledgeTime: at, authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }) })), completeOf(entry));
});
