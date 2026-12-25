import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-credential-forms.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');

for (const entry of cases) test('PQ credential form: ' + entry.id, () => {
  const certificate = bytes(certificates[entry.certificate]), parsed = new X509Certificate(certificate);
  // The parser reads every certificate and keeps its bytes, so only the extension rules can refuse one.
  assert(parsed.raw.equals(certificate));
  const pinned = { certificate, issuerKey: parsed.publicKey };
  let calls = 0, result = { overall: 'VALID' };
  try {
    if (entry.entry === 'issuer') verifyIssuerSigned(bytes(entry.credential), { ...pinned, at: base.stateTime,
      allowPartial: entry.allowPartial });
    else verifySigningCredential(bytes(entry.credential), { ...pinned, ...base,
      trustAnchorCertificate: bytes(certificates[entry.trustAnchorCertificate]),
      authorizeIssuer: () => { calls++; return { overall: 'VALID' }; },
      resolveStatus: () => { calls++; return { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }; } });
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    result = { overall: failure.overall, reason: failure.reason };
  }
  assert.deepEqual(result, entry.expected);
  assert.equal(calls, entry.entry !== 'issuer' && result.overall === 'VALID' ? 2 : 0);
});
