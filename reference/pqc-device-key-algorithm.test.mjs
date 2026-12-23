import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, verifyIssuerSigned } from './base.mjs';
import { coseJWK, decode, get, unembed } from './cbor.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { trust, base, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-device-key-algorithm.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(trust.certificate), issuerKey = new X509Certificate(certificate).publicKey;
const deviceKeyOf = id => get(get(unembed(decode(get(decode(bytes(
  cases.find(entry => entry.id === 'pqc-device-key-algorithm-' + id).credential)), 'issuerAuth')[2])), 'deviceKeyInfo'), 'deviceKey');
const outcome = action => {
  try { action(); return { overall: 'VALID' }; } catch (error) { return { overall: error.overall, reason: error.code }; }
};

for (const entry of cases) test('PQ device key algorithm: ' + entry.id, () => {
  const credential = bytes(entry.credential), signed = [bytes(base.document), bytes(entry.signature), credential];
  assert.deepEqual(outcome(() => verifyIssuerSigned(credential, { issuerKey, certificate, at: base.stateTime })), entry.issuerOnly);
  const options = { certificate, issuerKey, trustAnchorCertificate: bytes(trust.trustAnchorCertificate),
    profileID: base.profileID, documentKeyMode: base.documentKeyMode, stateTime: base.stateTime,
    knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.statusURI }) };
  for (const { overall, reason } of [evaluateSignedDocument(...signed, options),
    evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options)])
    assert.deepEqual({ overall, ...(reason ? { reason } : {}) }, entry.expected);
});

test('coseJWK selects ML-DSA only for the numbers -49 and -50', () => {
  for (const [name, algorithm, alg] of [['ml-dsa-65', -49, 'ML-DSA-65'], ['ml-dsa-87', -50, 'ML-DSA-87']]) {
    const key = deviceKeyOf(name + '-integer'), withAlgorithm = value => new Map(key).set(3, value);
    assert.equal(key.get(3), algorithm);
    assert.equal(coseJWK(key).alg, alg);
    for (const value of [BigInt(algorithm), String(algorithm), Buffer.from(String(algorithm)), [algorithm], [[algorithm]],
      { toString: () => String(algorithm) }, -algorithm, -48, null, undefined, true, 'constructor', 'toString', '__proto__', alg])
      assert.throws(() => coseJWK(withAlgorithm(value)), { code: 'COSE_KEY', overall: 'INVALID' });
  }
});
