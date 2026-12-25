import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifySigningCredential } from './base.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-mso-reference-forms.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), issuerKey = new X509Certificate(certificate).publicKey;

for (const entry of cases) test('PQ MSO reference form: ' + entry.id, () => {
  const credential = bytes(entry.credential), requests = [];
  let result = { overall: 'VALID' };
  try {
    verifySigningCredential(credential, { certificate, issuerKey, statusReference: entry.statusReference,
      trustAnchorCertificate: bytes(base.trustAnchorCertificate), stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: request => {
        requests.push(request.reference);
        return { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' };
      } });
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    result = { overall: failure.overall, reason: failure.reason };
  }
  assert.deepEqual(result, entry.expected);
  const status = unembed(decode(get(decode(credential), 'issuerAuth')[2])).get('status');
  const signed = status.get(entry.statusReference === 'MSO' ? 'status_list' : 'identifier_list');
  assert.deepEqual(requests, result.overall === 'VALID' ? [Object.fromEntries(signed)] : []);
  if (!entry.id.includes('-uri-accepted-')) return;
  // An accepted form that is not the selected text names another list.
  const statusFor = selectedURI => verifyPqStatusToken({ reference: requests[0], stateTime: base.stateTime,
    knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, { selectedURI }).status;
  assert.equal(statusFor(signed.get('uri')), 'MISSING');
  assert.equal(statusFor(base.listURI), 'INVALID');
});
