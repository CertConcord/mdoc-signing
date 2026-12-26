import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { validationFailure } from './errors.mjs';
import { readDocumentApprovalRequest } from './openid4vp-transaction.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-json-depth.json', import.meta.url)));
const certificate = Buffer.from(base.certificate, 'hex'), { publicKey } = new X509Certificate(certificate);

for (const entry of cases) test('PQ JSON depth: ' + entry.id, () => {
  if (entry.request) {
    let result = { overall: 'VALID' };
    try { readDocumentApprovalRequest(entry.request); } catch (error) { result = validationFailure(error) ?? assert.fail(error); }
    assert.deepEqual(result, entry.expected);
    return;
  }
  // The signature holds in every token, so the result comes from the JSON.
  const [header, claims, signature] = entry.token.split('.');
  assert(verify(null, Buffer.from(header + '.' + claims), publicKey, Buffer.from(signature, 'base64url')));
  const { overall, status } = verifyPqStatusToken({ evidence: entry.token, reference: { uri: base.statusURI, idx: 0 }, certificate,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, { selectedURI: base.statusURI });
  assert.deepEqual({ overall, status }, entry.expected);
});
