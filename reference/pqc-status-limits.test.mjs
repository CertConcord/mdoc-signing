import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { selectedURI, index, certificate, tokens, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-status-limits.json', import.meta.url)));

for (const { id, evidence, stateTime, knowledgeTime, status, expected } of cases) test('PQ status limit: ' + id, () => {
  const result = verifyPqStatusToken({ statusAlgorithm: 'ML-DSA-65', reference: { uri: selectedURI, idx: index },
    evidence: tokens[evidence], certificate: Buffer.from(certificate, 'hex'), stateTime, knowledgeTime }, { selectedURI });
  assert.equal(result.status, status);
  assert.equal(result.overall, expected.overall);
});
