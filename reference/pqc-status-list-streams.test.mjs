import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-status-list-streams.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const OVERALL = { GOOD: 'VALID', REVOKED: 'INVALID' };

for (const { id, format, evidence, entries, expected } of cases) test('PQ status list stream: ' + id, () => {
  const [verify, token] = format === 'jwt' ? [verifyPqStatusToken, evidence] : [verifyPqStatusCwt, bytes(evidence)];
  for (const [idx, status] of entries) {
    const result = verify({ evidence: token, reference: { uri: base.statusURI, idx }, certificate: bytes(base.certificate), trustAnchorCertificate: bytes(base.trustAnchor),
      issuer: base.issuer, statusAlgorithm: 'ML-DSA-65', stateTime: base.stateTime, knowledgeTime: base.knowledgeTime }, { selectedURI: base.statusURI });
    assert.deepEqual(result, { status, ...(OVERALL[status] ? { overall: OVERALL[status], algorithm: 'ML-DSA-65' } : { overall: 'INVALID' }) }, 'index ' + idx);
  }
  assert.equal(expected.overall, OVERALL[entries[0][1]] ?? 'INVALID');
});
