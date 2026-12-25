import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, certificates, publicKeys, tokens, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-status-conditions.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');

function verify(entry, change = () => {}) {
  const shared = entry.mode === 'shared-intermediate', root = bytes(certificates.root), intermediate = bytes(certificates.intermediate);
  const certificate = bytes(certificates[shared ? 'chained-document-leaf' : 'document-leaf']);
  let calls = 0;
  const external = { identity: base.statusIssuer, documentIssuer: base.issuer, certificate: bytes(certificates[entry.statusCertificate]),
    trustAnchorCertificate: root, ...(shared ? { sharedIntermediateCertificate: intermediate } : {}), authorize: () => { calls++; return true; } };
  const request = { statusAlgorithm: 'ML-DSA-65', evidence: tokens[entry.evidence], reference: { uri: base.selectedURI, idx: entry.index },
    issuer: base.issuer, certificate, trustAnchorCertificate: root, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    ...(shared ? { certificateChain: [certificate, intermediate] } : {}),
    ...Object.fromEntries(['documentPublicKey', 'holderPublicKey'].filter(name => entry[name]).map(name => [name, bytes(publicKeys[entry[name]])])) };
  change(request, external);
  const { status, overall } = verifyPqStatusToken(request, { selectedURI: base.selectedURI, selectedAudience: base.selectedAudience,
    externalStatusIssuer: external });
  return { status, overall, calls };
}
for (const entry of cases) test('PQ status condition: ' + entry.id, () => {
  assert.deepEqual(verify(entry), { status: entry.status, overall: entry.expected.overall, calls: entry.authorizationCalls });
});

// Values that only a JavaScript caller can supply. Each replaces one input of the control.
for (const [name, change] of [
  ['trust anchor of the external issuer is missing', (request, external) => { delete external.trustAnchorCertificate; }],
  ['reference is a function', request => { request.reference = Object.assign(() => {}, request.reference); }],
]) test('PQ status condition: ' + name, () => {
  const control = cases.find(entry => entry.id === 'pqc-status-condition-control');
  assert.deepEqual(verify(control, change), { status: 'INVALID', overall: 'INVALID', calls: 0 });
});
