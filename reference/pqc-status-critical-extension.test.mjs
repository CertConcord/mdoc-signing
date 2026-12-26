import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, certificates, tokens, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-status-critical-extension.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), certificate = name => bytes(certificates[name]);
const trustAnchorCertificate = certificate('root');
const authorize = { false: () => false, 1: () => 1, throws: () => { throw new Error('policy failure'); } };

// The external policy of a case and the calls of its authorize function.
function policy(entry, calls) {
  return { identity: base.statusIssuer, documentIssuer: base.issuer, trustAnchorCertificate, certificate: certificate(entry.statusCertificate),
    ...(entry.intermediate ? { sharedIntermediateCertificate: certificate(entry.intermediate) } : {}), ...(entry.trustPoint ? { trustPoint: 'reference' } : {}),
    authorize: facts => { calls.push(facts); return (authorize[entry.authorize] ?? (() => true))(); } };
}
function status(entry) {
  const verify = entry.token.startsWith('jwt') ? verifyPqStatusToken : entry.token === 'cwt' ? verifyPqStatusCwt : verifyPqIdentifierListCwt;
  const evidence = entry.token.startsWith('jwt') ? tokens[entry.token] : bytes(tokens[entry.token]), leaf = certificate(entry.certificate), calls = [];
  const reference = { uri: base.statusURI, ...(entry.reference.id ? { id: bytes(entry.reference.id) } : entry.reference), ...(entry.trustPoint ? { certificate: certificate(entry.trustPoint) } : {}) };
  const result = verify({ evidence, reference, certificate: leaf, trustAnchorCertificate, issuer: base.issuer, statusAlgorithm: 'ML-DSA-65',
    stateTime: entry.stateTime ?? base.stateTime, knowledgeTime: entry.knowledgeTime ?? base.knowledgeTime,
    ...(entry.intermediate ? { certificateChain: [leaf, certificate(entry.intermediate)], documentPublicKey: bytes(base.documentPublicKey), holderPublicKey: bytes(base.holderPublicKey) } : {}) },
  { selectedURI: base.statusURI, ...(entry.statusTypes ? { statusTypes: entry.statusTypes } : {}), ...(entry.statusCertificate ? { externalStatusIssuer: policy(entry, calls) } : {}) });
  // The policy receives the document certificate, so it can see the extension.
  for (const facts of calls) assert(facts.documentCertificate.equals(leaf));
  return { ...result, authorizeCalls: calls.length };
}
const expected = (overall, state, authorizeCalls) => ({ status: state, overall, authorizeCalls,
  ...(['GOOD', 'REVOKED', 'SUSPENDED'].includes(state) ? { algorithm: 'ML-DSA-65' } : {}) });

for (const entry of cases.filter(value => !value.complete)) test('PQ status critical extension: ' + entry.id, () => {
  assert.deepEqual(status(entry), expected(entry.expected.overall, entry.status, entry.authorizeCalls));
  const control = Object.fromEntries(Object.entries(entry).map(([key, value]) => [key, typeof value === 'string' ? value.replace(/^critical-/, '') : value]));
  assert.notDeepEqual(control, entry);
  const { overall, ...actual } = status(control);
  assert.deepEqual({ status: actual.status, authorizeCalls: actual.authorizeCalls }, entry.control);
  assert.equal(overall === 'VALID', entry.control.status === 'GOOD');
});

for (const entry of cases.filter(value => value.complete)) test('PQ status critical extension: ' + entry.id, () => {
  const leaf = certificate(entry.certificate), controlled = entry.id.endsWith('-control');
  const signed = [bytes(base.document), bytes(entry.signature), bytes(entry.credential)], calls = { issuer: 0, status: 0, authorize: [] };
  const options = { certificate: leaf, issuerKey: new X509Certificate(leaf).publicKey, trustAnchorCertificate, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    documentKeyMode: 'INDEPENDENT_PQ', statusEvidence: tokens[entry.token], authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; },
    resolveStatus: request => { calls.status++; return verifyPqStatusToken(request, { selectedURI: base.statusURI, externalStatusIssuer: policy(entry, calls.authorize) }); } };
  for (const run of [() => evaluateSignedDocument(...signed, options), () => evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options)]) {
    Object.assign(calls, { issuer: 0, status: 0, authorize: [] });
    const { overall, reason } = run();
    assert.deepEqual({ overall, reason }, entry.expected);
    assert.deepEqual([calls.issuer, calls.status, calls.authorize.length], controlled ? [1, 1, 1] : [0, 0, 0]);
  }
});
