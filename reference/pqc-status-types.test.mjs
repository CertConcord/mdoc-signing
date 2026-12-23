import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { trust, base, tokens, fixtures, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-status-types.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const rootDER = bytes(trust.trustAnchorCertificate), certificate = bytes(trust.certificate);
const find = id => cases.find(entry => entry.id === 'pqc-status-types-' + id);
const fixtureOf = entry => fixtures.find(value => value.id === entry.fixture);
const verifiers = { jwt: verifyPqStatusToken, cwt: verifyPqStatusCwt };
const evidenceOf = (format, name) => format === 'cwt' ? bytes(tokens.cwt[name]) : tokens.jwt[name];
const registered = { statusTypes: 'REGISTERED' };

// Run both complete entries. Each returns its result, the status decision, the status request and the policy calls.
function complete(entry, selection, resolve) {
  const fixture = fixtureOf(entry), signature = bytes(fixture.signature);
  if (entry.wrongDocumentSignature) signature[signature.length - 1] ^= 1;
  let decision, request, calls;
  const statusOptions = { selectedURI: trust.listURI, ...selection, ...(entry.external ? {
    externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer,
      certificate: bytes(trust.statusCertificate), trustAnchorCertificate: rootDER,
      authorize: () => { calls++; return !entry.denyStatusIssuer; } } } : {}) };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: entry.knowledgeTime ?? base.knowledgeTime,
    statusEvidence: evidenceOf(entry.format, entry.token),
    ...(entry.statusReference ? { statusReference: entry.statusReference } : {}),
    authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: value => {
      request = value;
      return decision = resolve ? resolve() : verifiers[entry.format](value, statusOptions);
    } };
  const signed = [bytes(base.document), signature, bytes(fixture.credential)];
  return [
    () => evaluateSignedDocument(...signed, options),
    () => evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ].map(evaluate => {
    decision = undefined; request = undefined; calls = 0;
    const { overall, reason } = evaluate();
    return { result: { overall, ...(reason ? { reason } : {}) }, decision, request, calls };
  });
}

for (const entry of cases) test('PQ status types: ' + entry.id, () => {
  for (const [selection, expected, status] of [[registered, entry.expected, entry.status],
    [{}, entry.unselected, entry.unselectedStatus]])
    for (const { result, decision, request, calls } of complete(entry, selection)) {
      assert.deepEqual(result, expected);
      assert.equal(decision.status, status);
      assert.equal(decision.algorithm, ['GOOD', 'REVOKED', 'SUSPENDED'].includes(status) ? 'ML-DSA-65' : undefined);
      assert.equal(request.reference.idx, fixtureOf(entry).idx);
      // Only a reference from the MSO has the marker.
      assert.equal(Object.hasOwn(request, 'statusReference'), entry.statusReference !== undefined);
      assert.equal(request.statusReference, entry.statusReference);
      assert.equal(calls, entry.external ? 1 : 0);
    }
});

const direct = (format, name, options, changes = {}) => verifiers[format]({
  evidence: evidenceOf(format, name), reference: { uri: trust.listURI, idx: 4 }, issuer: trust.issuer, certificate,
  stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65', ...changes },
{ selectedURI: trust.listURI, ...options }).status;

test('the status types need the exact option value, also without evidence', () => {
  for (const format of ['jwt', 'cwt']) {
    assert.equal(direct(format, 'bits-2-a', registered), 'SUSPENDED');
    assert.equal(direct(format, 'bits-1-b', { statusTypes: undefined }), 'GOOD');
    assert.equal(direct(format, 'bits-1-b', registered, { evidence: undefined }), 'MISSING');
    for (const statusTypes of ['registered', 'REGISTERED ', '', true, false, null, 2, [], ['REGISTERED']]) {
      assert.equal(direct(format, 'bits-1-b', { statusTypes }), 'INVALID');
      assert.equal(direct(format, 'bits-1-b', { statusTypes }, { evidence: undefined }), 'INVALID');
    }
  }
});

test('the option is read once and before the evidence', () => {
  for (const format of ['jwt', 'cwt']) {
    const order = [];
    const options = { selectedURI: trust.listURI, get statusTypes() { order.push('option'); return order.length === 1 ? 'REGISTERED' : undefined; } };
    const request = { get evidence() { order.push('evidence'); return evidenceOf(format, 'bits-2-a'); },
      reference: { uri: trust.listURI, idx: 4 }, issuer: trust.issuer, certificate, stateTime: base.stateTime,
      knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' };
    assert.equal(verifiers[format](request, options).status, 'SUSPENDED');
    assert.deepEqual(order, ['option', 'evidence']);
  }
});

test('the request marker accepts only the MSO value', () => {
  for (const format of ['jwt', 'cwt']) {
    assert.equal(direct(format, 'bits-1-b', registered, { statusReference: 'MSO' }), 'GOOD');
    for (const statusReference of ['mso', 'MSO_IDENTIFIER_LIST', '', null, true, ['MSO']])
      assert.equal(direct(format, 'bits-1-b', registered, { statusReference }), 'INVALID');
  }
});

test('a caller-defined SUSPENDED status is never accepted and must be INDETERMINATE', () => {
  const entry = find('bits-1-b-index-4-jwt');
  for (const overall of ['VALID', 'INVALID', 'UNSUPPORTED', undefined])
    for (const { result } of complete(entry, {}, () => ({ status: 'SUSPENDED', overall, algorithm: 'ML-DSA-65' }))) {
      assert.notEqual(result.overall, 'VALID');
      if (overall) assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_STATUS_RESULT' });
    }
  for (const { result } of complete(entry, {}, () => ({ status: 'SUSPENDED', overall: 'INDETERMINATE' })))
    assert.deepEqual(result, { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_SUSPENDED' });
});

test('the identifier list entry refuses the status types', () => {
  const saved = JSON.parse(readFileSync(new URL('../vectors/pqc-mso-identifier-list.json', import.meta.url)));
  const verify = options => verifyPqIdentifierListCwt({ evidence: bytes(saved.tokens['document-signer']),
    reference: { uri: saved.trust.listURI, id: Buffer.from([1]) }, issuer: saved.trust.issuer,
    certificate: bytes(saved.fixtures[0].certificate), stateTime: saved.base.stateTime,
    knowledgeTime: saved.base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, { selectedURI: saved.trust.listURI, ...options }).status;
  assert.equal(verify({}), 'GOOD');
  assert.equal(verify(registered), 'INVALID');
});
