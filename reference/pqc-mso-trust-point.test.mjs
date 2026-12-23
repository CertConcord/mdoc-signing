import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { trust, base, tokens, fixtures, cases } = load('pqc-mso-trust-point');
const bytes = value => Buffer.from(value, 'hex');
const rootDER = bytes(trust.trustAnchorCertificate), intermediateDER = bytes(trust.intermediateCertificate);
const find = id => cases.find(entry => entry.id === 'pqc-mso-trust-point-' + id);
const both = { entry: { statusReference: 'MSO', statusTrustPoint: 'MSO' }, verifier: { trustPoint: 'reference' } };
const signedReference = entry => {
  const issued = decode(bytes(fixtures.find(value => value.id === entry.fixture).credential));
  return Object.fromEntries(unembed(decode(get(issued, 'issuerAuth')[2])).get('status').get('status_list'));
};
const namedLeaf = entry => decode(decode(bytes(tokens[entry.token])).value[0]).get(33);

// Run both complete entries. Each returns its result, the status, and the requests of both callbacks.
function complete(entry, selection, source = { certificateSource: 'x5chain' }) {
  const fixture = fixtures.find(value => value.id === entry.fixture), certificate = bytes(fixture.certificate);
  let status, requests, policies;
  const statusOptions = { selectedURI: trust.statusURI, ...(entry.mode === 'default' ? {} : {
    externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: rootDER,
      ...(entry.mode === 'shared-intermediate' ? { sharedIntermediateCertificate: intermediateDER } : {}),
      ...source, ...selection.verifier,
      authorize: facts => { policies.push(facts); return !entry.denyStatusIssuer; } } }) };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: bytes(tokens[entry.token]),
    ...selection.entry, authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => {
      requests.push(request);
      const result = verifyPqStatusCwt(request, statusOptions);
      status = result.status;
      return result;
    } };
  const signed = [bytes(base.document), bytes(fixture.signature), bytes(fixture.credential)];
  return [
    () => evaluateSignedDocument(...signed, options),
    () => evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ].map(evaluate => {
    status = undefined; requests = []; policies = [];
    const { overall, reason } = evaluate();
    return { result: { overall, ...(reason ? { reason } : {}) }, status, requests, policies };
  });
}

for (const entry of cases) test('PQ MSO trust point: ' + entry.id, () => {
  const reference = signedReference(entry);
  for (const source of [undefined, { certificate: namedLeaf(entry) }])
    for (const { result, status, requests, policies } of complete(entry, both, source)) {
      assert.deepEqual(result, entry.expected);
      assert.equal(status, entry.status);
      // The status callback receives the signed reference, including the certificate.
      assert.deepEqual(requests.map(request => request.reference), entry.status ? [reference] : []);
      assert.equal(policies.length, entry.authorizeCalls);
      for (const facts of policies) {
        // The policy sees the trust point only when the reference names one.
        assert.deepEqual(facts.statusTrustPointCertificate, reference.certificate);
        assert.equal(Object.hasOwn(facts, 'statusTrustPointCertificate'), Object.hasOwn(reference, 'certificate'));
        assert.deepEqual(facts.statusCertificateChain, entry.mode === 'shared-intermediate' ?
          [namedLeaf(entry), reference.certificate ?? intermediateDER] : undefined);
      }
    }
  for (const { result, policies } of complete(entry, { ...both, entry: { statusReference: 'MSO' } })) {
    assert.deepEqual(result, entry.withoutSelection);
    assert.equal(policies.length, result.reason === entry.expected.reason ? entry.authorizeCalls : 0);
  }
});

test('the complete entries need the exact trust point option next to the MSO reference', () => {
  const refused = (id, entry) => {
    for (const { result, requests } of complete(find(id), { ...both, entry })) {
      assert.deepEqual(result, { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_TRUST_POINT_MODE' });
      assert.equal(requests.length, 0);
    }
  };
  for (const id of ['root-direct', 'absent']) {
    for (const statusTrustPoint of ['mso', '', null, true, ['MSO'], 'reference'])
      refused(id, { statusReference: 'MSO', statusTrustPoint });
    refused(id, { statusTrustPoint: 'MSO' });
  }
});

test('the status verifier refuses a trust point that it did not select', () => {
  const invalid = (id, verifier) => {
    for (const { result, status, policies } of complete(find(id), { ...both, verifier })) {
      assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
      assert.equal(status, 'INVALID');
      assert.equal(policies.length, 0);
    }
  };
  // The selected root alone would admit this list, so a verifier that ignores the member returns GOOD.
  for (const id of ['root-direct', 'selected-root']) invalid(id, {});
  for (const id of ['root-direct', 'selected-root', 'absent'])
    for (const trustPoint of ['Reference', '', null, true, 'MSO', ['reference']]) invalid(id, { trustPoint });
});

test('the JWT entry refuses a trust point', () => {
  const { trust, base, certificates, tokens } = load('pqc-mso-status');
  const { issuer, status } = certificates['root-direct'], root = bytes(trust.trustAnchorCertificate);
  let calls;
  const evaluate = (evidence, member, external) => {
    calls = 0;
    return verifyPqStatusToken({ evidence, reference: { uri: trust.statusURI, idx: 8, ...member },
      issuer: trust.issuer, certificate: bytes(issuer), trustAnchorCertificate: root,
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' },
    { selectedURI: trust.statusURI, ...(external ? { externalStatusIssuer: { identity: trust.statusIssuer,
      documentIssuer: trust.issuer, certificate: bytes(status), trustAnchorCertificate: root,
      authorize: () => { calls++; return true; }, ...external } } : {}) }).status;
  };
  const named = { certificate: root }, selected = { trustPoint: 'reference' };
  assert.equal(evaluate(tokens['jwt-external'], {}, {}), 'GOOD');
  assert.equal(calls, 1);
  assert.equal(evaluate(tokens.jwt, {}), 'GOOD');
  for (const [member, external] of [[named, {}], [{}, selected], [named, selected]]) {
    assert.equal(evaluate(tokens['jwt-external'], member, external), 'INVALID');
    assert.equal(calls, 0);
  }
  assert.equal(evaluate(tokens.jwt, named), 'INVALID');
});
