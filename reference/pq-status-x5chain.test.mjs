import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { trust, base, statusCertificates, fixtures, cases } = load('pq-status-x5chain');
const bytes = value => Buffer.from(value, 'hex');
const rootDER = bytes(trust.trustAnchorCertificate), intermediateDER = bytes(trust.intermediateCertificate);
const find = id => cases.find(entry => entry.id === 'pq-status-x5chain-' + id);
const fromToken = { certificateSource: 'x5chain' };
const namedCertificate = entry => decode(decode(bytes(entry.statusEvidence)).value[0]).get(33);

// Run both complete entries. Each returns its result, the status and the requests that the policy received.
function complete(entry, selection) {
  const fixture = fixtures.find(value => value.id === entry.fixture), certificate = bytes(fixture.certificate);
  let status, requests;
  const statusOptions = { selectedURI: trust.statusURI, externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: rootDER,
    ...(entry.mode === 'shared-intermediate' ? { sharedIntermediateCertificate: intermediateDER } : {}),
    ...selection,
    authorize: facts => {
      requests.push(facts);
      return !entry.denyStatusIssuer && facts.statusURI === trust.statusURI &&
        facts.statusIssuer === trust.statusIssuer;
    } } };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: bytes(entry.statusEvidence),
    authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => {
      const result = verifyPqStatusCwt(request, statusOptions);
      status = result.status;
      return result;
    } };
  const signed = [bytes(base.document), bytes(fixture.signature), bytes(fixture.credential)];
  return [
    () => evaluateSignedDocument(...signed, options),
    () => evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ].map(evaluate => {
    status = undefined; requests = [];
    const { overall, reason } = evaluate();
    return { result: { overall, ...(reason ? { reason } : {}) }, status, requests };
  });
}
function refused(entry, selection) {
  for (const { result, status, requests } of complete(entry, selection)) {
    assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
    assert.equal(status, 'INVALID');
    assert.equal(requests.length, 0);
  }
}

for (const entry of cases) test('CWT status certificate from x5chain: ' + entry.id, () => {
  for (const { result, status, requests } of complete(entry, fromToken)) {
    assert.deepEqual(result, entry.expected);
    assert.equal(status, entry.status);
    assert.equal(requests.length, entry.authorizeCalls);
    // The policy learns the source and the exact certificate that the token named.
    for (const facts of requests) {
      assert.equal(facts.certificateSource, 'x5chain');
      assert(facts.statusCertificate.equals(namedCertificate(entry)));
    }
  }
  // Without the option, the token does not supply a missing certificate.
  refused(entry, {});
});

test('the certificate source needs one exact selection', () => {
  const entry = find('root-direct'), certificate = bytes(statusCertificates['root-direct']);
  for (const certificateSource of ['x5c', 'X5CHAIN', '', null, true, 33, ['x5chain']])
    refused(entry, { certificateSource });
  refused(entry, { ...fromToken, certificate });
});

test('a certificate supplied by the caller leaves x5chain unread', () => {
  for (const id of ['root-direct', 'missing', 'array-of-one', 'leaf-and-root', 'text-value', 'unprotected-only'])
    for (const { result, requests } of complete(find(id), { certificate: bytes(statusCertificates['root-direct']) })) {
      assert.deepEqual(result, { overall: 'VALID' });
      assert.equal(requests.length, 1);
      assert(!Object.hasOwn(requests[0], 'certificateSource'));
    }
});

test('the JWT entry refuses the certificate source', () => {
  const { trust, base, certificates, tokens } = load('pqc-mso-status');
  const { issuer, status } = certificates['root-direct'], root = bytes(trust.trustAnchorCertificate);
  let calls;
  const evaluate = selection => {
    calls = 0;
    return verifyPqStatusToken({ evidence: tokens['jwt-external'], reference: { uri: trust.statusURI, idx: 8 },
      issuer: trust.issuer, certificate: bytes(issuer), trustAnchorCertificate: root,
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' },
    { selectedURI: trust.statusURI, externalStatusIssuer: { identity: trust.statusIssuer,
      documentIssuer: trust.issuer, trustAnchorCertificate: root,
      authorize: () => { calls++; return true; }, ...selection } }).status;
  };
  assert.equal(evaluate({ certificate: bytes(status) }), 'GOOD');
  assert.equal(calls, 1);
  for (const selection of [fromToken, { ...fromToken, certificate: bytes(status) }]) {
    assert.equal(evaluate(selection), 'INVALID');
    assert.equal(calls, 0);
  }
});
