import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, issueIssuerSigned, SIGNING_NAMESPACE, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { trust, base, certificates, tokens, cases } = load('pqc-mso-status');
const bytes = value => Buffer.from(value, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-mso-status-' + id);
const rootDER = bytes(trust.trustAnchorCertificate), intermediateDER = bytes(trust.intermediateCertificate);
const failure = run => {
  try { run(); return { overall: 'VALID' }; }
  catch (error) {
    const result = validationFailure(error);
    assert(result, error);
    return { overall: result.overall, reason: result.reason };
  }
};
const summary = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });

// Run the credential, document and presentation entries. Each returns its result and callback requests.
function complete(entry, selection) {
  const certificate = bytes(certificates[entry.mode].issuer), credential = bytes(entry.credential);
  const document = bytes(base.document), signature = bytes(entry.signature);
  const cwt = entry.token.startsWith('cwt');
  const statusEvidence = cwt ? bytes(tokens[entry.token]) : tokens[entry.token];
  const shared = entry.mode === 'shared-intermediate';
  let issuerCalls, requests;
  const statusOptions = { selectedURI: trust.statusURI, ...(entry.mode === 'default' ? {} : {
    externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer,
      certificate: bytes(certificates[entry.mode].status), trustAnchorCertificate: rootDER,
      ...(shared ? { sharedIntermediateCertificate: intermediateDER } : {}),
      authorize: facts => facts.statusURI === trust.statusURI && facts.statusIssuer === trust.statusIssuer } }) };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence, ...selection,
    authorizeIssuer: facts => { issuerCalls++; return { overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }; },
    resolveStatus: request => {
      requests.push(request);
      return (cwt ? verifyPqStatusCwt : verifyPqStatusToken)(request, statusOptions);
    } };
  return [
    () => failure(() => verifySigningCredential(credential, options)),
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential,
      bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ].map(evaluate => {
    issuerCalls = 0; requests = [];
    const result = summary(evaluate());
    assert.equal(issuerCalls, requests.length);
    return { result, requests };
  });
}

for (const entry of cases) test('PQ MSO status reference: ' + entry.id, () => {
  const issued = decode(bytes(entry.credential));
  const status = unembed(decode(get(issued, 'issuerAuth')[2])).get('status');
  for (const { result, requests } of complete(entry, { statusReference: 'MSO' })) {
    assert.deepEqual(result, entry.expected);
    // Only a well-formed selected reference reaches a callback, and it is the signed one.
    const reached = entry.expected.overall === 'VALID' ||
      ['MDOC_STATUS_REVOKED', 'MDOC_STATUS_INVALID'].includes(entry.expected.reason);
    assert.deepEqual(requests.map(request => request.reference),
      reached ? [Object.fromEntries(status.get('status_list'))] : []);
  }
  for (const { result, requests } of complete(entry, {})) {
    assert.deepEqual(result, entry.withoutSelection);
    assert.equal(requests.length, result.overall === 'VALID' ? 1 : 0);
  }
});

test('the MSO reference needs the exact option value', () => {
  for (const statusReference of ['mso', '', null, true, ['MSO'], 'NAMESPACE'])
    for (const id of ['jwt', 'namespace-only'])
      for (const { result, requests } of complete(find(id), { statusReference })) {
        assert.deepEqual(result, { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_REFERENCE_MODE' });
        assert.equal(requests.length, 0);
      }
});

test('a historical v2 credential cannot select the MSO reference', () => {
  const vectors = load('base');
  const entry = vectors.cases.find(value => value.id === 'unselected-mso-status-location');
  const certificate = bytes(entry.certificate);
  const evaluate = selection => evaluateSignedDocument(bytes(entry.document), bytes(entry.signature),
    bytes(entry.credential), { certificate, issuerKey: new X509Certificate(certificate).publicKey,
      profileID: entry.profileID, documentKeyMode: entry.documentKeyMode, allowLegacyClassical: true,
      stateTime: entry.stateTime, knowledgeTime: entry.knowledgeTime, ...selection,
      authorizeIssuer: () => assert.fail('no callback runs'), resolveStatus: () => assert.fail('no callback runs') });
  assert.deepEqual(summary(evaluate({})), { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_STATUS_UNSUPPORTED' });
  assert.deepEqual(summary(evaluate({ statusReference: 'MSO' })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_REFERENCE_MODE' });
});

test('issuance writes a checked status list reference into the MSO', () => {
  const at = base.stateTime, [issuer, holder] = [0, 1].map(() => generateKeyPairSync('ml-dsa-65'));
  // Issuance pins the certificate without a path, so the saved leaf can carry the test key.
  const certificate = bytes(certificates.default.issuer);
  const spki = key => key.export({ type: 'spki', format: 'der' });
  spki(issuer.publicKey).copy(certificate, certificate.indexOf(spki(new X509Certificate(certificate).publicKey)));
  const issue = extra => unembed(decode(get(decode(issueIssuerSigned({
    namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } }, certificate, privateKey: issuer.privateKey,
    holderJWK: holder.publicKey.export({ format: 'jwk' }), signed: at, validFrom: at, validUntil: at + 60,
    ...extra })), 'issuerAuth')[2]));
  assert(!issue({}).has('status'));
  const selected = { uri: trust.statusURI, idx: 3 };
  for (const statusList of [selected, new Map(Object.entries(selected))])
    assert.deepEqual(issue({ statusList }).get('status'),
      new Map([['status_list', new Map(Object.entries(selected))]]));
  for (const statusList of [null, [], 'fixture', {}, { uri: trust.statusURI }, { ...selected, certificate: rootDER },
    { ...selected, idx: -1 }, { ...selected, idx: '3' }, { ...selected, uri: trust.statusURI + '#' }])
    assert.deepEqual(failure(() => issue({ statusList })), { overall: 'INVALID', reason: 'MDOC_STATUS_REFERENCE' });
});
