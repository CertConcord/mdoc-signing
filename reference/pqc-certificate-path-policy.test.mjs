import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, trust, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-certificate-path-policy.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(base.trustAnchorCertificate));
const chainOf = entry => get(decode(bytes(entry.credential)), 'issuerAuth')[1].get(33);
const find = id => cases.find(entry => entry.id === 'pqc-path-policy-' + id);

// Evaluate both complete entries with one issuer decision and count the policy calls.
function evaluate(entry, decision) {
  const certificate = bytes(entry.certificate), calls = { issuer: 0, status: 0 };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: root.raw, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => {
      calls.issuer++;
      // The policy receives the exact leaf and path, so it can read the extendedKeyUsage itself.
      assert.deepEqual(Buffer.from(facts.certificate), certificate);
      assert.deepEqual(facts.certificateChain.map(der => Buffer.from(der)), chainOf(entry).map(der => Buffer.from(der)));
      assert.equal(facts.issuer, trust.issuer);
      return { overall: decision };
    }, resolveStatus: request => {
      calls.status++;
      return verifyPqStatusToken(request, { selectedURI: trust.statusURI });
    } };
  const document = bytes(base.document), signature = bytes(entry.signature), credential = bytes(entry.credential);
  return [
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential,
      bytes(base.deviceSigned), bytes(base.transcript), options),
  ].map(run => {
    calls.issuer = calls.status = 0;
    const { overall, reason } = run();
    return { overall, ...(reason ? { reason } : {}), ...calls };
  });
}

for (const entry of cases) test('PQ certificate path policy: ' + entry.id, () => {
  const path = [...chainOf(entry).map(der => new X509Certificate(der)), root];
  path.forEach((item, index) => {
    const parent = path[index + 1] ?? root;
    assert(item.verify(parent.publicKey) && item.issuer === parent.subject);
  });
  assert.deepEqual(entry.expected, { overall: 'VALID' });
  for (const actual of evaluate(entry, 'VALID')) assert.deepEqual(actual, { ...entry.expected, issuer: 1, status: 1 });
});

test('the leaf cases carry no extendedKeyUsage and a critical serverAuth one', () => {
  const missing = find('leaf-without-extended-key-usage'), server = find('leaf-critical-server-auth');
  assert.equal(new X509Certificate(bytes(missing.certificate)).keyUsage, undefined);
  assert.deepEqual(new X509Certificate(bytes(server.certificate)).keyUsage, ['1.3.6.1.5.5.7.3.1']);
  // extendedKeyUsage OID followed by critical TRUE.
  assert(server.certificate.includes('0603551d250101ff'));
});

// The same bytes are INVALID when the policy refuses: the component does not judge the leaf extendedKeyUsage.
for (const id of ['leaf-without-extended-key-usage', 'leaf-critical-server-auth'])
  test('PQ certificate path policy refusal: pqc-path-policy-' + id, () => {
    for (const actual of evaluate(find(id), 'INVALID'))
      assert.deepEqual(actual, { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION', issuer: 1, status: 0 });
  });

test('the intermediate cases carry the named extension shapes', () => {
  const ignored = chainOf(find('intermediate-unrecognized-noncritical')).map(der => Buffer.from(der).toString('hex'));
  assert.equal(ignored.length, 2);
  // OID 2.999.1 followed directly by extnValue: the critical field is absent.
  assert(!ignored[0].includes('0603883701') && ignored[1].includes('06038837010402'));
  const unlimited = chainOf(find('two-intermediates-without-path-length')).map(der => Buffer.from(der).toString('hex'));
  assert.equal(unlimited.length, 3);
  // Critical basicConstraints whose SEQUENCE holds only cA TRUE.
  for (const der of unlimited.slice(1)) assert(der.includes('0603551d130101ff040530030101ff'));
  assert.equal(new Set(unlimited.map(der => new X509Certificate(bytes(der)).subject)).size, 3);
});
