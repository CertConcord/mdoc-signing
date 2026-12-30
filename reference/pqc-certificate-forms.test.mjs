import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base: { at }, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-certificate-forms.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), certificate = name => bytes(certificates[name]);
const find = id => cases.find(entry => entry.id === 'pqc-certificate-form-' + id);
const outcome = run => {
  try {
    // A refusal is thrown. A normal return that is not VALID matches no expected refusal.
    const { overall = 'VALID' } = run() ?? {};
    return { overall: overall === 'VALID' ? overall : `RETURNED_${overall}` };
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { ...failure };
  }
};
// Every document issuer certificate has the same key.
const issuerKey = new X509Certificate(certificate(find('time-control').certificate)).publicKey;
const certificatesOf = source => Object.fromEntries(Object.entries(source).map(([name, value]) =>
  [name, /certificate$/i.test(name) ? certificate(value) : /PublicKey$/.test(name) ? bytes(value) : value]));
function statusOf(entry, verify, evidence) {
  const { reference, certificateChain, ...request } = entry.request, calls = [];
  const { overall, status } = verify({ statusAlgorithm: 'ML-DSA-65', ...certificatesOf(request), reference: certificatesOf(reference),
    evidence, ...(certificateChain ? { certificateChain: certificateChain.map(certificate) } : {}) },
  { selectedURI: reference.uri, ...(entry.external ? { externalStatusIssuer: { ...certificatesOf(entry.external), authorize: () => { calls.push('authorize'); return true; } } } : {}) });
  // No policy sees a refused certificate.
  assert.equal(calls.length, entry.external && ['GOOD', 'REVOKED'].includes(status) ? 1 : 0);
  return { overall, status };
}
const entries = {
  jwt: entry => statusOf(entry, verifyPqStatusToken, entry.evidence),
  cwt: entry => statusOf(entry, verifyPqStatusCwt, bytes(entry.evidence)),
  credential: entry => {
    const options = { certificate: certificate(entry.certificate), issuerKey }, calls = [];
    const result = outcome(() => verifySigningCredential(bytes(entry.credential), { ...options, stateTime: entry.at, knowledgeTime: entry.at,
      trustAnchorCertificate: certificate(entry.trustAnchor), authorizeIssuer: () => { calls.push('issuer'); return { overall: 'VALID' }; },
      resolveStatus: () => { calls.push('status'); return { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }; } }));
    assert.deepEqual(calls, result.overall === 'VALID' ? ['issuer', 'status'] : []);
    // These entries establish no path and do not apply the rules.
    assert.deepEqual(outcome(() => verifyIssuerSigned(bytes(entry.credential), { ...options, at: entry.at })), entry.pinned);
    assert.deepEqual(outcome(() => inspectIssuerSigned(bytes(entry.credential), options)), entry.inspected);
    return result;
  },
};
for (const entry of cases) test('PQ certificate form: ' + entry.id, () => assert.deepEqual(entries[entry.entry](entry), entry.expected));

const holderJWK = { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.alloc(1952, 1).toString('base64url') };
const issue = (name, changes) => outcome(() => prepareIssuerSigned({ certificate: certificate(name), holderJWK, signed: at + 5, validFrom: at + 5, validUntil: at + 60,
  namespaces: { [SIGNING_NAMESPACE]: { element: 1 } }, ...changes }));
const ENCODING = { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_ENCODING' };

test('PQ certificate form: issuance refuses the certificates that the path rules refuse', () => {
  for (const entry of cases.filter(({ entry }) => entry === 'credential')) {
    // Without a chain, issuance reads the issuer certificate only.
    const own = /-(time-(start|end|fraction)|time-critical-extension$|algorithm-leaf-signed(?!-padded))/.test(entry.id);
    assert.deepEqual(issue(entry.certificate), own ? ENCODING : entry.pinned, entry.id);
  }
  const leaf = find('time-intermediate-control').certificate, chain = id => issue(leaf, { certificateChain: [certificate(chainOf(id))] });
  const chainOf = id => find(id).request.certificateChain[1];
  assert.deepEqual(chain('status-intermediate-control'), { overall: 'VALID' });
  for (const end of ['start', 'end']) assert.deepEqual(chain('status-intermediate-' + end), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' }, end);
});

test('PQ certificate form: issuance refuses a trust point with a time in another form', () => {
  const leaf = find('time-control').certificate, point = id => issue(leaf, { statusList: { uri: 'https://status.example/1', idx: 0,
    certificate: certificate(find(id).request.reference.certificate) } });
  assert.deepEqual(point('status-trust-point-control'), { overall: 'VALID' });
  assert.deepEqual(point('status-algorithm-trust-point'), ENCODING);
  for (const end of ['start', 'end']) assert.deepEqual(point('status-trust-point-' + end), ENCODING, end);
});
