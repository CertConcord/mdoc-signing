import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { inspectIssuerSigned, prepareIssuerSigned, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { certificateActiveAt, certificateValidity } from './certificate-extensions.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const { base: { at }, certificates, cases } = JSON.parse(read('vectors/pqc-certificate-times.json'));
const bytes = value => Buffer.from(value, 'hex'), certificate = name => bytes(certificates[name]);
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
const certificatesOf = source => Object.fromEntries(Object.entries(source).map(([name, value]) =>
  [name, /certificate$/i.test(name) ? certificate(value) : /PublicKey$/.test(name) ? bytes(value) : value]));
function statusOf(entry, verify, evidence) {
  const { reference, certificateChain, ...request } = entry.request;
  const { overall, status } = verify({ statusAlgorithm: 'ML-DSA-65', ...certificatesOf(request), reference: certificatesOf(reference),
    evidence, ...(certificateChain ? { certificateChain: certificateChain.map(certificate) } : {}) },
  { selectedURI: reference.uri, ...(entry.external ? { externalStatusIssuer: { ...certificatesOf(entry.external), authorize: () => true } } : {}) });
  return { overall, status };
}
const entries = {
  jwt: entry => statusOf(entry, verifyPqStatusToken, entry.evidence),
  cwt: entry => statusOf(entry, verifyPqStatusCwt, bytes(entry.evidence)),
  credential: entry => {
    const pinned = certificate(entry.certificate), options = { certificate: pinned, issuerKey: new X509Certificate(pinned).publicKey };
    const result = outcome(() => verifySigningCredential(bytes(entry.credential), { ...options, stateTime: at, knowledgeTime: at,
      trustAnchorCertificate: certificate(entry.trustAnchor), authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }) }));
    // These two do not read the path. The second one has no evaluation time, and compares the times of the certificate with those of the credential.
    const alone = result.reason === 'MDOC_PQC_TRUST_PATH' ? { overall: 'VALID' } : result;
    assert.deepEqual(outcome(() => verifyIssuerSigned(bytes(entry.credential), { ...options, at })), alone);
    assert.deepEqual(outcome(() => inspectIssuerSigned(bytes(entry.credential), options)),
      alone.reason ? { overall: 'INVALID', reason: 'MDOC_EXPIRED' } : alone);
    return result;
  },
};
for (const entry of cases) test('PQ certificate time: ' + entry.id, () => {
  for (let i = 0; i < 5; i++) assert.deepEqual(entries[entry.entry](entry), entry.expected);
});

test('PQ certificate time: issuance refuses an issuer certificate without a readable time', () => {
  const holderJWK = { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.alloc(1952, 1).toString('base64url') };
  const issue = name => outcome(() => prepareIssuerSigned({ certificate: certificate(cases.find(entry => entry.id === 'pqc-certificate-time-' + name).certificate),
    holderJWK, signed: at, validFrom: at, validUntil: at + 60, namespaces: { other: { element: 1 } } }));
  assert.deepEqual(issue('control'), { overall: 'VALID' });
  for (const name of ['issuer-start', 'issuer-end']) assert.deepEqual(issue(name), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_VALIDITY' }, name);
});

test('PQ certificate time: the text of the X.509 library is read in one form only', () => {
  const start = validFrom => certificateValidity({ validFrom, validTo: '' }).notBefore;
  for (const [text, value] of [['Nov 27 00:39:00 2026 GMT', 1795739940], ['Jan  1 00:00:00 1970 GMT', 0], ['Feb 29 23:59:59 2000 GMT', 951868799],
    ['Dec 31 23:59:59 1949 GMT', -631152001], ['Nov 27 00:39:00.25 2026 GMT', 1795739940], ['Jan  1 00:00:00 50 GMT', -60589296000],
    ['Dec 31 23:59:59 9999 GMT', 253402300799]]) assert.equal(start(text), value, text);
  for (const text of ['Bad time value', '', undefined, 'Nov 27 00:39:00 2026', 'Nov 27 00:39:00 2026 GMT ', ' Nov 27 00:39:00 2026 GMT', 'Nox 27 00:39:00 2026 GMT',
    'Nov 7 00:39:00 2026 GMT', 'Nov 27 00:39:00. 2026 GMT', 'Nov 27 00:39:00 12026 GMT']) assert.equal(start(text), NaN, String(text));
});

test('PQ certificate time: a certificate is valid from its start, included, to its end, excluded', () => {
  const value = { validFrom: 'Jan  1 00:00:10 1970 GMT', validTo: 'Jan  1 00:00:20 1970 GMT' };
  assert.deepEqual([9, 10, 19, 20].map(time => certificateActiveAt(value, time)), [false, true, true, false]);
  for (const name of ['validFrom', 'validTo']) assert.equal(certificateActiveAt({ ...value, [name]: 'Bad time value' }, 15), false);
});

test('PQ certificate time: only one module reads the times of a certificate', () => {
  const code = name => read('reference/' + name).replace(/^ *\/\/.*$/gm, '');
  const modules = readdirSync(new URL('.', import.meta.url)).filter(name => /\.mjs$/.test(name) && !/\.test\.mjs$/.test(name));
  assert.deepEqual(modules.filter(name => /\bvalidTo\b|\bcertificate\.validFrom\b/.test(code(name))), ['certificate-extensions.mjs']);
  assert.deepEqual(modules.filter(name => /\bvalid(From|To)Date\b/.test(code(name))), []);
});
