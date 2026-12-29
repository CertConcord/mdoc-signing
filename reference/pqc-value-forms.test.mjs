import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, issueIssuerSigned, prepareIssuerSigned, verifyDocumentSignature, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-value-forms.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), { at } = base;
// superseded.json has the results of these cases that a later rule changed.
const changed = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries.filter(value => value.file === 'vectors/pqc-value-forms.json');
const expectedOf = entry => changed.find(value => value.id === entry.id)?.now.expected ?? entry.expected;
const pinned = (name = 'leaf') => ({ certificate: bytes(certificates[name]), issuerKey: new X509Certificate(bytes(certificates[name])).publicKey });
const documentKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), format: 'der', type: 'spki' });
const entries = {
  issuer: entry => verifyIssuerSigned(bytes(entry.credential), { ...pinned(entry.certificate), at: entry.at ?? at }),
  inspect: entry => inspectIssuerSigned(bytes(entry.credential), pinned(entry.certificate)),
  credential: entry => verifySigningCredential(bytes(entry.credential), { ...pinned(entry.certificate), stateTime: at, knowledgeTime: at,
    trustAnchorCertificate: bytes(certificates.root), authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: request => ({ overall: 'VALID', status: 'GOOD', algorithm: request.statusAlgorithm }) }),
  detached: entry => verifyDocumentSignature(bytes(entry.signature), bytes(base.document), { credential: bytes(base.credential), publicKey: documentKey }),
};
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
for (const entry of cases) test('PQ value form: ' + entry.id, () => assert.deepEqual(outcome(() => entries[entry.entry](entry)), expectedOf(entry)));

test('PQ value form: the evaluation time is an integer that is not negative', () => {
  const credential = bytes(base.credential);
  for (const value of [undefined, null, at + 0.5, String(at), BigInt(at), -1, NaN])
    assert.deepEqual(outcome(() => verifyIssuerSigned(credential, { ...pinned(), at: value })), { overall: 'INVALID', reason: 'MDOC_STATE_TIME' });
});

// Issuance signs with ML-DSA only, for a holder key that is not classical.
const issuance = { namespaces: new Map([['n', new Map([['c', 1]])]]), signed: at, validFrom: at, validUntil: at + 3600 };
const holder = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
test('PQ value form: issuance refuses a P-256 issuer certificate', () => {
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issuance, holderJWK: holder, certificate: bytes(certificates.leaf) })), { overall: 'VALID' });
  const options = { ...issuance, holderJWK: holder, certificate: bytes(certificates['leaf-p256']) };
  const expected = { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_ALGORITHM_UNSUPPORTED' };
  assert.deepEqual(outcome(() => prepareIssuerSigned(options)), expected);
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  assert.deepEqual(outcome(() => issueIssuerSigned({ ...options, privateKey })), expected);
});
test('PQ value form: issuance refuses a P-256 holder key before it reads the coordinates', () => {
  const reads = [], holderJWK = new Proxy({ kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' }, { get(target, name) { reads.push(name); return target[name]; } });
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issuance, holderJWK, certificate: bytes(certificates.leaf) })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_HOLDER_KEY_UNSUPPORTED' });
  assert.deepEqual(reads, ['kty']);
});
