import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { issueIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned, verifyIssuerSignedDeferred,
  verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';

// Inputs that only the caller supplies: options, times and callbacks. Each replaces one input of a valid call.
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { base, certificates, cases } = load('pqc-refused-credentials');
const bytes = value => Buffer.from(value, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-refused-credential-' + id);
const control = bytes(find('control').credential), certificate = bytes(certificates.leaf);
const issuerKey = new X509Certificate(certificate).publicKey, at = base.stateTime;
const holderJWK = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const refuses = (name, overall, reason, run) => test('PQ input: ' + name, () => assert.deepEqual(outcome(run), { overall, reason }));

const verify = changes => () => verifySigningCredential(control, { certificate, issuerKey, ...base,
  trustAnchorCertificate: bytes(certificates.root), authorizeIssuer: () => ({ overall: 'VALID' }),
  resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }), ...changes });
for (const [name, changes] of Object.entries({ 'state time is a fraction': { stateTime: at + 0.5, knowledgeTime: at + 1 },
  'knowledge time is a fraction': { knowledgeTime: at + 0.5 }, 'state time is after knowledge time': { knowledgeTime: at - 1 } }))
  refuses(name, 'INVALID', 'MDOC_VALIDATION_TIME', verify(changes));
for (const [name, authorizeIssuer] of Object.entries({ 'issuer policy returns a promise': async () => ({ overall: 'VALID' }),
  'issuer policy returns another result': () => ({ overall: 'OTHER' }) }))
  refuses(name, 'INVALID', 'MDOC_ISSUER_AUTHORIZATION_RESULT', verify({ authorizeIssuer }));
refuses('unknown historical mode', 'UNSUPPORTED', 'MDOC_HISTORICAL_S2_MODE', verify({ historicalS2: 'other' }));

const facts = changes => () => verifyIssuerSigned(control, { certificate, issuerKey, at, ...changes });
refuses('pinned certificate is an object', 'INVALID', 'MDOC_CERTIFICATE', facts({ certificate: {} }));
const small = find('signer-ml-dsa-44'), smallCertificate = bytes(certificates[small.certificate]);
refuses('ML-DSA-44 certificate without a key', 'INVALID', 'MDOC_ISSUER_ALGORITHM_MISMATCH', () => verifyIssuerSigned(bytes(small.credential),
  { certificate: smallCertificate, issuerKey: undefined, at }));
refuses('no issuer key', 'INVALID', 'MDOC_ISSUER_KEY', facts({ issuerKey: undefined }));
refuses('deferred historical facts of an ML-DSA credential', 'INVALID', 'MDOC_LEGACY_AUTHENTICATION_REQUIRED',
  () => verifyIssuerSignedDeferred(control, { certificate, issuerKey, at }));

const selected = { namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } }, holderJWK, certificate, signed: at, validFrom: at, validUntil: at + 60 };
const prepare = changes => () => prepareIssuerSigned({ ...selected, ...changes });
test('PQ input: issuance control', () => assert.deepEqual(outcome(prepare({})), { overall: 'VALID' }));
for (const [name, changes] of Object.entries({ 'signed is text': { signed: String(at) }, 'validFrom is a fraction': { validFrom: at + 0.5 },
  'validUntil is a fraction': { validUntil: at + 60.5 }, 'signed is after validFrom': { signed: at + 1 },
  'validUntil is validFrom': { validUntil: at }, 'docType is empty': { docType: '' } }))
  refuses('issuance, ' + name, 'INVALID', 'MDOC_VALIDITY', prepare(changes));
refuses('issuance, certificate is a Uint8Array', 'INVALID', 'MDOC_CERTIFICATE', prepare({ certificate: new Uint8Array(certificate) }));
refuses('issuance, ML-DSA-44 certificate', 'UNSUPPORTED', 'MDOC_ISSUER_KEY_UNSUPPORTED', prepare({ certificate: smallCertificate }));
refuses('issuance, private key of another parameter set', 'INVALID', 'MDOC_ISSUER_KEY',
  () => issueIssuerSigned({ ...selected, privateKey: generateKeyPairSync('ml-dsa-87').privateKey }));

// The certificate in a list reference has the extension rules of the issuer certificate.
const formed = load('pqc-certificate-form').cases, malformed = id => bytes(formed.find(entry => entry.id === 'pqc-certificate-form-' + id).certificate);
for (const [name, value, reason] of [['root', bytes(certificates.root)], ['name length not DER', bytes(certificates['root-name-length-not-der'])],
  ['extension length not DER', bytes(certificates['root-extension-length-not-der']), 'MDOC_CERTIFICATE_ENCODING'],
  ['long-form extensions tag', malformed('leaf-long-form-tag'), 'MDOC_CERTIFICATE_ENCODING'],
  ['trailing zero bits in keyUsage', malformed('leaf-key-usage-trailing-zero-bits'), 'MDOC_CERTIFICATE_ENCODING']])
  test('PQ input: issuance, list reference with a certificate, ' + name, () => {
    const uri = 'https://status.example/refusals/1', expected = reason ? { overall: 'INVALID', reason } : { overall: 'VALID' };
    assert.deepEqual(outcome(prepare({ statusList: { uri, idx: 0, certificate: value } })), expected);
    assert.deepEqual(outcome(prepare({ identifierList: { uri, id: Buffer.alloc(1), certificate: value } })), expected);
  });
