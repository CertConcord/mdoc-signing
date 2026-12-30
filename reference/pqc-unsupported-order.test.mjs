import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifySignedDocument } from './base.mjs';
import { certificatePublicKey } from './certificate-extensions.mjs';
import { readDeviceResponse } from './device-response.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPresentedSignedDocument } from './holder-auth.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-unsupported-order.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const beforeStatus = [
  'COSE_ALGORITHM_UNSUPPORTED', 'COSE_CRITICAL_UNSUPPORTED', 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED',
  'MDOC_VERSION_UNSUPPORTED', 'MDOC_DIGEST_UNSUPPORTED', 'MDOC_MSO_EXTENSION_UNSUPPORTED', 'MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED',
  'MDOC_ISSUER_KEY_UNSUPPORTED', 'MDOC_CERTIFICATE_KEY_UNSUPPORTED', 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED',
  'MDOC_MSO_STATUS_UNSUPPORTED', 'MDOC_STATUS_REFERENCE_DUPLICATE',
];
const afterStatus = ['MDOC_DOCUMENT_ALGORITHM', 'MDOC_DEVICE_NAMESPACES_UNSUPPORTED', 'MDOC_HOLDER_MAC_UNSUPPORTED'];

function outcome(run) {
  try {
    const { overall, reason } = run();
    return { overall, ...(reason === undefined ? {} : { reason }) };
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return failure;
  }
}

test('the vectors contain each reason of the two lists and one valid control', () => {
  const reasons = cases.filter(entry => entry.expected.overall === 'UNSUPPORTED').map(entry => entry.expected.reason);
  assert.deepEqual(reasons.sort(), [...beforeStatus, ...afterStatus].sort());
  assert.deepEqual(cases.filter(entry => entry.expected.overall !== 'UNSUPPORTED').map(entry => [entry.id, entry.expected]),
    [['pqc-unsupported-order-control', { overall: 'VALID' }]]);
});

for (const entry of cases) test(entry.id, () => {
  const certificate = bytes(entry.certificate ?? base.certificate);
  // The caller gives a public key also when the key of the certificate is not implemented.
  const issuerKey = certificatePublicKey(new X509Certificate(certificate)) ?? generateKeyPairSync('ml-dsa-65').publicKey;
  const pinned = { certificate, issuerKey,
    trustAnchorCertificate: bytes(base.trustAnchor), profileID: base.profileID, stateTime: base.at, knowledgeTime: base.at,
    statusReference: entry.statusReference };
  const document = [bytes(base.document), bytes(entry.signature), bytes(entry.credential)];
  const presentation = [...document, bytes(entry.deviceSigned ?? base.deviceSigned), bytes(base.transcript)];
  const expectedCalls = beforeStatus.includes(entry.expected.reason) ? [] : ['authorizeIssuer', 'resolveStatus'];
  for (const status of ['GOOD', 'REVOKED']) {
    const calls = [], options = { ...pinned,
      authorizeIssuer: () => { calls.push('authorizeIssuer'); return { overall: 'VALID' }; },
      resolveStatus: ({ statusAlgorithm }) => {
        calls.push('resolveStatus');
        return status === 'GOOD' ? { overall: 'VALID', status, algorithm: statusAlgorithm } : { overall: 'INVALID', status };
      },
    };
    const early = beforeStatus.includes(entry.expected.reason);
    const expected = status === 'GOOD' ? entry.expected : early ? entry.expected : { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' };
    const documentField = status === 'GOOD' ? 'documentExpected' : 'documentRevoked';
    const documentExpected = Object.hasOwn(entry, documentField) ? entry[documentField] : expected;
    if (status === 'GOOD' && Object.hasOwn(entry, documentField)) assert.deepEqual(documentExpected, { overall: 'VALID' });
    if (status === 'REVOKED') assert.deepEqual([entry.revoked, documentExpected], [expected, expected]);
    assert.deepEqual(outcome(() => verifySignedDocument(...document, options)), documentExpected, status + ' document');
    assert.deepEqual(calls, expectedCalls, status + ' document callbacks');
    calls.length = 0;
    assert.deepEqual(outcome(() => verifyPresentedSignedDocument(...presentation, options)), expected, status + ' presentation');
    assert.deepEqual(calls, expectedCalls, status + ' presentation callbacks');
  }
});

test('an unsupported status is reported before a wrong document signature and a wrong holder proof', () => {
  const certificate = bytes(base.certificate), control = cases.find(entry => entry.id === 'pqc-unsupported-order-control');
  // One octet inside the signature: the header of an ML-DSA-65 signature of 3309 octets is 59 0c ed.
  const broken = hex => { const value = bytes(hex), at = value.lastIndexOf(bytes('590ced')); assert(at >= 0); value[at + 100] ^= 1; return value; };
  const proof = [bytes(base.document), broken(control.signature), bytes(control.credential)];
  for (const [status, overall, reasons] of [
    ['UNSUPPORTED', 'UNSUPPORTED', ['MDOC_STATUS_UNSUPPORTED', 'MDOC_STATUS_UNSUPPORTED']],
    ['GOOD', 'VALID', ['MDOC_DOCUMENT_SIGNATURE', 'MDOC_DOCUMENT_SIGNATURE']],
  ]) {
    const options = { certificate, issuerKey: certificatePublicKey(new X509Certificate(certificate)),
      trustAnchorCertificate: bytes(base.trustAnchor), profileID: base.profileID, stateTime: base.at, knowledgeTime: base.at,
      authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: ({ statusAlgorithm }) => ({ overall, status, algorithm: statusAlgorithm }) };
    const results = [outcome(() => verifySignedDocument(...proof, options)),
      outcome(() => verifyPresentedSignedDocument(...proof, broken(base.deviceSigned), bytes(base.transcript), options))];
    assert.deepEqual(results.map(result => result.reason), reasons, status);
    for (const result of results) assert.equal(result.overall, status === 'GOOD' ? 'INVALID' : 'UNSUPPORTED', status);
    // The holder proof alone is broken, so the presentation reaches it only with a GOOD status.
    const holder = outcome(() => verifyPresentedSignedDocument(bytes(base.document), bytes(control.signature), bytes(control.credential),
      broken(base.deviceSigned), bytes(base.transcript), options));
    assert.equal(holder.reason, status === 'GOOD' ? 'MDOC_HOLDER_SIGNATURE' : 'MDOC_STATUS_UNSUPPORTED', status);
  }
});

test('DeviceResponse counts items while reading the array', () => {
  for (const [head, octets, reason] of [
    ['9a000186a0', 99_999, 'CBOR_LIMIT'],
    ['9a000186a1', 100_001, 'CBOR_LIMIT'],
    ['9a000186a0', 10, 'CBOR_TRUNCATED'],
    ['9a0001869f', 99_999, 'MDOC_DEVICE_RESPONSE'],
    ['81'.repeat(31), 0, 'CBOR_TRUNCATED'],
    ['81'.repeat(32), 0, 'CBOR_LIMIT'],
    ['81'.repeat(31) + '5f40ff', 0, 'MDOC_DEVICE_RESPONSE'],
    ['81'.repeat(31) + '9f00ff', 0, 'CBOR_LIMIT'],
    ['ba000186a0', 10, 'CBOR_TRUNCATED'],
    ['ba000186a0', 99_999, 'CBOR_LIMIT'],
    ['9a000186a0', 8 * 1024 * 1024, 'CBOR_SIZE'],
  ]) {
    const input = Buffer.concat([bytes(head), Buffer.alloc(octets)]);
    assert.deepEqual(outcome(() => readDeviceResponse(input)), { overall: 'INVALID', reason }, `${head} with ${octets} octets`);
  }
});
