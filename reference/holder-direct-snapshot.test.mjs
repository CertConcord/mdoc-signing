import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { decode } from './cbor.mjs';

const sourceBytes = readFileSync(new URL('../vectors/holder-auth.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const vectors = JSON.parse(readFileSync(new URL('../vectors/holder-direct-snapshot.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const selectedCase = id => {
  const rows = source.cases.filter(row => row.id === id);
  assert.equal(rows.length, 1);
  return rows[0];
};

test('direct holder snapshot cases select saved signed source rows', () => {
  assert.equal(vectors.source.vector, 'vectors/holder-auth.json');
  assert.equal(createHash('sha256').update(sourceBytes).digest('hex'), vectors.source.sha256);
  assert.equal(new Set(vectors.cases.map(row => row.id)).size, vectors.cases.length);
  for (const row of vectors.cases) assert.deepEqual(selectedCase(row.sourceCaseID).expected, row.expected);
});

for (const row of vectors.cases) test('direct holder snapshot: ' + row.id, () => {
  const selected = { ...source.base, ...selectedCase(row.sourceCaseID) };
  const certificate = bytes(selected.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const deviceSigned = bytes(selected.deviceSigned);
  const credential = bytes(selected.credential);
  const sessionTranscript = bytes(selected.sessionTranscript);
  const original = {
    deviceSigned: bytes(source.base.deviceSigned),
    credential: bytes(source.base.credential),
    sessionTranscript: bytes(source.base.sessionTranscript),
  };
  const inputs = { deviceSigned, credential, sessionTranscript };
  const reads = [];
  let result;
  try {
    const proof = verifyHolderAuthentication(deviceSigned, credential, {
      get sessionTranscript() {
        reads.push('sessionTranscript');
        if (row.restoreDuring === 'session-transcript') {
          assert.notDeepEqual(inputs[row.restoredInput], original[row.restoredInput]);
          original[row.restoredInput].copy(inputs[row.restoredInput]);
        }
        return sessionTranscript;
      },
      get issuerKey() {
        reads.push('issuerKey');
        if (row.restoreDuring === 'issuer-key') {
          assert.notDeepEqual(inputs[row.restoredInput], original[row.restoredInput]);
          original[row.restoredInput].copy(inputs[row.restoredInput]);
        } else assert(['none', 'session-transcript'].includes(row.restoreDuring));
        return issuerKey;
      },
      get certificate() { reads.push('certificate'); return certificate; },
      get at() { reads.push('at'); return selected.at; },
    });
    assert.deepEqual(proof.holderProof.signature,
      decode(original.deviceSigned).get('deviceAuth').get('deviceSignature')[3]);
    result = { overall: 'VALID' };
  } catch (error) { result = { overall: error.overall ?? 'INVALID', reason: error.code }; }
  assert.deepEqual(result, row.expected);
  assert.deepEqual(reads, ['sessionTranscript', 'issuerKey', 'certificate', 'at']);
  if (row.restoreDuring !== 'none')
    assert.deepEqual(inputs[row.restoredInput], original[row.restoredInput]);
});

test('direct holder byte inputs are rejected before option getters', () => {
  const reads = [];
  const options = { get sessionTranscript() { reads.push('sessionTranscript'); return Buffer.alloc(0); } };
  assert.throws(() => verifyHolderAuthentication('not bytes', Buffer.alloc(0), options),
    { code: 'MDOC_HOLDER_BYTES' });
  assert.deepEqual(reads, []);
});

test('invalid selected transcript stops before other option getters', () => {
  const reads = [], value = source.base;
  const options = {
    get sessionTranscript() { reads.push('sessionTranscript'); return 'not bytes'; },
    get issuerKey() { reads.push('issuerKey'); return undefined; },
  };
  assert.throws(() => verifyHolderAuthentication(bytes(value.deviceSigned), bytes(value.credential), options),
    { code: 'MDOC_SESSION_TRANSCRIPT' });
  assert.deepEqual(reads, ['sessionTranscript']);
});
