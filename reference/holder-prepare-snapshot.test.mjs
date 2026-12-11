import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned } from './base.mjs';
import { prepareHolderAuthentication } from './holder-auth.mjs';
import { decode } from './cbor.mjs';

const originalSource = readFileSync(new URL('../vectors/holder-auth.json', import.meta.url));
const original = JSON.parse(originalSource);
const vectors = JSON.parse(readFileSync(new URL('../vectors/holder-prepare-snapshot.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');

test('holder preparation snapshot source is the saved signed proof', () => {
  assert.equal(vectors.source.vector, 'vectors/holder-auth.json');
  assert.equal(createHash('sha256').update(originalSource).digest('hex'), vectors.source.sha256);
  assert(original.cases.some(row => row.id === vectors.source.caseID &&
    row.expected.overall === 'VALID'));
});

for (const row of vectors.cases) test('holder preparation snapshot: ' + row.id, () => {
  const value = original.base, certificate = bytes(value.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const holderKey = inspectIssuerSigned(bytes(value.credential), { issuerKey, certificate }).holderPublicKey;
  const originalTranscript = bytes(value.sessionTranscript);
  const originalDeviceSigned = bytes(value.deviceSigned);
  const signature = decode(originalDeviceSigned).get('deviceAuth').get('deviceSignature')[3];
  assert.equal(signature.length, 3309);
  assert.equal(originalDeviceSigned.length, 3364);

  const selected = Buffer.from(originalTranscript);
  if (row.inputMutation === 'array-length-two') selected[0] = 0x82;
  else assert.equal(row.inputMutation, 'none');
  let optionReads = 0, result;
  try {
    const prepared = prepareHolderAuthentication(selected, {
      get holderPublicKey() {
        optionReads++;
        if (row.getterMutation === 'restore-signed-transcript') originalTranscript.copy(selected);
        else if (row.getterMutation === 'flip-last-transcript-byte') selected[selected.length - 1] ^= 1;
        else assert.equal(row.getterMutation, 'none');
        return holderKey;
      },
    });
    assert.equal(prepared.tbs.length, 113);
    assert(verify(null, prepared.tbs, holderKey, signature));
    assert.deepEqual(prepared.finish(signature), originalDeviceSigned);
    assert.throws(() => prepared.finish(Buffer.alloc(signature.length)), { code: 'MDOC_HOLDER_SIGNATURE' });
    result = { overall: 'VALID' };
  } catch (error) { result = { overall: error.overall ?? 'INVALID', reason: error.code }; }
  assert.deepEqual(result, row.expected);
  assert.equal(optionReads, row.expected.overall === 'VALID' ? 1 : 0);
  if (row.getterMutation === 'flip-last-transcript-byte')
    assert.notDeepEqual(selected, originalTranscript);
});
