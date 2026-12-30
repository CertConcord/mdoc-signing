import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyDocumentSignature } from './base.mjs';
import { decode, encode } from './cbor.mjs';
import { makeDeviceResponse, readDeviceResponse } from './device-response.mjs';

const bytes = hex => Buffer.from(hex, 'hex');
const refused = code => ({ overall: 'INVALID', code });

for (const [name, head, atLimit] of [
  ['byte string', '5a', 'CBOR_TRUNCATED'],
  ['text string', '7a', 'CBOR_TRUNCATED'],
  ['array', '9a', 'CBOR_ITEM_BUDGET'],
  ['map', 'ba', 'CBOR_ITEM_BUDGET'],
]) {
  test(`${name} declarations have different limits in the two readers`, () => {
    const input = bytes(head + '00800001');
    assert.throws(() => decode(input), refused('CBOR_LENGTH'));
    assert.throws(() => decode(bytes(head + '00800000')), refused(atLimit));
    assert.throws(() => readDeviceResponse(input), refused('CBOR_TRUNCATED'));
    assert.throws(() => makeDeviceResponse({ credential: input, deviceSigned: bytes('a0') }), refused('CBOR_TRUNCATED'));
  });
}

test('nested items can exceed the budget after the array fits', () => {
  const input = bytes('82d81840d81840');
  assert.equal(decode(input, { maxItems: 5 }).length, 2);
  assert.throws(() => decode(input, { maxItems: 4 }), refused('CBOR_LIMIT'));
  assert.throws(() => decode(input, { maxItems: 2 }), refused('CBOR_ITEM_BUDGET'));
});

test('the decoder checks shortest length form before the byte limit', () => {
  const input = bytes('5b0000000000800001');
  assert.throws(() => decode(input), refused('CBOR_NONMINIMAL'));
  assert.throws(() => readDeviceResponse(input), refused('CBOR_TRUNCATED'));
});

test('the protected header has its own CBOR budget', () => {
  const signature = encode([bytes('8200'), new Map(), null, Buffer.alloc(0)]);
  assert.throws(() => verifyDocumentSignature(signature, Buffer.alloc(0), {}), refused('CBOR_ITEM_BUDGET'));
});
