import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SIGNING_DOCTYPE } from './base.mjs';
import { decode, encode } from './cbor.mjs';
import { readDeviceResponse } from './device-response.mjs';
import { validationFailure } from './errors.mjs';

const { cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-device-response-rules.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
// Every refusal is a component result, never another error.
const outcome = call => { try { call(); } catch (error) { return validationFailure(error) ?? assert.fail(error); } return { overall: 'VALID' }; };
const limit = { overall: 'INVALID', reason: 'CBOR_LIMIT' };

for (const entry of cases) test('PQ device response rule: ' + entry.id, () => {
  let read;
  assert.deepEqual(outcome(() => { read = readDeviceResponse(bytes(entry.response), entry.docType && { docType: entry.docType }); }), entry.expected);
  if (read) assert.deepEqual(read, { credential: bytes(entry.credential), deviceSigned: bytes(entry.deviceSigned) });
});

// Every head is one item: also a tag, a key and each part of a string of indefinite length.
const head = (first, count) => { const value = Buffer.alloc(5); value[0] = first; value.writeUInt32BE(count, 1); return value; };
const responseWith = value => Buffer.concat([Buffer.from([0xa4]), ...[['version', encode('1.0')], ['status', encode(0)], ['documents', Buffer.concat([Buffer.from([0x81]),
  encode({ docType: SIGNING_DOCTYPE, issuerSigned: 0, deviceSigned: 0 })])], ['x', value]].flatMap(([key, item]) => [encode(key), item])]);
// The response without the value of `x`: one map, four keys, two values, one array and one document with three keys and three values.
const others = 1 + 4 + 2 + 1 + 7;
for (const [name, value] of [
  // An odd number of heads needs one integer without a tag.
  ['tagged integers', count => { const tagged = Math.floor((count - 1) / 2), single = (count - 1) % 2;
    return Buffer.concat([head(0x9a, tagged + single), Buffer.from('c100'.repeat(tagged) + '00'.repeat(single), 'hex')]); }],
  ['the parts of one string', count => Buffer.concat([Buffer.from([0x5f]), Buffer.alloc(count - 1, 0x40), Buffer.from([0xff])])],
  ['integers as keys and values', count => Buffer.concat([Buffer.from([0x9f]),
    Buffer.from('a10000'.repeat(Math.floor((count - 1) / 3)) + '00'.repeat((count - 1) % 3), 'hex'), Buffer.from([0xff])])],
]) test('PQ device response: 100,000 items are read and one more is refused, ' + name, () => {
  assert.deepEqual(outcome(() => readDeviceResponse(responseWith(value(100_000 - others)))), { overall: 'VALID' });
  assert.deepEqual(outcome(() => readDeviceResponse(responseWith(value(100_001 - others)))), limit);
});

test('the general decoder counts the depth in the same way', () => {
  for (const inner of ['80', 'f6', '00']) for (const outer of ['81', 'a100', 'd2']) for (const depth of [31, 32])
    assert.deepEqual(outcome(() => decode(bytes(outer.repeat(depth) + inner))), depth === 31 ? { overall: 'VALID' } : limit, `${outer} ${inner} ${depth}`);
});
test('the general decoder counts keys, values and tags as items', () => {
  const pairs = Array.from({ length: 49_999 }, (_, index) => Buffer.concat([head(0x1a, index + 65536), Buffer.from([0])]));
  const map = Buffer.concat([bytes('b9c34f'), ...pairs]);
  // The array, the map, and 49,999 keys and values. One more integer in the array is over the limit.
  assert.deepEqual(outcome(() => decode(Buffer.concat([bytes('81'), map]))), { overall: 'VALID' });
  assert.deepEqual(outcome(() => decode(Buffer.concat([bytes('82'), map, bytes('00')]))), limit);
  // An array of 50,000 integers. Each of the first `tags` integers has a tag.
  const tagged = tags => Buffer.concat([bytes('99c350'), bytes('d200'.repeat(tags) + '00'.repeat(50_000 - tags))]);
  assert.deepEqual(outcome(() => decode(tagged(49_999))), { overall: 'VALID' });
  assert.deepEqual(outcome(() => decode(tagged(50_000))), limit);
});
