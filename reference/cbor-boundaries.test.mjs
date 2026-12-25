import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { coseKey, decode, encode, encodeBounded, Tag } from './cbor.mjs';

const { cases } = JSON.parse(readFileSync(new URL('../vectors/cbor-boundaries.json', import.meta.url)));
for (const { id, hex, maxBytes, value, expected } of cases) test('CBOR boundary: ' + id, () => {
  const read = () => decode(Buffer.from(hex, 'hex'), { maxBytes });
  if (expected.reason) assert.throws(read, { code: expected.reason, overall: expected.overall });
  else if (value !== undefined) assert.equal(read(), value);
  else assert.equal(encode(read()).toString('hex'), hex);
});

const refused = code => ({ code, overall: 'INVALID' });
const nested = (count, wrap, inner = 0) => {
  for (let i = 0; i < count; i++) inner = wrap(inner);
  return inner;
};
for (const [name, write] of [['encode', encode], ['encodeBounded', encodeBounded]]) {
  test(`CBOR boundary: ${name} uses the shortest form`, () => {
    for (const [value, hex] of [[0, '00'], [2 ** 32 - 1, '1affffffff'], [2 ** 32, '1b0000000100000000']])
      assert.equal(write(value).toString('hex'), hex);
  });
  test(`CBOR boundary: ${name} writes 32 levels and refuses 33`, () => {
    for (const wrap of [value => [value], value => new Tag(24, value), value => new Map([[0, value]])]) {
      assert(write(nested(30, wrap)).length > 30);
      assert(write(nested(31, wrap)).length > 31);
      assert.throws(() => write(nested(32, wrap)), refused('CBOR_DEPTH'));
    }
  });
}
test('CBOR boundary: the depth of a key is judged before equal keys', () => {
  const equal = new Map([[1, 0], [1n, 0]]), array = value => [value];
  assert.throws(() => encodeBounded(nested(30, array, equal)), refused('CBOR_DUPLICATE'));
  assert.throws(() => encodeBounded(nested(31, array, equal)), refused('CBOR_DEPTH'));
});
test('CBOR boundary: encodeBounded fits a value to its exact size', () => {
  for (const [value, size] of [[null, 1], [true, 1], [0, 1], [new Map(), 1], [Buffer.alloc(0), 1], [{ a: 1 }, 4]]) {
    assert.equal(encodeBounded(value, size).length, size);
    assert.throws(() => encodeBounded(value, size - 1), refused('CBOR_SIZE'));
  }
  // A limit of zero is a limit, and a negative number is not.
  assert.throws(() => encodeBounded(undefined, 0), refused('CBOR_TYPE'));
  assert.throws(() => encodeBounded(undefined, -1), refused('CBOR_SIZE'));
});
test('CBOR boundary: 100,000 items', () => {
  const nulls = count => Array(count).fill(null);
  assert.equal(encodeBounded(nulls(99999)).length, 100004);
  assert.equal(encodeBounded([nulls(99998)]).length, 100004);
  assert.equal(encodeBounded([nulls(99997), null]).length, 100004);
  assert.throws(() => encodeBounded([nulls(99998), null]), refused('CBOR_LIMIT'));
  assert.equal(decode(encode(nulls(99999))).length, 99999);
  assert.throws(() => decode(encode(nulls(100000))), refused('CBOR_ITEM_BUDGET'));
});
test('CBOR boundary: 8 MiB', () => {
  const limit = 8 * 1024 * 1024, content = Buffer.alloc(limit - 5), encoded = encodeBounded(content);
  assert.equal(encoded.length, limit);
  assert(decode(encoded).equals(content));
  assert.throws(() => encodeBounded(Buffer.alloc(limit - 4)), refused('CBOR_SIZE'));
  assert.throws(() => decode(encode(Buffer.alloc(limit - 4))), refused('CBOR_SIZE'));
});
test('COSE key: a missing key is refused', () => {
  for (const key of [undefined, null]) assert.throws(() => coseKey(key), refused('COSE_KEY'));
});
