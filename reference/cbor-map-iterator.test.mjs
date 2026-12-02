import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decode, encode } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/cbor-map-iterator.json', import.meta.url)));

class ReusedEntryMap extends Map {
  constructor(entries) {
    super();
    this.selectedEntries = entries;
  }

  *entries() {
    const pair = [undefined, undefined];
    for (const [key, value] of this.selectedEntries) {
      pair[0] = key;
      pair[1] = value;
      yield pair;
    }
  }
}

for (const row of vectors.cases) test('CBOR Map iterator capture: ' + row.id, () => {
  const selected = new ReusedEntryMap(row.entries);
  if (row.expected.overall === 'INVALID') {
    assert.throws(() => encode(selected), { code: row.expected.reason });
    return;
  }
  const expected = Buffer.from(row.wire, 'hex');
  assert.deepEqual(encode(selected), expected);
  assert.deepEqual(encode(new Map(row.entries)), expected);
  assert.deepEqual(decode(expected), new Map(row.entries));
});
