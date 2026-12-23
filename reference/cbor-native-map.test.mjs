import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { types } from 'node:util';
import { coseJWK, decode, encode, get, unembed } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/cbor-native-map.json', import.meta.url)));
const ec2 = JSON.parse(readFileSync(new URL('../vectors/cose-ec2-coordinate-types.json', import.meta.url)));
const pqc = JSON.parse(readFileSync(new URL('../vectors/pqc-base.json', import.meta.url)));

for (const row of vectors.cases) test('native Map representation: ' + row.id, () => {
  if (row.kind === 'prototype-spoof') {
    const spoof = Object.create(Map.prototype);
    assert.equal(types.isMap(spoof), false);
    assert.throws(() => encode(spoof), { code: row.expected.reason });
    assert.throws(() => coseJWK(spoof), { code: 'CBOR_FIELD_1' });
    return;
  }
  const input = row.kind === 'nested'
    ? runInNewContext('new Map([["k", new Map([[1, "a"]])]])')
    : runInNewContext('new Map([["b", 2], ["a", 1]])');
  assert(types.isMap(input));
  assert.equal(input instanceof Map, false);
  const wire = Buffer.from(row.wire, 'hex');
  assert.deepEqual(encode(input), wire);
  assert.deepEqual(encode(decode(wire)), wire);
});

test('cross-context native EC2 Map is accepted by the public key converter', () => {
  const point = Object.fromEntries(Object.entries(ec2.point).map(([name, hex]) => [name, Buffer.from(hex, 'hex')]));
  const selected = { kty: 'EC', crv: 'P-256', x: point.x.toString('base64url'),
    y: point.y.toString('base64url') };
  const input = runInNewContext('new Map(entries)', {
    entries: [[1, 2], [-1, 1], [-2, point.x], [-3, point.y]],
  });
  assert(types.isMap(input));
  assert.equal(input instanceof Map, false);
  assert.deepEqual(encode(input), Buffer.from(ec2.cases[0].wire, 'hex'));
  assert.deepEqual(coseJWK(input), selected);
});

test('cross-context native AKP Map retains the selected ML-DSA-65 key', () => {
  const credential = decode(Buffer.from(pqc.base.credential, 'hex'));
  const mso = unembed(decode(get(credential, 'issuerAuth')[2]));
  const selected = get(get(mso, 'deviceKeyInfo'), 'deviceKey');
  const input = runInNewContext('new Map(entries)', { entries: [...selected] });
  assert(types.isMap(input));
  assert.equal(input instanceof Map, false);
  assert.deepEqual(encode(input), encode(selected));
  assert.deepEqual(coseJWK(input), coseJWK(selected));
});
