import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { coseJWK, coseKey, decode, encode, encodeBounded, Tag, unembed } from './cbor.mjs';

const refuses = (name, code, run) => test('CBOR refuses ' + name, () => assert.throws(run, { code, overall: 'INVALID' }));
const nested = depth => { let value = 1; while (depth--) value = [value]; return value; };
const bytes = value => Buffer.from(value, 'hex');
const change = (source, key, value) => new Map([...source, [key, value]]);

for (const [form, write] of Object.entries({ encode, encodeBounded })) {
  refuses('200 nested arrays, ' + form, 'CBOR_DEPTH', () => write(nested(200)));
  refuses('an integer that is not safe, ' + form, 'CBOR_INTEGER', () => write(2 ** 53));
}
refuses('a negative tag', 'CBOR_RANGE', () => encode(new Tag(-1, 1)));
test('both encoders write true and false', () => {
  for (const write of [encode, encodeBounded]) assert.equal(write([true, false]).toString('hex'), '82f5f4');
});
refuses('60000 tagged items', 'CBOR_LIMIT', () => encodeBounded(Array.from({ length: 60000 }, () => new Tag(24, 1))));
refuses('text with a lone surrogate', 'CBOR_TEXT', () => encodeBounded('\ud800'));
refuses('an array as a map key', 'CBOR_MAP_KEY', () => encodeBounded(new Map([[[1], 1]])));
refuses('one map key as number and bigint', 'CBOR_DUPLICATE', () => encodeBounded(new Map([[1, 1], [1n, 2]])));
refuses('a size limit that is a fraction', 'CBOR_SIZE', () => encodeBounded(1, 1.5));

refuses('32 nested arrays', 'CBOR_LIMIT', () => decode(bytes('81'.repeat(32) + '01')));
test('CBOR reads 31 nested arrays', () => assert.deepEqual(decode(bytes('81'.repeat(31) + '01')), nested(31)));
refuses('simple value 0', 'CBOR_SIMPLE', () => decode(bytes('e0')));
refuses('a cut length', 'CBOR_TRUNCATED', () => decode(bytes('18')));
refuses('an array of 2^64 - 1 items', 'CBOR_LENGTH', () => decode(bytes('9bffffffffffffffff')));
refuses('a cut array', 'CBOR_ITEM_BUDGET', () => decode(bytes('8201')));
refuses('a cut map', 'CBOR_ITEM_BUDGET', () => decode(bytes('a101')));
// 50,000 distinct keys with their values are 100,000 items; the map itself is one more.
const key = i => i < 24 ? Buffer.from([i]) : i < 256 ? Buffer.from([0x18, i]) : Buffer.from([0x19, i >> 8, i & 0xff]);
refuses('a map of 50000 entries', 'CBOR_ITEM_BUDGET', () => decode(Buffer.concat([bytes('b9c350'),
  ...Array.from({ length: 50000 }, (_, i) => Buffer.concat([key(i), Buffer.from([1])]))])));

for (const [name, value] of Object.entries({ 'an object with the members of a tag': { tag: 24, value: bytes('01') },
  'tag 18': new Tag(18, bytes('01')), 'a Uint8Array in tag 24': new Tag(24, new Uint8Array([1])) }))
  refuses(name + ' as embedded CBOR', 'CBOR_EMBEDDED', () => unembed(value));

// A public P-256 key; the component keeps it only to read historical credentials.
const p256 = { kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY', y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' };
const akp = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
for (const [name, jwk, code] of [['another member', { ...akp, use: 'sig' }, 'COSE_KEY'], ['another curve', { ...p256, crv: 'P-384' }, 'COSE_KEY'],
  ['another key type', { ...p256, kty: 'other' }, 'COSE_KEY'], ['a private member', { ...p256, d: 'x' }, 'COSE_KEY'],
  ['a number as coordinate', { ...p256, x: 5 }, 'COSE_BASE64URL'],
  ['unused bits in a coordinate', { ...p256, x: p256.x.slice(0, -1) + 'Z' }, 'COSE_BASE64URL']])
  refuses('a JWK with ' + name, code, () => coseKey(jwk));
const cose = coseKey(p256);
for (const [name, value] of [['another curve', change(cose, -1, 2)], ['another key type', change(cose, 1, 1)],
  ['a private member', change(cose, -4, Buffer.alloc(32))]])
  refuses('a COSE_Key with ' + name, 'COSE_KEY', () => coseJWK(value));
