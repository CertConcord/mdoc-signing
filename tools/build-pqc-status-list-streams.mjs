import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { encode, Tag } from '../reference/cbor.mjs';
import { at, hex, ISSUER, keys, leafOf, LIST_URI, plain, signed } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The DEFLATE streams are written here bit by bit, because no compressor writes a distance beyond the window that it declares.
const adler32 = data => {
  let a = 1, b = 0;
  for (const octet of data) { a = (a + octet) % 65521; b = (b + a) % 65521; }
  return Buffer.from([b >> 8, b, a >> 8, a]);
};
// First symbol, size and first code of each range of the fixed literal and length codes.
const FIXED = [[0, 8, 0x30], [144, 9, 0x190], [256, 7, 0], [280, 8, 0xc0]];
// The code lengths 0, 1 and 2 and the repeat code 18, each with a code of two bits.
const LENGTHS = { 0: 0, 1: 1, 2: 2, 18: 3 };
class Deflate {
  octets = []; used = 0; output = [];
  // Numbers are written from the lowest bit, codes from the highest.
  number(value, size) {
    for (let i = 0; i < size; i++, this.used++) {
      if (this.used % 8 === 0) this.octets.push(0);
      this.octets[this.used >> 3] |= (value >> i & 1) << this.used % 8;
    }
    return this;
  }
  code(value, size) { while (size--) this.number(value >> size & 1, 1); return this; }
  fixed(symbol) { const [first, size, code] = FIXED.findLast(([start]) => symbol >= start); return this.code(code + symbol - first, size); }
  block(type, last = 1) { return this.number(last, 1).number(type, 2); }
  literals(...octets) { for (const octet of octets) this.fixed(octet).output.push(octet); return this; }
  copy(length, distance) { for (let i = 0; i < length; i++) this.output.push(this.output.at(-distance) ?? 0); return this; }
  // Only the lengths 3 to 10 and 258.
  match(length, distance) {
    let base = 1, code = 0, extra = 0;
    while (distance >= base + 2 ** extra) { base += 2 ** extra; code++; extra = Math.max(0, (code >> 1) - 1); }
    return this.fixed(length === 258 ? 285 : 254 + length).code(code, 5).number(distance - base, extra).copy(length, distance);
  }
  zeros(count) {
    const end = this.output.length + count;
    if (count) this.literals(0);
    while (end - this.output.length >= 258) this.match(258, 1);
    while (this.output.length < end) this.literals(0);
    return this;
  }
  end() { return this.fixed(256); }
  // The header of a dynamic block with 257 literal and length codes.
  dynamic(distances) {
    this.block(2).number(0, 5).number(distances - 1, 5).number(14, 4);
    for (const symbol of [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1]) this.number(symbol in LENGTHS ? 2 : 0, 3);
    return this;
  }
  lengths(...values) { for (const value of values) this.code(LENGTHS[value], 2); return this; }
  noCodes(count) { return this.lengths(18).number(count - 11, 7); }
  // `window` is the size that the header declares.
  zlib(window = 32768, flags = 0) {
    const head = Math.log2(window) - 8 << 4 | 8;
    return Buffer.concat([Buffer.from([head, flags + 31 - ((head << 8) + flags) % 31]), Buffer.from(this.octets), adler32(this.output)]);
  }
}
// `before` octets, then a match of three octets at `distance` that writes 02 00 80 again. All other octets are 0.
const matched = (before, distance) => new Deflate().block(1).zeros(before - distance).literals(2, 0, 0x80).zeros(distance - 3).match(3, distance).end();
// 02 00 00 in a dynamic block with `count` distance code lengths, all 0.
const distanceLengths = count => {
  const stream = new Deflate().dynamic(count).lengths(1, 0, 2).noCodes(138).noCodes(115).lengths(2, ...Array(count).fill(0));
  stream.code(2, 2).code(0, 1).code(0, 1).code(3, 2).output.push(2, 0, 0);
  return stream;
};
// 02 00 00 in a fixed block, then an empty block whose only literal or length code is the end of the block.
const single = () => new Deflate().block(1, 0).literals(2, 0, 0).end().dynamic(1).noCodes(138).noCodes(118).lengths(1, 0).code(0, 1);
// The octet 02 and a match at distance 1 with the length code 284 and its extra bits.
const longest = extra => new Deflate().block(1).literals(2).fixed(284).number(extra, 5).code(0, 5).copy(227 + extra, 1).end();

const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const jwt = lst => {
  const input = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss: LIST_URI, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300,
    status_list: { bits: 1, lst: lst.toString('base64url') } });
  return input + '.' + sign(null, Buffer.from(input), keys.leaf.privateKey).toString('base64url');
};
const cwt = lst => {
  const header = encode(new Map([[1, -49], [16, 279]]));
  const body = encode(new Map([[1, LIST_URI], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300], [65533, new Map([['bits', 1], ['lst', lst]])]]));
  return hex(encode(new Tag(18, [header, new Map(), body, signed(keys.leaf, header, body)])));
};
// Bit 0 of the octet at `position` is not set and bit 1 is set. In the streams with a match, the match writes this octet.
const cases = [];
const add = (id, stream, position, read = true, formats = ['jwt']) => {
  for (const format of formats) cases.push({ id: `pqc-status-list-streams-${id}${format === 'cwt' ? '-cwt' : ''}`, format, evidence: { jwt, cwt }[format](stream),
    entries: [[position * 8, read ? 'GOOD' : 'INVALID'], [position * 8 + 1, read ? 'REVOKED' : 'INVALID']], expected: { overall: read ? 'VALID' : 'INVALID' } });
};
const both = ['jwt', 'cwt'];
for (let window = 256; window <= 32768; window *= 2) {
  add(`window-${window}-within`, matched(32768, window).zlib(window), 32768);
  if (window < 32768) add(`window-${window}-beyond`, matched(32768, window + 1).zlib(window), 32768, true, window === 16384 ? both : ['jwt']);
}
// The runtime writes the output in parts of 16384 octets.
for (const before of [16381, 16382, 16383, 16384, 16385]) add(`window-256-after-${before}`, matched(before, 257).zlib(256), before, true, both);
for (const before of [16385, 49153]) add(`window-16384-after-${before}`, matched(before, 16385).zlib(16384), before, true, both);
add('largest-distance', matched(32768, 32768).zlib(256), 32768);
const control = matched(100, 100), dictionary = control.zlib(32768, 32);
add('first-octet', control.zlib(), 100);
add('before-first-octet', new Deflate().block(1).literals(2, 0, 0x80).zeros(97).match(3, 101).end().zlib(), 100, false);
add('cinfo-8', control.zlib(65536), 100, false);
add('dictionary', Buffer.concat([dictionary.subarray(0, 2), Buffer.from([0, 0, 0, 1]), dictionary.subarray(2)]), 100, false);
add('trailing-octet', Buffer.concat([control.zlib(), Buffer.alloc(1)]), 100, false);
for (const count of [30, 31, 32]) add(`distance-lengths-${count}`, distanceLengths(count).zlib(), 0, count === 30);
for (const extra of [30, 31]) add(`length-284-extra-${extra}`, longest(extra).zlib(), 227 + extra);
add('single-length-code', single().zlib(), 0);

writeFileSync(new URL('../vectors/pqc-status-list-streams.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-list-streams',
  scope: 'Synthetic ML-DSA-65 status lists in hand-written zlib streams, with the result of an entry that is not set and of an entry that is set; every signature is mathematically valid',
  base: { stateTime: at + 5, knowledgeTime: at + 10, statusURI: LIST_URI, issuer: ISSUER, certificate: hex(leafOf()), trustAnchor: hex(plain.root) },
  cases,
}, null, 2) + '\n');
