import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { encode } from '../reference/cbor.mjs';
import { at, hex, ISSUER, keys, LIST_URI, plain, STATUS_ISSUER, statusOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Status tokens of an external status issuer at the limits of the time rules and of the JSON reader, and just past them.
const AUDIENCE = 'https://verifier.example/', b64 = value => Buffer.from(value).toString('base64url');
const lst = deflateSync(Buffer.alloc(4)), tokens = {}, cases = [];
const claimsOf = changes => ({ iss: STATUS_ISSUER, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1, lst: b64(lst) }, ...changes });
function jwt(text) {
  const input = b64('{"alg":"ML-DSA-65","typ":"statuslist+jwt"}') + '.' + b64(text);
  return input + '.' + b64(sign(null, Buffer.from(input), keys.status.privateKey));
}
const OVERALL = { GOOD: 'VALID', INVALID: 'INVALID', STALE: 'INDETERMINATE' };
function add(id, status, token, request = {}) {
  tokens[id] = token;
  cases.push({ id: 'pqc-status-boundary-' + id, format: 'jwt', evidence: id, ...request, status, expected: { overall: OVERALL[status] } });
}
const claims = (id, status, changes, request) => add(id, status, jwt(JSON.stringify(claimsOf(changes))), request);
claims('control', 'GOOD', {});
claims('nbf-zero', 'GOOD', { nbf: 0 });
claims('nbf-negative', 'INVALID', { nbf: -1 });
claims('ttl-one', 'GOOD', { ttl: 1 }, { stateTime: at, knowledgeTime: at });
claims('ttl-fraction', 'INVALID', { ttl: 299.5 });
claims('exp-is-iat', 'INVALID', { exp: at });
claims('before-iat-plus-ttl', 'GOOD', { ttl: 299 }, { knowledgeTime: at + 298 });
claims('at-iat-plus-ttl', 'STALE', { ttl: 299 }, { knowledgeTime: at + 299 });
claims('audience-one-character', 'GOOD', { aud: 'a' }, { selectedAudience: 'a' });
claims('audience-list-of-one', 'GOOD', { aud: [AUDIENCE] });

// JSON forms with the same meaning, and the depth of the values. The claims object itself has depth 0.
add('white-space', 'GOOD', jwt(JSON.stringify(claimsOf(), null, '\t').replaceAll('\n', '\r\n') + ' '));
const member = (id, status, value) => add(id, status, jwt(JSON.stringify(claimsOf()).slice(0, -1) + ',"other":' + value + '}'));
member('escape-before-quote', 'GOOD', '"\\u0061"');
member('space-in-string', 'GOOD', '"a b"');
for (const [name, open, close] of [['array', '[', ']'], ['object', '{"a":', '}']])
  for (const [count, status] of [[30, 'GOOD'], [31, 'INVALID']])
    member(`${name}-depth-${count + 1}`, status, open.repeat(count) + '1' + close.repeat(count));

// The CBOR reader refuses every floating-point number, so a CWT with a fractional ttl fails before the ttl rule.
function cwt(ttl) {
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt']]));
  const entry = (key, value) => Buffer.concat([encode(key), Buffer.isBuffer(value) ? value : encode(value)]);
  const payload = Buffer.concat([Buffer.from([0xa6]), entry(1, STATUS_ISSUER), entry(2, LIST_URI), entry(4, at + 300), entry(6, at),
    entry(65533, { bits: 1, lst }), entry(65534, ttl)]);
  const signature = sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), keys.status.privateKey);
  return hex(Buffer.concat([Buffer.from([0xd2]), encode([header, new Map(), payload, signature])]));
}
const half = Buffer.alloc(9);
half[0] = 0xfb; half.writeDoubleBE(299.5, 1);
add('cwt-control', 'GOOD', cwt(299), { format: 'cwt' });
add('cwt-ttl-fraction', 'INVALID', cwt(half), { format: 'cwt' });

writeFileSync(new URL('../vectors/pqc-status-boundaries.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-boundaries',
  scope: 'Synthetic ML-DSA-65 status tokens of an external status issuer at the limits of the time rules and of the JSON reader, and just past them; every signature is mathematically valid',
  base: { stateTime: at + 5, knowledgeTime: at + 10, issuer: ISSUER, statusIssuer: STATUS_ISSUER, selectedURI: LIST_URI, selectedAudience: AUDIENCE },
  certificates: { root: hex(plain.root), 'document-leaf': hex(plain.leaf), 'status-leaf': hex(statusOf()) }, tokens, cases,
}, null, 2) + '\n');
