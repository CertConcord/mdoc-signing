import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { at, hex, keys, LIST_URI, plain } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Status JWTs under the document signer. The cases stand in pairs: one is at a limit, the other one second or one octet past it.
const tokens = {}, cases = [];
const b64 = value => Buffer.from(value).toString('base64url');
const zlib = octets => deflateSync(Buffer.alloc(octets), { level: 9 });
// `members` is JSON text with which the claims start.
function jwt({ claims = {}, list = zlib(4), members = '' } = {}) {
  const body = JSON.stringify({ iss: LIST_URI, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300, ...claims,
    status_list: { bits: 1, lst: b64(list) } });
  const input = b64('{"alg":"ML-DSA-65","typ":"statuslist+jwt"}') + '.' + b64('{' + members + body.slice(1));
  return input + '.' + b64(sign(null, Buffer.from(input), keys.leaf.privateKey));
}
const OVERALL = { GOOD: 'VALID', INVALID: 'INVALID', STALE: 'INDETERMINATE' };
function add(id, status, change, { stateTime = at + 5, knowledgeTime = at + 10 } = {}) {
  const evidence = change ? jwt(change) : tokens.plain;
  const name = change ? id : 'plain';
  tokens[name] = evidence;
  cases.push({ id: 'pqc-status-limit-' + id, evidence: name, stateTime, knowledgeTime, status, expected: { overall: OVERALL[status] } });
}
tokens.plain = jwt();
const now = { stateTime: at, knowledgeTime: at };
add('ttl-300', 'GOOD');
add('ttl-301', 'INVALID', { claims: { ttl: 301 } });
add('lifetime-300', 'GOOD', { claims: { exp: at + 300 } });
add('lifetime-301', 'INVALID', { claims: { exp: at + 301 } });
add('issued-at-knowledge-time', 'GOOD', undefined, now);
add('issued-after-knowledge-time', 'INVALID', { claims: { iat: at + 1 } }, now);
add('state-time-last-second', 'GOOD', undefined, { stateTime: at + 299, knowledgeTime: at + 299 });
// knowledgeTime is not before stateTime, so a stateTime at exp always has a stale token.
add('state-time-at-expiration', 'STALE', undefined, { stateTime: at + 300, knowledgeTime: at + 300 });
add('state-time-at-knowledge-time', 'GOOD', undefined, { stateTime: at + 10 });
add('state-time-after-knowledge-time', 'INVALID', undefined, { stateTime: at + 11 });
add('list-1-mib', 'GOOD', { list: zlib(1024 * 1024) });
add('list-1-mib-and-one-octet', 'INVALID', { list: zlib(1024 * 1024 + 1) });
// Unselected claims whose JSON needs each branch of a strict reader.
add('claim-escaped-quote', 'GOOD', { members: '"other":"a\\"b",' });
add('claim-escaped-line-feed', 'GOOD', { members: '"other":"a\\nb",' });
add('claim-empty-object', 'GOOD', { members: '"other":{},' });
add('claim-empty-array', 'GOOD', { members: '"other":[],' });

writeFileSync(new URL('../vectors/pqc-status-limits.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-limits',
  scope: 'Synthetic ML-DSA-65 status JWTs at and just past the limits of ttl, lifetime, issue time, state time and list size, and tokens with unselected claims; every signature is mathematically valid',
  selectedURI: LIST_URI, index: 0, certificate: hex(plain.leaf), tokens, cases,
}, null, 2) + '\n');
