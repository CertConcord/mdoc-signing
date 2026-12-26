import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { makeDocumentApprovalRequest } from '../reference/openid4vp-transaction.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// JSON texts with one added member `extra`. Its value is nested so that the innermost value is at the depth of the id; the object of the
// text has depth 0. The status tokens have valid ML-DSA-65 signatures. The private keys are not stored in the vector corpus.
const at = 1795760000, statusURI = 'https://issuer.example/pq/status/json-depth';
const [root, issuer] = Array.from({ length: 2 }, () => generateKeyPairSync('ml-dsa-65')), hex = value => Buffer.from(value).toString('hex'), part = value => Buffer.from(value).toString('base64url');
const certify = (key, subject, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: root.privateKey, subject, issuer: 'PQ JSON depth root CA', serial, at, ca });
const certificate = certify(issuer, 'PQ JSON depth issuer', 1402, false);
const nested = { array: (n, inner) => '['.repeat(n) + inner + ']'.repeat(n), object: (n, inner) => '{"a":'.repeat(n) + inner + '}'.repeat(n) };
const withExtra = (value, extra) => JSON.stringify(value).slice(0, -1) + ',"extra":' + extra + '}';

const request = JSON.parse(Buffer.from(makeDocumentApprovalRequest({ credentialIds: ['signing'], document: Buffer.from('Document of the JSON depth vectors') }), 'base64url'));
const lists = { good: Buffer.alloc(4), revoked: Buffer.from([1, 0, 0, 0]) };
function token(list, place, extra) {
  const parts = { header: { alg: 'ML-DSA-65', typ: 'statuslist+jwt' }, claims: { iss: statusURI, sub: statusURI, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: part(deflateSync(lists[list])) } } };
  const input = ['header', 'claims'].map(name => part(name === place ? withExtra(parts[name], extra) : JSON.stringify(parts[name]))).join('.');
  return input + '.' + sign(null, Buffer.from(input), issuer.privateKey).toString('base64url');
}

const data = { overall: 'INVALID', reason: 'MDOC_TRANSACTION_DATA' }, otherType = { overall: 'UNSUPPORTED', reason: 'MDOC_TRANSACTION_DATA_TYPE' };
const cases = [];
const add = (id, value, expected) => cases.push({ id: 'pqc-json-depth-' + id, ...value, expected });
add('request-control', { request: part(JSON.stringify(request)) }, { overall: 'VALID' });
for (const list of Object.keys(lists)) add('token-control-' + list, { token: token(list) }, list === 'good' ? { overall: 'VALID', status: 'GOOD' } : { overall: 'INVALID', status: 'REVOKED' });
for (const [name, nest] of Object.entries(nested)) for (const [content, inner] of [['number', '0'], ['empty-array', '[]'], ['empty-object', '{}']]) for (const depth of [31, 32]) {
  // The value of `extra` itself is at depth 1.
  const extra = nest(depth - 1, inner), id = `${name}-${content}-${depth}`;
  add('request-other-type-' + id, { request: part(withExtra({ ...request, type: 'org.example.other' }, extra)) }, depth === 31 ? otherType : data);
  add('request-' + id, { request: part(withExtra(request, extra)) }, data);
  for (const place of ['header', 'claims']) add(`token-${place}-${id}`, { token: token('good', place, extra) }, depth === 31 ? { overall: 'VALID', status: 'GOOD' } : { overall: 'INVALID', status: 'INVALID' });
}
for (const depth of [31, 32]) add('token-claims-revoked-' + depth, { token: token('revoked', 'claims', nested.array(depth - 1, '0')) }, { overall: 'INVALID', status: depth === 31 ? 'REVOKED' : 'INVALID' });

writeFileSync(new URL('../vectors/pqc-json-depth.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-json-depth',
  scope: 'The nesting limit of the JSON reader: document approval requests, and synthetic status list tokens with ML-DSA-65 signatures that are all mathematically valid',
  base: { statusURI, stateTime: at, knowledgeTime: at, certificate: hex(certificate) }, cases,
}, null, 2) + '\n');
