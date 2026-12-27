import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { prepareDocumentSignature } from '../reference/base.mjs';
import { encode, Tag } from '../reference/cbor.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { certificateExtension as ext } from './pqc-certificate.mjs';
import { at, certify, chainedLeafOf, claims, credential, hex, ISSUER, keys, leafOf, LIST_URI, names, plain, signed, spki, STATUS_ISSUER, statusOf,
  upperOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Each certificate name has a twin with `critical-` before it: the same key and names, and one more critical extension that no verifier knows.
const others = [ext.example(true)], certificates = { root: hex(plain.root) };
const twins = (name, make) => { certificates[name] = hex(make({})); certificates['critical-' + name] = hex(make({ others })); };
const point = changes => certify({ key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true, ...changes });
twins('leaf', leafOf);
twins('chained-leaf', chainedLeafOf);
twins('intermediate', upperOf);
twins('trust-point', point);
// Here cA has a written FALSE, which DER does not allow.
twins('malformed-leaf', changes => leafOf({ constraints: [ext.basicConstraints('FALSE')], ...changes }));
twins('status', statusOf);
twins('chained-status', changes => statusOf({ signer: keys.upper, issuer: names.upper, ...changes }));
twins('point-status', changes => statusOf({ signer: keys.point, issuer: names.point, ...changes }));

// Entry 0 of a one-bit list is not set. Entry 1 and the last entry, 31, are set. With two bits, entry n has the value n.
const ONE_BIT = [2, 0, 0, 0x80], TWO_BITS = [0xe4], LISTED = Buffer.from('6c6973746564', 'hex'), UNLISTED = Buffer.from('6f74686572', 'hex');
const part = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
function jwt({ signer = keys.status, iss = STATUS_ISSUER, exp = at + 300, ttl = 300, bits = 1, list = ONE_BIT } = {}) {
  const input = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss, sub: LIST_URI, iat: at, exp, ttl,
    status_list: { bits, lst: deflateSync(Buffer.from(list)).toString('base64url') } });
  return input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
}
// The encoder writes no byte string keys, so a map that has them is joined from encoded parts.
const rawMap = pairs => Buffer.concat([Buffer.from([0xa0 + pairs.length]), ...pairs.flat()]);
function cwt(type, label, list) {
  const header = encode(new Map([[1, -49], [16, type]]));
  const body = rawMap([...[[1, STATUS_ISSUER], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300]].map(pair => pair.map(value => encode(value))), [encode(label), list]]);
  return hex(encode(new Tag(18, [header, new Map(), body, signed(keys.status, header, body)])));
}
const tokens = { jwt: jwt(), 'jwt-exp-200': jwt({ exp: at + 200 }), 'jwt-ttl-200': jwt({ ttl: 200 }), 'jwt-two-bits': jwt({ bits: 2, list: TWO_BITS }),
  'jwt-other-signer': jwt({ signer: keys.other }), 'jwt-document-signer': jwt({ signer: keys.leaf, iss: LIST_URI }),
  cwt: cwt(279, 65533, encode(new Map([['bits', 1], ['lst', deflateSync(Buffer.from(ONE_BIT))]]))),
  identifiers: cwt('application/identifierlist+cwt', 65530, rawMap([[encode('identifiers'), rawMap([[encode(LISTED), encode(new Map())]])]])) };

// `status` and `authorizeCalls` are the results with the critical extension, `control` has those of the same input with the twins without it.
const OVERALL = { GOOD: 'VALID', SUSPENDED: 'INDETERMINATE', STALE: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE', UNSUPPORTED: 'UNSUPPORTED', REVOKED: 'INVALID', INVALID: 'INVALID' };
const cases = [];
const add = (id, input, status, authorizeCalls, control, controlCalls = authorizeCalls && 1) => cases.push({ id: 'pqc-status-critical-extension-' + id, ...input,
  expected: { overall: OVERALL[status] }, status, authorizeCalls, control: { status: control, authorizeCalls: controlCalls } });
const DIRECT = { certificate: 'critical-leaf', statusCertificate: 'status' }, STATUS_LEAF = { certificate: 'leaf', statusCertificate: 'critical-status' };
const entries = [['listed', 1, 'REVOKED'], ['unlisted', 0, 'GOOD']];
for (const token of ['jwt', 'cwt', 'identifiers']) for (const [name, idx, control] of entries) {
  const input = { token, reference: token === 'identifiers' ? { id: hex(idx ? LISTED : UNLISTED) } : { idx } };
  add(`document-leaf-${token}-${name}`, { ...input, ...DIRECT }, idx ? 'REVOKED' : 'UNSUPPORTED', 1, control);
  add(`status-leaf-${token}-${name}`, { ...input, ...STATUS_LEAF }, 'UNSUPPORTED', 0, control, 1);
}
for (const [name, idx, control] of entries) {
  const reference = { idx }, chained = { reference, certificate: 'chained-leaf' }, pointed = { ...chained, token: 'cwt', trustPoint: 'trust-point', statusCertificate: 'point-status' };
  add('shared-intermediate-' + name, { ...chained, token: 'jwt', intermediate: 'critical-intermediate', statusCertificate: 'chained-status' }, 'UNSUPPORTED', 0, control, 1);
  add('document-intermediate-' + name, { ...pointed, intermediate: 'critical-intermediate' }, idx ? 'REVOKED' : 'UNSUPPORTED', 1, control);
  add('trust-point-' + name, { ...pointed, intermediate: 'intermediate', trustPoint: 'critical-trust-point' }, 'UNSUPPORTED', 0, control, 1);
  add('intermediate-as-trust-point-' + name, { ...chained, token: 'cwt', intermediate: 'critical-intermediate', trustPoint: 'critical-intermediate',
    statusCertificate: 'chained-status' }, 'UNSUPPORTED', 0, control, 1);
  add('default-mode-' + name, { reference, token: 'jwt-document-signer', certificate: 'critical-leaf' }, 'UNSUPPORTED', 0, control, 0);
}
const listed = { token: 'jwt', reference: { idx: 1 }, ...DIRECT };
add('both-leaves', { ...listed, statusCertificate: 'critical-status' }, 'UNSUPPORTED', 0, 'REVOKED', 1);
for (const [id, change, status, control] of [
  ['authorize-false', { authorize: 'false' }, 'UNSUPPORTED', 'INVALID'], ['authorize-one', { authorize: '1' }, 'UNSUPPORTED', 'INVALID'],
  ['authorize-throws', { authorize: 'throws' }, 'UNSUPPORTED', 'INVALID'],
  ['before-exp', { token: 'jwt-exp-200', knowledgeTime: at + 199 }, 'REVOKED', 'REVOKED'], ['at-exp', { token: 'jwt-exp-200', knowledgeTime: at + 200 }, 'UNSUPPORTED', 'STALE'],
  ['before-ttl', { token: 'jwt-ttl-200', knowledgeTime: at + 199 }, 'REVOKED', 'REVOKED'], ['at-ttl', { token: 'jwt-ttl-200', knowledgeTime: at + 200 }, 'UNSUPPORTED', 'STALE'],
  ['at-iat', { stateTime: at }, 'REVOKED', 'REVOKED'], ['before-iat', { stateTime: at - 1 }, 'UNSUPPORTED', 'UNKNOWN'],
  ['last-entry', { reference: { idx: 31 } }, 'REVOKED', 'REVOKED'], ['after-last-entry', { reference: { idx: 32 } }, 'UNSUPPORTED', 'INVALID'],
  ...[['good', 'UNSUPPORTED', 'GOOD'], ['revoked', 'REVOKED', 'REVOKED'], ['suspended', 'UNSUPPORTED', 'SUSPENDED'], ['unregistered', 'UNSUPPORTED', 'UNSUPPORTED']]
    .map(([id, status, control], idx) => ['two-bits-' + id, { token: 'jwt-two-bits', reference: { idx }, statusTypes: 'REGISTERED' }, status, control])])
  add(id, { ...listed, ...change }, status, 1, control);
add('token-of-another-signer', { ...listed, token: 'jwt-other-signer' }, 'INVALID', 0, 'INVALID', 0);
add('malformed-leaf', { ...listed, certificate: 'critical-malformed-leaf' }, 'INVALID', 0, 'INVALID', 0);

// The complete entries judge the path of the document certificate first and do not ask for the status.
const document = Buffer.from('Critical extension fixture.\n'), transcript = encode([null, null, ['critical-extension-challenge']]);
const data = claims({ status: { status_list: { uri: LIST_URI, idx: 1 } } });
const refused = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' }, revoked = { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' };
for (const [id, certificate, intermediate, statusCertificate, expected] of [['leaf', 'critical-leaf', undefined, 'status', refused], ['leaf-control', 'leaf', undefined, 'status', revoked],
  ['intermediate', 'chained-leaf', 'critical-intermediate', 'chained-status', refused], ['intermediate-control', 'chained-leaf', 'intermediate', 'chained-status', revoked]]) {
  const value = credential({ data, certificate: Buffer.from(certificates[certificate], 'hex'), ...(intermediate ? { chain: [Buffer.from(certificates[intermediate], 'hex')] } : {}) });
  const prepared = prepareDocumentSignature(document, { credential: value, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-status-critical-extension-complete-' + id, complete: true, token: 'jwt', certificate, ...(intermediate ? { intermediate } : {}), statusCertificate, expected,
    credential: hex(value), signature: hex(prepared.finish(sign(null, prepared.tbs, keys.document.privateKey))) });
}
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: keys.holder.publicKey, credentialCheck: 'NOT_CHECKED' });

writeFileSync(new URL('../vectors/pqc-status-critical-extension.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-critical-extension',
  scope: 'Synthetic ML-DSA-65 status evidence for a document or status certificate with an unprocessed critical extension, with the results of the same input without that extension; every signature is mathematically valid except in the case of another token signer',
  base: { stateTime: at + 5, knowledgeTime: at + 10, statusURI: LIST_URI, issuer: ISSUER, statusIssuer: STATUS_ISSUER, documentPublicKey: hex(spki(keys.document.publicKey)),
    holderPublicKey: hex(spki(keys.holder.publicKey)), document: hex(document), sessionTranscript: hex(transcript), deviceSigned: hex(proof.finish(sign(null, proof.tbs, keys.holder.privateKey))) },
  certificates, tokens, cases,
}, null, 2) + '\n');
