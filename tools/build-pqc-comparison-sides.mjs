import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, embedded, encode, Tag, unembed } from '../reference/cbor.mjs';
import { makeDeviceResponse } from '../reference/device-response.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';
import { at, certify, credential, hex, ISSUER, keys, LIST_URI, map, names, pair, plain, rootOf, set, sha, signed, spki, STATUS_ISSUER, statusOf,
  upperOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// A rule that compares a value for equality has a value on each side of it here. Each entry signs after the change.
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const HEADERS = invalid('COSE_HEADERS'), TAG = invalid('CBOR_TAG'), KEY = invalid('COSE_KEY'), PATH = invalid('MDOC_PQC_TRUST_PATH');
const OTHER_KEY = { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_KEY_UNSUPPORTED' };
const certificates = { leaf: hex(plain.leaf), 'chained-leaf': hex(plain.chainedLeaf), root: hex(plain.root) }, cases = [];
const add = (id, entry, expected, more) => cases.push({ id: 'pqc-comparison-side-' + id, entry, ...more, expected });
const complete = (id, expected, change, more) => add(id, 'credential', expected, { certificate: 'leaf', ...more, credential: hex(credential(change)) });
const issued = (id, expected, change) => add(id, 'issuer', expected, { certificate: 'leaf', credential: hex(credential(change)) });

complete('control', VALID);
// No signature covers the unprotected header of issuerAuth.
for (const [name, label] of [['4', 4], ['32', 32], ['34', 34], ['35', 35], ['minus-1', -1], ['text-4', '4']])
  complete('unprotected-label-' + name, HEADERS, { unprotectedHeader: set(label, Buffer.from([1])) });
for (const [tag, expected] of [[0, VALID], [1, TAG], [17, TAG], [18, VALID], [19, TAG], [23, TAG], [24, VALID], [25, TAG]]) {
  const item = embedded(new Map(Object.entries({ digestID: 99, random: sha('sha256', 'tagged value'), elementIdentifier: 'extra', elementValue: new Tag(tag, 1) })));
  issued('element-tag-' + tag, expected, { digests: set(99, sha('sha256', encode(item))),
    nameSpaces: source => new Map([...source].map(([name, items]) => [name, [...items, item]])) });
}
// The members of an EC2 key with another key type or curve.
const point = { x: Buffer.from('axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY', 'base64url'), y: Buffer.from('T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU', 'base64url') };
for (const [name, kty, crv, expected] of [['type-minus-1', -1, 1, KEY], ['type-0', 0, 1, KEY], ['type-0-curve-2', 0, 2, KEY], ['type-4', 4, 1, KEY],
  ['type-text-2', '2', 1, KEY], ['type-1', 1, 1, OTHER_KEY], ['type-3', 3, 1, OTHER_KEY], ['curve-0', 2, 0, OTHER_KEY], ['curve-2', 2, 2, OTHER_KEY]])
  issued('device-key-' + name, expected, { mso: set('deviceKeyInfo', map({ deviceKey: new Map([[1, kty], [-1, crv], [-2, point.x], [-3, point.y]]) })) });
for (const [name, text, reason] of [['9999', '9999-12-31T23:59:59Z', 'MDOC_EXPIRED'], ['10000', '+010000-01-01T00:00:00Z', 'MDOC_TIME']])
  issued('valid-until-year-' + name, invalid(reason), { validity: set('validUntil', new Tag(0, text)) });
{
  const value = decode(credential()), items = value.get('nameSpaces').get(SIGNING_NAMESPACE);
  items[1] = embedded(set('digestID', 0)(unembed(items[1])));
  add('digest-id-repeated-and-digest-wrong', 'issuer', invalid('MDOC_ITEM'), { certificate: 'leaf', credential: hex(encode(value)) });
}
{
  const other = pair('ml-dsa-87'), broken = { certificate: plain.chainedLeaf, chain: [Buffer.from([1])] };
  certificates['root-87'] = hex(rootOf({ key: other, signer: other }));
  complete('anchor-other-parameter-set', PATH, {}, { trustAnchor: 'root-87' });
  complete('anchor-other-parameter-set-and-broken-intermediate', PATH, broken, { certificate: 'chained-leaf', trustAnchor: 'root-87' });
  complete('broken-intermediate', invalid('MDOC_CERTIFICATE'), broken, { certificate: 'chained-leaf' });
}

// basicConstraints whose fields have another tag than BOOLEAN and INTEGER.
const element = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag, value.length]), value]);
};
const TRUE = [1, 1, 0xff], extension = (id, value) => element(0x30, element(0x06, [0x55, 0x1d, id]), TRUE, element(0x04, value));
let serial = 15000;
function constrained(name, ...fields) {
  const value = syntheticPqcCertificate({ subjectKey: keys.leaf.publicKey, signerKey: keys.root.privateKey, subject: names.leaf, issuer: names.root,
    serial: ++serial, at, extensions: [extension(0x13, element(0x30, ...fields)), extension(0x0f, [3, 2, 7, 0x80])] });
  certificates[name] = hex(value);
  return value;
}
complete('signer-constraints-tag-0', PATH, { certificate: constrained('signer-constraints-tag-0', [0, 1, 0]) }, { certificate: 'signer-constraints-tag-0' });
for (const [name, expected, ...fields] of [['integer', VALID, [2, 1, 5]], ...Object.entries({ 'tag-0-true': [[0, 1, 0xff]], 'tag-0-number': [[0, 1, 5]],
  'tag-3': [[3, 1, 5]], 'tag-10': [[10, 1, 5]], 'two-booleans': [TRUE, TRUE] }).map(([id, value]) => [id, invalid('MDOC_CERTIFICATE_ENCODING'), ...value])]) {
  const id = 'issuance-constraints-' + name;
  constrained(id, ...fields);
  add(id, 'issuance', expected, { certificate: id });
}

// The parser says that a certificate is not a CA when the value of another extension that it knows cannot be read.
// The value of subjectKeyIdentifier is an OCTET STRING here, or a NULL.
{
  const identifier = value => [element(0x30, element(0x06, [0x55, 0x1d, 14]), element(0x04, value))];
  const token = encode(new Map([[1, STATUS_ISSUER], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300],
    [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.alloc(4))]])]]));
  const header = encode(new Map([[1, -49], [16, 279]])), evidence = hex(encode(new Tag(18, [header, new Map(), token, signed(keys.status, header, token)])));
  certificates['shared-status'] = hex(statusOf({ signer: keys.upper, issuer: names.upper }));
  certificates['point-status'] = hex(statusOf({ signer: keys.point, issuer: names.point }));
  for (const [name, value, path, status] of [['readable', [4, 1, 1], VALID, 'GOOD'], ['unreadable', [5, 0], PATH, 'INVALID']]) {
    const others = identifier(value), upper = upperOf({ others }), id = name + '-key-identifier', expected = { overall: status === 'GOOD' ? 'VALID' : 'INVALID' };
    certificates['intermediate-' + id] = hex(upper);
    certificates['point-' + id] = hex(certify({ key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true, others }));
    complete('intermediate-' + id, path, { certificate: plain.chainedLeaf, chain: [upper] }, { certificate: 'chained-leaf' });
    add('status-intermediate-' + id, 'status', expected, { status, evidence, certificate: 'chained-leaf', intermediate: 'intermediate-' + id, statusCertificate: 'shared-status' });
    add('status-trust-point-' + id, 'status', expected, { status, evidence, certificate: 'leaf', trustPoint: 'point-' + id, statusCertificate: 'point-status' });
  }
}

const document = Buffer.from('Comparison side fixture.\n'), subject = credential();
{
  const prepared = prepareDocumentSignature(document, { credential: subject, publicKey: keys.document.publicKey, documentPayload: 'HASH_ENVELOPE', credentialCheck: 'NOT_CHECKED' });
  const { value } = decode(prepared.finish(sign(null, prepared.tbs, keys.document.privateKey)));
  const COSE = invalid('MDOC_DOCUMENT_COSE');
  for (const [tag, expected] of [[18, VALID], [0, COSE], [24, COSE], [17, TAG], [19, TAG]])
    add('envelope-tag-' + tag, 'document', expected, { signature: hex(encode(new Tag(tag, value))) });
  add('envelope-untagged', 'document', COSE, { signature: hex(encode(value)) });
}
let deviceSigned;
for (const [count, expected] of [[3, VALID], [2, invalid('MDOC_SESSION_TRANSCRIPT')], [4, invalid('MDOC_SESSION_TRANSCRIPT')]]) {
  const transcript = [null, null, ['comparison-side-challenge'], 1].slice(0, count), header = encode(new Map([[1, -49]])), nameSpaces = embedded(new Map());
  const proof = encode(new Map([['nameSpaces', nameSpaces], ['deviceAuth', new Map([['deviceSignature', [header, new Map(), null,
    signed(keys.holder, header, encode(embedded(['DeviceAuthentication', transcript, SIGNING_NAMESPACE, nameSpaces])))]]])]]));
  if (count === 3) deviceSigned = proof;
  add('transcript-' + count, 'holder', expected, { sessionTranscript: hex(encode(transcript)), deviceSigned: hex(proof) });
}
// `member` is the encoded value of one more member of the response, which the reader passes over.
for (const [name, member, reason] of [['half-0', 'f90000'], ['half-31', 'f9001f'], ['half-32', 'f90020'], ['single-0', 'fa00000000'], ['double-0', 'fb0000000000000000'],
  ['simple-24', 'f818', 'CBOR_SIMPLE'], ['simple-31', 'f81f', 'CBOR_SIMPLE'], ['simple-32', 'f820'], ['simple-255', 'f8ff'],
  ...[[30, 'CBOR_TRUNCATED'], [31, 'CBOR_TRUNCATED'], [32, 'CBOR_LIMIT']].map(([count, code]) => ['open-arrays-' + count, '9f'.repeat(count), code])])
  add('response-' + name, 'response', reason ? invalid(reason) : VALID, { member });

writeFileSync(new URL('../vectors/pqc-comparison-sides.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-comparison-sides',
  scope: 'Synthetic ML-DSA inputs with a value on each side of an equality rule, with controls; every signature is mathematically valid except that a repeated digestID replaces a signed item, and issuer and status policy accept',
  base: { stateTime: at + 5, knowledgeTime: at + 10, statusURI: LIST_URI, issuer: ISSUER, statusIssuer: STATUS_ISSUER,
    documentPublicKey: hex(spki(keys.document.publicKey)), holderPublicKey: hex(spki(keys.holder.publicKey)), document: hex(document), credential: hex(subject), response: hex(makeDeviceResponse({ credential: subject, deviceSigned })) }, certificates, cases,
}, null, 2) + '\n');
