import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { encode, Tag } from '../reference/cbor.mjs';
import { algorithmIdentifier, certificateExtension as ext, subjectPublicKeyInfo } from './pqc-certificate.mjs';
import { at, certify, credential, hex, ISSUER, keys, leafOf, LIST_URI, names, plain, rootOf, signed, spki, statusOf,
  STATUS_ISSUER, upperOf, writtenTimes } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus. Every ML-DSA certificate signature holds.
// Each case but the controls has a time in a form that RFC 5280 does not permit, or a signature algorithm field with
// another algorithm than the other field or with an octet too many in the OID, in its length or in that of the SEQUENCE.
const certificates = {}, cases = [];
const save = der => {
  const name = createHash('sha256').update(der).digest('hex').slice(0, 16);
  certificates[name] = hex(der);
  return name;
};
const add = (id, entry, expected, fields) => cases.push({ id: 'pqc-certificate-form-' + id, entry, ...fields, expected });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const PATH = invalid('MDOC_PQC_TRUST_PATH'), KEY = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' };
// `pinned` is the result of the entry that pins one certificate and reads no path, and `inspected` that without a time.
const complete = (id, expected, { leaf = plain.leaf, upper, root = plain.root, pinned = VALID, inspected = pinned, time = at } = {}) => add(id, 'credential', expected, {
  credential: hex(credential({ certificate: leaf, ...(upper ? { chain: [upper] } : {}) })), certificate: save(leaf), trustAnchor: save(root), at: time, pinned, inspected });

// The times of a certificate, with `suffix` in the place of Z in one of them.
const digits = seconds => new Date(seconds * 1000).toISOString().replace(/[-:T]|\.000Z/g, '');
const general = (seconds, suffix = 'Z') => [0x18, digits(seconds) + suffix], utc = (seconds, suffix = 'Z') => [0x17, digits(seconds).slice(2) + suffix];
const from = at - 60, to = at + 86400;
const starting = (der, signer, time) => writtenTimes(der, signer, time, general(to)), ending = (der, signer, time) => writtenTimes(der, signer, general(from), time);
complete('time-control', VALID, { leaf: starting(plain.leaf, keys.root, general(from)) });
complete('time-utc-control', VALID, { leaf: writtenTimes(plain.leaf, keys.root, utc(from), utc(to)) });
const minutes = seconds => [0x17, digits(seconds).slice(2, 12) + '+0000'];
for (const [name, write] of [['fraction', time => general(time, '.5Z')], ['fraction-zero', time => general(time, '.0Z')],
  ['fraction-long', time => general(time, '.123456789Z')], ['offset', time => general(time, '+0000')], ['offset-other', time => general(time - 3600, '-0100')],
  ['fraction-offset', time => general(time, '.5+0000')], ['utc-offset', time => utc(time, '+0000')], ['utc-no-seconds', minutes]]) {
  complete('time-start-' + name, PATH, { leaf: starting(plain.leaf, keys.root, write(from)) });
  complete('time-end-' + name, PATH, { leaf: ending(plain.leaf, keys.root, write(to)) });
}
// The length of a time is not DER.
complete('time-start-length', PATH, { leaf: starting(plain.leaf, keys.root, [...general(from), true]) });
complete('time-end-length', PATH, { leaf: ending(plain.leaf, keys.root, [...general(to), true]) });
// The constructed form of a time: the tag 38 or 37 around the time itself or around an OCTET STRING.
const around = (tag, inner, [, text]) => Buffer.concat([Buffer.from([tag, text.length + 2, inner, text.length]), Buffer.from(text)]);
for (const [name, tag, inner, time] of [['', 0x38, 0x18, general(from)], ['-fraction', 0x38, 0x18, general(from, '.5Z')],
  ['-octets', 0x38, 0x04, general(from, '.5Z')], ['-utc', 0x37, 0x17, utc(from)]])
  complete('time-start-constructed' + name, PATH, { leaf: starting(plain.leaf, keys.root, around(tag, inner, time)) });
complete('time-end-constructed', PATH, { leaf: ending(plain.leaf, keys.root, around(0x38, 0x18, general(to, '.5Z'))) });
// The form comes before an extension that is critical and not processed.
const critical = { others: [ext.example(true)] };
complete('time-critical-extension-control', { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' }, { leaf: leafOf(critical) });
complete('time-critical-extension', PATH, { leaf: starting(leafOf(critical), keys.root, general(from, '.5Z')) });
// The X.509 library cannot read these times, so the comparison of the validity comes first.
const NEVER = invalid('MDOC_CERTIFICATE_VALIDITY');
for (const [name, time] of [['utc-13-digits', [0x17, digits(from).slice(2) + '0Z']], ['15-digits', [0x18, digits(from) + '0Z']]])
  complete('time-start-' + name, NEVER, { leaf: starting(plain.leaf, keys.root, time), pinned: NEVER, inspected: invalid('MDOC_EXPIRED') });
// The credential is valid from `at`. The first certificate is valid half a second later. It is refused for the form of the
// time, before and after that second. An entry that pins it accepts it half a second too early.
const half = starting(plain.leaf, keys.root, general(at, '.5Z'));
complete('time-fraction-at-start', PATH, { leaf: half });
complete('time-fraction-next-second', PATH, { leaf: half, time: at + 1 });
complete('time-whole-second', VALID, { leaf: starting(plain.leaf, keys.root, general(at)) });
const chained = { leaf: plain.chainedLeaf, upper: plain.upper };
complete('time-intermediate-control', VALID, { ...chained, upper: starting(plain.upper, keys.root, general(from)) });
complete('time-intermediate-start', PATH, { ...chained, upper: starting(plain.upper, keys.root, general(from, '.5Z')) });
complete('time-intermediate-end', PATH, { ...chained, upper: ending(plain.upper, keys.root, general(to, '.5Z')) });
// The reference reads the fields of the trust anchor only when its key is not implemented.
complete('time-anchor-start', VALID, { root: starting(plain.root, keys.root, general(from, '.5Z')) });
complete('time-anchor-end', VALID, { root: ending(plain.root, keys.root, general(to, '.5Z')) });

// 2.999 is the arc for examples. The last octet of the OID names ML-DSA-44, ML-DSA-65 or ML-DSA-87, and `long` writes its length as 81 09.
const foreign = algorithmIdentifier('2.999.3'), other = { signedAlgorithm: foreign, outerAlgorithm: foreign };
const mlDsa = octet => Buffer.from('6086480165030403' + octet, 'hex');
const element = (...head) => value => Buffer.concat([Buffer.from([...head, value.length]), value]);
const short = octet => element(0x30)(element(0x06)(mlDsa(octet))), long = octet => element(0x30)(element(0x06, 0x81)(mlDsa(octet)));
const longSequence = element(0x30, 0x81)(element(0x06)(mlDsa('12'))), padded = element(0x30)(element(0x06)(Buffer.concat([Buffer.from([0x80]), mlDsa('12')])));
const strange = { subjectKeyInfo: subjectPublicKeyInfo(algorithmIdentifier('2.999.2'), Buffer.alloc(320, 7)) };
const rsa = { key: { publicKey: generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey } };
const unread = rootOf({ ...strange, ...other }), below = leafOf(other);
for (const [name, key] of [['unknown', strange], ['rsa', rsa]]) {
  complete('algorithm-anchor-' + name + '-control', KEY, { leaf: below, root: rootOf({ ...key, ...other }) });
  for (const [set, octet] of [['44', '11'], ['65', '12'], ['87', '13']])
    complete('algorithm-anchor-' + name + '-signed-' + set, PATH, { leaf: below, root: rootOf({ ...key, ...other, signedAlgorithm: long(octet) }) });
  complete('time-anchor-' + name + '-length', PATH, { leaf: below, root: starting(rootOf({ ...key, ...other }), keys.root, [...general(from), true]) });
  for (const [when, write] of [['start', starting], ['end', ending]])
    complete('time-anchor-' + name + '-' + when, PATH, { leaf: below, root: write(rootOf({ ...key, ...other }), keys.root, general(when === 'start' ? from : to, '.5Z')) });
}
// Another algorithm than ML-DSA, with the same OID in both fields and a long length in the signed one.
const foreignLong = Buffer.concat([Buffer.from([0x30, foreign[1] + 1, 0x06, 0x81]), foreign.subarray(3)]);
complete('algorithm-leaf-signed-other', PATH, { leaf: leafOf({ ...other, signedAlgorithm: foreignLong }), root: unread });
complete('algorithm-leaf-signed-short', PATH, { leaf: leafOf({ ...other, signedAlgorithm: short('12') }), root: unread });
for (const [set, octet] of [['44', '11'], ['65', '12'], ['87', '13']])
  complete('algorithm-leaf-signed-' + set, PATH, { leaf: leafOf({ ...other, signedAlgorithm: long(octet) }), root: unread });
// Under a trust anchor with an ML-DSA-65 key, other checks refuse such a certificate.
complete('algorithm-leaf-signed-ml-dsa', PATH, { leaf: leafOf({ signedAlgorithm: long('12') }) });
complete('algorithm-leaf-signed-sequence', PATH, { leaf: leafOf({ signedAlgorithm: longSequence }) });
for (const [name, algorithm] of [['', long('12')], ['-sequence', longSequence]]) complete('algorithm-leaf-outer' + name, invalid('MDOC_CERTIFICATE_ENCODING'),
  { leaf: leafOf({ outerAlgorithm: algorithm }), pinned: invalid('MDOC_CERTIFICATE_ENCODING') });
for (const [name, fields] of [['signed', { signedAlgorithm: padded }], ['outer', { outerAlgorithm: padded }]])
  complete('algorithm-leaf-' + name + '-padded', invalid('MDOC_CERTIFICATE'), { leaf: leafOf(fields), pinned: invalid('MDOC_CERTIFICATE') });
complete('algorithm-intermediate-control', KEY, { leaf: plain.chainedLeaf, upper: upperOf(other), root: unread });
complete('algorithm-intermediate-signed', PATH, { leaf: plain.chainedLeaf, upper: upperOf({ ...other, signedAlgorithm: long('12') }), root: unread });

// The document issuer certificate signs the JWT, and an external signer the CWT. The second list has REVOKED at index 0.
const b64 = value => Buffer.from(value).toString('base64url'), list = octet => deflateSync(Buffer.from([octet, 0, 0, 0]));
const jwtOf = lst => {
  const input = b64(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' +
    b64(JSON.stringify({ iss: LIST_URI, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: b64(lst) } }));
  return input + '.' + b64(sign(null, Buffer.from(input), keys.leaf.privateKey));
};
const cwtOf = lst => {
  const header = encode(new Map([[1, -49], [16, 279]]));
  const body = encode(new Map([[1, STATUS_ISSUER], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300], [65533, new Map([['bits', 1], ['lst', lst]])]]));
  return hex(encode(new Tag(18, [header, new Map(), body, signed(keys.status, header, body)])));
};
const jwt = [jwtOf(list(0)), jwtOf(list(1))], cwt = [cwtOf(list(0)), cwtOf(list(1))];
const selfSigned = { key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true }, point = certify(selfSigned);
const GOOD = { overall: 'VALID', status: 'GOOD' }, REVOKED = { overall: 'INVALID', status: 'REVOKED' }, WRONG = { overall: 'INVALID', status: 'INVALID' };
const status = (id, expected, { own = false, revoked = 0, document = plain.leaf, root = plain.root, status: leaf = statusOf(), intermediate, trustPoint } = {}) =>
  add('status-' + id, own ? 'jwt' : 'cwt', expected, {
    evidence: (own ? jwt : cwt)[revoked], request: { stateTime: at + 5, knowledgeTime: at + 10, issuer: ISSUER, certificate: save(document), trustAnchorCertificate: save(root),
      reference: { uri: LIST_URI, idx: 0, ...(trustPoint ? { certificate: save(trustPoint) } : {}) },
      ...(intermediate ? { certificateChain: [save(document), save(intermediate)], documentPublicKey: hex(spki(keys.document.publicKey)),
        holderPublicKey: hex(spki(keys.holder.publicKey)) } : {}) },
    ...(own ? {} : { external: { identity: STATUS_ISSUER, documentIssuer: ISSUER, trustAnchorCertificate: save(root), certificate: save(leaf),
      ...(trustPoint ? { trustPoint: 'reference' } : {}), ...(intermediate ? { sharedIntermediateCertificate: save(intermediate) } : {}) } }) });
const shared = { document: plain.chainedLeaf, status: statusOf({ signer: keys.upper, issuer: names.upper }) };
const pointed = { status: statusOf({ signer: keys.point, issuer: names.point }) };
status('control', GOOD, { status: starting(statusOf(), keys.root, general(from)) });
status('revoked-control', REVOKED, { revoked: 1, status: starting(statusOf(), keys.root, general(from)) });
status('own-control', GOOD, { own: true, document: starting(plain.leaf, keys.root, general(from)) });
status('intermediate-control', GOOD, { ...shared, intermediate: starting(plain.upper, keys.root, general(from)) });
status('trust-point-control', GOOD, { ...pointed, trustPoint: starting(point, keys.point, general(from)) });
for (const [name, write, time] of [['start', starting, general(from, '.5Z')], ['end', ending, general(to, '.5Z')]]) {
  status('signer-' + name, WRONG, { status: write(statusOf(), keys.root, time) });
  status('signer-revoked-' + name, WRONG, { revoked: 1, status: write(statusOf(), keys.root, time) });
  status('own-' + name, WRONG, { own: true, document: write(plain.leaf, keys.root, time) });
  status('own-revoked-' + name, WRONG, { own: true, revoked: 1, document: write(plain.leaf, keys.root, time) });
  status('intermediate-' + name, WRONG, { ...shared, intermediate: write(plain.upper, keys.root, time) });
  status('trust-point-' + name, WRONG, { ...pointed, trustPoint: write(point, keys.point, time) });
}
// The document issuer certificate has the time, and an external signer proves the revocation.
for (const revoked of [0, 1]) status('document-start' + (revoked ? '-revoked' : ''), WRONG, { revoked, document: starting(plain.leaf, keys.root, general(from, '.5Z')) });
// The signature of the trust point is not verified, so it can have another algorithm.
status('algorithm-trust-point-control', GOOD, { ...pointed, trustPoint: certify({ ...selfSigned, ...other }) });
status('algorithm-trust-point', WRONG, { ...pointed, trustPoint: certify({ ...selfSigned, ...other, signedAlgorithm: foreignLong }) });
status('algorithm-control', { overall: 'UNSUPPORTED', status: 'UNSUPPORTED' }, { document: below, status: statusOf(other), root: unread });
status('algorithm-signer', WRONG, { status: statusOf({ ...other, signedAlgorithm: long('12') }), document: below, root: unread });

writeFileSync(new URL('../vectors/pqc-certificate-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-certificate-forms',
  scope: 'Synthetic ML-DSA-65 certificates with a time that has a fraction, an offset, no seconds, the constructed form or a length that is not DER, or with a signature algorithm field that is not DER or differs from the other one, at the places of the issuer path and of the status paths; and controls',
  base: { at }, certificates, cases,
}, null, 2) + '\n');
