import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { BASE_PROFILE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { coseKey, decode, embedded, encode, Tag } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// Shared parts of the refusal corpora: keys, certificates and a credential writer with which one rule can be
// broken alone. Keys are made for one run and are not stored.
export const at = 1795740000;
export const LIST_URI = 'https://status.example/refusals/1', ISSUER = 'https://issuer.example/refusals/';
export const STATUS_ISSUER = 'https://status-authority.example/refusals/';
export const DOCUMENT_EKU = '1.0.18013.5.1.2', STATUS_EKU = '1.3.6.1.5.5.7.3.45', SERVER_EKU = '1.3.6.1.5.5.7.3.1';
export const hex = value => Buffer.from(value).toString('hex');
export const sha = (name, value) => createHash(name).update(value).digest();
export const spki = key => key.export({ type: 'spki', format: 'der' });
export const pair = (type = 'ml-dsa-65') => generateKeyPairSync(type);
export const map = value => value instanceof Map ? value : new Map(Object.entries(value));
export const set = (key, value) => source => new Map([...source, [key, value]]);
export const drop = key => source => new Map([...source].filter(([name]) => name !== key));
export const signed = (key, header, payload) =>
  sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), key.privateKey);

export const keys = Object.fromEntries(['root', 'upper', 'leaf', 'status', 'point', 'document', 'holder', 'other']
  .map(name => [name, pair()]));
export const names = { root: 'Refusal root CA', upper: 'Refusal intermediate CA', point: 'Refusal list trust point',
  leaf: 'Refusal document signer', status: 'Refusal list signer', other: 'Refusal other CA' };
// extendedKeyUsage with the document-signing and the status-signing purpose.
const bothUsages = Buffer.from('301f0603551d250101ff04153013060728818c5d05010206082b0601050507032d', 'hex');
const usageExtension = ids => ids.length > 1 ? [bothUsages] : ids.map(id => ext.extendedKeyUsage(id));
let serial = 12000;
// `end` and `start` select the validity period: it always lasts 86,460 seconds.
export function certify({ key, signer, subject, issuer, ca = false, usages = ca ? [] : [DOCUMENT_EKU], start, end,
  constraints = [ext.basicConstraints(ca)], others = [], keyUsageExtension = ca ? ext.keyCertSign : ext.digitalSignature, ...replaced }) {
  return syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey, subject, issuer,
    serial: ++serial, at: end !== undefined ? end - 86400 : (start ?? at - 60) + 60,
    extensions: [...constraints, keyUsageExtension, ...usageExtension(usages), ...others], ...replaced });
}
export const rootOf = changes => certify({ key: keys.root, signer: keys.root, subject: names.root, issuer: names.root, ca: true, ...changes });
export const upperOf = changes => certify({ key: keys.upper, signer: keys.root, subject: names.upper, issuer: names.root, ca: true, ...changes });
export const leafOf = changes => certify({ key: keys.leaf, signer: keys.root, subject: names.leaf, issuer: names.root, ...changes });
export const chainedLeafOf = changes => leafOf({ signer: keys.upper, issuer: names.upper, ...changes });
export const statusOf = changes => certify({ key: keys.status, signer: keys.root, subject: names.status, issuer: names.root,
  usages: [STATUS_EKU], ...changes });
// Certificates that are not DER. The outer length needs no new signature, the others are signed again.
export const outerLength = der => Buffer.concat([Buffer.from([0x30, 0x83, 0]), der.subarray(2)]);
function signAgain(der, signer, edit) {
  const element = (tag, value) => Buffer.concat([Buffer.from([tag, 0x82, value.length >> 8, value.length & 0xff]), value]);
  if (der[1] !== 0x82 || der[5] !== 0x82) throw new Error('The certificate is too short for this helper');
  const signedEnd = 8 + der.readUInt16BE(6), algorithm = der.subarray(signedEnd, signedEnd + 2 + der[signedEnd + 1]);
  const body = element(0x30, edit(der.subarray(8, signedEnd)));
  return element(0x30, Buffer.concat([body, algorithm,
    element(0x03, Buffer.concat([Buffer.alloc(1), sign(null, body, signer.privateKey)]))]));
}
function replaceOnce(source, old, value) {
  const start = source.lastIndexOf(old);
  if (start < 0) throw new Error('No such certificate field');
  return Buffer.concat([source.subarray(0, start), value, source.subarray(start + old.length)]);
}
// The RelativeDistinguishedName of the subject with its length in the long form 81 xx.
export const subjectLength = (der, signer, subject) => signAgain(der, signer, body => {
  const attribute = Buffer.concat([Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, subject.length]), Buffer.from(subject)]);
  const inner = Buffer.concat([Buffer.from([0x30, attribute.length]), attribute]), n = inner.length;
  return replaceOnce(body, Buffer.concat([Buffer.from([0x30, n + 2, 0x31, n]), inner]),
    Buffer.concat([Buffer.from([0x30, n + 3, 0x31, 0x81, n]), inner]));
});
// The Extensions sequence and the field around it, with the length of basicConstraints in the long form 81 xx.
export const extensionLength = (der, signer) => signAgain(der, signer, body => {
  const start = body.lastIndexOf(Buffer.from('0603551d13', 'hex')) - 2, whole = body.subarray(start - 4);
  if (whole[0] !== 0xa3 || whole[2] !== 0x30) throw new Error('No such certificate field');
  return Buffer.concat([body.subarray(0, start - 4), Buffer.from([0xa3, whole[1] + 1, 0x30, whole[3] + 1, 0x30, 0x81]), body.subarray(start + 1)]);
});
// notBefore, or notAfter with `end`, with the first digit of the month as an octet above 0x7f. No time can be read from it.
export const unreadableTime = (der, signer, end = false) => signAgain(der, signer, body => {
  const start = body.indexOf(Buffer.from('301e170d', 'hex')) + (end ? 19 : 4);
  if (start < 19 || body[start - 1] !== 13) throw new Error('No such certificate field');
  return Buffer.concat([body.subarray(0, start + 2), Buffer.from([body[start + 2] | 0x80]), body.subarray(start + 3)]);
});
export const plain = { root: rootOf(), upper: upperOf(), leaf: leafOf(), chainedLeaf: chainedLeafOf() };

export const stamp = seconds => new Tag(0, new Date(seconds * 1000).toISOString().replace('.000Z', 'Z'));
export const claims = (changes = {}) => Object.fromEntries(Object.entries({
  subject_id: Buffer.alloc(32, 0xb1), credential_id: Buffer.alloc(32, 0xb2), issuer: ISSUER, profile_id: BASE_PROFILE,
  allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ', signing_key: spki(keys.document.publicKey),
  signing_key_id: sha('sha512', spki(keys.document.publicKey)), status: { status_list: { uri: LIST_URI, idx: 0 } }, ...changes,
}).filter(([, value]) => value !== undefined));
export const holderCose = coseKey(keys.holder.publicKey.export({ format: 'jwk' }));
const same = value => value;
// Each option changes one part before the issuer signs it, so the signature stays valid.
export function credential({ data = claims(), certificate = plain.leaf, signer = keys.leaf, chain, item = same, digests: editDigests = same,
  tables = same, mso: editMSO = same, nameSpaces = same, protectedHeader = same, unprotectedHeader = same, payload: editPayload = same,
  auth = same, top = same, headerBytes = same, validity = same } = {}) {
  const items = Object.entries(data).map(([elementIdentifier, elementValue], i) => embedded(item(new Map(Object.entries({
    digestID: i, random: sha('sha256', 'refusal salt ' + i), elementIdentifier, elementValue })), i)));
  const digests = new Map(items.map(value => [decode(value.value).get('digestID'), sha('sha256', encode(value))]));
  const mso = editMSO(new Map(Object.entries({ version: '1.0', digestAlgorithm: 'SHA-256',
    valueDigests: tables(new Map([[SIGNING_NAMESPACE, editDigests(digests)]])),
    deviceKeyInfo: new Map([['deviceKey', holderCose]]), docType: SIGNING_NAMESPACE,
    validityInfo: validity(new Map([['signed', stamp(at)], ['validFrom', stamp(at)], ['validUntil', stamp(at + 3600)]])) })));
  const header = headerBytes(encode(protectedHeader(new Map([[1, -49], [34, [-16, sha('sha256', certificate)]]]))));
  const payload = editPayload(encode(embedded(mso)));
  const issuerAuth = auth([header, unprotectedHeader(new Map([[33, chain ? [certificate, ...chain] : certificate]])),
    payload, signed(signer, header, payload)]);
  return encode(top(new Map([['nameSpaces', nameSpaces(new Map([[SIGNING_NAMESPACE, items]]))], ['issuerAuth', issuerAuth]])));
}
// Other times in the validity field. Each one is DER or [tag, text], or [tag, text, true] for a length in the long form
// 81 xx: tag 0x17 is UTCTime and 0x18 is GeneralizedTime.
const writtenTime = (tag, text, long) => Buffer.concat([Buffer.from([tag, ...(long ? [0x81] : []), text.length]), Buffer.from(text)]);
export const writtenTimes = (der, signer, ...times) => signAgain(der, signer, body => {
  const start = body.indexOf(Buffer.from('301e170d', 'hex'));
  if (start < 0 || times.length !== 2) throw new Error('No such certificate field');
  const field = Buffer.concat(times.map(time => Buffer.isBuffer(time) ? time : writtenTime(...time)));
  return Buffer.concat([body.subarray(0, start), Buffer.from([0x30, field.length]), field, body.subarray(start + 32)]);
});
