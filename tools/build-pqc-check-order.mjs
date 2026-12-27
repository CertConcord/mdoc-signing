import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, embedded, encode } from '../reference/cbor.mjs';
import { at, claims, credential, drop, hex, holderCose, keys, leafOf, LIST_URI, plain, set, sha, signed, spki } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Most cases have two faults, and the result shows which of the two checks comes first. A case with "only" has one
// of the two. In the others a later check could not read the value. The issuer or the holder signs after the change.
const document = Buffer.from('Check order fixture.\n'), transcript = encode([null, null, ['check-order-challenge']]);
const all = (...edits) => value => edits.reduce((old, edit) => edit(old), value), at0 = (index, edit) => (value, i) => i === index ? edit(value) : value;
const cases = [], add = (id, expected, fields) => cases.push({ id: 'pqc-check-order-' + id, ...fields, expected });
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });

// 'credential': every entry that reads a credential gives this result.
const read = (id, expected, changes) => add(id, expected, { kind: 'credential', credential: hex(credential(changes)) });
const FIELDS = invalid('MDOC_FIELDS'), EXTENSION = unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), VERSION = unsupported('MDOC_VERSION_UNSUPPORTED'),
  DIGEST = unsupported('MDOC_DIGEST_UNSUPPORTED'), THUMBPRINT = unsupported('MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED');
const otherVersion = set('version', '2.0'), otherDigest = set('digestAlgorithm', 'SHA-512'), otherType = set('docType', 'other');
const otherMember = set('other', 1), numberLabel = set(5, 1), deviceKeyInfo = (...more) => set('deviceKeyInfo', new Map([['deviceKey', holderCose], ...more]));
read('version-missing-member', VERSION, { mso: all(otherVersion, drop('docType')) });
read('version-only', VERSION, { mso: otherVersion });
read('missing-member-only', FIELDS, { mso: drop('docType') });
read('digest-document-type', DIGEST, { mso: all(otherDigest, otherType) });
read('digest-only', DIGEST, { mso: otherDigest });
read('document-type-only', invalid('MDOC_DOCTYPE'), { mso: otherType });
const otherThumbprint = set(34, [-44, sha('sha512', plain.leaf)]);
read('thumbprint-payload', THUMBPRINT, { protectedHeader: otherThumbprint, payload: () => encode(5) });
read('payload-only', invalid('CBOR_EMBEDDED'), { payload: () => encode(5) });
read('payload-null', invalid('CBOR_EMBEDDED'), { payload: () => encode(null) });
read('extension-validity-label', FIELDS, { mso: otherMember, validity: numberLabel });
read('extension-key-info-label', FIELDS, { mso: all(otherMember, deviceKeyInfo([5, 1])) });
read('extension-only', EXTENSION, { mso: otherMember });
read('item-extension-item-label', FIELDS, { item: (value, i) => at0(1, numberLabel)(at0(0, otherMember)(value, i), i) });
read('item-extension-only', unsupported('MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED'), { item: at0(0, otherMember) });
read('validity-text', FIELDS, { validity: () => 'text' });
read('key-info-text', FIELDS, { mso: set('deviceKeyInfo', 'text') });
const textItem = embedded('text');
read('item-text', FIELDS, { digests: set(0, sha('sha256', encode(textItem))),
  nameSpaces: value => new Map([...value].map(([name, items]) => [name, [textItem, ...items.slice(1)]])) });
read('key-authorizations-name-spaces', FIELDS, { mso: deviceKeyInfo(['keyAuthorizations',
  new Map([['nameSpaces', 5], ['dataElements', new Map([['other', ['element']]])]])]) });
read('digest-null', invalid('MDOC_DIGEST_TABLE'), { digests: set(99, null) });
read('no-x5chain', invalid('MDOC_CERTIFICATE_CHAIN'), { unprotectedHeader: () => new Map() });
read('x5chain-null', invalid('MDOC_CERTIFICATE_CHAIN'), { unprotectedHeader: set(33, [plain.leaf, null]) });

// 'selection': the caller selects a historical option beside a claim that does not match.
const V2 = 'MDOC-SIGNING-PERSON-PQ-v2';
const select = (id, expected, profile, options) => add(id, expected, { kind: 'selection', credential: hex(credential({ data: claims({ profile_id: profile }) })), options });
select('claimed-profile-historical-mode', invalid('MDOC_PROFILE'), 'other', { historicalS2: 'other' });
select('historical-resolver-legacy', invalid('MDOC_HISTORICAL_STATUS_RESOLVER'), V2, { profileID: V2, historicalS2: 'DEFERRED_V2' });

// 'holder' is verifyHolderAuthentication and 'presentation' the complete presentation with the given status.
const good = credential(), HEADER = encode(new Map([[1, -49]]));
function proof({ nameSpaces = embedded(new Map()), header = HEADER, wrong = false, session = decode(transcript), deviceAuth } = {}) {
  const input = encode(embedded(['DeviceAuthentication', session, SIGNING_NAMESPACE, nameSpaces]));
  return hex(encode(new Map([['nameSpaces', nameSpaces], ['deviceAuth', deviceAuth ??
    new Map([['deviceSignature', [header, new Map(), null, signed(wrong ? keys.other : keys.holder, header, input)]]])]])));
}
const prove = (id, expected, changes, more = {}) => add(id, expected, { kind: 'holder', deviceSigned: proof(changes), ...more });
const present = (id, expected, status, changes, more = {}) => add(id, expected, { kind: 'presentation', status, deviceSigned: proof(changes), ...more });
const longerHeader = encode(new Map([[1, -49], [99, 1]])), claimed = embedded(new Map([['other', new Map([['element', 1]])]]));
const SIGNATURE = invalid('MDOC_HOLDER_SIGNATURE'), HEADERS = invalid('MDOC_HOLDER_HEADERS'), CLAIMS = unsupported('MDOC_DEVICE_NAMESPACES_UNSUPPORTED');
const MISSING = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' };
for (const [name, changes, result, missing] of [['signature-header', { header: longerHeader, wrong: true }, SIGNATURE, SIGNATURE],
  ['signature-only', { wrong: true }, SIGNATURE, SIGNATURE], ['header-only', { header: longerHeader }, HEADERS, MISSING]]) {
  prove('holder-' + name, result, changes);
  present('presentation-' + name, result, 'GOOD', changes);
  present('presentation-missing-' + name, missing, 'MISSING', changes);
}
for (const [name, changes, result] of [['claims-device-auth', { nameSpaces: claimed, deviceAuth: 5 }, CLAIMS],
  ['claims-only', { nameSpaces: claimed }, CLAIMS], ['device-auth-only', { deviceAuth: 5 }, invalid('MDOC_HOLDER_AUTH')]]) {
  prove('holder-' + name, result, changes);
  present('presentation-' + name, result, 'GOOD', changes);
}
prove('holder-claimed-profile-unknown-profile', invalid('MDOC_HOLDER_PROFILE'), {}, { options: { profileID: 'other' } });
add('holder-unknown-profile-only', unsupported('MDOC_HOLDER_PROFILE_UNSUPPORTED'), { kind: 'holder', deviceSigned: proof(),
  credential: hex(credential({ data: claims({ profile_id: 'other' }) })), options: { profileID: 'other' } });
prove('holder-session-null', invalid('MDOC_SESSION_TRANSCRIPT'), { session: null }, { sessionTranscript: hex(encode(null)) });
present('presentation-session-null', invalid('MDOC_SESSION_TRANSCRIPT'), 'GOOD', { session: null }, { sessionTranscript: hex(encode(null)) });
prove('holder-control', { overall: 'VALID' });
present('presentation-control', { overall: 'VALID' }, 'GOOD');

// 'certificate': basicConstraints whose INTEGER declares 255 octets and has 130. Issuance without a chain and the
// complete entry both refuse it.
const octets = value => Buffer.from(value, 'hex');
const constraints = Buffer.concat([octets('3081900603551d130481883081850281ff'), Buffer.alloc(130, 1)]);
const shortField = leafOf({ constraints: [constraints] });
for (const [name, certificate, issuance, complete] of [['short', shortField, invalid('MDOC_CERTIFICATE_ENCODING'), invalid('MDOC_PQC_TRUST_PATH')],
  ['control', plain.leaf, { overall: 'VALID' }, { overall: 'VALID' }]]) {
  add('issuance-certificate-field-' + name, issuance, { kind: 'issuance', certificate: hex(certificate) });
  add('complete-certificate-field-' + name, complete, { kind: 'complete', certificate: hex(certificate), credential: hex(credential({ certificate })) });
}

// 'status': a token claim that the reader ignores, with white space in an empty object or array and before a colon.
const part = value => Buffer.from(value).toString('base64url');
function token(more) {
  const text = JSON.stringify({ iss: LIST_URI, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: part(deflateSync(Buffer.alloc(4))) } });
  const input = part(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' + part(text.slice(0, -1) + more + '}');
  return input + '.' + part(sign(null, Buffer.from(input), keys.leaf.privateKey));
}
for (const [name, more] of [['empty', ',"other":{}'], ['space', ',"other":{ }'], ['space-array', ',"other":[ ]'], ['space-colon', ',"other" :1']])
  add('status-object-' + name, { overall: 'VALID', reason: 'GOOD' }, { kind: 'status', evidence: token(more) });

const prepared = prepareDocumentSignature(document, { credential: good, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
writeFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-check-order',
  scope: 'Synthetic ML-DSA-65 inputs for the order of checks: two faults at once, one value that a later check could not read, and controls; the signatures are made after the change',
  base: { trustAnchorCertificate: hex(plain.root), certificate: hex(plain.leaf), at, document: hex(document), sessionTranscript: hex(transcript),
    documentPublicKeyDER: hex(spki(keys.document.publicKey)), holderPublicKeyDER: hex(spki(keys.holder.publicKey)), statusListURI: LIST_URI,
    credential: hex(good), signature: hex(prepared.finish(sign(null, prepared.tbs, keys.document.privateKey))), deviceSigned: proof() },
  cases,
}, null, 2) + '\n');
