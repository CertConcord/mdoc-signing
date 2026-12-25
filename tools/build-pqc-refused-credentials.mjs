import { writeFileSync } from 'node:fs';
import { SIGNING_NAMESPACE } from '../reference/base.mjs';
import { coseKey, embedded, encode, Tag } from '../reference/cbor.mjs';
import { at, claims, credential, drop, extensionLength, hex, keys, leafOf, LIST_URI, names, outerLength, pair, plain, rootOf, set, sha,
  spki, stamp, subjectLength, upperOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Each credential breaks one rule and is signed after the change; controls stand beside the time limits.
const V2 = 'MDOC-SIGNING-PERSON-PQ-v2';
const certificates = {}, cases = [];
const invalid = reason => ({ overall: 'INVALID', reason });
const certificate = (name, value) => { certificates[name] = hex(value); return name; };
certificate('root', plain.root); certificate('leaf', plain.leaf);
// entry 'issuer' is verifyIssuerSigned, which pins the certificate; the default is verifySigningCredential.
function add(id, reason, changes = {}, { root = 'root', leaf = 'leaf', ...options } = {}) {
  cases.push({ id: 'pqc-refused-credential-' + id, trustAnchorCertificate: root, certificate: leaf, ...options,
    credential: hex(credential(changes)), expected: reason ? invalid(reason) : { overall: 'VALID' } });
}
add('control');

// The trust anchor and the times of every certificate in the path. An end is excluded, a start is not.
const PATH = 'MDOC_PQC_TRUST_PATH';
const root = (id, reason, changes) => add('root-' + id, reason, {}, { root: certificate('root-' + id, rootOf(changes)) });
root('not-a-ca', PATH, { ca: false, usages: [] });
root('not-self-issued', PATH, { issuer: names.other });
root('not-self-signed', PATH, { signer: keys.other });
const times = [['at-end', PATH, { end: at }], ['last-second', undefined, { end: at + 1 }],
  ['first-second', undefined, { start: at }], ['before-start', PATH, { start: at + 1 }]];
for (const [id, reason, period] of times) {
  root(id, reason, period);
  const upper = upperOf(period);
  add('intermediate-' + id, reason, { certificate: plain.chainedLeaf, chain: [upper] },
    { leaf: certificate('chained-leaf', plain.chainedLeaf) });
  // The MSO must end before its signer, so the credential lasts only one second here.
  const leaf = leafOf(period), short = set('validUntil', stamp(at + 1));
  add('signer-' + id, reason && 'MDOC_CERTIFICATE_VALIDITY', { certificate: leaf, validity: short }, { leaf: certificate('leaf-' + id, leaf) });
}

// Certificates that are not DER. The octets outside the signed part must be the DER form. Inside it, only the
// fields and extensions that the path check reads must be DER, and the trust anchor has no path check.
const ENCODING = 'MDOC_CERTIFICATE_ENCODING', trailing = der => Buffer.concat([der, Buffer.alloc(1)]);
for (const [id, change, rootReason, signerReason, pinnedReason] of [
  ['outer-length-not-der', der => outerLength(der), ENCODING, ENCODING, ENCODING],
  ['trailing-byte', trailing, ENCODING, ENCODING, ENCODING],
  ['extension-length-not-der', der => extensionLength(der, keys.root), undefined, PATH],
  ['name-length-not-der', (der, name) => subjectLength(der, keys.root, name)],
]) {
  add('root-' + id, rootReason, {}, { root: certificate('root-' + id, change(plain.root, names.root)) });
  add('intermediate-' + id, signerReason, { certificate: plain.chainedLeaf, chain: [change(plain.upper, names.upper)] },
    { leaf: certificate('chained-leaf', plain.chainedLeaf) });
  const leaf = change(plain.leaf, names.leaf), selected = { leaf: certificate('leaf-' + id, leaf) };
  add('signer-' + id, signerReason, { certificate: leaf }, selected);
  add('pinned-signer-' + id, pinnedReason, { certificate: leaf }, { entry: 'issuer', ...selected });
}

// The structure of issuerAuth, its headers and the MSO.
const part = (index, value) => ({ auth: parts => parts.map((old, i) => i === index ? value : old) });
add('issuer-auth-null', 'MDOC_ISSUER_AUTH', { top: set('issuerAuth', null) });
add('issuer-auth-five-parts', 'MDOC_ISSUER_AUTH', { auth: parts => [...parts, 1] });
for (const [index, name] of ['protected', 'unprotected', 'payload', 'signature'].entries())
  add('issuer-auth-' + name + '-array', 'MDOC_ISSUER_AUTH', part(index, []));
add('protected-header-array', 'COSE_HEADERS', { headerBytes: () => encode([]) });
add('protected-header-unknown', 'COSE_HEADERS', { protectedHeader: set(99, 1) });
add('unprotected-header-unknown', 'COSE_HEADERS', { unprotectedHeader: set(99, 1) });
add('certificate-twice', 'MDOC_CERTIFICATE_LOCATION', { protectedHeader: set(33, plain.leaf) });
add('certificate-chain-empty-member', 'MDOC_CERTIFICATE_CHAIN', { unprotectedHeader: set(33, [plain.leaf, Buffer.alloc(0)]) });
add('thumbprint-null', 'MDOC_CERTIFICATE_THUMBPRINT', { protectedHeader: set(34, null) });
add('mso-array', 'MDOC_CAPABILITY_STRUCTURE', { payload: () => encode(embedded([])) });
add('doc-type-number', 'MDOC_DOCTYPE', { mso: set('docType', 5) }, { entry: 'issuer', docType: 5 });
add('no-name-spaces', 'MDOC_FIELDS', { top: drop('nameSpaces') });
const update = value => ({ validity: set('expectedUpdate', value) });
add('expected-update-null', 'MDOC_TIME', update(null));
add('expected-update-tag', 'MDOC_TIME', update(new Tag(24, stamp(at).value)));
add('expected-update-1969', 'MDOC_TIME', update(new Tag(0, '1969-12-31T23:59:59Z')));
add('expected-update-before-signed', 'MDOC_UPDATE_TIME', update(stamp(at - 1)));
add('expected-update-after-end', 'MDOC_UPDATE_TIME', update(stamp(at + 3601)));

// Namespaces, digest tables and items.
const other = new Map([[0, Buffer.alloc(32)]]), twice = (name, source) => new Map([...source, [name, source.get(SIGNING_NAMESPACE)]]);
add('value-digests-null', 'MDOC_NAMESPACES', { mso: set('valueDigests', null) });
add('value-digests-empty', 'MDOC_NAMESPACES', { tables: () => new Map() });
add('name-spaces-null', 'MDOC_NAMESPACES', { top: set('nameSpaces', null) });
add('name-spaces-empty', 'MDOC_NAMESPACES', { nameSpaces: () => new Map() });
add('digest-table-null', 'MDOC_DIGEST_TABLE', { tables: () => new Map([[SIGNING_NAMESPACE, null]]) });
add('second-namespace-without-name', 'MDOC_DIGEST_TABLE', { nameSpaces: source => twice('', source), tables: source => twice('', source) });
add('items-null', 'MDOC_NAMESPACE', { nameSpaces: () => new Map([[SIGNING_NAMESPACE, null]]) });
add('items-empty', 'MDOC_NAMESPACE', { nameSpaces: () => new Map([[SIGNING_NAMESPACE, []]]) });
add('namespace-without-digests', 'MDOC_NAMESPACE', { tables: () => new Map([['other', other]]) });
add('digests-without-namespace', 'MDOC_INCOMPLETE_ISSUANCE', { tables: set('other', other) });
const first = (name, value) => ({ item: (source, i) => i ? source : set(name, value)(source) });
add('item-identifier-negative', 'MDOC_ITEM', { ...first('digestID', -1), digests: drop(-1) });
add('item-name-empty', 'MDOC_ITEM', first('elementIdentifier', ''));
add('item-name-twice', 'MDOC_ITEM', { item: (source, i) => i === 1 ? set('elementIdentifier', 'subject_id')(source) : source });
add('item-salt-text', 'MDOC_ITEM', first('random', 'a salt of more than sixteen characters'));
add('item-salt-15-bytes', 'MDOC_ITEM', first('random', Buffer.alloc(15, 0xb3)));
add('item-salt-16-bytes', undefined, first('random', Buffer.alloc(16, 0xb3)));
add('item-salt-twice', 'MDOC_ITEM', { item: source => set('random', Buffer.alloc(32, 0xb4))(source) });

// The signing claims.
const claim = (id, reason, changes, options) => add('claim-' + id, reason, { data: claims(changes) }, options);
claim('credential-identifier-33-bytes', 'MDOC_IDENTIFIER', { credential_id: Buffer.alloc(33, 0xb2) });
claim('no-subject-identifier', 'MDOC_IDENTIFIER', { subject_id: undefined });
claim('issuer-empty', 'MDOC_PROFILE', { issuer: '' });
claim('profile-empty', 'MDOC_PROFILE', { profile_id: '' }, { profileID: '' });
claim('two-purposes', 'MDOC_PURPOSE', { allowed_purposes: ['DOCUMENT_SIGN', 'OTHER'] });
claim('purposes-null', 'MDOC_PURPOSE', { allowed_purposes: null });
claim('key-mode-unknown', 'MDOC_KEY_MODE', { document_key_mode: 'OTHER' }, { documentKeyMode: 'OTHER' });
const key = value => ({ signing_key: value, signing_key_id: sha('sha512', value) });
claim('key-not-readable', 'MDOC_DOCUMENT_KEY', key(Buffer.alloc(9)));
claim('key-trailing-byte', 'MDOC_DOCUMENT_KEY_ID', key(Buffer.concat([spki(keys.document.publicKey), Buffer.alloc(1)])));
claim('status-list-array', 'MDOC_FIELDS', { status: { status_list: [LIST_URI, 0] } });

// An ML-DSA issuer signature under a v2 profile claim, and device or issuer keys of other algorithms.
const LEGACY = 'MDOC_LEGACY_AUTHENTICATION_REQUIRED', v2 = { profileID: V2, allowLegacyClassical: true };
claim('v2-profile', LEGACY, { profile_id: V2 }, v2);
const p256 = coseKey({ kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY',
  y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' });
const deviceKey = value => ({ mso: set('deviceKeyInfo', new Map([['deviceKey', value]])) });
add('v2-profile-p256-device-key', LEGACY, { data: claims({ profile_id: V2 }), ...deviceKey(p256) }, v2);
add('p256-device-key-algorithm', 'MDOC_DEVICE_KEY_FIELDS', deviceKey(set(3, -7)(p256)), { entry: 'issuer' });
const small = leafOf({ key: pair('ml-dsa-44') });
add('signer-ml-dsa-44', 'MDOC_ISSUER_KEY', { certificate: small }, { entry: 'issuer', leaf: certificate('leaf-ml-dsa-44', small) });

writeFileSync(new URL('../vectors/pqc-refused-credentials.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-refused-credentials',
  scope: 'Synthetic ML-DSA-65 credentials that each break one rule under a mathematically valid issuer signature, with controls at the limits; issuer and status policy accept',
  base: { stateTime: at, knowledgeTime: at }, certificates, cases,
}, null, 2) + '\n');
