import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { coseKey, decode, embedded, encode, Tag } from '../reference/cbor.mjs';
import { at, claims, credential, hex, holderCose, keys, plain, set, signed, spki } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Each device proof or document signature breaks one rule; holder proofs are signed after the change.
const document = Buffer.from('Refused proof fixture.\n'), transcript = encode([null, null, ['refused-proof-challenge']]);
const plainCredential = credential();
const granted = credential({ mso: set('deviceKeyInfo', new Map([['deviceKey', holderCose], ['keyAuthorizations',
  new Map([['dataElements', new Map([[HOLDER_APPROVAL_NAMESPACE, [HOLDER_APPROVAL_ELEMENT]]])]])]])) });
// An ML-DSA issuer signature under a v2 profile claim, with an ML-DSA and with a P-256 device key.
const V2 = 'MDOC-SIGNING-PERSON-PQ-v2', p256 = coseKey({ kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY',
  y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' });
const v2 = credential({ data: claims({ profile_id: V2 }) });
const v2P256 = credential({ data: claims({ profile_id: V2 }), mso: set('deviceKeyInfo', new Map([['deviceKey', p256]])) });
const signatureOver = value => {
  const prepared = prepareDocumentSignature(document, { credential: value, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
  return prepared.finish(sign(null, prepared.tbs, keys.document.privateKey));
};
const documents = { plain: signatureOver(plainCredential), granted: signatureOver(granted) };
const same = value => value;
function proof({ session = transcript, nameSpaces = embedded(new Map()), header = encode(new Map([[1, -49]])), cose = same, auth = same, top = same } = {}) {
  const input = encode(embedded(['DeviceAuthentication', decode(session), SIGNING_NAMESPACE, nameSpaces]));
  return encode(top(new Map([['nameSpaces', nameSpaces], ['deviceAuth',
    auth(new Map([['deviceSignature', cose([header, new Map(), null, signed(keys.holder, header, input)])]]))]])));
}
const cases = [];
const expected = reason => reason ? { overall: 'INVALID', reason } : { overall: 'VALID' };
// proof 'holder' is verifyHolderAuthentication, 'document' verifyDocumentSignature and 'approval' a complete
// presentation that requires holder approval.
const holder = (id, reason, changes = {}, more = {}) => cases.push({ id: 'pqc-refused-proof-holder-' + id, proof: 'holder', credential: 'plain', ...more,
  deviceSigned: hex(proof(changes)), ...(changes.session ? { sessionTranscript: hex(changes.session) } : {}), expected: expected(reason) });
const COSE = 'MDOC_HOLDER_COSE', DEVICE = 'MDOC_DEVICE_SIGNED', SPACES = 'MDOC_DEVICE_NAMESPACES', SESSION = 'MDOC_SESSION_TRANSCRIPT';
const part = (index, value) => ({ cose: parts => parts.map((old, i) => i === index ? value : old) });
holder('control');
holder('session-text', SESSION, { session: encode('abc') });
holder('session-third-null', SESSION, { session: encode([null, null, null]) });
// [null, null, {"b": 0, "a": 0}] in the order of the source and not of the deterministic encoding.
holder('session-map-order', SESSION, { session: Buffer.from('83f6f6a2616200616100', 'hex') });
holder('null', DEVICE, { top: () => null });
holder('no-name-spaces', DEVICE, { top: source => new Map([['deviceAuth', source.get('deviceAuth')], ['other', 1]]) });
holder('no-device-auth', DEVICE, { top: source => new Map([['nameSpaces', source.get('nameSpaces')], ['other', 1]]) });
holder('name-spaces-null', SPACES, { nameSpaces: null });
holder('name-spaces-tag-18', SPACES, { nameSpaces: new Tag(18, encode(new Map())) });
holder('name-spaces-tagged-text', SPACES, { nameSpaces: new Tag(24, 'text') });
holder('name-spaces-text', SPACES, { nameSpaces: embedded('text') });
holder('name-spaces-map-order', SPACES, { nameSpaces: new Tag(24, Buffer.from('a26162a06161a0', 'hex')) });
holder('auth-null', 'MDOC_HOLDER_AUTH', { auth: () => null });
holder('auth-other-member', 'MDOC_HOLDER_AUTH', { auth: () => new Map([['other', 1]]) });
holder('signature-null', COSE, { cose: () => null });
holder('signature-five-parts', COSE, { cose: parts => [...parts, 1] });
holder('protected-text', COSE, part(0, 'text'));
holder('unprotected-null', COSE, part(1, null));
holder('unprotected-member', COSE, part(1, new Map([[4, 1]])));
holder('signature-text', COSE, part(3, 'text'));
holder('protected-header-text', 'MDOC_HOLDER_ALGORITHM', { header: encode('text') });
for (const [id, name] of [['v2-profile', 'v2'], ['v2-profile-p256-device-key', 'v2P256']])
  holder(id, 'MDOC_LEGACY_AUTHENTICATION_REQUIRED', {}, { credential: name, profileID: V2, allowLegacyClassical: true });

const parts = decode(documents.plain);
const signature = (id, reason, value) => cases.push({ id: 'pqc-refused-proof-document-' + id, proof: 'document', credential: 'plain',
  signature: hex(encode(value)), expected: expected(reason) });
const change = (index, value) => parts.map((old, i) => i === index ? value : old);
signature('control', undefined, parts);
signature('null', 'MDOC_DOCUMENT_COSE', null);
signature('five-parts', 'MDOC_DOCUMENT_COSE', [...parts, 1]);
signature('protected-text', 'MDOC_DOCUMENT_COSE', change(0, 'text'));
signature('unprotected-null', 'MDOC_DOCUMENT_COSE', change(1, null));
signature('signature-text', 'MDOC_DOCUMENT_COSE', change(3, 'text'));
signature('protected-header-text', 'COSE_HEADERS', change(0, encode('text')));

const approval = (id, reason, name, value) => cases.push({ id: 'pqc-refused-proof-approval-' + id, proof: 'approval', credential: name,
  deviceSigned: hex(proof({ nameSpaces: embedded(new Map([[HOLDER_APPROVAL_NAMESPACE, value]])) })), expected: expected(reason) });
const APPROVAL = 'MDOC_HOLDER_APPROVAL', element = value => new Map([[HOLDER_APPROVAL_ELEMENT, value]]);
for (const [name, prefix, wrong] of [['granted', '', APPROVAL], ['plain', 'not-granted-', APPROVAL + '_UNAUTHORIZED']]) {
  approval(prefix + 'empty-namespace', APPROVAL, name, new Map());
  approval(prefix + 'namespace-text', APPROVAL, name, 'text');
  approval(prefix + 'wrong-value', wrong, name, element(Buffer.alloc(64)));
}

writeFileSync(new URL('../vectors/pqc-refused-proofs.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-refused-proofs',
  scope: 'Synthetic ML-DSA-65 holder proofs and detached document signatures that each break one rule; the holder signs after the change, and issuer and status policy accept',
  base: { trustAnchorCertificate: hex(plain.root), certificate: hex(plain.leaf), at, document: hex(document), sessionTranscript: hex(transcript),
    documentPublicKeyDER: hex(spki(keys.document.publicKey)), issuer: claims().issuer },
  credentials: { plain: { credential: hex(plainCredential), signature: hex(documents.plain) },
    granted: { credential: hex(granted), signature: hex(documents.granted) },
    v2: { credential: hex(v2) }, v2P256: { credential: hex(v2P256) } },
  cases,
}, null, 2) + '\n');
