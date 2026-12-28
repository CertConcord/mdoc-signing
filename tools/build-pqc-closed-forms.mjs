import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { coseKey, decode, embedded, encode } from '../reference/cbor.mjs';
import { PQ87_PROFILE } from '../reference/profiles.mjs';
import { at, certify, claims, credential, drop, hex, holderCose, keys, leafOf, LIST_URI, names, pair, plain, rootOf, set, sha, signed, spki } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Structures with one member, label or octet more or less than their form has, values that do not match, and issuer signatures
// that do not cover the certificate.
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const certificates = { leaf: hex(plain.leaf), root: hex(plain.root) }, cases = [];
const add = (id, entry, expected, more) => cases.push({ id: 'pqc-closed-form-' + id, entry, ...more, expected });
const complete = (id, expected, changes, more) => add(id, 'credential', expected, { certificate: 'leaf', ...more, credential: hex(credential(changes)) });
const issued = (id, expected, changes) => add(id, 'issuer', expected, { certificate: 'leaf', credential: hex(credential(changes)) });

// The issuer signature covers the certificate with x5t (34) or with a protected x5chain (33).
const BINDING = invalid('MDOC_CERTIFICATE_BINDING_REQUIRED'), noChain = () => new Map();
const chainOnly = certificate => ({ unprotectedHeader: noChain, protectedHeader: source => set(33, certificate)(drop(34)(source)) });
complete('control', VALID);
const looseBytes = credential({ protectedHeader: drop(34) }), loose = hex(looseBytes);
add('binding-none', 'credential', BINDING, { certificate: 'leaf', credential: loose });
add('binding-none-low-level', 'issuer', VALID, { certificate: 'leaf', credential: loose });
// Beside another fault, the result shows which of the two checks comes first.
const unbound = (name, expected, { protectedHeader = value => value, ...changes }, more) => complete('binding-none-and-' + name, expected,
  { ...changes, protectedHeader: source => drop(34)(protectedHeader(source)) }, more);
const statusMember = { mso: set('status', new Map([['status_list', new Map([['uri', LIST_URI], ['idx', 0]])]])) }, revoked = { status: 'REVOKED' };
unbound('wrong-signature', invalid('COSE_SIGNATURE'), { signer: keys.other });
unbound('critical', { overall: 'UNSUPPORTED', reason: 'COSE_CRITICAL_UNSUPPORTED' }, { protectedHeader: source => set(99, 1)(set(2, [99])(source)) });
unbound('extension', { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' }, { mso: set('other', 1) });
unbound('status-member', BINDING, statusMember);
complete('status-member-only', { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_STATUS_UNSUPPORTED' }, statusMember);
unbound('revoked', BINDING, {}, revoked);
const otherKeyID = { data: claims({ signing_key_id: sha('sha512', spki(keys.other.publicKey)) }) };
unbound('key-id', BINDING, otherKeyID);
complete('revoked-only', invalid('MDOC_STATUS_REVOKED'), {}, revoked);
complete('binding-protected-chain', VALID, chainOnly(plain.leaf));
// Another certificate for the same key, so only the comparison with the pinned certificate can refuse it.
complete('pinned-leaf-other', invalid('MDOC_ISSUER_PIN'), chainOnly(leafOf()));
{
  const other = Object.fromEntries(['root', 'leaf', 'document', 'holder'].map(name => [name, pair('ml-dsa-87')]));
  const root = rootOf({ key: other.root, signer: other.root }), leaf = certify({ key: other.leaf, signer: other.root, subject: names.leaf, issuer: names.root });
  Object.assign(certificates, { 'root-87': hex(root), 'leaf-87': hex(leaf) });
  const document = spki(other.document.publicKey), changes = { certificate: leaf, signer: other.leaf,
    data: claims({ profile_id: PQ87_PROFILE, signing_key: document, signing_key_id: sha('sha512', document) }),
    mso: set('deviceKeyInfo', new Map([['deviceKey', coseKey(other.holder.publicKey.export({ format: 'jwk' }))]])) };
  const selected = { certificate: 'leaf-87', trustAnchor: 'root-87', profileID: PQ87_PROFILE };
  complete('pq87-control', VALID, { ...changes, protectedHeader: set(1, -50) }, selected);
  complete('pq87-binding-none', BINDING, { ...changes, protectedHeader: source => drop(34)(set(1, -50)(source)) }, selected);
}

const critical = (...labels) => ({ protectedHeader: source => set(99, 1)(set(2, labels)(source)) }), CRITICAL = invalid('COSE_CRITICAL_STRUCTURE');
issued('issuer-control', VALID);
issued('critical-one', { overall: 'UNSUPPORTED', reason: 'COSE_CRITICAL_UNSUPPORTED' }, critical(99));
issued('critical-twice', CRITICAL, critical(99, 99));
issued('critical-not-protected', CRITICAL, critical(99, 98));
issued('critical-label-null', CRITICAL, critical(99, null));
issued('issuer-signed-further-member', invalid('MDOC_FIELDS'), { top: set('other', null) });
const octets = holderCose.get(-1), longer = value => Buffer.concat([value, Buffer.alloc(1)]);
for (const [name, value] of [['short', octets.subarray(1)], ['long', longer(octets)]])
  issued('device-key-one-octet-' + name, invalid('COSE_KEY'), { mso: set('deviceKeyInfo', new Map([['deviceKey', set(-1, value)(holderCose)]])) });
complete('signing-key-id-other', invalid('MDOC_DOCUMENT_KEY_ID'), otherKeyID);
issued('namespace-empty-name-without-digests', invalid('MDOC_NAMESPACE'), { nameSpaces: source => set('', source.get(SIGNING_NAMESPACE))(source) });
const signature = edit => ({ auth: value => [...value.slice(0, 3), edit(value[3])] });
issued('issuer-signature-one-octet-short', invalid('COSE_SIGNATURE'), signature(value => value.subarray(0, -1)));
issued('issuer-signature-one-octet-long', invalid('COSE_SIGNATURE'), signature(longer));

const good = credential(), session = [null, null, ['closed-forms-challenge']], sessionTranscript = hex(encode(session));
const same = value => value, header = encode(new Map([[1, -49]])), nameSpaces = embedded(new Map());
function proof({ outer = same, auth = same, octets: edit = same } = {}) {
  const value = signed(keys.holder, header, encode(embedded(['DeviceAuthentication', session, SIGNING_NAMESPACE, nameSpaces])));
  const deviceAuth = auth(new Map([['deviceSignature', [header, new Map(), null, edit(value)]]]));
  return hex(encode(outer(new Map([['nameSpaces', nameSpaces], ['deviceAuth', deviceAuth]]))));
}
const held = (id, expected, changes) => add(id, 'holder', expected, { deviceSigned: proof(changes) });
held('holder-control', VALID);
held('device-signed-further-member', invalid('MDOC_DEVICE_SIGNED'), { outer: set('other', null) });
held('device-auth-further-member', invalid('MDOC_HOLDER_AUTH'), { auth: set('other', null) });
held('holder-signature-one-octet-short', invalid('MDOC_HOLDER_SIGNATURE'), { octets: value => value.subarray(0, -1) });
held('holder-signature-one-octet-long', invalid('MDOC_HOLDER_SIGNATURE'), { octets: longer });

const document = Buffer.from('Closed forms fixture.\n');
for (const [id, expected, value] of [['presentation-control', VALID, good], ['binding-none-presentation', BINDING, looseBytes]]) {
  const prepared = prepareDocumentSignature(document, { credential: value, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
  add(id, 'presentation', expected, { credential: hex(value), deviceSigned: proof(),
    signature: hex(prepared.finish(sign(null, prepared.tbs, keys.document.privateKey))) });
}

// Session transcripts that this file makes with the encoder alone. The characters / and } stand next to . and ~ in ASCII.
const forms = { redirect: ['OpenID4VPHandover', { clientId: 'x509_san_dns:verifier.example' }, { responseUri: 'https://verifier.example/response' }],
  'dc-api': ['OpenID4VPDCAPIHandover', { origin: 'https://verifier.example' }, {}] };
for (const [form, [identifier, first, last]] of Object.entries(forms)) for (const [name, nonce] of [['dot', 'nonce.1'], ['tilde', 'nonce~1'], ['slash', 'nonce/1'], ['brace', 'nonce}1']]) {
  const request = { ...first, nonce, encryptionKeyThumbprint: null, ...last };
  const id = `session-nonce-${name}-${form}`;
  if (['slash', 'brace'].includes(name)) add(id, 'session', invalid('MDOC_OPENID4VP_SESSION'), { request });
  else add(id, 'session', VALID, { request, sessionTranscript: hex(encode([null, null, [identifier, sha('sha256', encode(Object.values(request)))]])) });
}

if (hex(encode(decode(good))) !== hex(good)) throw new Error('the credential is not in canonical form');
writeFileSync(new URL('../vectors/pqc-closed-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-closed-forms',
  scope: 'Synthetic ML-DSA inputs with one member, label or octet more or less than the form has, a pinned certificate or a key identifier that does not match, issuer signatures that do not cover the certificate, and controls; the issuer or the holder signs after the change, except where the change is outside the signed bytes',
  base: { at, document: hex(document), documentPublicKeyDER: hex(spki(keys.document.publicKey)), holderPublicKeyDER: hex(spki(keys.holder.publicKey)),
    credential: hex(good), sessionTranscript }, certificates, cases,
}, null, 2) + '\n');
