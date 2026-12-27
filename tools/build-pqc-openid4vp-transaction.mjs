import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { encode } from '../reference/cbor.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// The request strings are made here without reference/openid4vp-transaction.mjs, so that the vectors check it.
const at = 1795750000, now = at + 5, mode = 'DOCUMENT_SIGNATURE_INPUT', type = 'org.certconcord.signer.1.document_approval';
const documents = { shown: Buffer.from('Synthetic document that the relying party has'), other: Buffer.from('Synthetic document that the relying party does not have') };
const sessionTranscript = encode([null, null, ['transaction-request-fixture', Buffer.alloc(16, 177)]]);
const hex = value => Buffer.from(value).toString('hex'), b64 = value => Buffer.from(value).toString('base64url');
const sha512 = value => createHash('sha512').update(value).digest();
const spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const DATA = invalid('MDOC_TRANSACTION_DATA'), TYPE = { overall: 'UNSUPPORTED', reason: 'MDOC_TRANSACTION_DATA_TYPE' };
const cases = [], profiles = {};

// The strings.
const digest = sha512(documents.shown), ids = ['signer'];
const base = { type, credential_ids: ids, document_payload: 'DOCUMENT', document_digest: b64(digest) }, text = JSON.stringify(base);
const read = (id, request, expected, result) => cases.push({ id: 'pqc-openid4vp-transaction-' + id, request, expected, ...(result ? { result } : {}) });
const value = (credentialIds = ids, documentPayload) => ({ credentialIds, documentDigest: hex(digest), ...(documentPayload ? { documentPayload } : {}) });
const reads = (id, source, result = value()) => read(id, b64(source), VALID, result);
const refuses = (id, source, expected = DATA) => read(id, b64(source), expected);
const withMembers = changes => JSON.stringify(Object.fromEntries(Object.entries({ ...base, ...changes }).filter(([, member]) => member !== undefined)));
const names = count => Array.from({ length: count }, (_, index) => 'signer-' + index);
const escaped = source => [...source].map(c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('');

reads('read-document', text);
reads('read-hash-envelope', withMembers({ document_payload: 'HASH_ENVELOPE' }), value(ids, 'HASH_ENVELOPE'));
for (const [id, list] of [['ids-16', names(16)], ['id-1-character', ['a']], ['id-64-characters', ['a'.repeat(64)]], ['id-every-kind', ['Az09_-']]])
  reads('read-' + id, withMembers({ credential_ids: list }), value(list));
reads('read-other-order', JSON.stringify(Object.fromEntries(Object.entries(base).reverse())));
reads('read-spaces', '\r\n' + JSON.stringify(base, null, '\t') + ' ');
reads('read-escapes', text.replace('credential_ids', escaped('credential_ids')).replace(type, escaped(type)).replace('"signer"', `"${escaped('signer')}"`));
reads('read-8192-characters', text.padEnd(6144));
refuses('refuse-8194-characters', text.padEnd(6145));

read('refuse-empty', '', DATA);
const unpadded = b64(withMembers({ credential_ids: ['signer12'] }));
if (unpadded.length % 4 === 0) throw new Error('The sample needs a length with padding');
for (const [id, change] of [['padding', request => request.padEnd(Math.ceil(request.length / 4) * 4, '=')], ['space', request => request + ' '], ['line-feed', request => request + '\n'],
  ['dot', request => request + '.']]) read('refuse-base64url-' + id, change(unpadded), DATA);
// No string of the selected type needs characters 62 and 63, so this one has another type. In the URL alphabet it is readable.
const type62 = Buffer.from('{"type":"~~~???"}');
read('refuse-base64url-other-alphabet', type62.toString('base64').replaceAll('=', ''), DATA);
read('type-characters-62-63', b64(type62), TYPE);
// A spare bit must be zero.
const spare = b64(text.padEnd(Math.ceil(text.length / 3) * 3 + 1));
read('refuse-base64url-spare-bits', spare.slice(0, -1) + String.fromCharCode(spare.charCodeAt(spare.length - 1) + 1), DATA);

refuses('refuse-byte-order-mark', '\ufeff' + text);
refuses('refuse-not-utf8', Buffer.concat([Buffer.from(text.slice(0, -1) + ',"x":"'), Buffer.from('ff', 'hex'), Buffer.from('"}')]));
for (const [id, source] of [['not-json', 'document'], ['trailing', text + '{}'], ['trailing-comma', text.slice(0, -1) + ',}'], ['cut', text.slice(0, -1)], ['array', `[${text}]`],
  ['string', JSON.stringify(text)], ['null', 'null'], ['deep', '['.repeat(40) + ']'.repeat(40)]]) refuses('refuse-' + id, source);
refuses('refuse-duplicate', text.slice(0, -1) + `,"document_digest":"${b64(sha512(documents.other))}"}`);
refuses('refuse-duplicate-escaped', text.slice(0, -1) + `,"${escaped('document_payload')}":"HASH_ENVELOPE"}`);
refuses('refuse-duplicate-other-type', '{"type":"org.example.other","a":1,"a":1}');

refuses('type-missing', withMembers({ type: undefined }));
refuses('type-number', withMembers({ type: 1 }));
for (const [id, other] of [['other', 'org.example.other'], ['empty', ''], ['case', type.toUpperCase()], ['longer', type + '.2'], ['shorter', type.slice(0, -1)]]) refuses('type-' + id, withMembers({ type: other }), TYPE);
refuses('type-other-members', JSON.stringify({ type: 'org.example.other', credential_ids: [], amount: 1.5 }), TYPE);

for (const name of ['credential_ids', 'document_payload', 'document_digest']) refuses('missing-' + name.replace('_', '-'), withMembers({ [name]: undefined }));
for (const name of ['transaction_data_hashes_alg', 'required_protected_headers', 'document', 'Type', '']) refuses('added-' + (name.toLowerCase().replaceAll('_', '-') || 'empty-name'), withMembers({ [name]: ['sha-256'] }));
refuses('added-proto', text.slice(0, -1) + ',"__proto__":{}}');
refuses('replaced-member', withMembers({ document_digest: undefined, digest: b64(digest) }));

for (const [id, list] of [['string', 'signer'], ['object', { 0: 'signer', length: 1 }], ['null', null], ['empty', []], ['17', names(17)], ['number', ['signer', 1]], ['empty-id', ['signer', '']],
  ['65-characters', ['a'.repeat(65)]], ['dot', ['signer.1']], ['line-feed', ['signer\n']], ['not-ascii', ['sign\u00e9r']], ['repeated', ['signer', 'other', 'signer']]]) refuses('credential-ids-' + id, withMembers({ credential_ids: list }));
for (const [id, payload] of [['null', null], ['lower-case', 'document'], ['other', 'DIGEST'], ['array', ['DOCUMENT']]]) refuses('document-payload-' + id, withMembers({ document_payload: payload }));
const bytes = length => Buffer.concat([digest, Buffer.alloc(1)]).subarray(0, length);
const last = base.document_digest.charCodeAt(85);
for (const [id, item] of [['null', null], ['array', [base.document_digest]], ['empty', ''], ['63-bytes', b64(bytes(63))], ['65-bytes', b64(bytes(65))], ['padding', digest.toString('base64url') + '=='],
  ['hex', hex(digest)], ['spare-bits', base.document_digest.slice(0, -1) + String.fromCharCode(last + 1)], ['other-alphabet', b64(Buffer.alloc(64, 255)).replaceAll('_', '/')]]) refuses('document-digest-' + id, withMembers({ document_digest: item }));

// Complete flows. `sent` is the request of the relying party, `received` the one that the holder reads. The holder
// approves the document that it names. `signed` is the form of the document signature. The relying party presents its own document `shown`.
function suite(name, profileID, algorithm) {
  const pair = () => generateKeyPairSync(algorithm), root = pair(), issuer = pair(), documentKey = pair(), holder = pair(), credentials = {};
  const label = item => `Synthetic transaction request ${name} ${item}`;
  const certify = (subject, key, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: root.privateKey, subject: label(subject), issuer: label('root CA'), serial, at, ca });
  const certificates = { root: certify('root CA', root, 1200, true), leaf: certify('document issuer', issuer, 1201, false) };
  const issuerURI = `https://issuer.example/pq/transaction/${name}/`;
  const claims = { subject_id: Buffer.alloc(32, 178), credential_id: Buffer.alloc(32, 179), issuer: issuerURI, profile_id: profileID, allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ',
    signing_key: spki(documentKey), signing_key_id: sha512(spki(documentKey)), status: { status_list: { uri: issuerURI + '1', idx: 3 } } };
  const issue = options => issueIssuerSigned({ signed: at, validFrom: at, validUntil: at + 3600, privateKey: issuer.privateKey, holderJWK: holder.publicKey.export({ format: 'jwk' }),
    certificate: certificates.leaf, namespaces: { [SIGNING_NAMESPACE]: claims }, ...options });
  credentials.granted = issue({ holderApproval: mode });
  if (name === 'v3') credentials.plain = issue({});
  const ask = ({ document, documentPayload }) => b64(JSON.stringify({ ...base, document_payload: documentPayload ?? 'DOCUMENT', document_digest: b64(sha512(documents[document])) }));
  function flow(id, expected, { sent = {}, received = {}, signed = {}, credential = 'granted', headers, preparation } = {}) {
    const shown = { document: 'shown', ...sent }, approved = { ...shown, ...received }, by = { ...shown, ...signed };
    const inputOf = ({ document, documentPayload }, requiredProtectedHeaders = new Map()) =>
      prepareDocumentSignature(documents[document], { credential: credentials[credential], publicKey: documentKey.publicKey, documentPayload, requiredProtectedHeaders, credentialCheck: 'NOT_CHECKED' });
    const document = inputOf(by, new Map(Object.entries(headers ?? {}))), approvedSignatureInput = inputOf(approved).tbs;
    const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, profileID, approvedSignatureInput, credentialCheck: 'NOT_CHECKED' });
    cases.push({ id: `pqc-openid4vp-transaction-${name}-${id}`, profile: name, credential, at: now, sent: ask(shown), received: ask(approved), approves: approved.document,
      ...(shown.documentPayload ? { documentPayload: shown.documentPayload } : {}), ...(headers ? { headers } : {}), approvedSignatureInput: hex(approvedSignatureInput),
      signature: hex(document.finish(sign(null, document.tbs, documentKey.privateKey))), deviceSigned: hex(proof.finish(sign(null, proof.tbs, holder.privateKey))),
      ...(preparation ? { preparation } : {}), expected });
  }
  const envelope = { documentPayload: 'HASH_ENVELOPE' }, other = { document: 'other' }, approval = invalid('MDOC_HOLDER_APPROVAL'), unauthorized = invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED');
  flow('flow-document', VALID);
  flow('flow-hash-envelope', VALID, { sent: envelope });
  if (name === 'v3') {
    // No signature of this profile covers the request, so the holder approves what a changed request names. The relying party then refuses.
    flow('flow-changed-document', approval, { received: other, preparation: VALID });
    flow('flow-changed-document-signed', invalid('MDOC_DOCUMENT_SIGNATURE'), { received: other, signed: other, preparation: VALID });
    flow('flow-changed-document-signed-hash-envelope', invalid('MDOC_DOCUMENT_DIGEST'), { sent: envelope, received: other, signed: other, preparation: VALID });
    flow('flow-changed-payload', approval, { received: envelope, preparation: VALID });
    flow('flow-without-grant', unauthorized, { credential: 'plain' });
    // The request has no member for application headers, so the approval is for the signature input without them.
    flow('flow-application-header', approval, { headers: { 'org.example.context': 'one' }, preparation: VALID });
  }
  const all = values => Object.fromEntries(Object.entries(values).map(([id, item]) => [id, hex(item)]));
  profiles[name] = { profileID, issuer: issuerURI, certificates: all(certificates), holderKey: hex(spki(holder)), documentKey: hex(spki(documentKey)), credentials: all(credentials) };
}
suite('v3', BASE_PROFILE, 'ml-dsa-65');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87');

writeFileSync(new URL('../vectors/pqc-openid4vp-transaction.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-openid4vp-transaction',
  scope: 'Request strings that ask the holder to approve a document signature, with the value that is read or the refusal, and synthetic ML-DSA flows from the request to the presentation entry',
  documents: Object.fromEntries(Object.entries(documents).map(([id, item]) => [id, hex(item)])), sessionTranscript: hex(sessionTranscript), profiles, cases,
}, null, 2) + '\n');
