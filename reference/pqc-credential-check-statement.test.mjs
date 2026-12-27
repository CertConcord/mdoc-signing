import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature, readCertifiedKeys, SIGNING_NAMESPACE } from './base.mjs';
import { prepareHolderAuthentication } from './holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from './cbor.mjs';

// Both preparation entries need the check of the credential or the statement that nothing is checked.
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), keyOf = value => createPublicKey({ key: bytes(value), type: 'spki', format: 'der' });
const outcome = call => { try { return call().tbs.toString('hex'); } catch (error) { return `${error.overall} ${error.code}`; } };
const REQUIRED = 'INVALID MDOC_CREDENTIAL_CHECK_REQUIRED', OPTION = 'INVALID MDOC_CREDENTIAL_CHECK_OPTION';
const withOption = (options, option) => Object.defineProperties({ ...options }, Object.getOwnPropertyDescriptors(option));
const absent = [{}, { credentialCheck: undefined }, { get credentialCheck() { return undefined; } }];
const otherForms = ['not_checked', 'NOT-CHECKED', 'NOT_CHECKED ', ' NOT_CHECKED', 'NOT_CHECKED\0', '', 'CHECKED', 'NONE', new String('NOT_CHECKED'),
  ['NOT_CHECKED'], { NOT_CHECKED: true }, null, false, true, 0, 1, Symbol('NOT_CHECKED'), () => 'NOT_CHECKED'];

const documents = load('pqc-document-preparation'), entry = documents.cases.find(value => value.id === 'pqc-document-preparation-v3-control');
const profile = documents.profiles[entry.profile], document = bytes(documents.document), digest = createHash('sha512').update(document).digest();
const base = { credential: bytes(profile.credentials[entry.credential]), publicKey: keyOf(profile.keys[entry.key]) };
const certificate = bytes(profile.certificates[entry.certificate]), check = { profileID: profile.profileID, certificate, at: entry.at,
  issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(profile.certificates[entry.trustAnchor]) };
const detached = value => encode(['Signature1', value, Buffer.alloc(0), document]).toString('hex');

const held = load('pqc-holder-preparation'), shown = held.cases.find(value => value.id === 'pqc-holder-preparation-v3-control-approval');
const holderProfile = held.profiles[shown.profile], session = bytes(held.sessionTranscript), approvedSignatureInput = bytes(shown.approvedSignatureInput);
const plain = { holderPublicKey: keyOf(holderProfile.keys[shown.key]), profileID: holderProfile.profileID };

// Each input is accepted when the caller states that nothing is checked.
const accepted = {
  'a document': options => prepareDocumentSignature(document, withOption(base, options)),
  'a document in the hash envelope form': options => prepareDocumentSignature(document, withOption({ ...base, documentPayload: 'HASH_ENVELOPE' }, options)),
  'a digest': options => prepareDocumentSignature(undefined, withOption({ ...base, documentPayload: 'HASH_ENVELOPE', documentDigest: digest }, options)),
  'a credential that cannot be read': options => prepareDocumentSignature(document, withOption({ ...base, credential: Buffer.from('placeholder') }, options)),
  'a key that is not in the credential': options => prepareDocumentSignature(document, withOption({ ...base, publicKey: plain.holderPublicKey }, options)),
  'an empty holder proof': options => prepareHolderAuthentication(session, withOption(plain, options)),
  'a holder approval': options => prepareHolderAuthentication(session, withOption({ ...plain, approvedSignatureInput }, options)),
  'a holder approval of any bytes': options => prepareHolderAuthentication(session, withOption({ ...plain, approvedSignatureInput: Buffer.from('x') }, options)),
};
for (const [name, prepare] of Object.entries(accepted)) test(`preparation of ${name}: the caller must state whether the credential is checked`, () => {
  assert.match(outcome(() => prepare({ credentialCheck: 'NOT_CHECKED' })), /^[0-9a-f]+$/);
  for (const option of absent) assert.equal(outcome(() => prepare(option)), REQUIRED);
  for (const credentialCheck of otherForms) assert.equal(outcome(() => prepare({ credentialCheck })), OPTION, String(credentialCheck));
});

test('preparation: a statement gives the same bytes to sign as a check that passes', () => {
  const stated = prepareDocumentSignature(document, { ...base, credentialCheck: 'NOT_CHECKED' });
  assert.deepEqual(prepareDocumentSignature(document, { ...base, credentialCheck: check }).tbs, stated.tbs);
  const headers = decode(decode(stated.tbs)[1]);
  assert.equal(stated.tbs.toString('hex'), detached(encode(headers)));
});

// A refusal that does not depend on the statement comes before the refusal of an absent one.
const refused = {
  'no document': ['INVALID MDOC_DOCUMENT_BYTES', options => prepareDocumentSignature(null, { ...base, ...options })],
  'a credential that is text': ['INVALID MDOC_DOCUMENT_BYTES', options => prepareDocumentSignature(document, { ...base, credential: 'x', ...options })],
  'no document key': ['UNSUPPORTED MDOC_DOCUMENT_ALGORITHM', options => prepareDocumentSignature(document, { ...base, publicKey: undefined, ...options })],
  'a reserved header': ['INVALID MDOC_REQUIRED_HEADERS', options => prepareDocumentSignature(document, { ...base, requiredProtectedHeaders: new Map([[1, -49]]), ...options })],
  'another payload form': ['UNSUPPORTED MDOC_DOCUMENT_PAYLOAD_MODE', options => prepareDocumentSignature(document, { ...base, documentPayload: 'OTHER', ...options })],
  'a digest without the envelope': ['INVALID MDOC_DOCUMENT_INPUT', options => prepareDocumentSignature(undefined, { ...base, documentDigest: digest, ...options })],
  // The last refusal before the statement: the header is within the size limit, and the finished signature would not be.
  'a header over the size limit': ['INVALID CBOR_SIZE', options => prepareDocumentSignature(document, { ...base, requiredProtectedHeaders: new Map([['x', Buffer.alloc(8 * 2 ** 20 - 1000)]]), ...options })],
  'no session transcript': ['INVALID MDOC_SESSION_TRANSCRIPT', options => prepareHolderAuthentication(null, { ...plain, ...options })],
  'no holder key': ['INVALID MDOC_HOLDER_KEY', options => prepareHolderAuthentication(session, { ...plain, holderPublicKey: undefined, ...options })],
  'another holder profile': ['UNSUPPORTED MDOC_HOLDER_PROFILE_UNSUPPORTED', options => prepareHolderAuthentication(session, { ...plain, profileID: 'x', ...options })],
  'an empty approval': ['INVALID MDOC_HOLDER_APPROVAL', options => prepareHolderAuthentication(session, { ...plain, approvedSignatureInput: Buffer.alloc(0), ...options })],
  'an approved document without the check': ['INVALID MDOC_APPROVED_DOCUMENT_OPTION', options => prepareHolderAuthentication(session, { ...plain, approvedSignatureInput, approvedDocument: { document }, ...options })],
  // The document type is read when the bytes to sign are made.
  'an empty document type': ['INVALID MDOC_HOLDER_DOCTYPE', options => prepareHolderAuthentication(session, { ...plain, docType: '', ...options })],
};
for (const [name, [expected, prepare]] of Object.entries(refused)) test(`preparation with ${name}: the refusal does not depend on the statement`, () => {
  for (const option of [...absent, { credentialCheck: 'NOT_CHECKED' }]) assert.equal(outcome(() => prepare(option)), expected);
});

test('preparation reads the statement once, and readCertifiedKeys does not take one', () => {
  for (const prepare of [accepted['a document'], accepted['a holder approval']]) for (const [value, expected] of [['NOT_CHECKED', /^[0-9a-f]+$/], [undefined, new RegExp(REQUIRED)]]) {
    let reads = 0;
    assert.match(outcome(() => prepare({ get credentialCheck() { reads++; return value; } })), expected);
    assert.equal(reads, 1);
  }
  for (const value of ['NOT_CHECKED', undefined]) assert.equal(outcome(() => readCertifiedKeys(value)), OPTION);
});

// The number of array elements that a call searches. It grows with the number of labels, not with its square.
function searched(run) {
  const own = Array.prototype.includes; let count = 0;
  Array.prototype.includes = function (...given) { count += this.length; return own.apply(this, given); };
  try { return [outcome(run), count]; } finally { Array.prototype.includes = own; }
}
test('critical labels: the cost of the look-ups is linear in their number', () => {
  const pinned = { certificate, issuerKey: check.issuerKey };
  const run = (count, change = () => {}) => {
    const value = decode(base.credential), auth = get(value, 'issuerAuth'), headers = decode(auth[0]);
    const labels = Array.from({ length: count }, (_, index) => 'label-' + index);
    headers.set(2, labels); for (const label of labels) headers.set(label, 0);
    change(headers); auth[0] = encode(headers);
    return searched(() => inspectIssuerSigned(encode(value), pinned));
  };
  const [small, few] = run(100), [large, many] = run(1000);
  assert.deepEqual([small, large], ['INVALID COSE_SIGNATURE', 'INVALID COSE_SIGNATURE']);
  assert(few >= 100 && many <= 11 * few, `${few} and ${many} elements`);
  // A label that is not listed is still refused before the signature.
  assert.equal(run(100, headers => headers.set('other', 0))[0], 'INVALID COSE_HEADERS');
});
test('authorized namespaces: the cost of the look-ups is linear in their number', () => {
  // These keys exist only in this test: the namespaces are read after the issuer signature.
  const saved = load('pqc-mso-extensions').base, at = saved.stateTime, leaf = new X509Certificate(bytes(saved.certificate));
  const [issuer, holder] = [0, 1].map(() => generateKeyPairSync('ml-dsa-65')), spki = key => key.export({ type: 'spki', format: 'der' });
  const signer = bytes(saved.certificate); spki(issuer.publicKey).copy(signer, signer.indexOf(spki(leaf.publicKey)));
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
    certificate: signer, privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 60 }));
  const auth = get(issued, 'issuerAuth'), payload = auth[2];
  const run = (count, both = []) => {
    const mso = unembed(decode(payload)), whole = Array.from({ length: count }, (_, index) => 'whole-' + index);
    const single = [...whole.map(name => name.replace('whole', 'single')), ...both];
    mso.get('deviceKeyInfo').set('keyAuthorizations', new Map([['nameSpaces', whole], ['dataElements', new Map(single.map(name => [name, ['x']]))]]));
    auth[2] = encode(embedded(mso)); auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
    const credential = encode(issued);
    return searched(() => inspectIssuerSigned(credential, { issuerKey: issuer.publicKey, certificate: signer }));
  };
  const [small, few] = run(30), [large, many] = run(300);
  assert.deepEqual([small, large], ['UNSUPPORTED MDOC_MSO_EXTENSION_UNSUPPORTED', 'UNSUPPORTED MDOC_MSO_EXTENSION_UNSUPPORTED']);
  assert(few > 0 && many <= few + 300, `${few} and ${many} elements`);
  for (const name of ['whole-0', 'whole-299']) assert.equal(run(300, [name])[0], 'INVALID MDOC_FIELDS');
});
