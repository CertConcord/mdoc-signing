import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareDocumentSignature } from './base.mjs';
import { decode, get } from './cbor.mjs';
import { prepareHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { makeDocumentApprovalRequest, readDocumentApprovalRequest } from './openid4vp-transaction.mjs';

const { documents, sessionTranscript, profiles, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-openid4vp-transaction.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), session = bytes(sessionTranscript), sha512 = value => createHash('sha512').update(value).digest();
const keyOf = value => createPublicKey({ key: bytes(value), type: 'spki', format: 'der' });
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), DATA = invalid('MDOC_TRANSACTION_DATA');
const reads = cases.filter(entry => entry.request !== undefined), flows = cases.filter(entry => entry.request === undefined);
const resultOf = ({ documentDigest, ...rest }) => ({ ...rest, documentDigest: bytes(documentDigest) });
const document = bytes(documents.shown), credentialIds = ['signer'], canonical = reads.find(entry => entry.id.endsWith('-read-document')).request;

for (const entry of reads) test('PQ document approval request: ' + entry.id, () => {
  let result;
  assert.deepEqual(failure(() => { result = readDocumentApprovalRequest(entry.request); }), entry.expected);
  if (!entry.result) return assert.equal(result, undefined);
  assert.deepEqual(result, resultOf(entry.result));
  // The value makes one string again, and that string has the same value.
  const made = makeDocumentApprovalRequest(result);
  assert.deepEqual(readDocumentApprovalRequest(made), result);
  assert.equal(makeDocumentApprovalRequest(readDocumentApprovalRequest(made)), made);
});

for (const entry of flows) test('PQ document approval request: ' + entry.id, () => {
  const { profileID, issuer, certificates, holderKey, documentKey, credentials } = profiles[entry.profile], { documentPayload, at } = entry;
  assert.equal(makeDocumentApprovalRequest({ credentialIds, document, documentPayload }), entry.sent);
  // The holder finds the document of the request, and makes the bytes to approve from it and the credential.
  const request = readDocumentApprovalRequest(entry.received), found = Object.keys(documents).filter(id => sha512(bytes(documents[id])).equals(request.documentDigest));
  assert.deepEqual(found, [entry.approves]);
  const approvedDocument = { document: bytes(documents[found[0]]), ...(request.documentPayload ? { documentPayload: request.documentPayload } : {}) };
  const credential = bytes(credentials[entry.credential]), certificate = bytes(certificates.leaf);
  const approvedSignatureInput = prepareDocumentSignature(approvedDocument.document, { ...request, documentDigest: undefined, credential, publicKey: keyOf(documentKey), credentialCheck: 'NOT_CHECKED' }).tbs;
  assert.deepEqual(approvedSignatureInput, bytes(entry.approvedSignatureInput));
  const shared = { issuerKey: new X509Certificate(certificate).publicKey, certificate, trustAnchorCertificate: bytes(certificates.root), profileID };
  const deviceSigned = bytes(entry.deviceSigned);
  assert.deepEqual(failure(() => {
    const prepared = prepareHolderAuthentication(session, { holderPublicKey: keyOf(holderKey), profileID, approvedSignatureInput, approvedDocument, credentialCheck: { ...shared, credential, at } });
    assert.deepEqual(prepared.finish(get(get(decode(deviceSigned), 'deviceAuth'), 'deviceSignature')[3]), deviceSigned);
  }), entry.preparation ?? entry.expected);
  // The relying party uses its own document, never one from the response.
  assert.deepEqual(failure(() => verifyPresentedSignedDocument(document, bytes(entry.signature), credential, deviceSigned, session, {
    ...shared, stateTime: at, knowledgeTime: at, holderApproval: 'DOCUMENT_SIGNATURE_INPUT', ...(documentPayload ? { documentPayload } : {}),
    ...(entry.headers ? { requiredProtectedHeaders: new Map(Object.entries(entry.headers)) } : {}),
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => ({ status: 'GOOD', overall: 'VALID', algorithm: request.statusAlgorithm }) })), entry.expected);
});

test('PQ document approval request: only a string is read', () => {
  for (const value of [undefined, null, 1, {}, [canonical], Buffer.from(canonical), new String(canonical), { toString: () => canonical }])
    assert.deepEqual(failure(() => readDocumentApprovalRequest(value)), DATA);
});

test('PQ document approval request: every changed character gives a refusal or another value', () => {
  const expected = readDocumentApprovalRequest(canonical);
  let read = 0;
  for (let index = 0; index < canonical.length; index++) for (const character of 'AQgw_-019z=+') {
    if (canonical[index] === character) continue;
    let value;
    const result = failure(() => { value = readDocumentApprovalRequest(canonical.slice(0, index) + character + canonical.slice(index + 1)); });
    if (result.overall === 'VALID') { read++; assert.notDeepEqual(value, expected); }
    else assert.ok(['MDOC_TRANSACTION_DATA', 'MDOC_TRANSACTION_DATA_TYPE'].includes(result.reason), result.reason);
  }
  assert.ok(read > 0);
  for (let length = 0; length < canonical.length; length++) assert.deepEqual(failure(() => readDocumentApprovalRequest(canonical.slice(0, length))), DATA);
});

test('PQ document approval request: the options of a request', () => {
  const make = options => makeDocumentApprovalRequest(options), right = { credentialIds, document }, documentDigest = sha512(document);
  const refuses = (options, expected = DATA) => assert.deepEqual(failure(() => make(options)), expected);
  assert.equal(make(right), canonical);
  assert.equal(make({ credentialIds, documentDigest }), canonical);
  assert.equal(make({ ...right, documentDigest: undefined, documentPayload: undefined }), canonical);
  assert.deepEqual(readDocumentApprovalRequest(make({ credentialIds, documentDigest, documentPayload: 'HASH_ENVELOPE' })), { credentialIds, documentDigest, documentPayload: 'HASH_ENVELOPE' });
  // A document of 64 bytes is a document and not a digest.
  assert.deepEqual(readDocumentApprovalRequest(make({ credentialIds, document: documentDigest })).documentDigest, sha512(documentDigest));
  const trap = () => assert.fail('no trap runs'), traps = Object.fromEntries(['ownKeys', 'get', 'has', 'getPrototypeOf', 'getOwnPropertyDescriptor'].map(name => [name, trap]));
  for (const options of [undefined, null, true, 1, 'fixture', () => {}, {}, [], new Proxy(right, {}), new Proxy(right, traps)]) refuses(options);
  // The request has no member for these, so they are refused and not dropped. Their values are not read.
  for (const name of ['requiredProtectedHeaders', 'credential', 'type', 'Document', '', Symbol('document')]) for (const enumerable of [true, false])
    refuses(Object.defineProperty({ ...right }, name, { enumerable, get: () => assert.fail('the value is not read') }));
  for (const value of [undefined, null, 'signer', { 0: 'signer', length: 1 }, [], new Array(1), Array(17).fill('a').map((item, index) => item + index), [''], ['a'.repeat(65)], ['a.b'], ['a\n'], ['a', 'a'], [1],
    [new String('a')], new Proxy(credentialIds, {}), new Proxy(credentialIds, traps)]) refuses({ document, credentialIds: value });
  const most = Array.from({ length: 16 }, (_, index) => 'a'.repeat(62) + String(index).padStart(2, '0'));
  assert.deepEqual(readDocumentApprovalRequest(make({ credentialIds: most, documentDigest, documentPayload: 'HASH_ENVELOPE' })).credentialIds, most);
  for (const documentPayload of ['DOCUMENT', 'OTHER', '', null, true]) refuses({ ...right, documentPayload }, { overall: 'UNSUPPORTED', reason: 'MDOC_DOCUMENT_PAYLOAD_MODE' });
  const input = invalid('MDOC_DOCUMENT_INPUT');
  refuses({ credentialIds }, input);
  refuses({ ...right, documentDigest }, input);
  for (const value of [null, 'fixture', documentDigest.toString('hex'), new Uint8Array(documentDigest), documentDigest.subarray(1), Buffer.concat([documentDigest, Buffer.alloc(1)])]) refuses({ credentialIds, documentDigest: value }, input);
  for (const value of [null, 'fixture', new Uint8Array(document)]) refuses({ credentialIds, document: value }, invalid('MDOC_DOCUMENT_BYTES'));
});

test('PQ document approval request: each option is read once, and replaced methods are not called', () => {
  const counts = {}, once = (name, value) => ({ enumerable: true, get() { counts[name] = (counts[name] ?? 0) + 1; return value; } });
  const list = [...credentialIds], own = Buffer.from(document), called = () => assert.fail('the method is not called');
  for (const name of [Symbol.iterator, 'every', 'map', 'join', 'toJSON']) Object.defineProperty(list, name, { value: called });
  for (const name of [Symbol.iterator, 'slice', 'toString', 'length', 'buffer']) Object.defineProperty(own, name, { get: called });
  const options = Object.defineProperties({}, { credentialIds: once('credentialIds', list), document: once('document', own), documentDigest: once('documentDigest', undefined), documentPayload: once('documentPayload', undefined) });
  assert.equal(makeDocumentApprovalRequest(options), canonical);
  assert.deepEqual(counts, { credentialIds: 1, document: 1, documentDigest: 1, documentPayload: 1 });
});
