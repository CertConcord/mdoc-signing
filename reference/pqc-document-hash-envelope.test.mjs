import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE, verifyDocumentSignature,
  verifyIssuerSigned, verifySignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { decode, Tag } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const json = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const { trust, base, documents, credentials, cases } = json('pqc-document-hash-envelope.json');
const historical = json('base.json').cases.find(entry => entry.id === 'independent-ml-dsa-65');
const bytes = value => Buffer.from(value, 'hex');
const sha512 = value => createHash('sha512').update(value).digest();
const find = id => cases.find(entry => entry.id === 'pqc-document-hash-envelope-' + id);
const short = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });
const mode = { overall: 'UNSUPPORTED', reason: 'MDOC_DOCUMENT_PAYLOAD_MODE' };
const code = value => ({ code: value }), HASH_ENVELOPE = 'HASH_ENVELOPE';
const signedOf = entry => [bytes(documents[entry.document]), bytes(entry.signature), bytes(credentials[entry.credential].credential)];
const deviceOf = entry => bytes(entry.deviceSigned ??
  credentials[entry.credential][entry.wrongHolder ? 'wrongDeviceSigned' : 'deviceSigned']);
function optionsOf(entry, changes = {}) {
  const { profileID } = credentials[entry.credential], selected = trust.profiles[profileID];
  const certificate = bytes(selected.certificate);
  return { certificate, issuerKey: new X509Certificate(certificate).publicKey, profileID,
    trustAnchorCertificate: bytes(selected.trustAnchorCertificate), documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
    ...(entry.statusMissing ? {} : { statusEvidence: base.statusEvidence[profileID] }),
    ...(entry.documentPayload === null ? {} : { documentPayload: entry.documentPayload }),
    requiredProtectedHeaders: new Map(entry.requiredHeaders ?? []), authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.listURI }), ...changes };
}
const presentedOf = (entry, signed = signedOf(entry)) => [...signed, deviceOf(entry), bytes(base.sessionTranscript)];
const complete = (entry, changes = {}, signed = signedOf(entry)) => [
  evaluateSignedDocument(...signed, optionsOf(entry, changes)),
  evaluatePresentedSignedDocument(...presentedOf(entry, signed), optionsOf(entry,
    { ...(entry.holderApproval ? { holderApproval: entry.holderApproval } : {}), ...changes }))];
// The options of the document signature primitives, with the document key that the credential certifies.
function primitive(entry, changes = {}) {
  const { credential, profileID } = credentials[entry.credential], certificate = bytes(trust.profiles[profileID].certificate);
  const { claims } = verifyIssuerSigned(bytes(credential), { certificate, at: base.stateTime,
    issuerKey: new X509Certificate(certificate).publicKey });
  return { credential: bytes(credential), documentPayload: HASH_ENVELOPE,
    publicKey: createPublicKey({ key: claims.get(SIGNING_NAMESPACE).get('signing_key'), type: 'spki', format: 'der' }), ...changes };
}

for (const entry of cases) test('PQ document hash envelope: ' + entry.id, () => {
  const [document, presented] = complete(entry);
  assert.deepEqual(short(document), entry.documentExpected);
  assert.deepEqual(short(presented), entry.expected);
  // A complete result names the form only when the caller selected it.
  for (const result of [document, presented]) {
    const named = result.overall === 'VALID' && entry.documentPayload !== null;
    assert.equal(result.documentPayload, named ? HASH_ENVELOPE : undefined);
    assert.equal(Object.hasOwn(result, 'documentPayload'), named);
    assert.equal(result.documentSignature?.documentInput, named ? 'DOCUMENT' : undefined);
  }
});

test('a hash envelope has the header and the digest of RFC 9995', () => {
  for (const [id, algorithm, length] of [['v3', -49, 3309], ['v3-key-87', -50, 4627], ['pq87', -50, 4627]]) {
    const entry = find(id), value = decode(bytes(entry.signature));
    assert(value instanceof Tag); assert.equal(value.tag, 18);
    const [headers, unprotected, payload, signature] = value.value, credential = 'urn:certconcord:credential:1';
    assert.deepEqual([...decode(headers)], [[1, algorithm], [2, [credential, 258]], [258, -44],
      [259, 'application/certconcord-mdoc-document'], [credential, sha512(bytes(credentials[entry.credential].credential))]]);
    assert.equal(unprotected.size, 0);
    assert.deepEqual(payload, sha512(bytes(documents.first)));
    assert.equal(signature.length, length);
  }
});

test('preparation takes the document or its digest and names the input', () => {
  const key = generateKeyPairSync('ml-dsa-65'), options = changes => primitive(find('v3'), { publicKey: key.publicKey, ...changes });
  for (const document of Object.values(documents).map(bytes)) {
    const whole = prepareDocumentSignature(document, { ...options(), credentialCheck: 'NOT_CHECKED' });
    const digest = prepareDocumentSignature(undefined, { ...options({ documentDigest: sha512(document) }), credentialCheck: 'NOT_CHECKED' });
    assert.deepEqual(whole.tbs, digest.tbs);
    assert.deepEqual([whole.documentPayload, whole.documentInput], [HASH_ENVELOPE, 'DOCUMENT']);
    assert.deepEqual([digest.documentPayload, digest.documentInput], [HASH_ENVELOPE, 'DIGEST']);
    const signature = sign(null, whole.tbs, key.privateKey), wire = whole.finish(signature);
    assert.deepEqual(wire, digest.finish(signature));
    assert.deepEqual(verifyDocumentSignature(wire, document, options()),
      { tbs: whole.tbs, signature, documentPayload: HASH_ENVELOPE, documentInput: 'DOCUMENT' });
  }
  const plain = prepareDocumentSignature(bytes(documents.first), { ...options({ documentPayload: undefined }), credentialCheck: 'NOT_CHECKED' });
  assert.deepEqual(Object.keys(plain), ['tbs', 'algorithm', 'finish']);
});

// Both primitives read the document and the digest in the same way.
const primitives = [['preparation', prepareDocumentSignature],
  ['verification', (document, options) => verifyDocumentSignature(bytes(find('v3').signature), document, options)]];
for (const [name, run] of primitives) test(`${name} refuses both inputs, no input and a value that is not a SHA-512 digest`, () => {
  const document = bytes(documents.first), documentDigest = sha512(document);
  const refused = (value, changes, reason) => assert.throws(() => run(value, primitive(find('v3'), changes)), code(reason));
  refused(document, { documentDigest }, 'MDOC_DOCUMENT_INPUT');
  refused(undefined, {}, 'MDOC_DOCUMENT_INPUT');
  for (const value of [documentDigest.subarray(0, 63), Buffer.concat([documentDigest, Buffer.alloc(1)]), Buffer.alloc(0),
    documentDigest.toString('hex'), [...documentDigest], null]) refused(undefined, { documentDigest: value }, 'MDOC_DOCUMENT_INPUT');
  for (const value of [null, 'text', documentDigest.toString('hex')]) refused(value, {}, 'MDOC_DOCUMENT_BYTES');
});

test('the default form refuses a digest', () => {
  const documentDigest = sha512(bytes(documents.first)), options = primitive(find('default'), { documentPayload: undefined, documentDigest });
  for (const document of [undefined, bytes(documents.first)]) {
    assert.throws(() => prepareDocumentSignature(document, options), code('MDOC_DOCUMENT_INPUT'));
    assert.throws(() => verifyDocumentSignature(bytes(find('default').signature), document, options), code('MDOC_DOCUMENT_INPUT'));
  }
});

test('the primitive verifies a hash envelope by digest before the document is available', () => {
  for (const id of ['v3', 'v3-key-87', 'pq87', 'document-sixty-four']) {
    const entry = find(id), document = bytes(documents[entry.document]);
    const result = verifyDocumentSignature(bytes(entry.signature), undefined, primitive(entry, { documentDigest: sha512(document) }));
    assert.deepEqual([result.documentPayload, result.documentInput], [HASH_ENVELOPE, 'DIGEST']);
    assert.throws(() => verifyDocumentSignature(bytes(entry.signature), undefined,
      primitive(entry, { documentDigest: sha512(bytes(documents.second)) })), code('MDOC_DOCUMENT_DIGEST'));
  }
  // A document of 64 bytes is not its own digest.
  assert.throws(() => verifyDocumentSignature(bytes(find('document-sixty-four').signature), undefined,
    primitive(find('v3'), { documentDigest: bytes(documents['sixty-four']) })), code('MDOC_DOCUMENT_DIGEST'));
});

test('a complete entry needs the document', () => {
  const entry = find('v3'), [document, signature, credential] = signedOf(entry);
  const options = optionsOf(entry, { documentDigest: sha512(document) });
  const refused = { overall: 'INVALID', reason: 'MDOC_DOCUMENT_BYTES' };
  assert.deepEqual(evaluateSignedDocument(undefined, signature, credential, options), refused);
  assert.deepEqual(evaluatePresentedSignedDocument(...presentedOf(entry, [undefined, signature, credential]), options),
    { ...refused, reason: 'MDOC_PRESENTATION_BYTES' });
  // A document entry given the digest as the document hashes it again.
  for (const result of complete(entry, {}, [sha512(document), signature, credential]))
    assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_DOCUMENT_DIGEST' });
});

test('every other value of the option is refused before a callback', () => {
  const callback = () => assert.fail('No callback may run'), callbacks = { authorizeIssuer: callback, resolveStatus: callback };
  for (const documentPayload of ['hash_envelope', 'DOCUMENT', '', 'constructor', '__proto__', null, false, true, 258, [HASH_ENVELOPE]]) {
    for (const entry of [find('v3'), find('default')]) {
      for (const result of complete(entry, { documentPayload, ...callbacks })) assert.deepEqual(result, mode);
      const options = primitive(entry, { documentPayload });
      assert.throws(() => prepareDocumentSignature(bytes(documents.first), options), code(mode.reason));
      assert.throws(() => verifyDocumentSignature(bytes(entry.signature), bytes(documents.first), options), code(mode.reason));
    }
  }
});

test('the option is judged before the encoding of the signature', () => {
  const entry = find('v3'), document = bytes(documents.first), malformed = Buffer.from([0xff]);
  assert.throws(() => verifyDocumentSignature(malformed, document, primitive(entry)), code('CBOR_INDEFINITE'));
  assert.throws(() => verifyDocumentSignature(malformed, document, primitive(entry, { documentPayload: 'other' })),
    { code: mode.reason, overall: mode.overall });
});

test('a historical profile does not have the hash envelope', () => {
  const certificate = bytes(historical.certificate);
  const evaluate = changes => evaluateSignedDocument(bytes(historical.document), bytes(historical.signature), bytes(historical.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey, profileID: historical.profileID,
    documentKeyMode: historical.documentKeyMode, allowLegacyClassical: true, stateTime: historical.stateTime,
    knowledgeTime: historical.knowledgeTime, statusEvidence: historical.statusEvidence, authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }), ...changes });
  assert.equal(evaluate({}).overall, 'VALID');
  const selected = { documentPayload: HASH_ENVELOPE };
  assert.deepEqual(evaluate(selected), mode);
  assert.deepEqual(evaluate({ ...selected, historicalS2: 'DEFERRED_V2', resolveStatus: undefined }), mode);
  for (const id of ['v3', 'pq87']) {
    for (const result of complete(find(id), { historicalS2: 'DEFERRED_V2', resolveStatus: undefined }))
      assert.deepEqual(result, { overall: 'UNSUPPORTED', reason: 'MDOC_HISTORICAL_S2_MODE' });
    for (const result of complete(find(id), { profileID: historical.profileID, allowLegacyClassical: true })) assert.deepEqual(result, mode);
  }
});

test('the hash envelope is not available for a P-256 document key', () => {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }), entry = find('v3');
  const refused = { code: 'MDOC_DOCUMENT_ALGORITHM', overall: 'UNSUPPORTED' }, document = bytes(documents.first);
  assert.throws(() => prepareDocumentSignature(document, primitive(entry, { publicKey })), refused);
  for (const id of ['v3', 'algorithm-es256'])
    assert.throws(() => verifyDocumentSignature(bytes(find(id).signature), document, primitive(entry, { publicKey })), refused);
});

test('the labels of RFC 9995 cannot be application headers of a hash envelope', () => {
  const entry = find('v3'), document = bytes(documents.first);
  for (const label of [258, 259, 260, 258n, 259n, 260n]) {
    const requiredProtectedHeaders = new Map([[label, 'fixture']]), options = primitive(entry, { requiredProtectedHeaders });
    assert.throws(() => prepareDocumentSignature(document, options), code('MDOC_REQUIRED_HEADERS'));
    assert.throws(() => verifyDocumentSignature(bytes(entry.signature), document, options), code('MDOC_REQUIRED_HEADERS'));
    for (const result of complete(entry, { requiredProtectedHeaders })) assert.deepEqual(short(result), { overall: 'INVALID', reason: 'MDOC_REQUIRED_HEADERS' });
    // The default form keeps its result for these labels.
    assert.equal(prepareDocumentSignature(document, { ...options, documentPayload: undefined, credentialCheck: 'NOT_CHECKED' }).algorithm, -49);
  }
  for (const label of [257, 261, '258'])
    assert.equal(prepareDocumentSignature(document, { ...primitive(entry, { requiredProtectedHeaders: new Map([[label, 'fixture']]) }), credentialCheck: 'NOT_CHECKED' }).algorithm, -49);
});

test('each entry reads the option once and keeps its digest input', () => {
  const entry = find('v3'), signed = signedOf(entry);
  const once = options => {
    const { documentPayload, ...rest } = options; let reads = 0;
    Object.defineProperty(rest, 'documentPayload', { enumerable: true, get: () => ++reads === 1 ? documentPayload : undefined });
    return [rest, () => reads];
  };
  for (const run of [options => verifySignedDocument(...signed, options), options => verifyPresentedSignedDocument(...presentedOf(entry), options)]) {
    const [options, reads] = once(optionsOf(entry));
    assert.equal(run(options).documentPayload, HASH_ENVELOPE); assert.equal(reads(), 1);
  }
  const document = signed[0], documentDigest = sha512(document), expected = prepareDocumentSignature(document, { ...primitive(entry), credentialCheck: 'NOT_CHECKED' }).tbs;
  for (const run of [options => prepareDocumentSignature(undefined, options).tbs,
    options => verifyDocumentSignature(signed[1], undefined, options).tbs]) {
    const given = Buffer.from(documentDigest);
    // The header iterator runs after the digest is copied.
    class Headers extends Map { *[Symbol.iterator]() { given.fill(0); } }
    const [options, reads] = once(primitive(entry, { documentDigest: given, requiredProtectedHeaders: new Headers(), credentialCheck: 'NOT_CHECKED' }));
    assert.deepEqual(run(options), expected); assert.equal(reads(), 1);
    assert.deepEqual(given, Buffer.alloc(64));
  }
});

test('the profile of a hash envelope is the one that the caller selects', () => {
  for (const result of complete(find('v3'), { profileID: PQ87_PROFILE })) assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_PROFILE' });
  for (const result of complete(find('v3'), { profileID: undefined })) assert.equal(result.overall, 'VALID');
});
