import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SIGNING_DOCTYPE } from './base.mjs';
import { decode, encode, get } from './cbor.mjs';
import { makeDeviceResponse, readDeviceResponse } from './device-response.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPresentedSignedDocument } from './holder-auth.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/pqc-device-response.json', import.meta.url)));
const { at, profiles, cases } = corpus, bytes = value => Buffer.from(value, 'hex'), document = bytes(corpus.document), session = bytes(corpus.sessionTranscript);
// Every refusal is a component result, never another error.
const failure = call => { try { call(); } catch (error) { return validationFailure(error) ?? assert.fail(error); } return { overall: 'VALID' }; };
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const find = id => cases.find(entry => entry.id === 'pqc-device-response-' + id), short = find('short-control');
const same = (read, entry) => assert.deepEqual(read, { credential: bytes(entry.credential), deviceSigned: bytes(entry.deviceSigned) });
function present(entry, credential, deviceSigned) {
  const { profileID, issuer, ...profile } = profiles[entry.profile], certificate = bytes(profile.certificate);
  return failure(() => verifyPresentedSignedDocument(document, bytes(entry.signature), credential, deviceSigned, session, { profileID, docType: entry.docType, certificate,
    issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(profile.trustAnchor), stateTime: at, knowledgeTime: at,
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer ? 'VALID' : 'INVALID' }), resolveStatus: request => ({ overall: 'VALID', status: 'GOOD', algorithm: request.statusAlgorithm }) }));
}

for (const entry of cases) test('PQ device response: ' + entry.id, () => {
  const response = bytes(entry.response), options = entry.docType && { docType: entry.docType };
  let read;
  assert.deepEqual(failure(() => { read = readDeviceResponse(response, options); }), entry.read);
  if (entry.read.overall !== 'VALID') return;
  same(read, entry);
  // The parts are copies: the caller can reuse the buffer.
  response.fill(0);
  same(read, entry);
  if (entry.profile) assert.deepEqual(present(entry, read.credential, read.deviceSigned), entry.expected);
  const made = makeDeviceResponse({ ...read, ...options });
  assert.deepEqual(readDeviceResponse(made, options), read);
  // The bytes of the response are the canonical ones when both parts are canonical.
  if (entry.id.endsWith('v3-control')) assert.deepEqual(made, encode(decode(made)));
});

test('PQ device response: a credential that is decoded and encoded again can lose its document signature', () => {
  const entry = find('v3-member-order'), part = get(get(decode(bytes(entry.response)), 'documents')[0], 'issuerSigned');
  assert.notDeepEqual(encode(part), bytes(entry.credential));
  assert.deepEqual(present(entry, encode(part), bytes(entry.deviceSigned)), invalid('MDOC_DOCUMENT_PROTECTED_HEADERS'));
});

test('PQ device response: the general decoder refuses values that it does not admit outside embedded byte strings', () => {
  for (const [value, reason] of [['d903ec6a323032362d31322d3234', 'CBOR_TAG'], ['f93e00', 'CBOR_SIMPLE'], ['9fff', 'CBOR_INDEFINITE']]) {
    const response = withMember(bytes(value));
    assert.deepEqual(failure(() => decode(response)), invalid(reason));
    same(readDeviceResponse(response), short);
  }
  // The same kinds of values inside embedded byte strings, as in the structure of the working text.
  const response = bytes(find('other-document-embedded').response);
  for (const value of ['d903ec', 'fb3ff8000000000000', '9f01ff']) assert.ok(response.includes(bytes(value)));
  const documents = get(decode(response), 'documents');
  assert.equal(documents.length, 2);
  assert.equal(get(get(get(documents[0], 'issuerSigned'), 'nameSpaces'), 'org.example.structured').length, 3);
  same(readDeviceResponse(response), short);
});

test('PQ device response: every truncation is refused', () => {
  for (const entry of [find('v3-other-document-before'), find('v3-unknown-members'), short]) {
    const response = bytes(entry.response);
    for (let length = 0; length < response.length; length++)
      assert.deepEqual(failure(() => readDeviceResponse(response.subarray(0, length))), invalid('CBOR_TRUNCATED'), String(length));
  }
});

test('PQ device response: a changed byte gives a refusal or parts of the received bytes', () => {
  for (const [entry, changes] of [[short, Array.from({ length: 255 }, (_, index) => index + 1)], [find('v3-control'), [0x20]]]) {
    const response = bytes(entry.response);
    let read;
    for (let index = 0; index < response.length; index++) for (const change of changes) {
      response[index] ^= change;
      if (failure(() => { read = readDeviceResponse(response); }).overall === 'VALID')
        for (const part of Object.values(read)) assert.ok(response.includes(part));
      response[index] ^= change;
    }
  }
});

const map = (...pairs) => Buffer.concat([Buffer.from([0xa0 + pairs.length]), ...pairs.flatMap(([key, value]) => [encode(key), value])]);
const withMember = value => { const response = bytes(short.response); return Buffer.concat([Buffer.from([response[0] + 1]), response.subarray(1), encode('x'), value]); };
test('PQ device response: the limits apply to the whole response', () => {
  // The short response has 18 items, the key `x` and the head of the array are two more.
  const items = count => { const head = Buffer.from([0x9a, 0, 0, 0, 0]); head.writeUInt32BE(count, 1); return withMember(Buffer.concat([head, Buffer.alloc(count)])); };
  same(readDeviceResponse(items(100000 - 20)), short);
  assert.deepEqual(failure(() => readDeviceResponse(items(100000 - 19))), invalid('CBOR_LIMIT'));
  // The response is at depth 0 and its members are at depth 1.
  const nested = (open, count) => withMember(Buffer.concat([Buffer.from(open.repeat(count), 'hex'), Buffer.alloc(1)]));
  for (const open of ['81', 'c0', 'a100']) {
    same(readDeviceResponse(nested(open, 30)), short);
    assert.deepEqual(failure(() => readDeviceResponse(nested(open, 31))), invalid('CBOR_LIMIT'));
    assert.deepEqual(failure(() => readDeviceResponse(nested(open, 200000))), invalid('CBOR_LIMIT'));
  }
  const maximum = 8 * 1024 * 1024, string = length => { const head = Buffer.from([0x5a, 0, 0, 0, 0]); head.writeUInt32BE(length, 1); return withMember(Buffer.concat([head, Buffer.alloc(length)])); };
  const overhead = string(0).length;
  same(readDeviceResponse(string(maximum - overhead)), short);
  assert.deepEqual(failure(() => readDeviceResponse(string(maximum - overhead + 1))), invalid('CBOR_SIZE'));
});

test('PQ device response: the input and the document type', () => {
  const response = bytes(short.response), type = invalid('CBOR_TYPE');
  for (const value of [undefined, null, short.response, [...response], new Uint8Array(response), response.buffer, new Proxy(response, {})]) assert.deepEqual(failure(() => readDeviceResponse(value)), type);
  for (const docType of ['', null, 1, Buffer.from(SIGNING_DOCTYPE)]) {
    assert.deepEqual(failure(() => readDeviceResponse(response, { docType })), invalid('MDOC_DOCTYPE'));
    assert.deepEqual(failure(() => makeDeviceResponse({ ...readDeviceResponse(response), docType })), invalid('MDOC_DOCTYPE'));
  }
  same(readDeviceResponse(response, {}), short);
  same(readDeviceResponse(response, { docType: SIGNING_DOCTYPE }), short);
  for (const docType of [SIGNING_DOCTYPE + ' ', SIGNING_DOCTYPE.toUpperCase()]) assert.deepEqual(failure(() => readDeviceResponse(response, { docType })), invalid('MDOC_DEVICE_RESPONSE_DOCUMENT'));
});

test('PQ device response: the holder side takes one whole item for each part', () => {
  const credential = bytes(short.credential), deviceSigned = bytes(short.deviceSigned), make = changes => failure(() => makeDeviceResponse({ credential, deviceSigned, ...changes }));
  const documentMap = map(['docType', encode(SIGNING_DOCTYPE)], ['deviceSigned', deviceSigned], ['issuerSigned', credential]);
  const expected = Buffer.concat([Buffer.from([0xa3]), encode('status'), encode(0), encode('version'), encode('1.0'), encode('documents'), Buffer.from([0x81]), documentMap]);
  assert.deepEqual(makeDeviceResponse({ credential, deviceSigned }), expected);
  for (const name of ['credential', 'deviceSigned']) {
    for (const value of [undefined, null, 'fixture', new Uint8Array(credential)]) assert.deepEqual(make({ [name]: value }), invalid('CBOR_TYPE'));
    assert.deepEqual(make({ [name]: Buffer.alloc(0) }), invalid('CBOR_TRUNCATED'));
    assert.deepEqual(make({ [name]: credential.subarray(0, -1) }), invalid('CBOR_TRUNCATED'));
    assert.deepEqual(make({ [name]: Buffer.concat([credential, Buffer.alloc(1)]) }), invalid('CBOR_TRAILING'));
    // Each part fits alone, and the whole does not.
    assert.deepEqual(make({ [name]: Buffer.concat([Buffer.alloc(31, 0x81), Buffer.alloc(1)]) }), invalid('CBOR_LIMIT'));
    const large = Buffer.alloc(8 * 1024 * 1024);
    large.set([0x5a]);
    large.writeUInt32BE(large.length - 5, 1);
    assert.deepEqual(make({ [name]: large }), invalid('CBOR_SIZE'));
  }
  // Two parts that are no items alone, and that together would read as a response with other parts: the first is a string
  // that takes in the next key.
  const next = encode('issuerSigned'), swallowing = Buffer.concat([Buffer.from([0x41 + next.length]), Buffer.alloc(1)]);
  const rest = Buffer.concat([next, credential]), joined = Buffer.concat([Buffer.from([0xa3]), encode('docType'), encode(SIGNING_DOCTYPE), encode('deviceSigned'), swallowing, next, rest]);
  assert.equal(get(decode(joined), 'issuerSigned').size, 1);
  assert.deepEqual(make({ deviceSigned: swallowing, credential: rest }), invalid('CBOR_TRUNCATED'));
  assert.deepEqual(failure(() => makeDeviceResponse({ credential, deviceSigned, docType: '\ud800' })), invalid('CBOR_TEXT'));
});
