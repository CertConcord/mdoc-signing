import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { decode, get } from './cbor.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { openid4vpSessionTranscript } from './openid4vp-session.mjs';

const { base, records, profiles, cases } =
  JSON.parse(readFileSync(new URL('../vectors/pqc-openid4vp-session.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
// The corpus has the thumbprint in hexadecimal; the function takes only its bytes.
const requestOf = value => ({ ...value, ...(typeof value.encryptionKeyThumbprint === 'string' ?
  { encryptionKeyThumbprint: bytes(value.encryptionKeyThumbprint) } : {}) });
const redirect = () => requestOf(records.redirect.request), dcApi = () => requestOf(records['dc-api'].request);
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const refused = { overall: 'INVALID', reason: 'MDOC_OPENID4VP_SESSION' };
const refuses = (options, message) => assert.deepEqual(failure(() => openid4vpSessionTranscript(options)), refused, message);

// A second encoder for these few CBOR types, so that records without an outside value have a check of their own.
const head = (major, length) => length < 24 ? Buffer.from([major + length]) :
  length < 256 ? Buffer.from([major + 24, length]) :
  length < 65536 ? Buffer.from([major + 25, length >> 8, length & 255]) :
  Buffer.from([major + 26, length >>> 24, (length >> 16) & 255, (length >> 8) & 255, length & 255]);
const item = value => value === null ? Buffer.from([0xf6]) : typeof value === 'string' ?
  Buffer.concat([head(0x60, Buffer.byteLength(value)), Buffer.from(value)]) : Buffer.concat([head(0x40, value.length), value]);
const array = values => Buffer.concat([head(0x80, values.length), ...values]);
function expectedRecord(request) {
  const { clientId, origin, nonce, encryptionKeyThumbprint, responseUri } = requestOf(request);
  const [identifier, info] = origin === undefined ?
    ['OpenID4VPHandover', [clientId, nonce, encryptionKeyThumbprint, responseUri]] :
    ['OpenID4VPDCAPIHandover', [origin, nonce, encryptionKeyThumbprint]];
  const digest = createHash('sha256').update(array(info.map(item))).digest();
  return array([item(null), item(null), array([item(identifier), item(digest)])]);
}

for (const entry of cases) test('PQ OpenID4VP session: ' + entry.id, () => {
  const request = requestOf(entry.request);
  if (!entry.profile) {
    assert.deepEqual(entry.expected, refused);
    return refuses(request);
  }
  const { profileID, issuer, rootCertificate, certificate, credential, signature, deviceSigned } = profiles[entry.profile];
  const sessionTranscript = openid4vpSessionTranscript(request);
  assert.deepEqual(sessionTranscript, expectedRecord(entry.request));
  assert.equal(sessionTranscript.equals(bytes(records[entry.record].sessionTranscript)), entry.expected.overall === 'VALID');
  const proof = bytes(deviceSigned[entry.record]);
  const selection = { certificate: bytes(certificate), issuerKey: new X509Certificate(bytes(certificate)).publicKey, profileID };
  if (entry.presentation) {
    const present = () => verifyPresentedSignedDocument(bytes(base.document), bytes(signature), bytes(credential), proof,
      sessionTranscript, { ...selection, trustAnchorCertificate: bytes(rootCertificate), documentKeyMode: 'INDEPENDENT_PQ',
        stateTime: base.at, knowledgeTime: base.at,
        authorizeIssuer: facts => ({ overall: facts.issuer === issuer ? 'VALID' : 'INVALID' }),
        resolveStatus: ({ statusAlgorithm }) => ({ status: 'GOOD', overall: 'VALID', algorithm: statusAlgorithm }) });
    assert.deepEqual(failure(present), entry.expected);
    if (entry.expected.overall === 'VALID') assert.equal(present().overall, 'VALID');
    return;
  }
  const verifyWith = record => verifyHolderAuthentication(proof, bytes(credential),
    { ...selection, sessionTranscript: record, at: base.at });
  assert.deepEqual(failure(() => verifyWith(sessionTranscript)), entry.expected);
  // Preparation takes the same record: the saved signature makes the same proof, and only for the signed record.
  const { holderPublicKey } = verifyWith(bytes(records[entry.record].sessionTranscript)).issuerFacts;
  const holderSignature = get(get(decode(proof), 'deviceAuth'), 'deviceSignature')[3];
  const prepare = () => prepareHolderAuthentication(sessionTranscript, { holderPublicKey, profileID, credentialCheck: 'NOT_CHECKED' }).finish(holderSignature);
  assert.deepEqual(failure(prepare), entry.expected);
  if (entry.expected.overall === 'VALID') assert.deepEqual(prepare(), proof);
});

test('the records have the bytes of the OpenID4VP 1.0 appendix or are marked as derived', () => {
  const sources = {};
  for (const [name, { source, request, sessionTranscript }] of Object.entries(records)) {
    sources[name] = source;
    assert.equal(openid4vpSessionTranscript(requestOf(request)).toString('hex'), sessionTranscript);
  }
  assert.deepEqual(sources, { redirect: 'OpenID4VP 1.0 appendix B.2.6.1', 'dc-api': 'OpenID4VP 1.0 appendix B.2.6.2',
    'redirect-not-encrypted': 'DERIVED', 'dc-api-not-encrypted': 'DERIVED', 'redirect-non-ascii': 'DERIVED' });
  assert.equal(records.redirect.sessionTranscript, '83f6f682714f70656e494434565048616e646f7665725820' +
    '048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac');
  assert.equal(records['dc-api'].sessionTranscript, '83f6f682764f70656e4944345650444341504948616e646f7665725820' +
    'fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a');
});

test('the thumbprint of the appendix is the RFC 7638 thumbprint of its key', () => {
  const key = { crv: 'P-256', kty: 'EC', x: 'DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0',
    y: 'XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc' };
  assert.deepEqual(createHash('sha256').update(JSON.stringify(key)).digest(), redirect().encryptionKeyThumbprint);
});

test('text of every length has the shortest CBOR form', () => {
  for (const length of [1, 23, 24, 255, 256, 65535, 65536]) for (const request of [
    { ...redirect(), clientId: 'c'.repeat(length) }, { ...redirect(), responseUri: 'u'.repeat(length) },
    { ...redirect(), nonce: 'n'.repeat(length) }, { ...dcApi(), origin: 'o'.repeat(length) },
  ]) assert.deepEqual(openid4vpSessionTranscript(request), expectedRecord(request));
});

test('a nonce has only the characters that OpenID4VP permits', () => {
  for (let code = 0; code < 0x180; code++) {
    const character = String.fromCharCode(code), request = { ...dcApi(), nonce: 'a' + character };
    if (/[A-Za-z0-9]/.test(character) || '-._~'.includes(character))
      assert.deepEqual(openid4vpSessionTranscript(request), expectedRecord(request));
    else refuses(request, 'code ' + code);
  }
});

test('the reserved prefix is exact and only applies at the start', () => {
  for (const value of ['origin', 'Origin:https://example.com', 'https://example.com/origin:'])
    for (const request of [{ ...dcApi(), origin: value }, { ...redirect(), clientId: value }])
      assert.deepEqual(openid4vpSessionTranscript(request), expectedRecord(request));
});

test('values of another type are refused', () => {
  const others = [undefined, null, 1, true, 1n, Symbol('x'), [], {}, new String('text'), Buffer.from('text')];
  for (const name of ['clientId', 'nonce', 'responseUri']) for (const value of others) refuses({ ...redirect(), [name]: value }, name);
  for (const name of ['origin', 'nonce']) for (const value of others) refuses({ ...dcApi(), [name]: value }, name);
  const thumbprint = redirect().encryptionKeyThumbprint;
  for (const value of [undefined, false, 0, '', thumbprint.toString('hex'), thumbprint.toString('base64url'), 'x'.repeat(32),
    [...thumbprint], new Uint16Array(32), new Uint8Array(thumbprint).buffer, new Proxy(new Uint8Array(32), {}),
    Object.setPrototypeOf({ length: 32 }, Uint8Array.prototype), Buffer.alloc(0)])
    for (const request of [redirect(), dcApi()]) refuses({ ...request, encryptionKeyThumbprint: value });
});

test('the option names must be exactly those of one form', () => {
  for (const request of [redirect(), dcApi()]) {
    for (const extra of ['client_id', 'redirectUri', 'responseMode', Symbol('nonce')]) refuses({ ...request, [extra]: 'x' });
    refuses(Object.defineProperty({ ...request }, 'hidden', { value: 1 }));
    // An inherited value is not a stated value.
    refuses(Object.create(request));
    for (const name of Object.keys(request)) {
      const { [name]: value, ...rest } = request;
      refuses(rest, name);
      refuses(Object.assign(Object.create({ [name]: value }), rest), name);
      refuses({ ...rest, other: value }, name);
      refuses(Object.assign(Object.create({ [name]: value }), rest, { other: value }), name);
    }
    assert.deepEqual(openid4vpSessionTranscript(Object.assign(Object.create(null), request)), openid4vpSessionTranscript(request));
  }
  refuses({ ...dcApi(), clientId: 'x509_san_dns:example.com' });
});

test('options that are not an object or are a Proxy are refused before any read', () => {
  const stop = () => { throw new Error('read'); }, revoked = Proxy.revocable({}, {});
  revoked.revoke();
  for (const value of [undefined, null, 1, 'text', true, 1n, Symbol('x'), () => {}, [], new Proxy(redirect(), {}),
    new Proxy(redirect(), { ownKeys: stop, get: stop, getPrototypeOf: stop }), revoked.proxy]) refuses(value);
});

test('each value is read once and copied when it is read', () => {
  const expected = openid4vpSessionTranscript(redirect()), request = redirect(), reads = [], options = {};
  for (const name of Object.keys(request).reverse()) Object.defineProperty(options, name, { enumerable: true, get() {
    reads.push(name);
    if (name === 'responseUri') request.encryptionKeyThumbprint.fill(0);
    return request[name];
  } });
  assert.deepEqual(openid4vpSessionTranscript(options), expected);
  assert.deepEqual(reads, ['clientId', 'nonce', 'encryptionKeyThumbprint', 'responseUri']);
});

test('the thumbprint can be any genuine byte view', () => {
  const { encryptionKeyThumbprint: thumbprint } = redirect(), expected = openid4vpSessionTranscript(redirect());
  const longer = Buffer.concat([Buffer.alloc(5, 1), thumbprint, Buffer.alloc(5, 2)]);
  const foreign = vm.runInNewContext('Uint8Array.from(values)', { values: [...thumbprint] });
  const renamed = new Uint8Array(thumbprint);
  Object.defineProperty(renamed, 'length', { value: 1 });
  for (const value of [new Uint8Array(thumbprint), longer.subarray(5, 37), foreign, renamed])
    assert.deepEqual(openid4vpSessionTranscript({ ...redirect(), encryptionKeyThumbprint: value }), expected);
});
