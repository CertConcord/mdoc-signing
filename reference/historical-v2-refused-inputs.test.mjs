import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync, inflateSync } from 'node:zlib';
import { inspectIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned, verifyIssuerSignedDeferred, verifyIssuerSignedForApproval, verifySigningCredential,
  verifySignedDocument } from './base.mjs';
import { hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';
import { coseKey, decode, embedded, encode, get, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';

// The component still verifies historical v2 evidence. These tests sign such evidence with P-256 keys that are
// made here, so that one rule can be broken alone. Neither a key nor a signature is written to a file.
// This is only for the checks of historical v2 evidence below, not for another classical algorithm or another use.
// When the component no longer verifies v2, this file is deleted with that code.
const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const { stateTime } = base, { knowledgeTime } = cases.find(entry => entry.id === 'before-deadline');
const spki = key => key.export({ type: 'spki', format: 'der' });
const digest = (name, value) => createHash(name).update(value).digest();
const element = (tag, value) => {
  const n = value.length, octets = [n >> 16, n >> 8 & 0xff, n & 0xff], used = n < 0x100 ? 1 : n < 0x10000 ? 2 : 3;
  return Buffer.concat([Buffer.from([tag, ...(n < 0x80 ? [n] : [0x80 + used, ...octets.slice(3 - used)])]), value]);
};
// The saved certificate with another key. V2 pins the certificate and does not check its signature, so the BIT
// STRING of the signature can also have any length.
function certificateFor(key, octets = 64) {
  const saved = bytes(base.certificate), old = spki(new X509Certificate(saved).publicKey), start = saved.indexOf(old);
  assert(saved[1] === 0x82 && saved[5] === 0x81);
  const signedEnd = 7 + saved[6], algorithm = saved.subarray(signedEnd, signedEnd + 2 + saved[signedEnd + 1]);
  const body = element(0x30, Buffer.concat([saved.subarray(7, start), spki(key), saved.subarray(start + old.length, signedEnd)]));
  return element(0x30, Buffer.concat([body, algorithm, element(0x03, Buffer.alloc(octets + 1))]));
}
const p256 = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const issuer = p256(), certificate = certificateFor(issuer.publicKey);
const { validFromDate, validToDate } = new X509Certificate(certificate);
const starts = validFromDate.getTime() / 1000, ends = validToDate.getTime() / 1000;
const es256 = (input, key = issuer) => sign('sha256', input, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });

// These tests use the saved evidence alone.
const saved = { certificate: bytes(base.certificate), issuerKey: new X509Certificate(bytes(base.certificate)).publicKey, at: stateTime };
test('v2 holder proof: ES256 is refused unless the caller selects it', () => {
  const holder = changes => verifyHolderAuthentication(bytes(base.deviceSigned), bytes(base.credential), { ...saved,
    sessionTranscript: bytes(base.sessionTranscript), profileID: base.profileID, classicalDeadlines: { 'ecdsa-p256': stateTime + 1 }, ...changes });
  assert(holder({ allowLegacyClassical: true }).holderProof);
  for (const changes of [{}, { allowLegacyClassical: undefined }, { allowLegacyClassical: false }])
    assert.throws(() => holder(changes), { code: 'MDOC_HOLDER_PROFILE_UNSUPPORTED', overall: 'UNSUPPORTED' });
});
test('v2 holder proof: a saved signature with one other bit is refused', () => {
  const signature = get(get(decode(bytes(base.deviceSigned)), 'deviceAuth'), 'deviceSignature')[3];
  // The first and the last bit of both halves of the signature.
  for (const bit of [undefined, 0, 255, 256, 511]) {
    const deviceSigned = bytes(base.deviceSigned), start = deviceSigned.indexOf(signature);
    if (bit !== undefined) deviceSigned[start + (bit >> 3)] ^= 0x80 >> (bit & 7);
    const holder = () => verifyHolderAuthentication(deviceSigned, bytes(base.credential), { ...saved, sessionTranscript: bytes(base.sessionTranscript),
      profileID: base.profileID, classicalDeadlines: { 'ecdsa-p256': stateTime + 1 }, allowLegacyClassical: true });
    if (bit === undefined) assert(holder().holderProof);
    else assert.throws(holder, { code: 'MDOC_HOLDER_SIGNATURE', overall: 'INVALID' }, String(bit));
  }
});
test('v2 deferred issuer facts: an x5chain array of one certificate is refused', () => {
  const value = decode(bytes(base.credential)), unprotected = get(value, 'issuerAuth')[1];
  assert.equal(verifyIssuerSignedDeferred(encode(value), saved).overall, 'INDETERMINATE');
  assert.deepEqual(unprotected.get(33), saved.certificate);
  unprotected.set(33, [saved.certificate]);
  assert.throws(() => verifyIssuerSignedDeferred(encode(value), saved), { code: 'MDOC_CERTIFICATE_CHAIN', overall: 'INVALID' });
});
test('v2 deferred issuer facts: the result stays open, and a partial credential is refused', () => {
  const { overall, reason } = verifyIssuerSignedDeferred(bytes(base.credential), saved);
  assert.deepEqual({ overall, reason }, { overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_S2_PENDING' });
  const value = decode(bytes(base.credential));
  get(value, 'nameSpaces').get(SIGNING_NAMESPACE).pop();
  assert.throws(() => verifyIssuerSignedDeferred(encode(value), saved), { code: 'MDOC_INCOMPLETE_ISSUANCE', overall: 'INVALID' });
});
test('v2 callbacks: the issuer policy receives the status algorithm, and the status policy its purpose', () => {
  const { knowledgeTime, deadline } = cases.find(entry => entry.id === 'before-deadline'), received = [];
  const result = verifySignedDocument(bytes(base.document), bytes(base.signature), bytes(base.credential), { ...saved, at: undefined, profileID: base.profileID,
    documentKeyMode: base.documentKeyMode, allowLegacyClassical: true, historicalS2: 'DEFERRED_V2', stateTime, knowledgeTime,
    classicalDeadlines: { 'ecdsa-p256': deadline }, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => { received.push(facts.purpose, facts.statusAlgorithm); return { overall: 'VALID' }; },
    authorizeStatusIssuer: facts => { received.push(facts.purpose); return { overall: 'VALID' }; } });
  assert.equal(result.overall, 'INDETERMINATE');
  assert.equal(result.reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert.deepEqual(received, ['DOCUMENT_SIGN', 'ES256', 'STATUS_SIGN']);
});
// No signature covers the unprotected x5chain, so a further certificate can be added to the saved credential.
test('v2 callbacks: the issuer policy receives a further certificate with a critical extension that is not processed', () => {
  const { cases: extensions } = JSON.parse(readFileSync(new URL('../vectors/pqc-certificate-extensions.json', import.meta.url)));
  const further = bytes(extensions.find(entry => entry.id === 'pqc-extensions-leaf-unrecognized-critical').certificate);
  assert(hasUnsupportedCriticalExtension([further]));
  const value = decode(bytes(base.credential)), received = [];
  get(value, 'issuerAuth')[1].set(33, [saved.certificate, further]);
  const result = verifySigningCredential(encode(value), { ...saved, at: undefined, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    allowLegacyClassical: true, stateTime, knowledgeTime, classicalCoverage: () => ({ coverUpperBound: 0 }),
    authorizeIssuer: facts => { received.push(facts.certificateChain); return { overall: 'VALID' }; },
    resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }) });
  assert.equal(result.overall, 'VALID');
  assert.deepEqual(received, [[saved.certificate, further]]);
});
// The type of the key is judged before the issuer signature, so nothing is signed for these certificates: the saved
// credential names the certificate and keeps its signature.
function carrying(certificate) {
  const value = decode(bytes(base.credential)), auth = get(value, 'issuerAuth'), header = decode(auth[0]);
  if (header.has(34)) header.set(34, [-16, digest('sha256', certificate)]);
  if (header.has(33)) header.set(33, certificate); else auth[1].set(33, certificate);
  auth[0] = encode(header);
  return encode(value);
}
for (const [type, options] of [['dsa', { modulusLength: 2048, divisorLength: 256 }], ['x25519'], ['x448'], ['dh', { group: 'modp14' }]])
  test('v2 issuer key: ' + type + ' is a classical type that the component does not support', () => {
    const { publicKey } = generateKeyPairSync(type, options), pinned = { certificate: certificateFor(publicKey), issuerKey: publicKey, at: stateTime };
    assert.equal(publicKey.asymmetricKeyType, type);
    for (const read of [inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred, verifyIssuerSignedForApproval])
      assert.throws(() => read(carrying(pinned.certificate), pinned), { code: 'MDOC_ISSUER_KEY_UNSUPPORTED', overall: 'UNSUPPORTED' });
  });

const uri = 'https://historical.example/status/1', part = value => Buffer.from(value).toString('base64url');
const list = { bits: 1, lst: part(deflateSync(Buffer.alloc(4))) };
function token({ claims = {}, header = { alg: 'ES256', typ: 'statuslist+jwt' }, key, mark = '' } = {}) {
  const input = part(mark + JSON.stringify(header)) + '.' + part(JSON.stringify({ iss: uri, sub: uri, iat: stateTime,
    exp: stateTime + 300, ttl: 300, status_list: list, ...claims }));
  return input + '.' + es256(Buffer.from(input), key).toString('base64url');
}
const status = (changes = {}) => verifyLegacyStatusToken({ evidence: token(), reference: { uri, idx: 0 }, certificate,
  stateTime, knowledgeTime: stateTime + 10, ...changes }).status;
const accepts = (name, changes) => test('v2 status control: ' + name, () => assert.equal(status(changes), 'GOOD'));
const refuses = (name, changes) => test('v2 status refusal: ' + name, () => {
  assert.equal(status(), 'GOOD');
  assert.equal(status(changes), 'INVALID');
});
const withClaims = claims => ({ evidence: token({ claims }) });
test('v2 status: the results for a listed, an unlisted and a missing entry', () => {
  const read = evidence => {
    const { verifiedSignature, tokenTimes, ...result } = verifyLegacyStatusToken({ evidence, reference: { uri, idx: 0 }, certificate, stateTime, knowledgeTime: stateTime + 10 });
    assert.equal(verifiedSignature?.algorithm, evidence && 'ecdsa-p256');
    return result;
  };
  assert.deepEqual(read(token()), { status: 'GOOD', overall: 'VALID', algorithm: 'ES256' });
  assert.deepEqual(read(token({ claims: { status_list: { bits: 1, lst: part(deflateSync(Buffer.from([1]))) } } })), { status: 'REVOKED', overall: 'INVALID', algorithm: 'ES256' });
  assert.deepEqual(read(undefined), { status: 'MISSING', overall: 'INDETERMINATE' });
});
// The first two streams declare a window of 256 octets and have a match at distance 257. Only the place of the match differs.
// The last two are the same stream without and with one more octet after it.
for (const name of ['window-256-after-16384', 'window-256-after-16385', 'first-octet', 'trailing-octet']) test('v2 status: the list stream ' + name, () => {
  const { cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-status-list-streams.json', import.meta.url)));
  const { evidence, entries } = cases.find(entry => entry.id === 'pqc-status-list-streams-' + name);
  const signed = withClaims({ status_list: JSON.parse(Buffer.from(evidence.split('.')[1], 'base64url')).status_list });
  for (const [idx, expected] of entries) assert.equal(status({ ...signed, reference: { uri, idx } }), expected, 'index ' + idx);
});
// The claims have depth 0. The innermost value is at the depth that is given.
for (const [name, inner] of [['a number', 0], ['an empty array', []]]) {
  const extra = depth => Array.from({ length: depth - 1 }).reduce(value => [value], inner);
  accepts('a claim with ' + name + ' at depth 31', withClaims({ extra: extra(31) }));
  refuses('a claim with ' + name + ' at depth 32', withClaims({ extra: extra(32) }));
}

for (const bits of [0, -1, 0.5, '1', true, 2]) refuses('bits ' + JSON.stringify(bits), withClaims({ status_list: { ...list, bits } }));
refuses('no list URI, and a token without iss and sub', { reference: { idx: 0 }, ...withClaims({ iss: undefined, sub: undefined }) });

accepts('a token of one MiB', withClaims({ other: 'x'.repeat(700_000) }));
refuses('a token above 2 MiB', withClaims({ other: 'x'.repeat(1_600_000) }));
accepts('a certificate of one MiB', { certificate: certificateFor(issuer.publicKey, 1024 * 1024) });
refuses('a certificate above 8 MiB', { certificate: certificateFor(issuer.publicKey, 8 * 1024 * 1024) });
// One octet of notBefore or of notAfter is above 0x7f. V2 pins the certificate and does not check its signature.
for (const [name, place] of [['starts', 4], ['ends', 19]]) {
  const unreadable = Buffer.from(certificate), start = unreadable.indexOf('301e170d', 'hex');
  assert(start > 0);
  unreadable[start + place + 2] |= 0x80;
  refuses('a certificate for which it cannot be read when it ' + name, { certificate: unreadable });
}
// These limits with exactly the size that is allowed, and with one more. The tokens for the token and list sizes and for
// the ttl of one second below are signed in memory, like the others in this file, and are not stored.
const MiB = 1024 * 1024;
test('v2 status: a certificate of 8 MiB is read and one octet more is refused', () => {
  // The saved token, and the saved certificate with a longer signature field.
  const key = new X509Certificate(bytes(base.certificate)).publicKey, extra = certificateFor(key, 4 * MiB).length - 4 * MiB;
  for (const [total, expected] of [[8 * MiB, 'GOOD'], [8 * MiB + 1, 'INVALID']]) {
    const certificate = certificateFor(key, total - extra);
    assert.equal(certificate.length, total);
    assert.equal(status({ evidence: base.statusEvidence, certificate }), expected);
  }
});
test('v2 status: a token of 2 MiB is read and one character more is refused', () => {
  // Three characters of the filler are four of the token, and white space in the header moves the total by one or two.
  const sized = total => {
    for (const space of ['', ' ', '  ']) {
      const mark = space, short = token({ mark, claims: { other: '' } }), filler = Math.floor((total - short.length) * 3 / 4) - 3;
      for (let n = filler; n < filler + 6; n++) {
        const length = short.length - short.split('.')[1].length + Math.ceil((Buffer.from(short.split('.')[1], 'base64url').length + n) * 4 / 3);
        if (length === total) return token({ mark, claims: { other: 'x'.repeat(n) } });
      }
    }
  };
  for (const [total, expected] of [[2 * MiB, 'GOOD'], [2 * MiB + 1, 'INVALID']]) {
    const evidence = sized(total);
    assert.equal(evidence.length, total);
    assert.equal(status({ evidence }), expected);
  }
});
test('v2 status: a list of 1 MiB is read and one octet more is refused', () => {
  for (const [size, expected] of [[MiB, 'GOOD'], [MiB + 1, 'INVALID']])
    assert.equal(status(withClaims({ status_list: { bits: 1, lst: part(deflateSync(Buffer.alloc(size))) } })), expected);
});
const koblitz = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
refuses('a certificate key on another curve', { certificate: certificateFor(koblitz.publicKey), evidence: token({ key: koblitz }) });
for (const evidence of [undefined, null]) test('v2 status: evidence is ' + evidence, () =>
  assert.equal(status({ evidence }), 'MISSING'));
refuses('another header member', { evidence: token({ header: { alg: 'ES256', typ: 'statuslist+jwt', kid: 'x' } }) });
refuses('another alg', { evidence: token({ header: { alg: 'other', typ: 'statuslist+jwt' } }) });
refuses('another typ', { evidence: token({ header: { alg: 'ES256', typ: 'JWT' } }) });
refuses('a byte order mark before the header', { evidence: token({ mark: '\ufeff' }) });
refuses('an iat that is a fraction', withClaims({ iat: stateTime - 0.5, exp: stateTime + 200 }));
refuses('an exp that is a fraction', withClaims({ exp: stateTime + 200.5 }));
refuses('an exp that is iat', withClaims({ exp: stateTime }));
refuses('a lifetime of 301 seconds', withClaims({ exp: stateTime + 301 }));
refuses('a ttl that is a fraction', withClaims({ ttl: 100.5 }));
refuses('a ttl of zero', withClaims({ ttl: 0 }));
accepts('a ttl of one second', { ...withClaims({ ttl: 1 }), knowledgeTime: stateTime });
refuses('a ttl of 301 seconds', withClaims({ ttl: 301 }));
refuses('an aud claim', withClaims({ aud: 'https://verifier.example' }));
accepts('an nbf at knowledgeTime', withClaims({ nbf: stateTime + 10 }));
refuses('an nbf that is negative', withClaims({ nbf: -1 }));
refuses('an nbf after knowledgeTime', withClaims({ nbf: stateTime + 11 }));
// At exp the token would be stale, so only the comparison of nbf with exp makes it invalid.
refuses('an nbf at exp', { ...withClaims({ nbf: stateTime + 300 }), knowledgeTime: stateTime + 300 });
refuses('another member in status_list', withClaims({ status_list: { ...list, other: 1 } }));
const issuedAt = iat => ({ ...withClaims({ iat, exp: iat + 300 }), stateTime: iat, knowledgeTime: iat });
accepts('issued in the first second of the certificate', issuedAt(starts));
refuses('issued before the certificate starts', issuedAt(starts - 1));
accepts('issued in the last second of the certificate', issuedAt(ends - 1));
refuses('issued at the end of the certificate', issuedAt(ends));

// One bit is set, at a place that no change of the order of bits or octets keeps.
test('v2 status: only the revoked index is revoked', () => {
  const { evidence } = withClaims({ status_list: { bits: 1, lst: part(deflateSync(Buffer.from([0, 2, 0, 0]))) } });
  for (const idx of [9, 8, 10, 14, 1, 17]) assert.equal(status({ evidence, reference: { uri, idx } }), idx === 9 ? 'REVOKED' : 'GOOD', String(idx));
});
for (const [name, claims] of Object.entries({ exp: { exp: stateTime + 100, ttl: 300 }, ttl: { exp: stateTime + 300, ttl: 100 } }))
  test('v2 status: a token is stale from its ' + name, () => {
    const token = withClaims(claims);
    assert.equal(status({ ...token, knowledgeTime: stateTime + 99 }), 'GOOD');
    assert.equal(status({ ...token, knowledgeTime: stateTime + 100 }), 'STALE');
  });

test('v2 status refusals on saved evidence', () => {
  const reference = { uri, idx: 0 }, saved = { evidence: base.statusEvidence, certificate: bytes(base.certificate) };
  assert.equal(status(saved), 'GOOD');
  for (const changes of [{ evidence: Object(base.statusEvidence) }, { evidence: base.statusEvidence + '.x' },
    { reference: Object.assign([], reference) }, { reference: { uri, idx: 0.5 } }, { reference: { uri, idx: 2 ** 31 } },
    { stateTime: stateTime + 0.5 }, { knowledgeTime: stateTime + 10.5 }, { stateTime: stateTime + 11 },
    { stateTime: stateTime - 5, knowledgeTime: stateTime - 1 }, { certificate: new Uint8Array(saved.certificate) },
    { certificate: Buffer.concat([saved.certificate, Buffer.alloc(1)]) }])
    assert.equal(status({ ...saved, ...changes }), 'INVALID', JSON.stringify(Object.keys(changes)));
  const claims = JSON.parse(Buffer.from(base.statusEvidence.split('.')[1], 'base64url'));
  const end = inflateSync(Buffer.from(claims.status_list.lst, 'base64url')).length * 8;
  for (const [idx, expected] of [[end - 1, 'GOOD'], [end, 'INVALID'], [end + 1, 'INVALID']])
    assert.equal(status({ ...saved, reference: { uri, idx } }), expected, 'index ' + idx);
  // The issuer claim is compared with the reference apart from the subject claim.
  const other = cases.find(entry => entry.id === 'status-wrong-signed-uri').statusEvidence;
  assert.equal(status({ ...saved, evidence: other, reference: { uri: 'https://other.example/status/1', idx: 0 } }), 'INVALID');
});

// The saved v2 credential, changed and signed again.
function credentialWith({ claims = {}, deviceKey, bound = true, authorizations } = {}) {
  const issued = decode(bytes(base.credential)), items = get(issued, 'nameSpaces').get(SIGNING_NAMESPACE), auth = get(issued, 'issuerAuth');
  const mso = unembed(decode(auth[2])), digests = mso.get('valueDigests').get(SIGNING_NAMESPACE);
  items.forEach((item, i) => {
    const value = unembed(item), name = value.get('elementIdentifier');
    if (!Object.hasOwn(claims, name)) return;
    items[i] = embedded(value.set('elementValue', claims[name]));
    digests.set(value.get('digestID'), digest('sha256', encode(items[i])));
  });
  if (deviceKey) mso.get('deviceKeyInfo').set('deviceKey', deviceKey);
  if (authorizations) mso.get('deviceKeyInfo').set('keyAuthorizations', authorizations);
  auth[0] = encode(new Map([[1, -7], ...(bound ? [[34, [-16, digest('sha256', certificate)]]] : [])]));
  auth[1] = new Map([[33, certificate]]);
  auth[2] = encode(embedded(mso));
  auth[3] = es256(encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]));
  return encode(issued);
}
const pinned = { certificate, issuerKey: issuer.publicKey };
const selection = { ...pinned, profileID: base.profileID, documentKeyMode: base.documentKeyMode, allowLegacyClassical: true,
  stateTime, knowledgeTime, authorizeIssuer: () => ({ overall: 'VALID' }) };
const verify = credential => verifySigningCredential(credential, { ...selection, classicalCoverage: () => ({ coverUpperBound: 0 }),
  resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }) });
const deferred = (credential, documentKeyMode) => verifySignedDocument(bytes(base.document), bytes(base.signature), credential, { ...selection, documentKeyMode,
  historicalS2: 'DEFERRED_V2', statusEvidence: base.statusEvidence, authorizeStatusIssuer: () => ({ overall: 'VALID' }) });
const failure = run => {
  try { return run() && { overall: 'VALID' }; } catch (error) {
    const result = validationFailure(error);
    assert(result, error);
    return { overall: result.overall, reason: result.reason };
  }
};
const mldsa = generateKeyPairSync('ml-dsa-65').publicKey;
const legacy = { overall: 'INVALID', reason: 'MDOC_LEGACY_AUTHENTICATION_REQUIRED' };

test('a v2 credential signed here is a valid control', () => {
  assert.deepEqual(failure(() => verify(credentialWith())), { overall: 'VALID' });
  assert.deepEqual(failure(() => verifyIssuerSignedDeferred(credentialWith(), { ...pinned, at: stateTime })), { overall: 'VALID' });
});
test('a v2 status URI with a fragment is refused', () => {
  const at = value => credentialWith({ claims: { status: { status_list: { uri: value, idx: 0 } } } });
  assert.deepEqual(failure(() => verify(at(uri))), { overall: 'VALID' });
  // Only v3 refuses an empty fragment.
  assert.deepEqual(failure(() => verify(at(uri + '#'))), { overall: 'VALID' });
  assert.deepEqual(failure(() => verify(at(uri + '#list'))), { overall: 'INVALID', reason: 'MDOC_STATUS_REFERENCE' });
});
test('deferred v2 facts need a certificate that the issuer signature binds', () => {
  assert.deepEqual(failure(() => verifyIssuerSignedDeferred(credentialWith({ bound: false }), { ...pinned, at: stateTime })), legacy);
});
test('deferred v2 holder authentication needs a certificate that the issuer signature binds', () => {
  const holder = (credential, changes) => failure(() => verifyHolderAuthentication(bytes(base.deviceSigned), credential, { ...pinned, at: stateTime,
    sessionTranscript: bytes(base.sessionTranscript), profileID: base.profileID, allowLegacyClassical: true, ...changes }));
  const unbound = credentialWith({ bound: false }), deadline = { classicalDeadlines: { 'ecdsa-p256': stateTime + 1 } };
  assert.deepEqual(holder(unbound, { historicalS2: 'DEFERRED_V2' }), legacy);
  // The bound credential, and the unbound one without the mode, are accepted.
  assert.deepEqual(holder(credentialWith(), { historicalS2: 'DEFERRED_V2' }), { overall: 'VALID' });
  assert.deepEqual(holder(unbound, deadline), { overall: 'VALID' });
});
test('a v2 profile needs a P-256 device key', () => {
  assert.deepEqual(failure(() => verify(credentialWith({ deviceKey: coseKey(mldsa.export({ format: 'jwk' })) }))), legacy);
});
test('the deferred v2 mode needs a P-256 document key', () => {
  const key = spki(mldsa);
  assert.deepEqual(failure(() => deferred(credentialWith({ claims: { signing_key: key, signing_key_id: digest('sha512', key),
    document_key_mode: 'INDEPENDENT_PQ' } }), 'INDEPENDENT_PQ')),
    { overall: 'UNSUPPORTED', reason: 'MDOC_HISTORICAL_DOCUMENT_ALGORITHM' });
});
test('the deferred v2 mode checks the relation of the document key before its type', () => {
  const key = spki(mldsa);
  assert.deepEqual(failure(() => deferred(credentialWith({ claims: { signing_key: key, signing_key_id: digest('sha512', key),
    document_key_mode: 'PASSKEY_KEY' } }), 'PASSKEY_KEY')), { overall: 'INVALID', reason: 'DOCUMENT_PASSKEY_KEY_BINDING' });
});
// Two P-256 points can have one coordinate in common. Both are then different keys.
const prime = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n, modulo = value => ((value % prime) + prime) % prime;
const power = (value, exponent) => {
  let result = 1n;
  for (; exponent; exponent >>= 1n, value = modulo(value * value)) if (exponent & 1n) result = modulo(result * value);
  return result;
};
function pointsWithOneCoordinate() {
  for (;;) {
    const jwk = p256().publicKey.export({ format: 'jwk' }), [x, y] = [jwk.x, jwk.y].map(value => BigInt('0x' + Buffer.from(value, 'base64url').toString('hex')));
    // The other x of the same y solves x'^2 + x x' + x^2 - 3 = 0.
    const square = modulo(12n - 3n * x * x), root = power(square, (prime + 1n) / 4n);
    if (modulo(root * root) !== square) continue;
    const key = (a, b) => ({ kty: 'EC', crv: 'P-256', x: coordinate(a), y: coordinate(b) });
    return { jwk, sameX: key(x, prime - y), sameY: key(modulo((root - x) * power(2n, prime - 2n)), y) };
  }
}
const coordinate = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex').toString('base64url');
test('the deferred v2 mode compares both coordinates of the document key and the holder key', () => {
  const { jwk, ...others } = pointsWithOneCoordinate(), deviceKey = coseKey(jwk);
  const run = value => {
    const key = spki(createPublicKey({ key: value, format: 'jwk' }));
    return failure(() => deferred(credentialWith({ deviceKey, claims: { signing_key: key, signing_key_id: digest('sha512', key),
      document_key_mode: 'PASSKEY_KEY' } }), 'PASSKEY_KEY'));
  };
  // The saved status token has another signer, so a key pair that is accepted reaches the status check.
  for (const value of Object.values(others)) assert.deepEqual(run(value), { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
});
test('the deferred v2 mode stops when the status signer is not authorized', () => {
  for (const overall of ['INVALID', 'INDETERMINATE', 'UNSUPPORTED'])
    assert.deepEqual(failure(() => verifySignedDocument(bytes(base.document), bytes(base.signature), bytes(base.credential), { ...selection,
      certificate: bytes(base.certificate), issuerKey: new X509Certificate(bytes(base.certificate)).publicKey, historicalS2: 'DEFERRED_V2',
      statusEvidence: base.statusEvidence, authorizeStatusIssuer: () => ({ overall }) })),
    { overall, reason: 'MDOC_STATUS_ISSUER_AUTHORIZATION' });
});

// ES256 signs here only so that the selection of an MSO grant can be tested on the v2 entries that read ES256,
// which check the issuer signature before the grant. Three credentials are signed: the selected grant, no grant and
// a grant of another element. Every other form of a grant is tested with ML-DSA in granted-element.test.mjs.
test('v2 issuer facts: the selected grant of a data element', () => {
  const grantedElement = { namespace: 'org.example.device', elementIdentifier: 'distance' };
  const granting = elementIdentifier => credentialWith({ authorizations:
    new Map([['dataElements', new Map([[grantedElement.namespace, [elementIdentifier]]])]]) });
  const selected = granting('distance'), other = granting('speed'), plain = credentialWith();
  const extension = { code: 'MDOC_MSO_EXTENSION_UNSUPPORTED', overall: 'UNSUPPORTED' };
  const options = { ...pinned, at: stateTime, classicalDeadlines: { 'ecdsa-p256': stateTime + 1 } };
  for (const read of [inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred]) {
    assert.equal(read(selected, { ...options, grantedElement }).elementGranted, true, read.name);
    assert.equal(read(plain, { ...options, grantedElement }).elementGranted, false, read.name);
    assert.throws(() => read(other, { ...options, grantedElement }), extension, read.name);
    assert.throws(() => read(selected, options), extension, read.name);
  }
});
