import test from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { inspectIssuerSigned, issueIssuerSigned, NOT_CHECKED, prepareDocumentSignature, prepareIssuerSigned, readCertifiedKeys, SIGNING_NAMESPACE, verifyDocumentSignature, verifyIssuerSigned,
  verifyIssuerSignedDeferred, verifyIssuerSignedForApproval, verifySigningCredential } from './base.mjs';
import { coseKey, decode, embedded, encode, get, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

// The point at infinity is not a public key. These tests put it into certificates, a claim and keys of the caller. The P-256
// key and its ES256 signatures are made here, only for the historical v2 evidence of the controls, and are not written to a file.
const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const { base, cases } = load('historical-v2-deferred-s2'), pq = load('pqc-refused-credentials');
const bytes = value => Buffer.from(value, 'hex'), digest = (name, value) => createHash(name).update(value).digest();
const spki = key => key.export({ type: 'spki', format: 'der' });
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const invalid = reason => ({ overall: 'INVALID', reason });
const element = (tag, ...parts) => {
  const value = Buffer.concat(parts), n = value.length;
  return Buffer.concat([Buffer.from([tag, ...(n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff])]), value]);
};

// SubjectPublicKeyInfo with this point, for each form that the runtime reads: named curves, the parameters of P-256
// written out, and three forms that are BER and not DER.
const algorithm = curve => element(0x30, bytes('06072a8648ce3d0201' + curve)), P256 = '06082a8648ce3d030107', none = bytes('03020000');
const explicit = spki(generateKeyPairSync('ec', { namedCurve: 'prime256v1', paramEncoding: 'explicit' }).publicKey);
const forms = {
  'P-256': element(0x30, algorithm(P256), none), 'P-384': element(0x30, algorithm('06052b81040022'), none),
  'P-521': element(0x30, algorithm('06052b81040023'), none), secp256k1: element(0x30, algorithm('06052b8104000a'), none),
  'P-256 parameters': element(0x30, explicit.subarray(4, explicit.lastIndexOf(bytes('034200'))), none),
  'a long length': element(0x30, algorithm(P256), bytes('0381020000')), 'a BIT STRING in parts': element(0x30, algorithm(P256), bytes('230403020000')),
  'an indefinite length': Buffer.concat([bytes('3080'), algorithm(P256), none, bytes('0000')]),
};
const good = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }), infinity = createPublicKey({ key: forms['P-256'], type: 'spki', format: 'der' });
const es256 = input => sign('sha256', input, { key: good.privateKey, dsaEncoding: 'ieee-p1363' });
// A private key object that names this point as its public key.
const scalar = element(0x04, digest('sha256', 'scalar'));
const privateInfinity = createPrivateKey({ key: element(0x30, bytes('020101'), scalar, element(0xa0, bytes(P256)), element(0xa1, none)), type: 'sec1', format: 'der' });
// ES256 values that need no private key: s is 1, and r is the x coordinate of the hash times the generator.
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function unkeyed(input) {
  const multiple = createECDH('prime256v1');
  multiple.setPrivateKey(digest('sha256', input));
  const r = BigInt('0x' + multiple.getPublicKey('hex').slice(2, 66)) % order;
  return bytes(r.toString(16).padStart(64, '0') + '1'.padStart(64, '0'));
}

// The saved v2 certificate and credential with another key. V2 pins the certificate and does not check its signature.
const saved = bytes(base.certificate), savedKey = spki(new X509Certificate(saved).publicKey);
function certificateFor(key) {
  const start = saved.indexOf(savedKey), signedEnd = 7 + saved[6], signature = saved.subarray(signedEnd, signedEnd + 2 + saved[signedEnd + 1]);
  return element(0x30, element(0x30, saved.subarray(7, start), key, saved.subarray(start + savedKey.length, signedEnd)), signature, element(0x03, Buffer.alloc(65)));
}
function credentialFor(certificate, signs, claims = {}, deviceKey) {
  const issued = decode(bytes(base.credential)), items = get(issued, 'nameSpaces').get(SIGNING_NAMESPACE), auth = get(issued, 'issuerAuth');
  const mso = unembed(decode(auth[2])), digests = mso.get('valueDigests').get(SIGNING_NAMESPACE);
  items.forEach((item, i) => {
    const value = unembed(item), name = value.get('elementIdentifier');
    if (!Object.hasOwn(claims, name)) return;
    items[i] = embedded(value.set('elementValue', claims[name]));
    digests.set(value.get('digestID'), digest('sha256', encode(items[i])));
  });
  if (deviceKey) mso.get('deviceKeyInfo').set('deviceKey', coseKey(deviceKey.export({ format: 'jwk' })));
  auth[0] = encode(new Map([[1, -7], [34, [-16, digest('sha256', certificate)]]]));
  auth[1] = new Map([[33, certificate]]);
  auth[2] = encode(embedded(mso));
  auth[3] = signs(encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]));
  return encode(issued);
}
const { stateTime } = base, { knowledgeTime } = cases.find(entry => entry.id === 'before-deadline'), covered = { classicalCoverage: () => ({ coverUpperBound: 0 }) };
const complete = pinned => ({ ...covered, ...pinned, profileID: base.profileID, documentKeyMode: base.documentKeyMode, allowLegacyClassical: true, stateTime, knowledgeTime,
  authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }) });
const readers = {
  inspectIssuerSigned: (credential, pinned) => inspectIssuerSigned(credential, pinned),
  verifyIssuerSigned: (credential, pinned) => verifyIssuerSigned(credential, { ...covered, ...pinned, at: stateTime }),
  verifyIssuerSignedDeferred: (credential, pinned) => verifyIssuerSignedDeferred(credential, { ...pinned, at: stateTime }),
  verifyIssuerSignedForApproval: (credential, pinned) => verifyIssuerSignedForApproval(credential, { ...pinned, at: stateTime }),
  verifySigningCredential: (credential, pinned) => verifySigningCredential(credential, complete(pinned)),
};
const uri = 'https://historical.example/status/1', part = value => Buffer.from(value).toString('base64url');
function status(certificate, signs) {
  const input = part('{"alg":"ES256","typ":"statuslist+jwt"}') + '.' + part(JSON.stringify({ iss: uri, sub: uri, iat: stateTime, exp: stateTime + 300, ttl: 300,
    status_list: { bits: 1, lst: part(deflateSync(Buffer.alloc(4))) } }));
  return verifyLegacyStatusToken({ evidence: input + '.' + signs(Buffer.from(input)).toString('base64url'), reference: { uri, idx: 0 }, certificate,
    stateTime, knowledgeTime: stateTime + 10 }).status;
}
const at = pq.base.stateTime, control = pq.cases.find(entry => entry.entry !== 'issuer' && entry.expected.overall === 'VALID');
const leaf = bytes(pq.certificates[control.certificate]), root = bytes(pq.certificates[control.trustAnchorCertificate]);
const holder = generateKeyPairSync('ml-dsa-65').publicKey;
const prepare = changes => outcome(() => prepareIssuerSigned({ namespaces: new Map([['n', new Map([['c', 1]])]]), holderJWK: holder.export({ format: 'jwk' }),
  certificate: leaf, signed: at, validFrom: at, validUntil: at + 60, ...changes }));
const identified = certificate => ({ identifierList: { uri: 'https://status.example/1', id: bytes('01'), certificate } });
const listed = certificate => ({ statusList: { uri: 'https://status.example/1', idx: 0, certificate } });

test('point at infinity: the runtime accepts a signature that needs no private key', () => {
  const input = Buffer.from('input'), r = BigInt('0x' + unkeyed(input).toString('hex', 0, 32)).toString(16);
  const integer = bytes((r.length % 2 ? '0' : /^[89a-f]/.test(r) ? '00' : '') + r), signature = element(0x30, element(0x02, integer), bytes('020101'));
  const accepts = key => verify('sha256', input, key, signature);
  assert.deepEqual([accepts(infinity), accepts(good.publicKey)], [true, false]);
});
test('point at infinity: the controls with a P-256 key', () => {
  const certificate = certificateFor(spki(good.publicKey)), pinned = { certificate, issuerKey: good.publicKey };
  for (const [name, read] of Object.entries(readers)) assert.deepEqual(outcome(() => read(credentialFor(certificate, es256), pinned)), { overall: 'VALID' }, name);
  assert.equal(status(certificate, es256), 'GOOD');
  assert.equal(status(certificate, unkeyed), 'INVALID');
  assert.deepEqual(prepare(listed(certificate)), { overall: 'VALID' });
  assert.deepEqual(prepare(identified(certificate)), { overall: 'VALID' });
  // This one is read, and does not certify the issuer.
  assert.deepEqual(prepare({ certificateChain: [certificate] }), invalid('MDOC_CERTIFICATE_CHAIN'));
});
test('point at infinity: holder authentication with historical v2 evidence', () => {
  const run = (key, signs, deviceKey) => {
    const certificate = certificateFor(key), options = { ...covered, certificate, issuerKey: good.publicKey, at: stateTime, profileID: base.profileID, allowLegacyClassical: true };
    return outcome(() => verifyHolderAuthentication(bytes(base.deviceSigned), credentialFor(certificate, signs, {}, deviceKey),
      { ...options, sessionTranscript: bytes(base.sessionTranscript) }));
  };
  assert.deepEqual(run(spki(good.publicKey), es256), { overall: 'VALID' });
  assert.deepEqual(run(spki(good.publicKey), es256, holder), invalid('MDOC_LEGACY_AUTHENTICATION_REQUIRED'));
  assert.deepEqual(run(forms['P-256'], unkeyed), invalid('MDOC_CERTIFICATE'));
});
for (const [form, key] of Object.entries(forms)) test('point at infinity: a certificate with ' + form, () => {
  const certificate = certificateFor(key);
  for (const issuerKey of [infinity, good.publicKey]) for (const [name, read] of Object.entries(readers))
    assert.deepEqual(outcome(() => read(credentialFor(certificate, unkeyed), { certificate, issuerKey })), invalid('MDOC_CERTIFICATE'), name);
  assert.equal(status(certificate, unkeyed), 'INVALID');
  assert.deepEqual(prepare({ certificate }), invalid('MDOC_CERTIFICATE'));
  assert.deepEqual(prepare(listed(certificate)), invalid('MDOC_CERTIFICATE'));
  assert.deepEqual(prepare(identified(certificate)), invalid('MDOC_CERTIFICATE'));
  assert.deepEqual(prepare({ certificateChain: [certificate] }), invalid('MDOC_CERTIFICATE'));
});
test('point at infinity: the private key of an issuer', () => {
  const pair = generateKeyPairSync('ml-dsa-65'), issue = privateKey => outcome(() => issueIssuerSigned({ namespaces: new Map([['n', new Map([['c', 1]])]]),
    holderJWK: holder.export({ format: 'jwk' }), certificate: leaf, signed: at, validFrom: at, validUntil: at + 60, privateKey }));
  assert.deepEqual([issue(privateInfinity), issue(pair.privateKey), issue(good.privateKey)],
    [invalid('MDOC_ISSUER_KEY'), invalid('MDOC_ISSUER_KEY'), { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_ALGORITHM_UNSUPPORTED' }]);
});
test('point at infinity: a hash envelope', () => {
  const { base: times, trust, documents, credentials, cases: envelopes } = load('pqc-document-hash-envelope');
  const entry = envelopes.find(value => value.id === 'pqc-document-hash-envelope-v3'), { credential, profileID } = credentials[entry.credential];
  const certificate = bytes(trust.profiles[profileID].certificate), document = bytes(documents[entry.document]);
  const { claims } = verifyIssuerSigned(bytes(credential), { certificate, at: times.stateTime, issuerKey: new X509Certificate(certificate).publicKey });
  const certified = createPublicKey({ key: claims.get(SIGNING_NAMESPACE).get('signing_key'), type: 'spki', format: 'der' });
  const options = publicKey => ({ credential: bytes(credential), documentPayload: 'HASH_ENVELOPE', publicKey });
  const check = publicKey => outcome(() => verifyDocumentSignature(bytes(entry.signature), document, options(publicKey)));
  const ready = publicKey => outcome(() => prepareDocumentSignature(document, { ...options(publicKey), credentialCheck: NOT_CHECKED }));
  for (const run of [check, ready]) {
    assert.deepEqual(run(certified), { overall: 'VALID' });
    // Every elliptic curve key has this result here.
    for (const key of [infinity, privateInfinity, good.publicKey]) assert.deepEqual(run(key), { overall: 'UNSUPPORTED', reason: 'MDOC_DOCUMENT_ALGORITHM' });
  }
});
test('point at infinity: the trust anchor and the credential check', () => {
  const certificate = certificateFor(forms['P-256']), pinned = { certificate: leaf, issuerKey: new X509Certificate(leaf).publicKey, trustAnchorCertificate: root };
  const checked = changes => outcome(() => readCertifiedKeys({ credential: bytes(control.credential), at, profileID: 'MDOC-SIGNING-PERSON-PQ-v3', ...pinned, ...changes }));
  assert.deepEqual(checked({}), { overall: 'VALID' });
  for (const name of ['certificate', 'trustAnchorCertificate']) assert.deepEqual(checked({ [name]: certificate }), invalid('MDOC_CERTIFICATE'), name);
  assert.deepEqual(checked({ issuerKey: infinity }), invalid('MDOC_ISSUER_KEY'));
  // x5chain is an unprotected header here, so the issuer signature is still good.
  const chained = decode(bytes(control.credential));
  get(chained, 'issuerAuth')[1].set(33, [leaf, certificate]);
  assert.deepEqual(checked({ credential: encode(chained) }), invalid('MDOC_CERTIFICATE'));
});
test('point at infinity: a complete v2 entry does not read the further certificates', () => {
  const certificate = certificateFor(spki(good.publicKey)), further = certificateFor(forms['P-256']), received = [];
  const options = { ...complete({ certificate, issuerKey: good.publicKey }),
    authorizeIssuer: ({ certificateChain }) => { received.push(certificateChain); return { overall: 'VALID' }; } };
  const run = chain => {
    // x5chain is an unprotected header here, so the issuer signature is still good.
    const value = decode(credentialFor(certificate, es256));
    get(value, 'issuerAuth')[1].set(33, chain);
    return outcome(() => verifySigningCredential(encode(value), options));
  };
  assert.deepEqual([run(certificate), run([certificate, further])], [{ overall: 'VALID' }, { overall: 'VALID' }]);
  assert.deepEqual(received.map(chain => chain.map(value => Buffer.from(value))), [[certificate], [certificate, further]]);
});
test('point at infinity: a status CWT that names two certificates stays unsupported with such a trust point', () => {
  const { trust, base: times, fixtures, cases: tokens } = load('pq-status-x5chain'), rootDER = bytes(trust.trustAnchorCertificate);
  const run = (id, point) => {
    const entry = tokens.find(value => value.id === 'pq-status-x5chain-' + id), fixture = fixtures.find(value => value.id === entry.fixture);
    return verifyPqStatusCwt({ evidence: bytes(entry.statusEvidence), statusAlgorithm: 'ML-DSA-65', issuer: trust.issuer, certificate: bytes(fixture.certificate),
      trustAnchorCertificate: rootDER, stateTime: times.stateTime, knowledgeTime: times.knowledgeTime,
      reference: { uri: trust.statusURI, idx: 0, ...(point ? { certificate: point } : {}) } },
    { selectedURI: trust.statusURI, externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: rootDER,
      certificateSource: 'x5chain', ...(point ? { trustPoint: 'reference' } : {}), authorize: () => true } }).status;
  };
  const point = certificateFor(forms['P-256']);
  assert.deepEqual([run('root-direct'), run('leaf-and-root'), run('leaf-and-root', point), run('root-direct', point)],
    ['GOOD', 'UNSUPPORTED', 'UNSUPPORTED', 'INVALID']);
});
test('point at infinity: the claim signing_key', () => {
  const certificate = certificateFor(spki(good.publicKey));
  const run = key => outcome(() => verifySigningCredential(credentialFor(certificate, es256, { signing_key: key, signing_key_id: digest('sha512', key) }),
    complete({ certificate, issuerKey: good.publicKey })));
  assert.deepEqual(run(spki(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey)), { overall: 'VALID' });
  for (const [form, key] of Object.entries(forms)) assert.deepEqual(run(key), invalid('MDOC_DOCUMENT_KEY'), form);
});
test('point at infinity: a key that the caller gives', () => {
  const certificate = certificateFor(spki(good.publicKey)), document = bytes(base.document), signature = decode(bytes(base.signature));
  assert.deepEqual(outcome(() => readers.verifyIssuerSigned(credentialFor(certificate, es256), { certificate, issuerKey: infinity })), invalid('MDOC_ISSUER_KEY'));
  const run = (publicKey, signs) => {
    const value = [...signature.slice(0, 3), signs(encode(['Signature1', signature[0], Buffer.alloc(0), document]))];
    return outcome(() => verifyDocumentSignature(encode(value), document, { credential: bytes(base.credential), publicKey }));
  };
  assert.deepEqual(run(good.publicKey, es256), { overall: 'VALID' });
  assert.deepEqual(run(good.publicKey, unkeyed), invalid('MDOC_DOCUMENT_SIGNATURE'));
  assert.deepEqual(run(good.privateKey, es256), { overall: 'VALID' });
  for (const key of [infinity, privateInfinity]) assert.deepEqual(run(key, unkeyed), invalid('MDOC_DOCUMENT_KEY'));
  // Signing with ES256 is not implemented, with any key.
  for (const publicKey of [infinity, good.publicKey]) assert.deepEqual(outcome(() => prepareDocumentSignature(document, { credential: bytes(base.credential), publicKey, credentialCheck: NOT_CHECKED })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_DOCUMENT_ALGORITHM' });
  assert.deepEqual(outcome(() => prepareHolderAuthentication(bytes(base.sessionTranscript), { holderPublicKey: infinity, credentialCheck: NOT_CHECKED })), invalid('MDOC_HOLDER_KEY'));
});
