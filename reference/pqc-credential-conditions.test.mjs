import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, prepareDocumentSignature, prepareIssuerSigned, SIGNING_NAMESPACE, verifyDocumentSignature, verifyIssuerSigned,
  verifySignedDocument, verifySigningCredential } from './base.mjs';
import { coseKey, decode, embedded, encode, encodeBounded } from './cbor.mjs';
import { requireClassicalCoverage, selectClassicalDeadlines } from './classical-deadline.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { documentKeyRelation } from './key-relation.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const { base, certificates, cases } = load('pqc-credential-conditions');
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const pinned = name => ({ certificate: bytes(certificates[name]), issuerKey: new X509Certificate(bytes(certificates[name])).publicKey });
const times = { stateTime: base.stateTime, knowledgeTime: base.knowledgeTime }, at = base.stateTime;
const good = () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' });
const policy = { ...times, trustAnchorCertificate: bytes(certificates.root), authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: good };
const holderJWK = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
const prepare = changes => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } }, holderJWK,
  certificate: bytes(certificates.leaf), signed: at, validFrom: at, validUntil: at + 60, ...changes });
const entries = {
  issuer: entry => verifyIssuerSigned(bytes(entry.credential), { ...pinned(entry.certificate), at, allowPartial: entry.allowPartial }),
  credential: entry => verifySigningCredential(bytes(entry.credential), { ...pinned(entry.certificate), ...policy, ...entry.options }),
  issuance: entry => prepare({ certificate: bytes(certificates[entry.certificate]) }),
  'list-reference': entry => prepare({ statusList: { uri: base.statusURI, idx: 0, certificate: bytes(certificates[entry.certificate]) } }),
};
for (const entry of cases) test('PQ credential condition: ' + entry.id, () => {
  assert.deepEqual(outcome(() => entries[entry.entry](entry)), entry.expected);
});

// Inputs that only a JavaScript caller can supply, or that need a signature made in the test.
const refuses = (name, overall, reason, run) => test('PQ condition: ' + name, () => assert.deepEqual(outcome(run), { overall, reason }));
const { base: presented, trust } = load('pqc-presented-document'), credential = bytes(presented.credential), document = bytes(presented.document);
const parts = [document, bytes(presented.signature), credential, bytes(presented.deviceSigned), bytes(presented.sessionTranscript)];
const signer = { certificate: bytes(presented.certificate), issuerKey: new X509Certificate(bytes(presented.certificate)).publicKey };
const admitted = { ...signer, trustAnchorCertificate: bytes(trust.rootCertificate), stateTime: presented.stateTime,
  knowledgeTime: presented.knowledgeTime, profileID: presented.profileID,
  documentKeyMode: presented.documentKeyMode, authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: good };
const admit = changes => () => verifySigningCredential(credential, { ...admitted, ...changes });
test('PQ condition: controls', () => {
  assert.deepEqual(outcome(admit({})), { overall: 'VALID' });
  assert.equal(verifyPresentedSignedDocument(...parts, admitted).overall, 'VALID');
});
refuses('issuer policy returns a verdict with a then method', 'INVALID', 'MDOC_ISSUER_AUTHORIZATION_RESULT',
  admit({ authorizeIssuer: () => ({ overall: 'VALID', then() {} }) }));
refuses('issuer policy returns nothing', 'INVALID', 'MDOC_ISSUER_AUTHORIZATION_RESULT', admit({ authorizeIssuer: () => undefined }));
refuses('trust anchor is not bytes but has the Buffer prototype', 'INVALID', 'MDOC_CERTIFICATE',
  admit({ trustAnchorCertificate: Object.create(Buffer.prototype) }));
test('PQ condition: a member of the status result that only the historical mode uses is ignored', () => {
  assert.deepEqual(outcome(admit({ resolveStatus: () => ({ ...good(), verifiedSignature: { signatureHash: '00' } }) })), { overall: 'VALID' });
});

test('PQ condition: a single issuer certificate is written as a byte string', () => {
  const issuer = generateKeyPairSync('ml-dsa-65'), saved = bytes(certificates.leaf), spki = key => key.export({ type: 'spki', format: 'der' });
  const certificate = Buffer.from(saved);
  // Issuance without certificateChain does not check the signature of the certificate.
  spki(issuer.publicKey).copy(certificate, certificate.indexOf(spki(new X509Certificate(saved).publicKey)));
  const { tbs, finish } = prepare({ certificate });
  const x5chain = decode(finish(sign(null, tbs, issuer.privateKey))).get('issuerAuth')[1].get(33);
  assert(Buffer.isBuffer(x5chain) && x5chain.equals(certificate));
});
refuses('issuance, elements are a function without a prototype', 'INVALID', 'MDOC_DIGEST_TABLE',
  () => prepare({ namespaces: { 'org.example': Object.assign(Object.setPrototypeOf(() => {}, null), { a: 1 }) } }));

const documentKey = generateKeyPairSync('ml-dsa-65'), signing = { credential, publicKey: documentKey.publicKey };
const changed = change => () => {
  const { tbs, finish } = prepareDocumentSignature(document, { ...signing, credentialCheck: 'NOT_CHECKED' });
  const received = change(decode(finish(sign(null, tbs, documentKey.privateKey))));
  verifyDocumentSignature(encode(received), document, signing);
};
test('PQ condition: document signature control', () => assert.deepEqual(outcome(changed(value => value)), { overall: 'VALID' }));
refuses('document signature with an empty protected header', 'INVALID', 'COSE_ALGORITHM_STRUCTURE',
  changed(([, ...rest]) => [Buffer.alloc(0), ...rest]));
refuses('hash envelope is null', 'INVALID', 'MDOC_DOCUMENT_COSE',
  () => verifyDocumentSignature(encode(null), document, { ...signing, documentPayload: 'HASH_ENVELOPE' }));
for (const label of [true, 1.5, null]) refuses('required header label ' + label, 'INVALID', 'MDOC_REQUIRED_HEADERS',
  () => prepareDocumentSignature(document, { ...signing, requiredProtectedHeaders: new Map([[label, 1]]) }));
refuses('document signature is text', 'INVALID', 'MDOC_DOCUMENT_BYTES', () => verifySignedDocument(document, 'text', credential, admitted));
refuses('credential is text', 'INVALID', 'MDOC_DOCUMENT_BYTES', () => verifySignedDocument(document, parts[1], 'text', admitted));

const session = encode([null, null, ['x']]), curve = namedCurve => generateKeyPairSync('ec', { namedCurve }).publicKey;
refuses('holder key on P-384', 'INVALID', 'MDOC_HOLDER_KEY', () => prepareHolderAuthentication(session, { holderPublicKey: curve('secp384r1') }));
const proof = (value, changes) => verifyHolderAuthentication(parts[3], value, { ...signer, at: presented.stateTime,
  sessionTranscript: parts[4], profileID: presented.profileID, ...changes });
test('PQ condition: a post-quantum holder proof has no member for classical coverage', () => {
  assert.deepEqual(Object.keys(proof(credential).holderProof), ['tbs', 'signature']);
});
test('PQ condition: without the approval option, missing status is reported before an unselected approval with a wrong signature', () => {
  const nameSpaces = embedded(new Map([[HOLDER_APPROVAL_NAMESPACE, new Map([[HOLDER_APPROVAL_ELEMENT, Buffer.alloc(64)]])]]));
  const deviceSigned = encode({ nameSpaces, deviceAuth: { deviceSignature: [encode(new Map([[1, -49]])), new Map(), null, Buffer.alloc(3309)] } });
  const present = resolveStatus => outcome(() => verifyPresentedSignedDocument(...parts.slice(0, 3), deviceSigned, parts[4],
    { ...admitted, resolveStatus }));
  assert.deepEqual(present(() => ({ overall: 'INDETERMINATE', status: 'MISSING' })), { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });
  assert.deepEqual(present(good), { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_NAMESPACES_UNSUPPORTED' });
});
const unknown = cases.find(entry => entry.id === 'pqc-credential-condition-unknown-profile');
refuses('holder proof with an unknown profile', 'UNSUPPORTED', 'MDOC_HOLDER_PROFILE_UNSUPPORTED', () => proof(bytes(unknown.credential),
  { ...pinned('leaf'), at, profileID: 'example', allowLegacyClassical: true }));

// The relation is also an entry of its own, with keys that the complete entries refuse earlier.
const spki = key => key.export({ type: 'spki', format: 'der' });
test('key relation: each mode needs its key type, also when the keys have the right relation', () => {
  const p256 = spki(curve('prime256v1')), p384 = spki(curve('secp384r1')), pq = spki(documentKey.publicKey), other = createPublicKey({ key: holderJWK, format: 'jwk' });
  for (const [mode, code, ...keys] of [['DEVICE_KEY', 'DOCUMENT_DEVICE_KEY_BINDING', p384, p384], ['DEVICE_KEY', 'DOCUMENT_DEVICE_KEY_BINDING', pq, pq],
    ['PASSKEY_KEY', 'DOCUMENT_PASSKEY_KEY_BINDING', p384, p256], ['PASSKEY_KEY', 'DOCUMENT_PASSKEY_KEY_BINDING', pq, spki(other)],
    ['OTHER', 'DOCUMENT_KEY_MODE', p256, spki(curve('prime256v1'))]])
    assert.throws(() => documentKeyRelation(mode, ...keys), { code, overall: 'INVALID' }, mode);
});

test('CBOR: both encoders refuse undefined, and a symbol key is not encoded', () => {
  for (const write of [encode, encodeBounded]) {
    assert.throws(() => write(undefined), { code: 'CBOR_TYPE', overall: 'INVALID' });
    assert.equal(write({ a: 1, [Symbol('b')]: 2 }).toString('hex'), 'a1616101');
  }
});
test('CBOR: only the entries of a Map count for the item budget, not its own properties', () => {
  const value = new Map([[1, 2]]);
  for (let i = 0; i <= 50000; i++) value['p' + i] = i;
  assert.equal(encodeBounded(value).toString('hex'), 'a10102');
});
test('COSE key: an unknown algorithm is reported before the public key is read', () => {
  assert.throws(() => coseKey({ kty: 'AKP', alg: 'OTHER' }), { code: 'COSE_KEY', overall: 'INVALID' });
});
test('classical options: a function without a prototype is not a plain object', () => {
  const plainFunction = members => {
    const value = () => {};
    for (const name of Object.getOwnPropertyNames(value)) delete value[name];
    return Object.assign(Object.setPrototypeOf(value, null), members);
  };
  const query = { deadlines: { 'ecdsa-p256': at }, at, algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH', signature: Buffer.alloc(64) };
  const cover = decision => requireClassicalCoverage({ ...query, coverage: () => decision });
  assert.equal(cover({ coverUpperBound: 1 }).coverUpperBound, 1);
  assert.throws(() => cover(plainFunction({ coverUpperBound: 1 })), { code: 'MDOC_CLASSICAL_COVERAGE_DECISION', overall: 'INVALID' });
  assert.throws(() => selectClassicalDeadlines(plainFunction({ 'ecdsa-p256': at })), { code: 'MDOC_CLASSICAL_DEADLINE_CONFIG', overall: 'INVALID' });
});
test('CBOR: a map that may have byte string keys keeps them apart from integer and text keys', () => {
  const read = hex => [...decode(bytes(hex), { byteStringKeysAt: [] }).keys()];
  assert.deepEqual(read('a101a0'), [1]);
  assert.deepEqual(read('a2623331a04131a0'), ['31', bytes('31')]);
});
