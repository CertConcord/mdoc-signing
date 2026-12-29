import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, NOT_CHECKED, PQ87_PROFILE, prepareDocumentSignature, prepareIssuerSigned, SIGNING_NAMESPACE, verifyDocumentSignature,
  verifySignedDocument, verifySigningCredential } from './base.mjs';
import { coseJWK, coseKey } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';

const { base } = JSON.parse(readFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), key = der => createPublicKey({ key: bytes(der), format: 'der', type: 'spki' });
const certificate = bytes(base.certificate), issuerKey = new X509Certificate(certificate).publicKey;
const trustAnchorCertificate = bytes(base.trustAnchorCertificate);
const document = bytes(base.document), session = bytes(base.sessionTranscript), credential = bytes(base.credential);
const signature = bytes(base.signature), deviceSigned = bytes(base.deviceSigned), { at } = base;
const holderPublicKey = key(base.holderPublicKeyDER);
const GOOD = { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' };
const options = { certificate, issuerKey, trustAnchorCertificate, stateTime: at, knowledgeTime: at, authorizeIssuer: () => ({ overall: 'VALID' }),
  resolveStatus: () => GOOD };
const outcome = run => {
  try {
    const result = run();
    assert(result?.overall === undefined || result.overall === 'VALID');
    return { overall: 'VALID' };
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const VALID = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const gives = (name, expected, run) => test(name, () => assert.deepEqual(outcome(run), expected));
const unread = name => Object.defineProperty({ ...options }, name, { enumerable: true, get() { throw new Error(name + ' was read'); } });

// A P-384 public key that is the point at infinity.
const infinityDER = '3016301006072a8648ce3d020106052b8104002203020000', infinity = key(infinityDER);

for (const [declared, actual] of [['ml-dsa-65', 'ml-dsa-87'], ['ml-dsa-87', 'ml-dsa-65']]) {
  test('a key that declares ' + declared + ' refuses a signature of ' + actual + ' length', () => {
    const pair = generateKeyPairSync(actual);
    Object.defineProperty(pair.publicKey, 'asymmetricKeyType', { value: declared });
    const prepared = prepareDocumentSignature(document, { credential, publicKey: pair.publicKey, credentialCheck: NOT_CHECKED });
    const value = sign(null, prepared.tbs, pair.privateKey);
    assert.deepEqual(outcome(() => prepared.finish(value)), invalid('MDOC_DOCUMENT_SIGNATURE'));
  });
}

const issuance = { holderJWK: holderPublicKey.export({ format: 'jwk' }), certificate, signed: at, validFrom: at, validUntil: at + 60 };
test('a Map of data elements is read with its own iterator', () => {
  const elements = new Map();
  elements[Symbol.iterator] = function* () { yield ['x', 1]; yield ['x', 2]; };
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issuance, namespaces: { [SIGNING_NAMESPACE]: elements } })), invalid('MDOC_ITEM'));
});

test('an AKP key with label -2 is refused whatever size it reports', () => {
  const value = coseKey(holderPublicKey.export({ format: 'jwk' })).set(-2, Buffer.alloc(1));
  Object.defineProperty(value, 'size', { value: 3 });
  assert.deepEqual(outcome(() => coseJWK(value)), invalid('COSE_KEY'));
});

test('a P-384 signing_key at infinity is refused as a document key', () => {
  const run = der => outcome(() => prepareIssuerSigned({ ...issuance, profileID: BASE_PROFILE, namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2), issuer: 'issuer', profile_id: BASE_PROFILE,
    allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ', signing_key: der,
    signing_key_id: createHash('sha512').update(der).digest(), status: { status_list: { uri: base.statusListURI, idx: 0 } } } } }));
  assert.deepEqual(run(bytes(base.documentPublicKeyDER)), VALID);
  assert.deepEqual(run(bytes(infinityDER)), invalid('MDOC_DOCUMENT_KEY'));
});

gives('a P-384 key at infinity is refused as a document key for verification', invalid('MDOC_DOCUMENT_KEY'),
  () => verifyDocumentSignature(signature, document, { credential, publicKey: infinity }));
gives('a P-384 key at infinity is an unsupported algorithm for preparation', unsupported('MDOC_DOCUMENT_ALGORITHM'),
  () => prepareDocumentSignature(document, { credential, publicKey: infinity, credentialCheck: NOT_CHECKED }));

gives('a v3 credential check does not read authorizeStatusIssuer', VALID,
  () => verifySigningCredential(credential, unread('authorizeStatusIssuer')));
gives('a v3 document check does not read authorizeStatusIssuer', VALID,
  () => verifySignedDocument(document, signature, credential, unread('authorizeStatusIssuer')));
gives('a v3 presentation check does not read authorizeStatusIssuer', VALID,
  () => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session, unread('authorizeStatusIssuer')));

gives('a v3 check does not read the members of verifiedSignature', VALID, () => {
  const refuse = () => { throw new Error('verifiedSignature was read'); };
  const verifiedSignature = new Proxy({}, { get: refuse, has: refuse, ownKeys: refuse });
  return verifySigningCredential(credential, { ...options, resolveStatus: () => ({ ...GOOD, verifiedSignature }) });
});

gives('an unknown profile takes no MSO status reference', unsupported('MDOC_STATUS_REFERENCE_MODE'),
  () => verifySigningCredential(credential, { ...options, profileID: '?', statusReference: 'MSO' }));
gives('issuance checks the validity before the certificate', invalid('MDOC_VALIDITY'), () => prepareIssuerSigned({}));
const wrongSet = { holderPublicKey: generateKeyPairSync('ml-dsa-65').publicKey, profileID: PQ87_PROFILE, credentialCheck: NOT_CHECKED };
gives('the holder parameter set is checked before the approval input', invalid('MDOC_HOLDER_PQC_REQUIRED'),
  () => prepareHolderAuthentication(session, { ...wrongSet, approvedSignatureInput: null }));
