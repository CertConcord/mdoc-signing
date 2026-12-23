import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, CREDENTIAL_HEADER, evaluateSignedDocument,
  SIGNING_DOCTYPE, SIGNING_NAMESPACE } from './base.mjs';
import { decode, embedded, encode, get, unembed } from './cbor.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/pqc-holder-document-relation.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const chosen = entry => ({ ...corpus.base, ...entry });
const cases = corpus.cases.map(chosen);
const verdict = result => ({ overall: result.overall,
  ...(result.reason ? { reason: result.reason } : {}) });
const root = new X509Certificate(bytes(corpus.trust.rootCertificate));
const leaf = new X509Certificate(bytes(corpus.base.certificate));
const documentKey = createPublicKey({ key: bytes(corpus.base.documentPublicKeyDER),
  type: 'spki', format: 'der' });
const holderKey = createPublicKey({ key: bytes(corpus.base.holderPublicKeyDER),
  type: 'spki', format: 'der' });

function documentMath(item, publicKey) {
  const signature = decode(bytes(item.signature));
  assert.deepEqual(decode(signature[0]).get(CREDENTIAL_HEADER),
    createHash('sha512').update(bytes(item.credential)).digest());
  return verify(null, encode(['Signature1', signature[0], Buffer.alloc(0),
    bytes(item.document)]), publicKey, signature[3]);
}
function statusMath(item) {
  const parts = item.statusEvidence.split('.');
  assert.equal(parts.length, 3);
  const signer = new X509Certificate(bytes(item.certificate)).publicKey;
  return verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), signer,
    Buffer.from(parts[2], 'base64url'));
}
function holderMath(item) {
  const device = decode(bytes(item.deviceSigned));
  const proof = get(get(device, 'deviceAuth'), 'deviceSignature');
  const payload = encode(embedded(['DeviceAuthentication',
    decode(bytes(item.sessionTranscript)), SIGNING_DOCTYPE,
    get(device, 'nameSpaces')]));
  return verify(null, encode(['Signature1', proof[0], Buffer.alloc(0), payload]),
    holderKey, proof[3]);
}
function configured(item, calls) {
  return {
    certificate: bytes(item.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(corpus.trust.rootCertificate),
    profileID: item.profileID, documentKeyMode: item.documentKeyMode,
    stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
    statusEvidence: item.statusEvidence,
    authorizeIssuer: request => {
      calls.authorize++;
      return { overall: request.issuer === corpus.trust.issuer &&
        request.purpose === 'DOCUMENT_SIGN' &&
        request.profileID === BASE_PROFILE &&
        request.statusAlgorithm === 'ML-DSA-65' ? 'VALID' : 'INVALID' };
    },
    resolveStatus: request => {
      calls.status++;
      return verifyPqStatusToken(request, { selectedURI: corpus.trust.statusURI });
    },
  };
}

test('original issuer, status, document and holder signatures verify independently', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.issuer === root.subject && leaf.verify(root.publicKey));
  assert.notDeepEqual(bytes(corpus.base.documentPublicKeyDER),
    bytes(corpus.base.holderPublicKeyDER));
  assert.notDeepEqual(leaf.publicKey.export({ type: 'spki', format: 'der' }),
    bytes(corpus.base.documentPublicKeyDER));
  const [a, b, swapped, collision] = cases;
  assert.equal(a.credential, b.credential);
  assert.equal(a.deviceSigned, b.deviceSigned);
  assert.equal(a.sessionTranscript, b.sessionTranscript);
  assert.equal(a.statusEvidence, b.statusEvidence);
  assert.notEqual(a.document, b.document);
  assert.notEqual(a.signature, b.signature);
  assert.equal(swapped.document, b.document);
  assert.equal(swapped.signature, a.signature);
  assert.equal(swapped.credential, a.credential);
  assert.notEqual(collision.credential, a.credential);
  for (const field of ['certificate', 'statusEvidence',
    'deviceSigned', 'sessionTranscript']) {
    assert.equal(swapped[field], a[field]);
    assert.equal(collision[field], a[field]);
  }
  for (const item of [a, collision]) {
    const credential = decode(bytes(item.credential));
    const auth = get(credential, 'issuerAuth');
    assert.equal(decode(auth[0]).get(1), -49);
    assert(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]),
      leaf.publicKey, auth[3]));
  }
  assert(statusMath(a));
  assert(statusMath(collision));
  assert(documentMath(a, documentKey));
  assert(documentMath(b, documentKey));
  assert(documentMath({ ...swapped, document: a.document }, documentKey));
  assert(!documentMath(swapped, documentKey));
  assert(documentMath(collision, holderKey));
  assert(holderMath(a));
  assert(holderMath(collision));
  const collisionCredential = decode(bytes(collision.credential));
  const collisionAuth = get(collisionCredential, 'issuerAuth');
  assert(!collisionAuth[3].equals(get(decode(bytes(a.credential)), 'issuerAuth')[3]));
  const collisionMSO = unembed(decode(collisionAuth[2]));
  const signingKeyItem = get(get(collisionCredential, 'nameSpaces'), SIGNING_NAMESPACE)
    .map(item => ({ item, data: unembed(item) }))
    .find(({ data }) => get(data, 'elementIdentifier') === 'signing_key');
  assert(signingKeyItem);
  const digest = get(get(collisionMSO, 'valueDigests'), SIGNING_NAMESPACE)
    .get(get(signingKeyItem.data, 'digestID'));
  assert.deepEqual(digest,
    createHash('sha256').update(encode(signingKeyItem.item)).digest());
  assert.deepEqual(get(signingKeyItem.data, 'elementValue'),
    bytes(corpus.base.holderPublicKeyDER));
  const msoDeviceKey = get(get(collisionMSO, 'deviceKeyInfo'), 'deviceKey');
  assert.deepEqual(msoDeviceKey.get(-1),
    Buffer.from(holderKey.export({ format: 'jwk' }).pub, 'base64url'));
});

for (const item of cases) test('signed holder-document relation: ' + item.id, () => {
  const directCalls = { authorize: 0, status: 0 };
  const direct = evaluateSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), configured(item, directCalls));
  const presentedCalls = { authorize: 0, status: 0 };
  const presented = evaluatePresentedSignedDocument(bytes(item.document),
    bytes(item.signature), bytes(item.credential), bytes(item.deviceSigned),
    bytes(item.sessionTranscript), configured(item, presentedCalls));
  assert.deepEqual(verdict(direct), item.expected);
  assert.deepEqual(verdict(presented), item.expected);
  if (item.id === 'pqc-holder-document-key-collision') {
    assert.deepEqual(directCalls, { authorize: 0, status: 0 });
    assert.deepEqual(presentedCalls, { authorize: 0, status: 0 });
  } else {
    assert.deepEqual(directCalls, { authorize: 1, status: 1 });
    assert.deepEqual(presentedCalls, { authorize: 1, status: 1 });
  }
});
