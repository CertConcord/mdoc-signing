import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, CREDENTIAL_HEADER, evaluateSignedDocument,
  SIGNING_DOCTYPE } from './base.mjs';
import { decode, embedded, encode, get, unembed } from './cbor.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/pqc-device-key-kid.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const spki = key => key.export({ type: 'spki', format: 'der' });
const root = new X509Certificate(bytes(corpus.trust.rootCertificate));
const leaf = new X509Certificate(bytes(corpus.base.certificate));
const holderPublicKey = createPublicKey({ key: bytes(corpus.base.holderPublicKeyDER),
  format: 'der', type: 'spki' });
const documentPublicKey = createPublicKey({ key: bytes(corpus.base.documentPublicKeyDER),
  format: 'der', type: 'spki' });
const selected = entry => ({ ...corpus.base, ...entry });
const selectedCases = corpus.cases.map(selected);
const verdict = result => ({ overall: result.overall,
  ...(result.reason ? { reason: result.reason } : {}) });

function options(item) {
  return {
    certificate: bytes(item.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(corpus.trust.rootCertificate),
    profileID: item.profileID, documentKeyMode: item.documentKeyMode,
    stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
    statusEvidence: item.statusEvidence,
    authorizeIssuer: request => ({ overall: request.issuer === corpus.trust.issuer &&
      request.purpose === 'DOCUMENT_SIGN' && request.profileID === BASE_PROFILE &&
      request.statusAlgorithm === 'ML-DSA-65' ? 'VALID' : 'INVALID' }),
    resolveStatus: request => verifyPqStatusToken(request,
      { selectedURI: corpus.trust.statusURI }),
  };
}

test('both original issuer-signed MSOs bind the same holder key and verify independently', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify(root.publicKey) && leaf.issuer === root.subject);
  const [bare, tagged] = selectedCases;
  const [bareCredential, taggedCredential] = [bare, tagged].map(item => decode(bytes(item.credential)));
  assert.deepEqual(get(bareCredential, 'nameSpaces'), get(taggedCredential, 'nameSpaces'));
  const [bareAuth, taggedAuth] = [bareCredential, taggedCredential].map(item => get(item, 'issuerAuth'));
  assert.deepEqual(bareAuth[0], taggedAuth[0]);
  for (const auth of [bareAuth, taggedAuth]) {
    assert.equal(decode(auth[0]).get(1), -49);
    assert(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]),
      leaf.publicKey, auth[3]));
  }
  const [bareMSO, taggedMSO] = [bareAuth, taggedAuth].map(auth => unembed(decode(auth[2])));
  const bareKey = get(get(bareMSO, 'deviceKeyInfo'), 'deviceKey');
  const taggedKey = get(get(taggedMSO, 'deviceKeyInfo'), 'deviceKey');
  assert.deepEqual([...bareKey.keys()], [1, 3, -1]);
  assert.deepEqual([...taggedKey.keys()], [1, 2, 3, -1]);
  assert.deepEqual(taggedKey.get(2), Buffer.from('holder-1'));
  assert.deepEqual(bareKey.get(-1), taggedKey.get(-1));
  assert.notDeepEqual(bytes(corpus.base.documentPublicKeyDER), bytes(corpus.base.holderPublicKeyDER));
  assert.notDeepEqual(spki(leaf.publicKey), bytes(corpus.base.documentPublicKeyDER));
  assert.notDeepEqual(spki(leaf.publicKey), bytes(corpus.base.holderPublicKeyDER));
  taggedKey.delete(2);
  assert.deepEqual(bareMSO, taggedMSO);
});

test('both detached document signatures and the shared DeviceSigned verify mathematically', () => {
  assert.equal(selectedCases.length, 2);
  const [bare, tagged] = selectedCases;
  assert.equal(bare.statusEvidence, tagged.statusEvidence);
  assert.deepEqual(bytes(bare.deviceSigned), bytes(tagged.deviceSigned));
  assert.deepEqual(bytes(bare.sessionTranscript), bytes(tagged.sessionTranscript));
  for (const item of selectedCases) {
    const parts = item.statusEvidence.split('.');
    assert.equal(parts.length, 3);
    assert(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`),
      new X509Certificate(bytes(item.certificate)).publicKey,
      Buffer.from(parts[2], 'base64url')));
    const documentSignature = decode(bytes(item.signature));
    const protectedHeaders = decode(documentSignature[0]);
    assert.equal(protectedHeaders.get(1), -49);
    assert.deepEqual(protectedHeaders.get(CREDENTIAL_HEADER),
      createHash('sha512').update(bytes(item.credential)).digest());
    assert(verify(null, encode(['Signature1', documentSignature[0], Buffer.alloc(0),
      bytes(item.document)]), documentPublicKey, documentSignature[3]));
    const deviceSigned = decode(bytes(item.deviceSigned));
    const nameSpaces = get(deviceSigned, 'nameSpaces');
    const signature = get(get(deviceSigned, 'deviceAuth'), 'deviceSignature');
    const payload = encode(embedded(['DeviceAuthentication', decode(bytes(item.sessionTranscript)),
      SIGNING_DOCTYPE, nameSpaces]));
    assert(verify(null, encode(['Signature1', signature[0], Buffer.alloc(0), payload]),
      holderPublicKey, signature[3]));
  }
});

for (const item of selectedCases) test('signed PQ device-key selection: ' + item.id, () => {
  const configured = options(item);
  const document = evaluateSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), configured);
  const presentation = evaluatePresentedSignedDocument(bytes(item.document),
    bytes(item.signature), bytes(item.credential), bytes(item.deviceSigned),
    bytes(item.sessionTranscript), options(item));
  assert.deepEqual(verdict(document), item.expected);
  assert.deepEqual(verdict(presentation), item.expected);
});
