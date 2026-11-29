import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE } from './base.mjs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-holder-parameter-set.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.base.rootCertificate));
const leaf = new X509Certificate(bytes(vectors.base.certificate));
const holderTypes = { 'pqc-holder-proof-ml-dsa-65': 'ml-dsa-65', 'pqc-reject-holder-proof-ml-dsa-87': 'ml-dsa-87',
  'pqc-reject-holder-proof-ml-dsa-44': 'ml-dsa-44' };
const coseAlgorithm = { 'ml-dsa-44': -48, 'ml-dsa-65': -49, 'ml-dsa-87': -50 };

test('holder parameter-set vectors cover each ML-DSA holder parameter set once', () => {
  assert.deepEqual(vectors.cases.map(entry => entry.id), Object.keys(holderTypes));
  assert.equal(vectors.base.profileID, BASE_PROFILE);
  assert(root.ca && !leaf.ca && root.verify(root.publicKey) && leaf.verify(root.publicKey));
  assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-65');
});

for (const entry of vectors.cases) test('serialized PQ holder parameter set: ' + entry.id, () => {
  const type = holderTypes[entry.id], credential = bytes(entry.credential), deviceSigned = bytes(entry.deviceSigned);
  const holderKey = createPublicKey({ key: bytes(entry.holderPublicKeyDER), type: 'spki', format: 'der' });
  assert.equal(holderKey.asymmetricKeyType, type);

  const issuerAuth = get(decode(credential), 'issuerAuth');
  assert.equal(decode(issuerAuth[0]).get(1), -49);
  assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]), leaf.publicKey, issuerAuth[3]));
  const deviceKey = get(get(unembed(decode(issuerAuth[2])), 'deviceKeyInfo'), 'deviceKey');
  assert.deepEqual([...deviceKey.keys()], [1, 3, -1]);
  assert.equal(deviceKey.get(3), coseAlgorithm[type]);
  assert.deepEqual(deviceKey.get(-1), Buffer.from(holderKey.export({ format: 'jwk' }).pub, 'base64url'));

  const proof = decode(deviceSigned), cose = get(get(proof, 'deviceAuth'), 'deviceSignature');
  assert.equal(decode(cose[0]).get(1), coseAlgorithm[type]);
  const payload = encode(embedded(['DeviceAuthentication', decode(bytes(vectors.base.transcript)),
    'org.certconcord.signer.1', get(proof, 'nameSpaces')]));
  assert(verify(null, encode(['Signature1', cose[0], Buffer.alloc(0), payload]), holderKey, cose[3]));

  const run = () => verifyHolderAuthentication(deviceSigned, credential, { issuerKey: leaf.publicKey,
    certificate: bytes(vectors.base.certificate), at: vectors.base.stateTime,
    sessionTranscript: bytes(vectors.base.transcript) });
  if (entry.expected.overall === 'VALID') assert(run().holderProof);
  else assert.throws(run, { code: entry.expected.reason, overall: entry.expected.overall });
});
