import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { BASE_PROFILE, evaluateSignedDocument, verifyIssuerSigned } from './base.mjs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get, unembed } from './cbor.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-parameter-sets.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const spki = key => key.export({ format: 'der', type: 'spki' });
const fromDER = hex => createPublicKey({ key: bytes(hex), type: 'spki', format: 'der' });
const expectedTypes = {
  'pqc-parameter-set-selected-chain': {},
  'pqc-reject-ml-dsa-87-holder-key': { holder: 'ml-dsa-87' },
  'pqc-reject-ml-dsa-44-holder-key': { holder: 'ml-dsa-44' },
  'pqc-reject-ml-dsa-87-issuer-certificate': { leaf: 'ml-dsa-87' },
  'pqc-reject-ml-dsa-87-root': { root: 'ml-dsa-87' },
  'pqc-reject-ml-dsa-44-document-key': { document: 'ml-dsa-44' },
};
const coseAlgorithm = { 'ml-dsa-44': -48, 'ml-dsa-65': -49, 'ml-dsa-87': -50 };
const jwsAlgorithm = { 'ml-dsa-65': 'ML-DSA-65', 'ml-dsa-87': 'ML-DSA-87' };

function statusDecision({ evidence, reference, certificate, knowledgeTime }) {
  const parts = evidence.split('.');
  assert.equal(parts.length, 3);
  const header = JSON.parse(Buffer.from(parts[0], 'base64url'));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  const signer = new X509Certificate(certificate).publicKey;
  assert.equal(header.alg, jwsAlgorithm[signer.asymmetricKeyType]);
  assert.equal(header.typ, 'statuslist+jwt');
  assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]), signer, Buffer.from(parts[2], 'base64url')));
  assert.equal(reference.uri, vectors.base.statusURI);
  assert.equal(claims.iss, reference.uri);
  assert.equal(claims.sub, reference.uri);
  assert(claims.iat <= knowledgeTime && knowledgeTime < claims.exp && knowledgeTime < claims.iat + claims.ttl);
  const list = inflateSync(Buffer.from(claims.status_list.lst, 'base64url'), { maxOutputLength: 1048576 });
  assert.equal(list[reference.idx >> 3] & (1 << (reference.idx & 7)), 0);
  return { status: 'GOOD', overall: 'VALID', algorithm: header.alg };
}

test('parameter-set vectors cover each replaced chain link once', () => {
  assert.deepEqual(vectors.cases.map(entry => entry.id), Object.keys(expectedTypes));
  assert.equal(vectors.base.profileID, BASE_PROFILE);
});

for (const entry of vectors.cases) test('serialized PQ parameter-set boundary: ' + entry.id, () => {
  const types = { root: 'ml-dsa-65', leaf: 'ml-dsa-65', holder: 'ml-dsa-65', document: 'ml-dsa-65',
    ...expectedTypes[entry.id] };
  const root = new X509Certificate(bytes(entry.rootCertificate));
  const leaf = new X509Certificate(bytes(entry.certificate));
  const holderKey = fromDER(entry.holderPublicKeyDER), documentKey = fromDER(entry.documentPublicKeyDER);
  assert.equal(root.publicKey.asymmetricKeyType, types.root);
  assert.equal(leaf.publicKey.asymmetricKeyType, types.leaf);
  assert.equal(holderKey.asymmetricKeyType, types.holder);
  assert.equal(documentKey.asymmetricKeyType, types.document);
  assert(root.ca && !leaf.ca && root.verify(root.publicKey) && leaf.verify(root.publicKey));

  const credential = bytes(entry.credential), signature = bytes(entry.signature);
  const issuerAuth = get(decode(credential), 'issuerAuth');
  assert.equal(decode(issuerAuth[0]).get(1), coseAlgorithm[types.leaf]);
  assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]),
    leaf.publicKey, issuerAuth[3]));
  const deviceKey = get(get(unembed(decode(issuerAuth[2])), 'deviceKeyInfo'), 'deviceKey');
  assert.equal(deviceKey.get(1), 7);
  assert.equal(deviceKey.get(3), coseAlgorithm[types.holder]);
  assert.deepEqual(deviceKey.get(-1), Buffer.from(holderKey.export({ format: 'jwk' }).pub, 'base64url'));

  const documentCose = decode(signature);
  assert.equal(decode(documentCose[0]).get(1), coseAlgorithm[types.document]);
  assert(verify(null, encode(['Signature1', documentCose[0], Buffer.alloc(0), bytes(vectors.base.document)]),
    documentKey, documentCose[3]));
  for (const key of [root.publicKey, leaf.publicKey, holderKey]) assert(!spki(documentKey).equals(spki(key)));
  assert.equal(statusDecision({ evidence: entry.statusEvidence, reference: { uri: vectors.base.statusURI, idx: 1 },
    certificate: bytes(entry.certificate), knowledgeTime: vectors.base.knowledgeTime }).status, 'GOOD');

  assert.equal(Boolean(entry.deviceSigned), types.holder === 'ml-dsa-65');
  if (entry.deviceSigned) {
    const holder = () => verifyHolderAuthentication(bytes(entry.deviceSigned), credential, {
      issuerKey: leaf.publicKey, certificate: bytes(entry.certificate), at: vectors.base.stateTime,
      sessionTranscript: bytes(vectors.base.transcript) });
    if (types.leaf === 'ml-dsa-65') assert(holder().holderProof);
    else assert.throws(holder, { code: 'MDOC_HOLDER_PQC_REQUIRED', overall: 'INVALID' });
  }
  if (types.holder === 'ml-dsa-65' && types.leaf === 'ml-dsa-65')
    verifyIssuerSigned(credential, { issuerKey: leaf.publicKey, certificate: bytes(entry.certificate),
      at: vectors.base.stateTime });

  const actual = evaluateSignedDocument(bytes(vectors.base.document), signature, credential, {
    certificate: bytes(entry.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(entry.rootCertificate), profileID: vectors.base.profileID,
    documentKeyMode: vectors.base.documentKeyMode, stateTime: vectors.base.stateTime,
    knowledgeTime: vectors.base.knowledgeTime, statusEvidence: entry.statusEvidence,
    authorizeIssuer: context => {
      assert.deepEqual(context.trustAnchorCertificate, root.raw);
      return { overall: 'VALID' };
    }, resolveStatus: statusDecision });
  assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) },
    entry.expected);
});
