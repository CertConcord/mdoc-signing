import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, CREDENTIAL_HEADER, evaluateSignedDocument,
  SIGNING_DOCTYPE } from './base.mjs';
import { decode, embedded, encode, get } from './cbor.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const policy = JSON.parse(readFileSync(new URL('../vectors/pqc-default-status-authority.json', import.meta.url)));
assert.match(policy.source.vector, /^vectors\/[a-z0-9-]+\.json$/);
const original = readFileSync(new URL('../' + policy.source.vector, import.meta.url));
const corpus = JSON.parse(original);
const bytes = value => Buffer.from(value, 'hex');
const digest = value => createHash('sha256').update(value).digest('hex');
const source = { ...corpus.base,
  ...corpus.cases.find(item => item.id === policy.source.caseID) };
const leaf = new X509Certificate(bytes(source.certificate));
const root = new X509Certificate(bytes(corpus.trust.rootCertificate));
const documentKey = createPublicKey({ key: bytes(source.documentPublicKeyDER),
  type: 'spki', format: 'der' });
const holderKey = createPublicKey({ key: bytes(source.holderPublicKeyDER),
  type: 'spki', format: 'der' });
const verdict = result => ({ overall: result.overall,
  ...(result.reason ? { reason: result.reason } : {}) });

function signedInputs() {
  assert.equal(digest(original), policy.source.sha256);
  assert(root.ca && root.verify(root.publicKey));
  assert(!leaf.ca && leaf.verify(root.publicKey));
  assert.equal(corpus.trust.issuer, policy.selected.issuer);
  assert.equal(corpus.trust.statusURI, policy.selected.uri);
  assert.equal(digest(bytes(source.certificate)), policy.selected.certificateSha256);
  const credential = decode(bytes(source.credential));
  const issuerAuth = get(credential, 'issuerAuth');
  assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]),
    leaf.publicKey, issuerAuth[3]));
  const token = source.statusEvidence.split('.');
  assert.equal(token.length, 3);
  assert(verify(null, Buffer.from(`${token[0]}.${token[1]}`), leaf.publicKey,
    Buffer.from(token[2], 'base64url')));
  assert.equal(JSON.parse(Buffer.from(token[1], 'base64url')).iat, policy.selected.iat);
  const signature = decode(bytes(source.signature));
  assert.deepEqual(decode(signature[0]).get(CREDENTIAL_HEADER),
    createHash('sha512').update(bytes(source.credential)).digest());
  assert(verify(null, encode(['Signature1', signature[0], Buffer.alloc(0),
    bytes(source.document)]), documentKey, signature[3]));
  const device = decode(bytes(source.deviceSigned));
  const proof = get(get(device, 'deviceAuth'), 'deviceSignature');
  const payload = encode(embedded(['DeviceAuthentication',
    decode(bytes(source.sessionTranscript)), SIGNING_DOCTYPE,
    get(device, 'nameSpaces')]));
  assert(verify(null, encode(['Signature1', proof[0], Buffer.alloc(0), payload]),
    holderKey, proof[3]));
  assert.notDeepEqual(documentKey.export({ type: 'spki', format: 'der' }),
    holderKey.export({ type: 'spki', format: 'der' }));
}

function configured(item, calls) {
  return {
    certificate: bytes(source.certificate), issuerKey: leaf.publicKey,
    trustAnchorCertificate: bytes(corpus.trust.rootCertificate),
    profileID: source.profileID, documentKeyMode: source.documentKeyMode,
    stateTime: policy.selected.stateTime,
    knowledgeTime: policy.selected.knowledgeTime,
    statusEvidence: source.statusEvidence,
    authorizeIssuer: request => {
      calls.document++;
      assert.equal(request.issuer, policy.selected.issuer);
      assert.equal(request.purpose, 'DOCUMENT_SIGN');
      assert.equal(request.profileID, BASE_PROFILE);
      assert.equal(digest(request.certificate), policy.selected.certificateSha256);
      return { overall: 'VALID' };
    },
    resolveStatus: request => {
      calls.status++;
      assert.equal(request.purpose, 'DOCUMENT_SIGN');
      assert.equal(request.evidence, source.statusEvidence);
      const checked = verifyPqStatusToken(request,
        { selectedURI: policy.selected.uri });
      assert.equal(checked.status, 'GOOD');
      assert.equal(checked.overall, 'VALID');
      assert.equal(checked.algorithm, 'ML-DSA-65');
      const token = JSON.parse(Buffer.from(request.evidence.split('.')[1], 'base64url'));
      const actual = {
        issuer: request.issuer,
        certificateSha256: digest(request.certificate),
        uri: request.reference.uri,
        iat: token.iat,
        stateTime: request.stateTime,
        knowledgeTime: request.knowledgeTime,
      };
      assert.deepEqual(actual, policy.selected);
      const record = item.record && { ...policy.selected, ...item.record };
      if (!record || record.permission !== 'STATUS_SIGN' ||
          Object.keys(actual).some(key => actual[key] !== record[key]))
        return { status: 'UNKNOWN', overall: 'INDETERMINATE' };
      if (record.decision === 'DENY')
        return { status: 'INVALID', overall: 'INVALID' };
      assert.equal(record.decision, 'ALLOW');
      return checked;
    },
  };
}

test('selected issuer, status, document and holder signatures remain original', signedInputs);

for (const item of policy.cases) test('default PQ status authority: ' + item.id, () => {
  const directCalls = { document: 0, status: 0 };
  const direct = evaluateSignedDocument(bytes(source.document), bytes(source.signature),
    bytes(source.credential), configured(item, directCalls));
  const presentedCalls = { document: 0, status: 0 };
  const presented = evaluatePresentedSignedDocument(bytes(source.document),
    bytes(source.signature), bytes(source.credential), bytes(source.deviceSigned),
    bytes(source.sessionTranscript), configured(item, presentedCalls));
  assert.deepEqual(verdict(direct), item.expected);
  assert.deepEqual(verdict(presented), item.expected);
  assert.deepEqual(directCalls, { document: 1, status: 1 });
  assert.deepEqual(presentedCalls, { document: 1, status: 1 });
});
