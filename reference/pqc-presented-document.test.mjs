import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { evaluatePresentedSignedDocument, verifyPresentedSignedDocument } from './holder-auth.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url)));
const base = vectors.base;
const bytes = hex => Buffer.from(hex, 'hex');
const parse = value => {
  const decoded = Buffer.from(value, 'base64url');
  assert.equal(decoded.toString('base64url'), value);
  return decoded;
};
function options(item) {
  const certificate = bytes(item.certificate);
  const root = new X509Certificate(bytes(vectors.trust.rootCertificate));
  return {
    certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: bytes(item.trustAnchorCertificate ?? vectors.trust.rootCertificate),
    profileID: item.profileID, documentKeyMode: item.documentKeyMode,
    allowLegacyClassical: item.allowLegacyClassical,
    stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
    statusEvidence: item.statusEvidence,
    authorizeIssuer: request => {
      const leaf = new X509Certificate(request.certificate);
      return { overall: root.ca && root.verify(root.publicKey) && !leaf.ca &&
        leaf.issuer === root.subject && leaf.verify(root.publicKey) &&
        leaf.keyUsage.includes('1.0.18013.5.1.2') &&
        request.issuer === vectors.trust.issuer && request.purpose === 'DOCUMENT_SIGN' &&
        request.statusAlgorithm === 'ML-DSA-65' ? 'VALID' : 'INVALID' };
    },
    resolveStatus: request => {
      if (!request.evidence) return { status: 'MISSING', overall: 'INDETERMINATE' };
      try {
        const parts = request.evidence.split('.');
        assert.equal(parts.length, 3);
        const header = JSON.parse(parse(parts[0]));
        const claims = JSON.parse(parse(parts[1]));
        assert.equal(header.alg, request.statusAlgorithm);
        assert.equal(header.typ, 'statuslist+jwt');
        assert.equal(header.crit, undefined);
        assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]),
          new X509Certificate(request.certificate).publicKey, parse(parts[2])));
        assert.equal(claims.iss, request.reference.uri);
        assert.equal(claims.sub, request.reference.uri);
        assert(Number.isSafeInteger(claims.iat) && Number.isSafeInteger(claims.exp) &&
          claims.exp > claims.iat && claims.exp - claims.iat <= 300);
        assert(Number.isSafeInteger(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300);
        assert(claims.iat <= request.knowledgeTime && request.knowledgeTime < claims.exp &&
          request.knowledgeTime < claims.iat + claims.ttl);
        assert.equal(claims.status_list.bits, 1);
        const list = inflateSync(parse(claims.status_list.lst), { maxOutputLength: 1048576 });
        assert(Number.isSafeInteger(request.reference.idx) && request.reference.idx >= 0 &&
          request.reference.idx < list.length * 8);
        const revoked = Boolean(list[request.reference.idx >> 3] & (1 << (request.reference.idx & 7)));
        return { status: revoked ? 'REVOKED' : 'GOOD', overall: revoked ? 'INVALID' : 'VALID', algorithm: header.alg };
      } catch { return { status: 'INVALID', overall: 'INVALID' }; }
    },
  };
}
function evaluate(item, selected = {}) {
  return evaluatePresentedSignedDocument(bytes(selected.document ?? item.document),
    bytes(selected.signature ?? item.signature), bytes(selected.credential ?? item.credential),
    bytes(selected.deviceSigned ?? item.deviceSigned),
    bytes(selected.sessionTranscript ?? item.sessionTranscript), options(item));
}

for (const entry of vectors.cases) test('serialized presented PQ chain: ' + entry.id, () => {
  const item = { ...base, ...entry };
  const result = evaluate(item);
  assert.deepEqual({ overall: result.overall,
    ...(result.reason ? { reason: result.reason } : {}) }, entry.expected);
});

test('presented PQ document verifies every selected signature through one entry', () => {
  const result = evaluate(base);
  assert.equal(result.overall, 'VALID');
  assert.equal(result.holderProof.signature.length, 3309);
  assert.equal(result.documentSignature.signature.length, 3309);
  assert.equal(result.pqPath.path.length, 1);
  assert.notDeepEqual(result.publicKey.export({ format: 'der', type: 'spki' }),
    result.holderPublicKey.export({ format: 'der', type: 'spki' }));
});

test('presented PQ document rejects an absent holder proof', () => {
  assert.notEqual(evaluate(base, { deviceSigned: '' }).overall, 'VALID');
});

test('presentation inputs are captured before external policy callbacks', () => {
  const document = bytes(base.document), signature = bytes(base.signature);
  const credential = bytes(base.credential), deviceSigned = bytes(base.deviceSigned);
  const sessionTranscript = bytes(base.sessionTranscript);
  const selected = options(base);
  const authorizeIssuer = selected.authorizeIssuer;
  selected.authorizeIssuer = request => {
    document.fill(0); signature.fill(0); credential.fill(0);
    deviceSigned.fill(0); sessionTranscript.fill(0);
    return authorizeIssuer(request);
  };
  const result = verifyPresentedSignedDocument(document, signature, credential,
    deviceSigned, sessionTranscript, selected);
  assert.equal(result.overall, 'VALID');
  assert.equal(result.holderProof.signature.length, 3309);
});

test('presentation snapshots bytes before reading configured option getters', () => {
  const document = bytes(base.document), deviceSigned = bytes(base.deviceSigned);
  const sessionTranscript = bytes(base.sessionTranscript);
  const selected = options(base);
  Object.defineProperty(selected, 'profileID', { enumerable: true, get() {
    document.fill(0); deviceSigned.fill(0); sessionTranscript.fill(0);
    return base.profileID;
  } });
  const result = verifyPresentedSignedDocument(document, bytes(base.signature),
    bytes(base.credential), deviceSigned, sessionTranscript, selected);
  assert.equal(result.overall, 'VALID');
});
