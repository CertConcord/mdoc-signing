import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { evaluateSignedDocument } from './base.mjs';
import { decode } from './cbor.mjs';
import { evaluatePresentedSignedDocument, verifyPresentedSignedDocument } from './holder-auth.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url)));
const historicalStatusVectors = JSON.parse(readFileSync(new URL('../vectors/pqc-status-history.json', import.meta.url)));
const base = vectors.base;
const bytes = hex => Buffer.from(hex, 'hex');
const parse = value => {
  const decoded = Buffer.from(value, 'base64url');
  assert.equal(decoded.toString('base64url'), value);
  return decoded;
};
function options(item) {
  const certificate = bytes(item.certificate);
  const trust = item.trust ?? vectors.trust;
  const root = new X509Certificate(bytes(trust.rootCertificate));
  return {
    certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: bytes(item.trustAnchorCertificate ?? trust.rootCertificate),
    profileID: item.profileID, documentKeyMode: item.documentKeyMode,
    requiredProtectedHeaders: item.requiredProtectedHeaders ?
      decode(bytes(item.requiredProtectedHeaders)) : undefined,
    allowLegacyClassical: item.allowLegacyClassical,
    stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
    statusEvidence: item.statusEvidence,
    authorizeIssuer: request => {
      const leaf = new X509Certificate(request.certificate);
      return { overall: root.ca && root.verify(root.publicKey) && !leaf.ca &&
        leaf.issuer === root.subject && leaf.verify(root.publicKey) &&
        leaf.keyUsage.includes('1.0.18013.5.1.2') &&
        request.issuer === trust.issuer && request.purpose === 'DOCUMENT_SIGN' &&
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
        assert.equal(request.reference.uri, item.selectedStatusURI ?? trust.statusURI);
        assert.equal(claims.iss, request.reference.uri);
        assert.equal(claims.sub, request.reference.uri);
        assert(Number.isSafeInteger(claims.iat) && Number.isSafeInteger(claims.exp) &&
          claims.exp > claims.iat && claims.exp - claims.iat <= 300 &&
          claims.iat <= request.knowledgeTime);
        assert(Number.isSafeInteger(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300);
        if (claims.exp <= request.knowledgeTime || claims.iat + claims.ttl <= request.knowledgeTime)
          return { status: 'STALE', overall: 'INDETERMINATE' };
        assert.equal(claims.status_list.bits, 1);
        const list = inflateSync(parse(claims.status_list.lst), { maxOutputLength: 1048576 });
        assert(Number.isSafeInteger(request.reference.idx) && request.reference.idx >= 0 &&
          request.reference.idx < list.length * 8);
        if (request.stateTime < claims.iat || request.stateTime >= claims.exp)
          return { status: 'UNKNOWN', overall: 'INDETERMINATE' };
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
  const item = { ...(entry.fixture === 'headerFixture' ? vectors.headerFixture : base), ...entry };
  const result = evaluate(item);
  assert.deepEqual({ overall: result.overall,
    ...(result.reason ? { reason: result.reason } : {}) }, entry.expected);
});

for (const entry of historicalStatusVectors.cases) test('signed PQ status time window: ' + entry.id, () => {
  const item = { ...historicalStatusVectors.base, ...entry };
  const parts = item.statusEvidence.split('.');
  const claims = JSON.parse(parse(parts[1]));
  const certificate = new X509Certificate(bytes(item.certificate));
  assert(verify(null, Buffer.from(parts[0] + '.' + parts[1]),
    certificate.publicKey, parse(parts[2])));
  assert.equal(item.knowledgeTime, claims.iat);
  assert.equal(item.stateTime >= claims.iat && item.stateTime < claims.exp,
    entry.expected.overall === 'VALID');
  for (const result of [evaluate(item), evaluateSignedDocument(bytes(item.document),
    bytes(item.signature), bytes(item.credential), options(item))]) {
    assert.deepEqual({ overall: result.overall,
      ...(result.reason ? { reason: result.reason } : {}) }, entry.expected);
  }
});

for (const kind of ['non-enumerable own', 'prototype getter']) {
  for (const [name, item, expected] of [
    ['missing', base, { overall: 'INVALID', reason: 'MDOC_DOCUMENT_PROTECTED_HEADERS' }],
    ['matching', vectors.headerFixture, { overall: 'VALID' }],
  ]) test(`required document header from ${kind}: ${name}`, () => {
    const required = decode(bytes(vectors.headerFixture.requiredProtectedHeaders));
    for (const entry of ['document', 'presentation']) {
      const selected = options(item);
      let reads = 0;
      const descriptor = { configurable: true, get() { reads++; return required; } };
      if (kind === 'non-enumerable own')
        Object.defineProperty(selected, 'requiredProtectedHeaders', descriptor);
      else {
        delete selected.requiredProtectedHeaders;
        Object.setPrototypeOf(selected, Object.create(null, {
          requiredProtectedHeaders: descriptor,
        }));
      }
      const result = entry === 'document' ? evaluateSignedDocument(bytes(item.document),
        bytes(item.signature), bytes(item.credential), selected) :
        evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
          bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), selected);
      assert.deepEqual({ overall: result.overall,
        ...(result.reason ? { reason: result.reason } : {}) }, expected);
      assert.equal(reads, 1);
    }
  });
}

for (const laterProperty of ['certificate', 'allowLegacyClassical']) {
  for (const [name, item, expected] of [
    ['missing', base, { overall: 'INVALID', reason: 'MDOC_DOCUMENT_PROTECTED_HEADERS' }],
    ['matching', vectors.headerFixture, { overall: 'VALID' }],
  ]) test(`required document header survives later ${laterProperty} getter: ${name}`, () => {
    for (const entry of ['document', 'presentation']) {
      const selected = options(item);
      const required = decode(bytes(vectors.headerFixture.requiredProtectedHeaders));
      selected.requiredProtectedHeaders = required;
      const original = selected[laterProperty];
      Object.defineProperty(selected, laterProperty, { enumerable: true, get() {
        required.clear();
        return original;
      } });
      const result = entry === 'document' ? evaluateSignedDocument(bytes(item.document),
        bytes(item.signature), bytes(item.credential), selected) :
        evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
          bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), selected);
      assert.deepEqual({ overall: result.overall,
        ...(result.reason ? { reason: result.reason } : {}) }, expected);
    }
  });
}

test('document and presentation entries read inherited policy methods', () => {
  const selected = options(base);
  const authorize = selected.authorizeIssuer, status = selected.resolveStatus;
  delete selected.authorizeIssuer;
  delete selected.resolveStatus;
  class Policy {
    constructor() { Object.assign(this, selected); }
    authorizeIssuer(request) { return authorize(request); }
    resolveStatus(request) { return status(request); }
  }
  const policy = new Policy();
  assert.equal(Object.hasOwn(policy, 'authorizeIssuer'), false);
  assert.equal(Object.hasOwn(policy, 'resolveStatus'), false);
  const document = evaluateSignedDocument(bytes(base.document), bytes(base.signature),
    bytes(base.credential), policy);
  const presentation = evaluatePresentedSignedDocument(bytes(base.document), bytes(base.signature),
    bytes(base.credential), bytes(base.deviceSigned), bytes(base.sessionTranscript), policy);
  assert.equal(document.overall, 'VALID');
  assert.equal(presentation.overall, 'VALID');
  assert.deepEqual(presentation.documentSignature, document.documentSignature);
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
