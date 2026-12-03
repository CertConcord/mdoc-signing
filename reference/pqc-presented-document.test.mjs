import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, verifySigningCredential } from './base.mjs';
import { decode, encode } from './cbor.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication,
  verifyPresentedSignedDocument } from './holder-auth.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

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
    resolveStatus: request => verifyPqStatusToken(request,
      { selectedURI: item.selectedStatusURI ?? trust.statusURI }),
  };
}
function evaluate(item, selected = {}) {
  return evaluatePresentedSignedDocument(bytes(selected.document ?? item.document),
    bytes(selected.signature ?? item.signature), bytes(selected.credential ?? item.credential),
    bytes(selected.deviceSigned ?? item.deviceSigned),
    bytes(selected.sessionTranscript ?? item.sessionTranscript), options(item));
}

function selectedCase(entry) {
  const sources = (entry.combines ?? []).map(id => {
    const source = vectors.cases.find(candidate => candidate.id === id);
    assert(source && !source.combines, `Missing fixed case: ${id}`);
    return source;
  });
  return Object.assign({}, entry.fixture === 'headerFixture' ? vectors.headerFixture : base,
    ...sources, entry);
}

test('fixed combinations distinguish document bytes from DeviceSignature bytes', () => {
  const changedDocument = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-document-changed'));
  const changedHolder = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-holder-signature-changed'));
  assert.notEqual(changedDocument.document, base.document);
  assert.equal(changedDocument.signature, base.signature);
  assert.equal(changedDocument.deviceSigned, base.deviceSigned);
  assert.equal(changedHolder.document, base.document);
  assert.equal(changedHolder.signature, base.signature);
  assert.equal(changedHolder.sessionTranscript, base.sessionTranscript);
  const original = decode(bytes(base.deviceSigned)).get('deviceAuth').get('deviceSignature');
  const changed = decode(bytes(changedHolder.deviceSigned)).get('deviceAuth').get('deviceSignature');
  assert.deepEqual(changed[0], original[0]);
  assert.notDeepEqual(changed[3], original[3]);
});

for (const entry of vectors.cases) test('serialized presented PQ chain: ' + entry.id, () => {
  const item = selectedCase(entry);
  const result = evaluate(item);
  assert.deepEqual({ overall: result.overall,
    ...(result.reason ? { reason: result.reason } : {}) }, entry.expected);
});

for (const entry of vectors.cases.filter(value => value.combines))
  test('selected missing status and signed proof priority: ' + entry.id, () => {
    const item = selectedCase(entry);
    for (const kind of ['document', 'presentation']) {
      const selected = options(item);
      let authorizationCalls = 0, statusCalls = 0;
      const authorize = selected.authorizeIssuer, resolve = selected.resolveStatus;
      selected.authorizeIssuer = request => { authorizationCalls++; return authorize(request); };
      selected.resolveStatus = request => { statusCalls++; return resolve(request); };
      const result = kind === 'document' ?
        evaluateSignedDocument(bytes(item.document), bytes(item.signature),
          bytes(item.credential), selected) :
        evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
          bytes(item.credential), bytes(item.deviceSigned),
          bytes(item.sessionTranscript), selected);
      const expected = kind === 'document' ? entry.documentExpected : entry.expected;
      assert.deepEqual({ overall: result.overall,
        ...(result.reason ? { reason: result.reason } : {}) }, expected);
      assert.equal(authorizationCalls, 1);
      assert.equal(statusCalls, 1);
    }
  });

test('issuer authorization remains ahead of missing status and both proof signatures', () => {
  const item = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-missing-status-document-bytes-and-holder-signature-bytes-changed'));
  for (const kind of ['document', 'presentation']) {
    const selected = options(item);
    let authorizationCalls = 0, statusCalls = 0;
    selected.authorizeIssuer = () => { authorizationCalls++; return { overall: 'INVALID' }; };
    selected.resolveStatus = () => { statusCalls++; return { overall: 'INDETERMINATE', status: 'MISSING' }; };
    const result = kind === 'document' ?
      evaluateSignedDocument(bytes(item.document), bytes(item.signature),
        bytes(item.credential), selected) :
      evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
        bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), selected);
    assert.deepEqual({ overall: result.overall, reason: result.reason },
      { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION' });
    assert.equal(authorizationCalls, 1);
    assert.equal(statusCalls, 0);
  }
});

test('standalone holder verification still reports a changed DeviceSignature', () => {
  const item = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-missing-status-holder-signature-bytes-changed'));
  const selected = options(item);
  let failure;
  try {
    verifyHolderAuthentication(bytes(item.deviceSigned), bytes(item.credential), {
      issuerKey: selected.issuerKey, certificate: selected.certificate,
      at: item.stateTime, sessionTranscript: bytes(item.sessionTranscript),
      profileID: item.profileID,
    });
  } catch (error) { failure = validationFailure(error); }
  assert.deepEqual(failure, { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' });
});

test('standalone signing credential retains missing-status classification', () => {
  const item = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-status-missing'));
  let failure;
  try { verifySigningCredential(bytes(item.credential), options(item)); }
  catch (error) { failure = validationFailure(error); }
  assert.deepEqual(failure, { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });
});

test('an unconfigured status resolver does not defer either proof failure', () => {
  const item = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-missing-status-document-bytes-and-holder-signature-bytes-changed'));
  for (const resolveStatus of [undefined, null]) {
    const selected = options(item);
    selected.resolveStatus = resolveStatus;
    const document = evaluateSignedDocument(bytes(item.document), bytes(item.signature),
      bytes(item.credential), selected);
    const presentation = evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
      bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), selected);
    for (const result of [document, presentation])
      assert.deepEqual({ overall: result.overall, reason: result.reason },
        { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });
  }
});

test('selected missing status yields only to a wrong document signature', () => {
  const item = selectedCase({ fixture: 'headerFixture',
    combines: ['presented-pq-status-missing'], requiredProtectedHeaders: undefined });
  const selected = options(item);
  const document = evaluateSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), selected);
  const presentation = evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), selected);
  for (const result of [document, presentation])
    assert.deepEqual({ overall: result.overall, reason: result.reason },
      { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });

  const changedHolder = selectedCase(vectors.cases.find(value =>
    value.id === 'presented-pq-holder-signature-changed'));
  const combined = evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), bytes(changedHolder.deviceSigned), bytes(item.sessionTranscript), selected);
  assert.deepEqual({ overall: combined.overall, reason: combined.reason },
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });

  const cose = decode(bytes(item.signature));
  const headers = decode(cose[0]);
  headers.set(1, -9999);
  cose[0] = encode(headers);
  const unsupported = evaluateSignedDocument(bytes(item.document), encode(cose),
    bytes(item.credential), selected);
  assert.deepEqual({ overall: unsupported.overall, reason: unsupported.reason },
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });
});

test('selected missing status yields only to a wrong holder signature', () => {
  const item = selectedCase(vectors.cases.find(value => value.id === 'presented-pq-status-missing'));
  const signed = decode(bytes(item.deviceSigned));
  const auth = signed.get('deviceAuth');
  auth.delete('deviceSignature');
  auth.set('deviceMac', Buffer.alloc(1));
  const result = evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), encode(signed), bytes(item.sessionTranscript), options(item));
  assert.deepEqual({ overall: result.overall, reason: result.reason },
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' });
});

test('other status results retain priority over document and holder failures', () => {
  const revoked = selectedCase({ combines: ['presented-pq-document-changed',
    'presented-pq-status-revoked'] });
  const stale = selectedCase({ fixture: 'headerFixture', combines: ['presented-pq-holder-signature-changed',
    'presented-pq-status-ttl-stale'] });
  const documentResult = evaluateSignedDocument(bytes(revoked.document), bytes(revoked.signature),
    bytes(revoked.credential), options(revoked));
  assert.deepEqual({ overall: documentResult.overall, reason: documentResult.reason },
    { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' });
  const result = evaluatePresentedSignedDocument(bytes(stale.document), bytes(stale.signature),
    bytes(stale.credential), bytes(stale.deviceSigned), bytes(stale.sessionTranscript), options(stale));
  assert.deepEqual({ overall: result.overall, reason: result.reason },
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' });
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
