import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, SIGNING_NAMESPACE } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');

function request(item, selectedURI) {
  const certificate = bytes(item.certificate);
  const facts = inspectIssuerSigned(bytes(item.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey,
  });
  const reference = facts.claims.get(SIGNING_NAMESPACE).get('status').get('status_list');
  return { evidence: item.statusEvidence, reference: {
    uri: reference.get('uri'), idx: reference.get('idx'),
  }, certificate, stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
  statusAlgorithm: 'ML-DSA-65', selectedURI };
}

test('selected PQ request is validated before absent evidence is classified', () => {
  const selectedURI = 'https://example.org/status';
  const selected = { reference: { uri: selectedURI, idx: 0 },
    stateTime: 10, knowledgeTime: 11, statusAlgorithm: 'ML-DSA-65' };
  let authorizationCalls = 0;
  const options = { selectedURI, externalStatusIssuer: {
    authorize() { authorizationCalls++; return true; },
  } };
  for (const missing of [{ evidence: null }, { evidence: undefined }, {}]) {
    assert.deepEqual(verifyPqStatusToken({ ...selected, ...missing }, options),
      { status: 'MISSING', overall: 'INDETERMINATE' });
    const reads = [];
    const guardedRequest = { ...selected, ...missing };
    const guardedOptions = { selectedURI };
    for (const [target, name] of [[guardedRequest, 'certificate'],
      [guardedRequest, 'trustAnchorCertificate'], [guardedOptions, 'selectedAudience'],
      [guardedOptions, 'externalStatusIssuer']]) {
      Object.defineProperty(target, name, { get() { reads.push(name); throw new Error(name); } });
    }
    assert.deepEqual(verifyPqStatusToken(guardedRequest, guardedOptions),
      { status: 'MISSING', overall: 'INDETERMINATE' });
    assert.deepEqual(reads, []);
    const invalidRequest = { ...selected, ...missing,
      reference: { uri: selectedURI, idx: -1 } };
    for (const name of ['certificate', 'trustAnchorCertificate'])
      Object.defineProperty(invalidRequest, name,
        { get() { reads.push(name); throw new Error(name); } });
    assert.deepEqual(verifyPqStatusToken(invalidRequest, guardedOptions),
      { status: 'INVALID', overall: 'INVALID' });
    assert.deepEqual(reads, []);
  }
  for (const changed of [
    { reference: { uri: selectedURI, idx: -1 } },
    { reference: { uri: 'https://example.org/other', idx: 0 } },
    { reference: { uri: selectedURI, idx: Number.MAX_SAFE_INTEGER + 1 } },
    { stateTime: 12 },
    { knowledgeTime: -1 },
    { statusAlgorithm: 'ES256' },
  ]) assert.deepEqual(verifyPqStatusToken({ ...selected, ...changed, evidence: null }, options),
    { status: 'INVALID', overall: 'INVALID' });
  assert.deepEqual(verifyPqStatusToken({ ...selected, evidence: null },
    { selectedURI: 'http://example.org/status' }), { status: 'INVALID', overall: 'INVALID' });
  assert.deepEqual(verifyPqStatusToken({ ...selected,
    reference: { uri: selectedURI + '#', idx: 0 }, evidence: null },
  { selectedURI: selectedURI + '#' }), { status: 'INVALID', overall: 'INVALID' });
  assert.equal(authorizationCalls, 0);
});

for (const [name, selected] of [
  ['pqc-base', [null, 'pqc-reject-classic-status-token', 'pqc-status-revoked',
    'pqc-status-stale', 'pqc-status-invalid-ttl', 'pqc-status-missing']],
  ['pqc-status-binding', null],
  ['pqc-status-history', null],
  ['pqc-presented-document', [null, 'presented-pq-status-revoked',
    'presented-pq-status-missing', 'presented-pq-status-expired',
    'presented-pq-status-uri-mismatch', 'presented-pq-status-signature-changed',
    'presented-pq-status-ttl-stale']],
]) {
  const corpus = load(name);
  for (const id of selected ?? corpus.cases.map(item => item.id)) {
    const entry = id === null ? {} : corpus.cases.find(item => item.id === id);
    test(`selected PQ status token: ${name}/${id ?? 'base'}`, () => {
      const item = { ...(entry.fixture === 'headerFixture' ? corpus.headerFixture : corpus.base), ...entry };
      const selectedURI = item.selectedStatusURI ?? item.trust?.statusURI ?? corpus.trust.statusURI;
      const { selectedURI: _, ...statusRequest } = request(item, selectedURI);
      if (entry.omitKnowledgeTime) delete statusRequest.knowledgeTime;
      const result = verifyPqStatusToken(statusRequest, { selectedURI });
      const expected = entry.omitKnowledgeTime ?
        { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } :
        entry.expected ?? { overall: 'VALID' };
      assert.deepEqual({ overall: result.overall,
        ...(result.overall === 'VALID' ? {} : { reason: 'MDOC_STATUS_' + result.status }) },
      expected);
    });
  }
}

const selectedTokens = load('pq-status-token');
const selectedCertificate = bytes(selectedTokens.certificate);
const selectedRoot = new X509Certificate(bytes(selectedTokens.rootCertificate));
const selectedLeaf = new X509Certificate(selectedCertificate);
test('selected audience is read only after signed aud validation is reached', () => {
  const selectedRequest = entry => ({
    evidence: entry.evidence, reference: selectedTokens.reference,
    certificate: selectedCertificate, stateTime: selectedTokens.stateTime,
    knowledgeTime: selectedTokens.knowledgeTime, statusAlgorithm: 'ML-DSA-65',
  });
  const withoutAud = selectedTokens.cases.find(entry =>
    entry.id === 'pq-status-token-selected-good');
  const unusedAudience = { selectedURI: selectedTokens.selectedURI };
  Object.defineProperty(unusedAudience, 'selectedAudience', { get() {
    throw new Error('unselected audience was read');
  } });
  assert.equal(verifyPqStatusToken(selectedRequest(withoutAud), unusedAudience).status, 'GOOD');
  const defaultRequest = selectedRequest(withoutAud);
  Object.defineProperty(defaultRequest, 'trustAnchorCertificate', { get() {
    throw new Error('unselected external trust anchor was read');
  } });
  assert.equal(verifyPqStatusToken(defaultRequest, unusedAudience).status, 'GOOD');
  const base = selectedTokens.base;
  const completeOptions = {
    certificate: selectedCertificate, issuerKey: selectedLeaf.publicKey,
    trustAnchorCertificate: bytes(selectedTokens.rootCertificate),
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: selectedTokens.stateTime, knowledgeTime: selectedTokens.knowledgeTime,
    statusEvidence: withoutAud.evidence,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: context => verifyPqStatusToken(context, unusedAudience),
  };
  assert.equal(evaluateSignedDocument(bytes(base.document), bytes(base.signature),
    bytes(base.credential), completeOptions).overall, 'VALID');
  assert.equal(evaluatePresentedSignedDocument(bytes(base.document), bytes(base.signature),
    bytes(base.credential), bytes(base.deviceSigned), bytes(base.sessionTranscript),
    completeOptions).overall, 'VALID');

  const withAud = selectedTokens.cases.find(entry =>
    entry.id === 'pq-status-token-selected-audience');
  let audienceReads = 0;
  const selectedAudience = { selectedURI: selectedTokens.selectedURI };
  Object.defineProperty(selectedAudience, 'selectedAudience', { get() {
    audienceReads++;
    return 'https://selected.example/rp';
  } });
  assert.equal(verifyPqStatusToken({ ...selectedRequest(withAud),
    certificate: bytes(selectedTokens.rootCertificate) }, selectedAudience).status, 'INVALID');
  assert.equal(audienceReads, 0);
  assert.equal(verifyPqStatusToken(selectedRequest(withAud), selectedAudience).status, 'GOOD');
  assert.equal(audienceReads, 1);
});
test('selected status signer has a valid synthetic ML-DSA path', () => {
  assert.equal(selectedRoot.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert(selectedRoot.verify(selectedRoot.publicKey));
  assert(selectedLeaf.verify(selectedRoot.publicKey));
  assert.equal(selectedLeaf.issuer, selectedRoot.subject);
});
const selectedCases = [selectedTokens, load('pq-status-zlib'), load('pq-status-nbf-exp'),
  load('pq-status-validity-priority')]
  .flatMap(corpus => corpus.cases.map(entry => ({ corpus, entry })));
for (const { corpus, entry } of selectedCases)
  test(`signed selected status token: ${entry.id}`, () => {
  const parts = entry.evidence.split('.');
  assert.equal(parts.length, 3);
  const selectedCertificate = bytes(corpus.certificate);
  const selectedRoot = new X509Certificate(bytes(corpus.rootCertificate));
  const selectedLeaf = new X509Certificate(selectedCertificate);
  assert.equal(verify(null, Buffer.from(parts[0] + '.' + parts[1]),
    selectedLeaf.publicKey, Buffer.from(parts[2], 'base64url')), entry.nativeMath);
  const certificate = entry.certificateSuffix ?
    Buffer.concat([selectedCertificate, bytes(entry.certificateSuffix)]) : selectedCertificate;
  const actual = verifyPqStatusToken({ evidence: entry.evidence,
    reference: corpus.reference, certificate,
    stateTime: entry.stateTime ?? corpus.stateTime,
    knowledgeTime: entry.knowledgeTime ?? corpus.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  }, { selectedURI: corpus.selectedURI,
    selectedAudience: entry.selectedAudience });
  assert.equal(actual.status, entry.status);
  assert.deepEqual({ overall: actual.overall,
    ...(actual.status === 'GOOD' ? {} : { reason: 'MDOC_STATUS_' + actual.status }) },
  entry.expected);
  const base = corpus.base;
  const options = {
    certificate, issuerKey: selectedLeaf.publicKey,
    trustAnchorCertificate: bytes(corpus.rootCertificate),
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: entry.stateTime ?? corpus.stateTime,
    knowledgeTime: entry.knowledgeTime ?? corpus.knowledgeTime,
    statusEvidence: entry.evidence,
    authorizeIssuer: context => ({ overall:
      selectedRoot.ca && selectedRoot.verify(selectedRoot.publicKey) &&
      selectedLeaf.verify(selectedRoot.publicKey) && !selectedLeaf.ca &&
      selectedLeaf.issuer === selectedRoot.subject &&
      selectedLeaf.keyUsage.includes('1.0.18013.5.1.2') &&
      context.issuer === base.issuerURI && context.purpose === 'DOCUMENT_SIGN' &&
      context.statusAlgorithm === 'ML-DSA-65' ? 'VALID' : 'INVALID' }),
    resolveStatus: context => verifyPqStatusToken(context,
      { selectedURI: corpus.selectedURI,
        selectedAudience: entry.selectedAudience }),
  };
  for (const complete of [
    evaluateSignedDocument(bytes(base.document), bytes(base.signature),
      bytes(base.credential), options),
    evaluatePresentedSignedDocument(bytes(base.document), bytes(base.signature),
      bytes(base.credential), bytes(base.deviceSigned),
      bytes(base.sessionTranscript), options),
  ]) assert.deepEqual({ overall: complete.overall,
    ...(complete.reason ? { reason: complete.reason } : {}) },
  entry.completeExpected ?? entry.expected);
});

test('signed status processing-window vectors retain their exact claim boundaries', () => {
  const corpus = load('pq-status-nbf-exp');
  const at = corpus.stateTime, exp = at + 290;
  const expected = new Map([
    ['pq-status-nbf-equals-exp-before', [exp, exp - 1]],
    ['pq-status-nbf-equals-exp-at-exp', [exp, exp]],
    ['pq-status-nbf-greater-exp-at-exp', [exp + 1, exp]],
    ['pq-status-nbf-greater-exp-at-nbf', [exp + 1, exp + 1]],
    ['pq-status-nbf-greater-exp-after-nbf', [exp + 1, exp + 2]],
    ['pq-status-nbf-valid-before-exp', [at + 1, at + 1]],
    ['pq-status-nbf-valid-at-exp', [at + 1, exp]],
    ['pq-status-no-nbf-at-exp', [undefined, exp]],
  ]);
  assert.deepEqual(corpus.cases.map(entry => entry.id), [...expected.keys()]);
  for (const entry of corpus.cases) {
    const claims = JSON.parse(Buffer.from(entry.evidence.split('.')[1], 'base64url'));
    const [nbf, knowledgeTime] = expected.get(entry.id);
    assert.equal(claims.iat, at - 10, entry.id);
    assert.equal(claims.exp, exp, entry.id);
    assert.equal(claims.nbf, nbf, entry.id);
    assert.equal(entry.knowledgeTime, knowledgeTime, entry.id);
  }
});

test('selected status index is captured once before token verification', () => {
  let reads = 0;
  const reference = { uri: selectedTokens.selectedURI,
    get idx() {
      if (++reads !== 1) throw new Error('Status index was read again');
      return selectedTokens.reference.idx;
    },
  };
  const actual = verifyPqStatusToken({
    evidence: selectedTokens.cases[0].evidence, reference,
    certificate: selectedCertificate, stateTime: selectedTokens.stateTime,
    knowledgeTime: selectedTokens.knowledgeTime, statusAlgorithm: 'ML-DSA-65',
  }, { selectedURI: selectedTokens.selectedURI });
  assert.deepEqual(actual, { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' });
  assert.equal(reads, 1);
});

test('selected PQ status certificate is an exact DER byte string', () => {
  const appended = Buffer.concat([selectedCertificate, Buffer.from([0])]);
  const evidence = selectedTokens.cases.find(entry =>
    entry.id === 'pq-status-token-selected-good').evidence;
  const request = certificate => ({ evidence, certificate,
    reference: selectedTokens.reference, stateTime: selectedTokens.stateTime,
    knowledgeTime: selectedTokens.knowledgeTime, statusAlgorithm: 'ML-DSA-65' });
  const selected = certificate => verifyPqStatusToken(request(certificate),
    { selectedURI: selectedTokens.selectedURI });
  assert.equal(selected(selectedCertificate).status, 'GOOD');
  assert.equal(selected(appended).status, 'INVALID');

  const base = selectedTokens.base;
  const options = certificate => ({ certificate, issuerKey: selectedLeaf.publicKey,
    trustAnchorCertificate: bytes(selectedTokens.rootCertificate),
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: selectedTokens.stateTime,
    knowledgeTime: selectedTokens.knowledgeTime, statusEvidence: evidence,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: context => verifyPqStatusToken(context,
      { selectedURI: selectedTokens.selectedURI }) });
  const document = certificate => evaluateSignedDocument(bytes(base.document),
    bytes(base.signature), bytes(base.credential), options(certificate));
  const presentation = certificate => evaluatePresentedSignedDocument(bytes(base.document),
    bytes(base.signature), bytes(base.credential), bytes(base.deviceSigned),
    bytes(base.sessionTranscript), options(certificate));
  assert.equal(document(selectedCertificate).overall, 'VALID');
  assert.equal(presentation(selectedCertificate).overall, 'VALID');
  for (const complete of [document(appended), presentation(appended)])
    assert.deepEqual({ overall: complete.overall, reason: complete.reason },
      { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_ENCODING' });
});
