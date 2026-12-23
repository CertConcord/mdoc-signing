import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto';
import { decode, encode, embedded } from './cbor.mjs';
import { evaluateSignedDocument, inspectIssuerSigned, verifySigningCredential, SIGNING_DOCTYPE,
  SIGNING_NAMESPACE } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { requireClassicalCoverage } from './classical-deadline.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';
import { validationFailure } from './errors.mjs';

const vector = JSON.parse(readFileSync(process.env.MDOC_V2_DEFERRED_VECTOR ??
  new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
const { base } = vector;
const bytes = value => Buffer.from(value, 'hex');
const sha256 = value => createHash('sha256').update(value).digest('hex');
const signatureValues = input => ({
  ISSUER_AUTH: decode(bytes(input.credential)).get('issuerAuth')[3],
  DOCUMENT_SIGNATURE: decode(bytes(input.signature))[3],
  STATUS_JWS: Buffer.from(input.statusEvidence.split('.')[2], 'base64url'),
  HOLDER_SIGNATURE: decode(bytes(input.deviceSigned)).get('deviceAuth').get('deviceSignature')[3],
});
const selected = entry => ({ ...base, ...entry });

function run(entry, presented) {
  const input = selected(entry), certificate = bytes(input.certificate);
  const counts = { issuer: 0, status: 0, resolver: 0, coverage: 0,
    statusRequest: undefined };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: input.profileID, documentKeyMode: input.documentKeyMode,
    allowLegacyClassical: input.allowLegacyClassical ?? true,
    historicalS2: 'DEFERRED_V2', stateTime: input.stateTime,
    knowledgeTime: input.knowledgeTime,
    classicalDeadlines: { 'ecdsa-p256': entry.deadline },
    classicalCoverage: () => { counts.coverage++; return undefined; },
    statusEvidence: input.statusEvidence,
    authorizeIssuer: () => { counts.issuer++; return { overall: 'VALID' }; },
    authorizeStatusIssuer: request => {
      counts.status++;
      counts.statusRequest = request;
      return { overall: 'VALID' };
    },
  };
  const result = presented ? evaluatePresentedSignedDocument(bytes(input.document),
    bytes(input.signature), bytes(input.credential), bytes(input.deviceSigned),
    bytes(input.sessionTranscript), options) :
    evaluateSignedDocument(bytes(input.document), bytes(input.signature), bytes(input.credential), options);
  assert.equal(counts.coverage, 0, 'the component must not call S2 at H');
  assert.ok(counts.issuer <= 1 && counts.status <= 1);
  return { input, result, counts };
}

function composeAtKnowledge(result, input, entry) {
  const original = signatureValues(input), certificate = bytes(input.certificate);
  const calls = [];
  const selectedRoles = {
    ISSUER_AUTH: 'MDOC_ISSUER_AUTH', STATUS_JWS: 'MDOC_STATUS',
    DOCUMENT_SIGNATURE: 'DOCUMENT_SIGNATURE',
  };
  const derived = new Set(entry.derivedRoles ?? []);
  const factsByRole = new Map(result.s2Pending.map(fact => [fact.role, fact]));
  assert.equal(factsByRole.size, 3);
  try {
    // Framework consumes issuer, document, then status, independently of the
    // component's published fact-array order.
    for (const role of ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'STATUS_JWS']) {
      const fact = factsByRole.get(role);
      assert.equal(fact.algorithm, 'ecdsa-p256');
      assert.equal(fact.deadline, entry.deadline);
      assert.equal(fact.tier, 'A');
      assert.equal(fact.signatureHash, sha256(original[fact.role]));
      if (fact.role !== 'DOCUMENT_SIGNATURE')
        assert.equal(fact.certificateHash, sha256(certificate));
      else assert.equal(fact.certificateHash, undefined);
      requireClassicalCoverage({ deadlines: { 'ecdsa-p256': entry.deadline },
        at: entry.knowledgeTime, algorithm: fact.algorithm,
        role: selectedRoles[fact.role],
        signature: original[fact.role],
        ...(fact.certificateHash ? { certificate } : {}),
        coverage: query => {
          assert.equal(query.role, selectedRoles[fact.role]);
          assert.equal(query.signatureHash, fact.signatureHash);
          assert.equal(query.certificateHash, fact.certificateHash);
          assert.equal(query.deadline, fact.deadline);
          if (derived.has(fact.role)) return { coverUpperBound: entry.deadline - 1 };
          calls.push(query);
          if (entry.cover === 'malformed') return { coverUpperBound: 'not a time' };
          if (entry.cover === 'none' ||
            (entry.cover === 'issuer-missing' && fact.role === 'ISSUER_AUTH') ||
            (entry.cover === 'document-missing' && fact.role === 'DOCUMENT_SIGNATURE') ||
            (entry.cover === 'status-missing' && fact.role === 'STATUS_JWS')) return undefined;
          return { coverUpperBound: entry.cover === 'equal' ? entry.deadline : entry.deadline - 1 };
        } });
    }
    return { overall: 'VALID', calls };
  } catch (error) {
    const failure = validationFailure(error);
    return { ...failure,
      reason: failure.reason?.replace(/^MDOC_CLASSICAL_/, 'CLASSICAL_'), calls };
  }
}

test('four saved signatures are independently mathematical and use distinct holder/document keys', () => {
  const certificate = new X509Certificate(bytes(base.certificate));
  const { ISSUER_AUTH, DOCUMENT_SIGNATURE, STATUS_JWS, HOLDER_SIGNATURE } = signatureValues(base);
  const issuer = decode(bytes(base.credential)).get('issuerAuth');
  assert.ok(verify('sha256', encode(['Signature1', issuer[0], Buffer.alloc(0), issuer[2]]),
    { key: certificate.publicKey, dsaEncoding: 'ieee-p1363' }, ISSUER_AUTH));
  const doc = decode(bytes(base.signature));
  const facts = inspectIssuerSigned(bytes(base.credential),
    { issuerKey: certificate.publicKey, certificate: bytes(base.certificate) });
  const documentKey = createPublicKey({ key: facts.claims.get(SIGNING_NAMESPACE).get('signing_key'),
    type: 'spki', format: 'der' });
  const documentTbs = encode(['Signature1', doc[0], Buffer.alloc(0), bytes(base.document)]);
  assert.ok(verify('sha256', documentTbs,
    { key: documentKey, dsaEncoding: 'ieee-p1363' }, DOCUMENT_SIGNATURE));
  const alternate = vector.cases.find(item => item.id === 'document-unselected-protected-header');
  const alternateCose = decode(bytes(alternate.signature));
  assert.ok(verify('sha256',
    encode(['Signature1', alternateCose[0], Buffer.alloc(0), bytes(base.document)]),
    { key: documentKey, dsaEncoding: 'ieee-p1363' }, alternateCose[3]));
  assert.notDeepEqual(documentKey.export({ type: 'spki', format: 'der' }),
    facts.holderPublicKey.export({ type: 'spki', format: 'der' }));
  const statusSegments = base.statusEvidence.split('.');
  assert.ok(verify('sha256', Buffer.from(statusSegments[0] + '.' + statusSegments[1]),
    { key: certificate.publicKey, dsaEncoding: 'ieee-p1363' }, STATUS_JWS));
  for (const entry of vector.cases.filter(item => item.id.startsWith('status-'))) {
    const parts = entry.statusEvidence.split('.');
    assert.ok(verify('sha256', Buffer.from(parts[0] + '.' + parts[1]),
      { key: certificate.publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(parts[2], 'base64url')), entry.id);
  }
  const device = decode(bytes(base.deviceSigned));
  const holderCose = device.get('deviceAuth').get('deviceSignature');
  const holderPayload = encode(embedded(['DeviceAuthentication',
    decode(bytes(base.sessionTranscript)), SIGNING_DOCTYPE, device.get('nameSpaces')]));
  const holderTbs = encode(['Signature1', holderCose[0], Buffer.alloc(0), holderPayload]);
  assert.ok(verify('sha256', holderTbs,
    { key: facts.holderPublicKey, dsaEncoding: 'ieee-p1363' }, HOLDER_SIGNATURE));
  for (const role of ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'STATUS_JWS', 'HOLDER_SIGNATURE'])
    assert.equal(sha256(signatureValues(base)[role]), base.signatureHashes[role]);
});

test('a genuinely signed same-key v2 credential remains available only to independent v2', () => {
  const entry = vector.cases.find(item => item.id === 'same-holder-document-key');
  const input = selected(entry), certificate = bytes(input.certificate);
  const issuer = inspectIssuerSigned(bytes(input.credential), {
    issuerKey: new X509Certificate(certificate).publicKey, certificate });
  const documentKey = createPublicKey({ key: issuer.claims.get(SIGNING_NAMESPACE).get('signing_key'),
    type: 'spki', format: 'der' });
  assert.deepEqual(documentKey.export({ type: 'spki', format: 'der' }),
    issuer.holderPublicKey.export({ type: 'spki', format: 'der' }));
  const cose = decode(bytes(input.signature));
  assert.ok(verify('sha256',
    encode(['Signature1', cose[0], Buffer.alloc(0), bytes(input.document)]),
    { key: documentKey, dsaEncoding: 'ieee-p1363' }, cose[3]));
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: input.profileID, documentKeyMode: 'DEVICE_KEY',
    allowLegacyClassical: true, stateTime: input.stateTime,
    knowledgeTime: input.stateTime + 1,
    classicalDeadlines: { 'ecdsa-p256': input.stateTime + 3 },
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ overall: 'VALID', status: 'GOOD' }) };
  assert.equal(evaluateSignedDocument(bytes(input.document), bytes(input.signature),
    bytes(input.credential), options).overall, 'VALID');
  assert.equal(evaluatePresentedSignedDocument(bytes(input.document), bytes(input.signature),
    bytes(input.credential), bytes(input.deviceSigned),
    bytes(input.sessionTranscript), options).overall, 'VALID');
});

test('a compressed SPKI for the same P-256 point cannot masquerade as an independent key', () => {
  const entry = vector.cases.find(item => item.id === 'same-holder-point-different-spki');
  const input = selected(entry), certificate = bytes(input.certificate);
  const issuer = inspectIssuerSigned(bytes(input.credential), {
    issuerKey: new X509Certificate(certificate).publicKey, certificate });
  const claims = issuer.claims.get(SIGNING_NAMESPACE);
  const rawSigningKey = claims.get('signing_key');
  const documentKey = createPublicKey({ key: rawSigningKey, type: 'spki', format: 'der' });
  assert.notDeepEqual(rawSigningKey,
    issuer.holderPublicKey.export({ type: 'spki', format: 'der' }));
  assert.deepEqual(documentKey.export({ format: 'jwk' }),
    issuer.holderPublicKey.export({ format: 'jwk' }));
  assert.deepEqual(claims.get('signing_key_id'),
    createHash('sha512').update(rawSigningKey).digest());
  const cose = decode(bytes(input.signature));
  assert.ok(verify('sha256',
    encode(['Signature1', cose[0], Buffer.alloc(0), bytes(input.document)]),
    { key: documentKey, dsaEncoding: 'ieee-p1363' }, cose[3]));
});

test('the new status-authority option is read once only when selected', () => {
  const pqVectors = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url)));
  const pq = pqVectors.base;
  const historical = { input: base, options: {
    certificate: bytes(base.certificate),
    issuerKey: new X509Certificate(bytes(base.certificate)).publicKey,
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    allowLegacyClassical: true, stateTime: base.stateTime,
    knowledgeTime: base.stateTime + 1,
    classicalDeadlines: { 'ecdsa-p256': base.stateTime + 3 },
    statusEvidence: base.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ overall: 'VALID', status: 'GOOD' }),
  } };
  const pqInputs = { input: pq, options: {
    certificate: bytes(pq.certificate),
    issuerKey: new X509Certificate(bytes(pq.certificate)).publicKey,
    trustAnchorCertificate: bytes(pqVectors.trust.rootCertificate),
    profileID: pq.profileID, documentKeyMode: pq.documentKeyMode,
    stateTime: pq.stateTime, knowledgeTime: pq.knowledgeTime,
    statusEvidence: pq.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: request => verifyPqStatusToken(request,
      { selectedURI: pqVectors.trust.statusURI }),
  } };
  const selectedOptions = { ...historical.options, historicalS2: 'DEFERRED_V2',
    resolveStatus: undefined };
  for (const { input, options } of [historical, pqInputs]) {
    let reads = 0;
    Object.defineProperty(options, 'authorizeStatusIssuer', {
      get() { reads++; throw new Error('unselected option was read'); },
    });
    const certificateResult = verifySigningCredential(bytes(input.credential), options);
    const documentResult = evaluateSignedDocument(bytes(input.document), bytes(input.signature),
      bytes(input.credential), options);
    const presentationResult = evaluatePresentedSignedDocument(bytes(input.document),
      bytes(input.signature), bytes(input.credential), bytes(input.deviceSigned),
      bytes(input.sessionTranscript), options);
    assert.deepEqual([certificateResult.overall, documentResult.overall,
      presentationResult.overall], ['VALID', 'VALID', 'VALID']);
    assert.equal(reads, 0);
  }
  let reads = 0, calls = 0;
  Object.defineProperty(selectedOptions, 'authorizeStatusIssuer', {
    get() {
      reads++;
      return () => { calls++; return { overall: 'VALID' }; };
    },
  });
  const input = historical.input;
  assert.equal(verifySigningCredential(bytes(input.credential),
    selectedOptions).reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert.equal(evaluateSignedDocument(bytes(input.document), bytes(input.signature),
    bytes(input.credential), selectedOptions).reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert.equal(evaluatePresentedSignedDocument(bytes(input.document), bytes(input.signature),
    bytes(input.credential), bytes(input.deviceSigned),
    bytes(input.sessionTranscript), selectedOptions).reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert.equal(reads, 3);
  assert.equal(calls, 3);
});

test('rejected historical selections do not read the v2 status-authority option', () => {
  const pqVectors = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url)));
  const rejected = [
    { input: pqVectors.base, trustAnchorCertificate: bytes(pqVectors.trust.rootCertificate),
      allowLegacyClassical: undefined, reason: 'MDOC_HISTORICAL_S2_MODE' },
    { input: pqVectors.base, trustAnchorCertificate: bytes(pqVectors.trust.rootCertificate),
      allowLegacyClassical: true, reason: 'MDOC_HISTORICAL_S2_MODE' },
    { input: base, trustAnchorCertificate: undefined,
      allowLegacyClassical: false, reason: 'MDOC_PROFILE_UNSUPPORTED' },
    { input: base, trustAnchorCertificate: undefined,
      allowLegacyClassical: true, resolveStatus: () => ({ overall: 'VALID', status: 'GOOD' }),
      reason: 'MDOC_HISTORICAL_STATUS_RESOLVER', overall: 'INVALID' },
  ];
  for (const { input, trustAnchorCertificate, allowLegacyClassical, resolveStatus,
    reason, overall = 'UNSUPPORTED' } of rejected) {
    let reads = 0;
    const certificate = bytes(input.certificate);
    const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
      trustAnchorCertificate, profileID: input.profileID,
      documentKeyMode: input.documentKeyMode, allowLegacyClassical,
      resolveStatus,
      historicalS2: 'DEFERRED_V2', stateTime: input.stateTime,
      knowledgeTime: input.knowledgeTime ?? input.stateTime + 1,
      statusEvidence: input.statusEvidence };
    Object.defineProperty(options, 'authorizeStatusIssuer', {
      get() { reads++; throw new Error('unselected v2 status authority was read'); },
    });
    let credential;
    try { verifySigningCredential(bytes(input.credential), options); }
    catch (error) { credential = validationFailure(error); }
    const document = evaluateSignedDocument(bytes(input.document), bytes(input.signature),
      bytes(input.credential), options);
    const presentation = evaluatePresentedSignedDocument(bytes(input.document),
      bytes(input.signature), bytes(input.credential), bytes(input.deviceSigned),
      bytes(input.sessionTranscript), options);
    for (const result of [credential, document, presentation])
      assert.deepEqual({ overall: result.overall, reason: result.reason },
        { overall, reason });
    assert.equal(reads, 0);
  }
});

test('the selected mode rejects a caller-supplied status decision and does not change default v2', () => {
  const input = base, certificate = bytes(input.certificate);
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: input.profileID, documentKeyMode: input.documentKeyMode,
    allowLegacyClassical: true, stateTime: input.stateTime,
    knowledgeTime: input.stateTime + 3, statusEvidence: input.statusEvidence,
    classicalDeadlines: { 'ecdsa-p256': input.stateTime + 2 },
    authorizeIssuer: () => ({ overall: 'VALID' }),
    authorizeStatusIssuer: () => ({ overall: 'VALID' }) };
  const arguments_ = [bytes(input.document), bytes(input.signature), bytes(input.credential)];
  const evaluateDefault = classicalCoverage => evaluateSignedDocument(...arguments_, {
    ...options, classicalCoverage, resolveStatus: () => ({ overall: 'VALID', status: 'GOOD' }) });
  // The default entry decides the deadline itself and never returns the deferred pending result.
  const uncovered = evaluateDefault();
  assert.deepEqual({ overall: uncovered.overall, reason: uncovered.reason },
    { overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_DEADLINE_NO_POE' });
  const covered = evaluateDefault(() => ({ coverUpperBound: input.stateTime + 1 }));
  assert.equal(covered.overall, 'VALID');
  for (const result of [uncovered, covered]) {
    assert.notEqual(result.reason, 'MDOC_CLASSICAL_S2_PENDING');
    assert.equal(result.s2Pending, undefined);
  }
  const forged = evaluateSignedDocument(...arguments_, { ...options,
    historicalS2: 'DEFERRED_V2',
    resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', verifiedSignature: {
      role: 'STATUS_JWS', signatureHash: '0'.repeat(64) } }) });
  assert.deepEqual({ overall: forged.overall, reason: forged.reason },
    { overall: 'INVALID', reason: 'MDOC_HISTORICAL_STATUS_RESOLVER' });
  const pq = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url))).base;
  const pqCertificate = bytes(pq.certificate);
  const pqResult = evaluateSignedDocument(bytes(pq.document), bytes(pq.signature),
    bytes(pq.credential), { certificate: pqCertificate,
      issuerKey: new X509Certificate(pqCertificate).publicKey,
      profileID: pq.profileID, documentKeyMode: pq.documentKeyMode,
      stateTime: pq.stateTime, knowledgeTime: pq.knowledgeTime,
      historicalS2: 'DEFERRED_V2' });
  assert.deepEqual({ overall: pqResult.overall, reason: pqResult.reason },
    { overall: 'UNSUPPORTED', reason: 'MDOC_HISTORICAL_S2_MODE' });
});

test('issuer and status authority remain separate before S2 is considered', () => {
  const input = base, certificate = bytes(input.certificate);
  const common = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: input.profileID, documentKeyMode: input.documentKeyMode,
    allowLegacyClassical: true, stateTime: input.stateTime,
    knowledgeTime: input.stateTime + 3, statusEvidence: input.statusEvidence,
    historicalS2: 'DEFERRED_V2', classicalDeadlines: { 'ecdsa-p256': input.stateTime + 2 } };
  const arguments_ = [bytes(input.document), bytes(input.signature), bytes(input.credential)];
  const deniedIssuer = evaluateSignedDocument(...arguments_, { ...common,
    authorizeIssuer: () => ({ overall: 'INVALID' }),
    authorizeStatusIssuer: () => { throw new Error('status authority must not be reached'); } });
  assert.deepEqual({ overall: deniedIssuer.overall, reason: deniedIssuer.reason },
    { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION' });
  const missingStatusAuthority = evaluateSignedDocument(...arguments_, { ...common,
    authorizeIssuer: () => ({ overall: 'VALID' }) });
  assert.deepEqual({ overall: missingStatusAuthority.overall,
    reason: missingStatusAuthority.reason },
  { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_ISSUER_AUTHORIZATION_MISSING' });
});

for (const entry of vector.cases) test('historical deferred S2: ' + entry.id, () => {
  for (const presented of [false, true]) {
    const { input, result, counts } = run(entry, presented);
    const componentExpected = presented ? entry.componentPresentationExpected :
      entry.componentDocumentExpected;
    assert.deepEqual({ overall: result.overall, reason: result.reason }, componentExpected);
    if (entry.id.startsWith('historical-state-')) {
      assert.equal(counts.status, 1);
      assert.equal(counts.statusRequest.stateTime, input.stateTime);
      assert.equal(counts.statusRequest.knowledgeTime, input.knowledgeTime);
      assert.equal(counts.statusRequest.issuer, 'https://historical.example/');
      assert.equal(counts.statusRequest.uri, 'https://historical.example/status/1');
      assert.equal(counts.statusRequest.signatureHash, base.signatureHashes.STATUS_JWS);
      assert.equal(sha256(counts.statusRequest.certificate), base.certificateHash);
      assert.equal(input.statusEvidence, base.statusEvidence);
    }
    if (componentExpected.reason !== 'MDOC_CLASSICAL_S2_PENDING') {
      if (entry.id === 'historical-state-before-status-iat')
        assert.equal(result.s2Pending, undefined);
      continue;
    }
    assert.deepEqual(result.s2Pending.map(item => item.role),
      ['ISSUER_AUTH', 'STATUS_JWS', 'DOCUMENT_SIGNATURE']);
    assert.equal(counts.issuer, 1);
    assert.equal(counts.status, 1);
    if (presented) assert.equal(result.holderProof.signature.length, 64);
    const composed = composeAtKnowledge(result, input, entry);
    assert.equal(composed.overall,
      entry.id === 'bad-holder-before-cover' ? 'INDETERMINATE' : entry.expected.overall);
    if (entry.id !== 'bad-holder-before-cover')
      assert.equal(composed.reason, entry.expected.reason);
    assert.ok(composed.calls.length <= 3);
    assert.deepEqual(composed.calls.map(call => call.role),
      [...new Set(composed.calls.map(call => call.role))]);
    if (entry.knowledgeTime < entry.deadline) assert.equal(composed.calls.length, 0);
    if (entry.cover === 'before' && entry.knowledgeTime >= entry.deadline)
      assert.equal(composed.calls.length, entry.derivedRoles?.length ? 1 : 3);
    if (entry.id === 'crossed-existing-full-cover') assert.equal(composed.calls.length, 0);
    if (entry.id === 'crossed-existing-partial-cover')
      assert.deepEqual(composed.calls.map(call => call.role), ['DOCUMENT_SIGNATURE']);
    if (entry.id === 'only-document-uncovered')
      assert.deepEqual(composed.calls.map(call => call.role),
        ['MDOC_ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
    if (entry.id === 'only-status-uncovered')
      assert.deepEqual(composed.calls.map(call => call.role),
        ['MDOC_ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'MDOC_STATUS']);
  }
});
