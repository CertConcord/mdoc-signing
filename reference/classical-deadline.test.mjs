import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature,
  verifyIssuerSigned } from './base.mjs';
import { decode, get } from './cbor.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication,
  verifyHolderAuthentication } from './holder-auth.mjs';
import * as classicalDeadline from './classical-deadline.mjs';
import { CLASSICAL_ALGORITHMS, CLASSICAL_COVERAGE_DECISION, CLASSICAL_DEADLINE_CONFIG, CLASSICAL_DEADLINE_NO_POE,
  CLASSICAL_LIVE_EXCEPTIONS, CLASSICAL_TIER_DEADLINES, CLASSICAL_TIERS, classicalDefaultDeadline, classicalTier,
  requireClassicalCoverage, selectClassicalCoverage, selectClassicalDeadlines,
  selectClassicalException } from './classical-deadline.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const json = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const historical = json('base.json'), selection = json('legacy-classical-selection.json');
const presented = json('pqc-presented-document.json');
const bytes = hex => Buffer.from(hex, 'hex');
// Independent S2 hash: lowercase hex SHA-256 of the COSE signature bstr content.
const sha256hex = value => createHash('sha256').update(value).digest('hex');
const historicalCase = id => historical.cases.find(entry => entry.id === id);
const failure = (overall, reason) => ({ overall, reason });
const p256 = deadline => ({ 'ecdsa-p256': deadline });
const noPoe = failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE);
const badConfig = failure('INVALID', CLASSICAL_DEADLINE_CONFIG);
const badDecision = failure('INVALID', CLASSICAL_COVERAGE_DECISION);
const nonFunctions = ['cover', 1, true, null, {}, [], { coverUpperBound: 0 }, Symbol('cover')];

function evaluateHistorical(entry, extra = {}) {
  const certificate = bytes(entry.certificate);
  const result = evaluateSignedDocument(bytes(entry.document), bytes(entry.signature), bytes(entry.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: entry.profileID, documentKeyMode: entry.documentKeyMode, allowLegacyClassical: true,
    stateTime: entry.stateTime, knowledgeTime: entry.knowledgeTime, statusEvidence: entry.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }), ...extra,
  });
  return result.reason ? failure(result.overall, result.reason) : result;
}
const issuerSignature = entry => get(decode(bytes(entry.credential)), 'issuerAuth')[3];
const cover = (bound, calls = []) => input => { calls.push(input); return { coverUpperBound: bound }; };

const TIER_A = Date.UTC(2026, 11, 2) / 1000, TIER_B = Date.UTC(2027, 2, 15) / 1000;

test('frozen tier table defaults tier A to 2026-12-02 and tier B to 2027-03-15', () => {
  assert.equal(classicalDeadline.CLASSICAL_DEADLINE_DEFAULT, undefined);
  assert.deepEqual(CLASSICAL_TIER_DEADLINES, { A: TIER_A, B: TIER_B });
  assert.deepEqual(CLASSICAL_TIERS, { A: ['ed25519', 'ecdsa-p256'], B: ['ecdsa-p384', 'ecdsa-p521', 'rsa'] });
  for (const value of [CLASSICAL_TIERS, CLASSICAL_TIERS.A, CLASSICAL_TIERS.B, CLASSICAL_TIER_DEADLINES,
    CLASSICAL_LIVE_EXCEPTIONS]) assert(Object.isFrozen(value));
  assert.deepEqual(CLASSICAL_ALGORITHMS, ['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa']);
  assert.deepEqual([...CLASSICAL_ALGORITHMS].sort(), [...CLASSICAL_TIERS.A, ...CLASSICAL_TIERS.B].sort());
  const expected = { ed25519: TIER_A, 'ecdsa-p256': TIER_A, 'ecdsa-p384': TIER_B, 'ecdsa-p521': TIER_B, rsa: TIER_B };
  assert.deepEqual({ ...selectClassicalDeadlines(undefined) }, expected);
  for (const [name, deadline] of Object.entries(expected)) {
    assert.equal(classicalDefaultDeadline(name), deadline);
    assert.equal(classicalTier(name), deadline === TIER_A ? 'A' : 'B');
  }
  for (const name of ['ed448', 'ecdsa-secp256k1', 'ES256', 'tierA', undefined])
    assert.throws(() => classicalTier(name), { code: CLASSICAL_DEADLINE_CONFIG });
  assert.throws(() => selectClassicalDeadlines({ tierA: 1 }), { code: CLASSICAL_DEADLINE_CONFIG });
});

test('deadline table overrides individual algorithms over the tier defaults', () => {
  const earlier = selectClassicalDeadlines({ 'ecdsa-p256': 42, rsa: TIER_B + 1 });
  assert.equal(earlier['ecdsa-p256'], 42);
  assert.equal(earlier.rsa, TIER_B + 1);
  assert.equal(earlier.ed25519, TIER_A);
  assert.equal(earlier['ecdsa-p384'], TIER_B);
  assert.equal(selectClassicalDeadlines(Object.assign(Object.create(null), p256(7)))['ecdsa-p256'], 7);
  assert(Object.isFrozen(earlier));
});

test('deadline table configuration is strict', () => {
  assert.equal(CLASSICAL_DEADLINE_CONFIG, 'MDOC_CLASSICAL_DEADLINE_CONFIG');
  assert.equal(CLASSICAL_COVERAGE_DECISION, 'MDOC_CLASSICAL_COVERAGE_DECISION');
  assert.equal(CLASSICAL_DEADLINE_NO_POE, 'MDOC_CLASSICAL_DEADLINE_NO_POE');
  const invalid = [
    { ES256: 1 }, { 'ecdsa-p256': 1, ecdsa: 1 }, { 'ECDSA-P256': 1 },
    { 'ecdsa-p256': -1 }, { 'ecdsa-p256': 1.5 }, { 'ecdsa-p256': '1805068800' }, { 'ecdsa-p256': 2 ** 53 },
    { 'ecdsa-p256': null }, { 'ecdsa-p256': undefined },
    new Map([['ecdsa-p256', 1]]), [1], null, 1805068800, 'ecdsa-p256', () => 1,
    new (class Deadlines { constructor() { this['ecdsa-p256'] = 1; } })(),
    Object.defineProperty({}, 'ecdsa-p256', { get: () => 1, enumerable: true }),
    Object.defineProperty({}, 'ecdsa-p256', { value: 1, enumerable: false }),
    { [Symbol('ecdsa-p256')]: 1 },
    { 'ecdsa-p256': 1, [Symbol('extra')]: 1 },
    new Proxy({ 'ecdsa-p256': 1 }, {}),
    Object.defineProperty({}, 'ecdsa-p256', { set: () => {}, enumerable: true }),
  ];
  for (const value of invalid)
    assert.throws(() => selectClassicalDeadlines(value), { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  const entry = historicalCase('independent-ml-dsa-65');
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: { ES256: entry.stateTime } }), badConfig);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256('soon') }), badConfig);
  for (const value of [{ 'ecdsa-p256': -1 }, { 'ecdsa-p256': 0.5 }, { 'ecdsa-p256': Number.MAX_SAFE_INTEGER + 1 },
    Object.defineProperty({}, 'ecdsa-p256', { get: () => entry.stateTime, enumerable: true }), { [Symbol('rsa')]: 0 }])
    assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: value }), badConfig);
});

test('a classicalCoverage that is given but not a function is a configuration error', () => {
  assert.equal(selectClassicalCoverage(undefined), undefined);
  const callback = () => undefined;
  assert.equal(selectClassicalCoverage(callback), callback);
  const entry = historicalCase('independent-ml-dsa-65'), certificate = bytes(entry.certificate);
  for (const classicalCoverage of nonFunctions) {
    assert.throws(() => selectClassicalCoverage(classicalCoverage),
      { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
    // Rejected before any evidence is evaluated, even while every deadline is still ahead.
    assert.deepEqual(evaluateHistorical(entry, { classicalCoverage }), badConfig);
    assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(entry.stateTime), classicalCoverage }),
      badConfig);
    assert.throws(() => verifyIssuerSigned(bytes(entry.credential), { certificate,
      issuerKey: new X509Certificate(certificate).publicKey, at: entry.stateTime, classicalCoverage }),
    { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  }
});

test('v2 issuerAuth boundaries at the ecdsa-p256 deadline', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  const before = evaluateHistorical(entry, { classicalDeadlines: p256(deadline + 1) });
  assert.equal(before.overall, 'VALID');
  assert.equal(before.classicalCoverage, undefined);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline) }), noPoe);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline) }), noPoe);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline + 50) }), noPoe);
  const covered = evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline - 1) });
  assert.equal(covered.overall, 'VALID');
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.algorithm, item.coverUpperBound]),
    [['ISSUER_AUTH', 'ecdsa-p256', deadline - 1]]);
});

test('only the ecdsa-p256 entry decides an ES256 signature', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  const others = { ed25519: 0, 'ecdsa-p384': 0, 'ecdsa-p521': 0, rsa: 0 };
  assert.equal(evaluateHistorical(entry, { classicalDeadlines: others }).overall, 'VALID');
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: { ...others, 'ecdsa-p256': deadline } }), noPoe);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline) }), noPoe);
});

test('coverage callback receives the S2 algorithm and SHA-256 signature hash', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime, calls = [];
  const covered = evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline - 1, calls) });
  assert.equal(covered.overall, 'VALID');
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH',
    signatureHash: sha256hex(issuerSignature(entry)), deadline,
    certificateHash: sha256hex(bytes(entry.certificate)) });
  assert.match(calls[0].signatureHash, /^[0-9a-f]{64}$/);
});

test('a throwing or empty coverage callback supplies no proof of existence', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  for (const classicalCoverage of [() => { throw new Error('unavailable'); }, () => { throw undefined; }, () => undefined])
    assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage }), noPoe);
});

test('a malformed coverage decision is INVALID', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  class Decision { constructor() { this.coverUpperBound = deadline - 1; } }
  for (const decision of [
    null, 'VALID', deadline - 1, true, {}, [deadline - 1], new Decision(),
    new Proxy({ coverUpperBound: deadline - 1 }, {}),
    { coverUpperBound: -1 }, { coverUpperBound: Number.NaN }, { coverUpperBound: Infinity },
    { coverUpperBound: String(deadline - 1) }, { coverUpperBound: BigInt(deadline - 1) }, { coverUpperBound: null },
    { coverUpperBound: deadline - 1, signatureHash: 'x' }, { coverUpperBound: deadline - 1, [Symbol('x')]: 1 },
    { get coverUpperBound() { return deadline - 1; } },
    Object.defineProperty({}, 'coverUpperBound', { value: deadline - 1, enumerable: false }),
    Promise.resolve({ coverUpperBound: deadline - 1 }),
  ]) assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: () => decision }),
    badDecision);
  // A well-formed decision may carry fractional seconds; it still has to be strictly earlier.
  assert.equal(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline - 0.5) })
    .overall, 'VALID');
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline + 0.5) }),
    noPoe);
  assert.equal(evaluateHistorical(entry, { classicalDeadlines: p256(deadline),
    classicalCoverage: () => Object.assign(Object.create(null), { coverUpperBound: 0 }) }).overall, 'VALID');
});

test('verifyIssuerSigned gates an ES256 issuerAuth at its explicit time', () => {
  const entry = historicalCase('independent-ml-dsa-65'), certificate = bytes(entry.certificate);
  const verifyAt = extra => verifyIssuerSigned(bytes(entry.credential), { certificate,
    issuerKey: new X509Certificate(certificate).publicKey, at: entry.stateTime, ...extra });
  const before = verifyAt({ classicalDeadlines: p256(entry.stateTime + 1) });
  assert.equal(before.issuerAlgorithm, -7);
  assert.equal(before.classicalCoverage, undefined);
  assert.throws(() => verifyAt({ classicalDeadlines: p256(entry.stateTime) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.throws(() => verifyAt({ classicalDeadlines: p256(entry.stateTime), classicalCoverage: cover(entry.stateTime) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.throws(() => verifyAt({ classicalDeadlines: { ES256: 0 } }), { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  const calls = [];
  const covered = verifyAt({ classicalDeadlines: p256(entry.stateTime), classicalCoverage: cover(entry.stateTime - 1, calls) });
  assert.deepEqual(calls.map(input => [input.role, input.signatureHash]), [['ISSUER_AUTH', sha256hex(issuerSignature(entry))]]);
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.coverUpperBound]),
    [['ISSUER_AUTH', entry.stateTime - 1]]);
  // Inspection takes no time and returns facts only; it never makes a classical signature count.
  const inspected = inspectIssuerSigned(bytes(entry.credential), { certificate,
    issuerKey: new X509Certificate(certificate).publicKey });
  assert.equal(inspected.classicalCoverage, undefined);
});

test('the default tier A deadline applies to an ES256 issuerAuth after 2026-12-02', () => {
  // Saved issuer-facts credential at 2027-01-15, after tier A and before tier B.
  const saved = json('issuer-facts.json'), certificate = bytes(saved.certificate);
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    docType: saved.docType, at: saved.stateTime };
  const credential = bytes(saved.cases[0].credential);
  assert(saved.stateTime >= TIER_A && saved.stateTime < TIER_B);
  assert.throws(() => verifyIssuerSigned(credential, options), { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.throws(() => verifyIssuerSigned(credential, { ...options, classicalCoverage: cover(TIER_A) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  const calls = [];
  const covered = verifyIssuerSigned(credential, { ...options, classicalCoverage: cover(TIER_A - 1, calls) });
  assert.deepEqual(calls.map(input => [input.role, input.deadline]), [['ISSUER_AUTH', TIER_A]]);
  assert.equal(covered.classicalTier, 'A');
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.tier, item.deadline]),
    [['ISSUER_AUTH', 'A', TIER_A]]);
  assert.equal(covered.classicalException, undefined);
});

test('the ISO-18013-IDENTITY live exception skips the deadline on verifyIssuerSigned and reports tier A', () => {
  const saved = json('issuer-facts.json'), certificate = bytes(saved.certificate);
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    docType: saved.docType, at: saved.stateTime };
  const credential = bytes(saved.cases[0].credential), calls = [];
  const live = verifyIssuerSigned(credential, { ...options, classicalException: 'ISO-18013-IDENTITY',
    classicalDeadlines: p256(0), classicalCoverage: cover(0, calls) });
  assert.equal(live.issuerAlgorithm, -7);
  assert.equal(live.classicalTier, 'A');
  assert.equal(live.classicalException, 'ISO-18013-IDENTITY');
  assert.equal(live.classicalCoverage, undefined);
  assert.equal(calls.length, 0);
  // The option is configuration: an unknown name is INVALID before any evidence is read.
  for (const classicalException of ['WEBAUTHN-EXTERNAL-AUTHENTICATOR', 'iso-18013-identity', true])
    for (const input of [credential, Buffer.from([0xff])])
      assert.throws(() => verifyIssuerSigned(input, { ...options, classicalException }),
        { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  // Invalid signature mathematics stay INVALID under the exception.
  const damaged = Buffer.from(credential);
  damaged[damaged.length - 1] ^= 1;
  assert.throws(() => verifyIssuerSigned(damaged, { ...options, classicalException: 'ISO-18013-IDENTITY' }),
    error => error.overall === 'INVALID');
  // A post-quantum issuerAuth carries no classical tier.
  const pq = json('pqc-base.json').base, pqCertificate = bytes(pq.certificate);
  for (const extra of [{}, { classicalException: 'ISO-18013-IDENTITY' }]) {
    const pqFacts = verifyIssuerSigned(bytes(pq.credential), { certificate: pqCertificate,
      issuerKey: new X509Certificate(pqCertificate).publicKey, at: pq.stateTime, ...extra });
    assert.equal(pqFacts.issuerAlgorithm, -49);
    assert.equal(pqFacts.classicalTier, undefined);
    assert.equal(pqFacts.classicalException, undefined);
  }
});

test('the live exception is not honoured by holder, document or presentation entries', () => {
  const holder = selection.holder, certificate = bytes(holder.certificate);
  assert.throws(() => verifyHolderAuthentication(bytes(holder.deviceSigned), bytes(holder.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey, at: holder.at,
    sessionTranscript: bytes(holder.sessionTranscript), docType: holder.docType,
    profileID: holder.profileID, allowLegacyClassical: true, classicalDeadlines: p256(holder.at),
    classicalException: 'ISO-18013-IDENTITY' }), { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  const entry = historicalCase('explicit-device-document-key');
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(entry.stateTime),
    classicalException: 'ISO-18013-IDENTITY' }), noPoe);
});

test('a v2 ES256 document signature needs its own coverage', () => {
  const entry = historicalCase('explicit-device-document-key'), deadline = entry.stateTime, calls = [];
  const covered = evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline - 1, calls) });
  assert.equal(covered.overall, 'VALID');
  assert.deepEqual(calls.map(input => [input.role, input.algorithm, input.signatureHash]), [
    ['ISSUER_AUTH', 'ecdsa-p256', sha256hex(issuerSignature(entry))],
    ['DOCUMENT_SIGNATURE', 'ecdsa-p256', sha256hex(decode(bytes(entry.signature))[3])]]);
  assert.deepEqual(covered.classicalCoverage.map(item => item.role), ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
  assert.equal(calls[0].certificateHash, sha256hex(bytes(entry.certificate)));
  assert.equal('certificateHash' in calls[1], false);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: input =>
    input.role === 'ISSUER_AUTH' ? { coverUpperBound: deadline - 1 } : undefined }), noPoe);
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: input =>
    ({ coverUpperBound: input.role === 'ISSUER_AUTH' ? deadline - 1 : deadline }) }), noPoe);
});

test('a v2 ES256 holder signature at the deadline needs coverage', () => {
  const holder = selection.holder, certificate = bytes(holder.certificate);
  const verifyAt = extra => verifyHolderAuthentication(bytes(holder.deviceSigned), bytes(holder.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey, at: holder.at,
    sessionTranscript: bytes(holder.sessionTranscript), docType: holder.docType,
    profileID: holder.profileID, allowLegacyClassical: true, ...extra });
  assert.equal(verifyAt({ classicalDeadlines: p256(holder.at + 1) }).holderProof.classicalCoverage, undefined);
  assert.throws(() => verifyAt({ classicalDeadlines: p256(holder.at) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.throws(() => verifyAt({ classicalDeadlines: { ES256: holder.at } }),
    { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  assert.throws(() => verifyAt({ classicalCoverage: 'cover' }), { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
  assert.throws(() => verifyAt({ classicalDeadlines: p256(holder.at), classicalCoverage: () => ({ coverUpperBound: 'x' }) }),
    { code: CLASSICAL_COVERAGE_DECISION, overall: 'INVALID' });
  const calls = [];
  const verified = verifyAt({ classicalDeadlines: p256(holder.at), classicalCoverage: cover(holder.at - 1, calls) });
  const deviceSignature = decode(bytes(holder.deviceSigned)).get('deviceAuth').get('deviceSignature')[3];
  assert.deepEqual(calls.map(input => [input.role, input.algorithm, input.signatureHash]), [
    ['ISSUER_AUTH', 'ecdsa-p256', sha256hex(get(decode(bytes(holder.credential)), 'issuerAuth')[3])],
    ['HOLDER_SIGNATURE', 'ecdsa-p256', sha256hex(deviceSignature)]]);
  assert.deepEqual(verified.issuerFacts.classicalCoverage.map(item => item.role), ['ISSUER_AUTH']);
  assert.equal(verified.holderProof.classicalCoverage.role, 'HOLDER_SIGNATURE');
  assert.equal(calls[0].certificateHash, sha256hex(certificate));
  assert.equal('certificateHash' in calls[1], false);
  assert.throws(() => verifyAt({ classicalDeadlines: p256(holder.at), classicalCoverage: cover(holder.at) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
});

// Every signature in this saved presentation is ES256: issuerAuth, document and holder.
const allClassical = json('historical-v2-deferred-s2.json').base;
const knowledgeDeadline = allClassical.stateTime + 10;
function evaluateAtKnowledge(entry, knowledgeTime, classicalCoverage, deadline = knowledgeDeadline) {
  const item = allClassical, certificate = bytes(item.certificate);
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    profileID: item.profileID, documentKeyMode: item.documentKeyMode, allowLegacyClassical: true,
    stateTime: item.stateTime, knowledgeTime, statusEvidence: item.statusEvidence,
    classicalDeadlines: p256(deadline), classicalCoverage, authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }) };
  const result = entry === 'presentation' ? evaluatePresentedSignedDocument(bytes(item.document),
    bytes(item.signature), bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), options) :
    evaluateSignedDocument(bytes(item.document), bytes(item.signature), bytes(item.credential), options);
  return result.reason ? failure(result.overall, result.reason) : result;
}
const entryRoles = { document: ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE'],
  presentation: ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'HOLDER_SIGNATURE'] };

for (const [entry, roles] of Object.entries(entryRoles)) {
  test(`the ${entry} entry queries coverage once per signature from the deadline at knowledgeTime`, () => {
    const early = [], calls = [];
    assert.equal(evaluateAtKnowledge(entry, knowledgeDeadline - 1, cover(0, early)).overall, 'VALID');
    assert.equal(early.length, 0);
    assert.equal(evaluateAtKnowledge(entry, knowledgeDeadline, cover(knowledgeDeadline - 1, calls)).overall, 'VALID');
    assert.deepEqual(calls.map(input => input.role), roles);
    assert.deepEqual(evaluateAtKnowledge(entry, knowledgeDeadline), noPoe);
  });
  // The other signatures are covered, so only the named role decides.
  for (const role of roles) test(`${role} in the ${entry} entry needs coverage before the deadline at knowledgeTime`, () => {
    const only = decision => input => input.role === role ? decision : { coverUpperBound: knowledgeDeadline - 1 };
    assert.deepEqual(evaluateAtKnowledge(entry, knowledgeDeadline, only(undefined)), noPoe);
    assert.deepEqual(evaluateAtKnowledge(entry, knowledgeDeadline, only({ coverUpperBound: knowledgeDeadline })), noPoe);
    assert.equal(evaluateAtKnowledge(entry, knowledgeDeadline,
      only({ coverUpperBound: knowledgeDeadline - 1 })).overall, 'VALID');
  });
}

test('certificate and MSO windows stay at stateTime when knowledgeTime is past them', () => {
  const { validity } = inspectIssuerSigned(bytes(allClassical.credential), { certificate: bytes(allClassical.certificate),
    issuerKey: new X509Certificate(bytes(allClassical.certificate)).publicKey });
  const certificateEnd = new X509Certificate(bytes(allClassical.certificate)).validToDate.getTime() / 1000;
  assert(allClassical.stateTime < validity.validUntil && validity.validUntil <= certificateEnd);
  for (const knowledgeTime of [validity.validUntil, certificateEnd]) for (const entry of Object.keys(entryRoles)) {
    assert.equal(evaluateAtKnowledge(entry, knowledgeTime, undefined, certificateEnd + 1).overall, 'VALID');
    assert.equal(evaluateAtKnowledge(entry, knowledgeTime, cover(knowledgeDeadline - 1)).overall, 'VALID');
  }
});
test('the default tier A deadline applies when only knowledgeTime is past it', () => {
  const entry = historicalCase('independent-ml-dsa-65');
  assert(entry.stateTime < TIER_A);
  assert.equal(evaluateHistorical(entry, { knowledgeTime: TIER_A - 1 }).overall, 'VALID');
  assert.deepEqual(evaluateHistorical(entry, { knowledgeTime: TIER_A }), noPoe);
  assert.equal(evaluateHistorical(entry, { knowledgeTime: TIER_A, classicalCoverage: cover(TIER_A - 1) }).overall, 'VALID');
});
test('the v3 ML-DSA path ignores valid deadlines and still rejects invalid tables', () => {
  const item = presented.base, trust = presented.trust, certificate = bytes(item.certificate);
  const evaluate = extra => evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature),
    bytes(item.credential), bytes(item.deviceSigned), bytes(item.sessionTranscript), {
      certificate, issuerKey: new X509Certificate(certificate).publicKey,
      trustAnchorCertificate: bytes(trust.rootCertificate), profileID: item.profileID,
      documentKeyMode: item.documentKeyMode, stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
      statusEvidence: item.statusEvidence, authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.statusURI }),
      classicalCoverage: () => { throw new Error('not consulted'); }, ...extra,
    });
  const result = evaluate({ classicalDeadlines: Object.fromEntries(CLASSICAL_ALGORITHMS.map(name => [name, 0])) });
  assert.equal(result.overall, 'VALID');
  assert.equal(result.classicalCoverage, undefined);
  assert.deepEqual(evaluate({ classicalDeadlines: { ES256: 0 } }), badConfig);
  assert.deepEqual(evaluate({ classicalCoverage: {} }), badConfig);
});

test('requireClassicalCoverage applies each tier default deadline', () => {
  const signature = Buffer.alloc(64, 7);
  for (const [algorithm, deadline, tier] of [['ecdsa-p256', TIER_A, 'A'], ['ed25519', TIER_A, 'A'],
    ['ecdsa-p384', TIER_B, 'B'], ['rsa', TIER_B, 'B']]) {
    const base = { at: deadline - 1, algorithm, role: 'ISSUER_AUTH', signature };
    assert.equal(requireClassicalCoverage(base), undefined);
    assert.throws(() => requireClassicalCoverage({ ...base, at: deadline }),
      { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
    const calls = [];
    const covered = requireClassicalCoverage({ ...base, at: deadline, coverage: cover(deadline - 1, calls) });
    assert.deepEqual(Object.keys(calls[0]).sort(), ['algorithm', 'deadline', 'role', 'signatureHash']);
    assert.equal(covered.tier, tier);
    assert.equal(covered.deadline, deadline);
  }
});

test('the live-use exception list is closed to ISO-18013-IDENTITY', () => {
  assert.deepEqual(CLASSICAL_LIVE_EXCEPTIONS, ['ISO-18013-IDENTITY']);
  assert.equal(selectClassicalException(undefined), undefined);
  assert.equal(selectClassicalException('ISO-18013-IDENTITY'), 'ISO-18013-IDENTITY');
  for (const value of ['iso-18013-identity', 'WEBAUTHN-EXTERNAL-AUTHENTICATOR', 'ACME-TLS-ACQUISITION',
    'OPENID-TRANSPORT', '', null, true, ['ISO-18013-IDENTITY'], { name: 'ISO-18013-IDENTITY' }])
    assert.throws(() => selectClassicalException(value), { code: CLASSICAL_DEADLINE_CONFIG, overall: 'INVALID' });
});

test('signing entry points refuse ES256 and P-256 keys', () => {
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const historicalBase = historicalCase('independent-ml-dsa-65');
  const credential = bytes(historicalBase.credential);
  assert.throws(() => prepareDocumentSignature(Buffer.from('document'), { credential, publicKey: ec.publicKey }),
    { code: 'MDOC_DOCUMENT_ALGORITHM', overall: 'UNSUPPORTED' });
  assert.throws(() => prepareHolderAuthentication(bytes(selection.holder.sessionTranscript),
    { holderPublicKey: ec.publicKey, profileID: selection.holder.profileID, allowLegacyClassical: true }),
  { code: 'MDOC_HOLDER_PROFILE_UNSUPPORTED', overall: 'UNSUPPORTED' });
  const timing = { signed: 1, validFrom: 2, validUntil: 3 };
  assert.throws(() => issueIssuerSigned({ namespaces: new Map(), holderJWK: ec.publicKey.export({ format: 'jwk' }),
    certificate: bytes(historicalBase.certificate), privateKey: ec.privateKey, ...timing }),
  { code: 'MDOC_ISSUER_ALGORITHM_UNSUPPORTED', overall: 'UNSUPPORTED' });
});

test('issuance refuses a P-256 device key before reading its coordinates', () => {
  const issuer = generateKeyPairSync('ml-dsa-65');
  const certificate = bytes(json('pqc-base.json').base.certificate);
  const reads = [];
  const holderJWK = new Proxy({ kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' }, {
    get(target, key) { reads.push(key); return target[key]; } });
  let output;
  assert.throws(() => { output = issueIssuerSigned({ namespaces: new Map([['n', new Map([['c', 1]])]]), holderJWK,
    certificate, privateKey: issuer.privateKey, signed: 1, validFrom: 2, validUntil: 3 }); },
  { code: 'MDOC_HOLDER_KEY_UNSUPPORTED', overall: 'UNSUPPORTED' });
  assert.equal(output, undefined);
  assert.deepEqual(reads, ['kty']);
});

test('a forged classical signature stays INVALID after the deadline even with coverage', () => {
  const entry = historicalCase('invalid-issuer-signature'), deadline = entry.stateTime;
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadlines: p256(deadline), classicalCoverage: cover(deadline - 1) }),
    failure('INVALID', 'COSE_SIGNATURE'));
});
