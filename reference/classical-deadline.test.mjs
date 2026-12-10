import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature,
  verifyIssuerSigned } from './base.mjs';
import { decode, get } from './cbor.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication,
  verifyHolderAuthentication } from './holder-auth.mjs';
import { CLASSICAL_ALGORITHMS, CLASSICAL_COVERAGE_DECISION, CLASSICAL_DEADLINE_CONFIG, CLASSICAL_DEADLINE_DEFAULT,
  CLASSICAL_DEADLINE_NO_POE, requireClassicalCoverage, selectClassicalCoverage,
  selectClassicalDeadlines } from './classical-deadline.mjs';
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

test('deadline table defaults every classical algorithm to 2027-03-15T00:00:00Z', () => {
  assert.equal(CLASSICAL_DEADLINE_DEFAULT, Date.UTC(2027, 2, 15) / 1000);
  assert.deepEqual(CLASSICAL_ALGORITHMS, ['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa']);
  assert.deepEqual({ ...selectClassicalDeadlines(undefined) },
    Object.fromEntries(CLASSICAL_ALGORITHMS.map(name => [name, CLASSICAL_DEADLINE_DEFAULT])));
  const earlier = selectClassicalDeadlines({ 'ecdsa-p256': 42, rsa: CLASSICAL_DEADLINE_DEFAULT + 1 });
  assert.equal(earlier['ecdsa-p256'], 42);
  assert.equal(earlier.rsa, CLASSICAL_DEADLINE_DEFAULT + 1);
  assert.equal(earlier.ed25519, CLASSICAL_DEADLINE_DEFAULT);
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

test('requireClassicalCoverage applies the default ecdsa-p256 deadline', () => {
  const signature = Buffer.alloc(64, 7);
  const base = { at: CLASSICAL_DEADLINE_DEFAULT - 1, algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH', signature };
  assert.equal(requireClassicalCoverage(base), undefined);
  assert.throws(() => requireClassicalCoverage({ ...base, at: CLASSICAL_DEADLINE_DEFAULT }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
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
