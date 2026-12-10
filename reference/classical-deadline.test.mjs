import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature,
  verifyIssuerSigned } from './base.mjs';
import { decode, get } from './cbor.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication,
  verifyHolderAuthentication } from './holder-auth.mjs';
import { CLASSICAL_DEADLINE_DEFAULT, CLASSICAL_DEADLINE_INVALID, CLASSICAL_DEADLINE_NO_POE,
  requireClassicalCoverage,
  selectClassicalDeadline } from './classical-deadline.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const json = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const historical = json('base.json'), selection = json('legacy-classical-selection.json');
const presented = json('pqc-presented-document.json');
const bytes = hex => Buffer.from(hex, 'hex');
const sha512 = value => createHash('sha512').update(value).digest();
const historicalCase = id => historical.cases.find(entry => entry.id === id);
const failure = (overall, reason) => ({ overall, reason });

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
const echo = (coverUpperBound, calls = []) => input => { calls.push(input); return { signatureHash: input.signatureHash, coverUpperBound }; };

test('default classical deadline is 2027-03-15T00:00:00Z and configurable', () => {
  assert.equal(CLASSICAL_DEADLINE_DEFAULT, Date.UTC(2027, 2, 15) / 1000);
  assert.equal(selectClassicalDeadline(undefined), CLASSICAL_DEADLINE_DEFAULT);
  assert.equal(selectClassicalDeadline(42), 42);
  for (const value of [-1, 1.5, '1805068800', null, 2 ** 53])
    assert.throws(() => selectClassicalDeadline(value), { code: CLASSICAL_DEADLINE_INVALID, overall: 'INVALID' });
  const signature = Buffer.alloc(64, 7);
  assert.equal(requireClassicalCoverage({ at: CLASSICAL_DEADLINE_DEFAULT - 1, signature }), undefined);
  assert.throws(() => requireClassicalCoverage({ at: CLASSICAL_DEADLINE_DEFAULT, signature }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
});

test('verifyIssuerSigned gates an ES256 issuerAuth at its explicit time', () => {
  const entry = historicalCase('independent-ml-dsa-65'), certificate = bytes(entry.certificate);
  const verifyAt = extra => verifyIssuerSigned(bytes(entry.credential), { certificate,
    issuerKey: new X509Certificate(certificate).publicKey, at: entry.stateTime, ...extra });
  const before = verifyAt({ classicalDeadline: entry.stateTime + 1 });
  assert.equal(before.issuerAlgorithm, -7);
  assert.equal(before.classicalCoverage, undefined);
  assert.throws(() => verifyAt({ classicalDeadline: entry.stateTime }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.throws(() => verifyAt({ classicalDeadline: entry.stateTime, classicalCoverage: echo(entry.stateTime) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  const calls = [];
  const covered = verifyAt({ classicalDeadline: entry.stateTime, classicalCoverage: echo(entry.stateTime - 1, calls) });
  assert.deepEqual(calls.map(input => input.role), ['ISSUER_AUTH']);
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.coverUpperBound]),
    [['ISSUER_AUTH', entry.stateTime - 1]]);
  assert.deepEqual(covered.classicalCoverage[0].signatureHash, sha512(issuerSignature(entry)));
  // Inspection takes no time and returns facts only; it never makes a classical signature count.
  const inspected = inspectIssuerSigned(bytes(entry.credential), { certificate,
    issuerKey: new X509Certificate(certificate).publicKey });
  assert.equal(inspected.classicalCoverage, undefined);
});

test('complete document evaluation consults issuerAuth coverage once', () => {
  const entry = historicalCase('independent-ml-dsa-65'), calls = [];
  const covered = evaluateHistorical(entry, { classicalDeadline: entry.stateTime,
    classicalCoverage: echo(entry.stateTime - 1, calls) });
  assert.equal(covered.overall, 'VALID');
  assert.deepEqual(calls.map(input => input.role), ['ISSUER_AUTH']);
  assert.deepEqual(covered.classicalCoverage.map(item => item.role), ['ISSUER_AUTH']);
});

test('v2 issuerAuth before the deadline stands alone', () => {
  const entry = historicalCase('independent-ml-dsa-65');
  const result = evaluateHistorical(entry, { classicalDeadline: entry.stateTime + 1 });
  assert.equal(result.overall, 'VALID');
  assert.equal(result.classicalCoverage, undefined);
});

test('v2 issuerAuth at exactly the deadline needs post-quantum coverage', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline }),
    failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
  const calls = [];
  const covered = evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: echo(deadline - 1, calls) });
  assert.equal(covered.overall, 'VALID');
  assert.equal(calls.length, 1);
  assert.deepEqual(Object.keys(calls[0]).sort(), ['algorithm', 'deadline', 'role', 'signatureHash']);
  assert.deepEqual({ ...calls[0], signatureHash: undefined }, { algorithm: 'ES256', role: 'ISSUER_AUTH',
    deadline, signatureHash: undefined });
  assert.deepEqual(calls[0].signatureHash, sha512(issuerSignature(entry)));
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.coverUpperBound]), [['ISSUER_AUTH', deadline - 1]]);
});

test('coverage bound at or after the deadline is no proof of existence', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: echo(deadline) }),
    failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: echo(deadline + 50) }),
    failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
});

test('coverage bound to another signature hash never counts', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  const other = issuerSignature(historicalCase('protected-x5chain'));
  assert.notDeepEqual(sha512(other), sha512(issuerSignature(entry)));
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline,
    classicalCoverage: () => ({ signatureHash: sha512(other), coverUpperBound: deadline - 1 }) }),
  failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
});

test('throwing or malformed coverage callbacks count as no coverage', () => {
  const entry = historicalCase('independent-ml-dsa-65'), deadline = entry.stateTime;
  const hash = sha512(issuerSignature(entry));
  for (const classicalCoverage of [
    () => { throw new Error('unavailable'); },
    () => undefined, () => null, () => 'VALID', () => ({}),
    () => ({ signatureHash: hash }),
    () => ({ signatureHash: hash.toString('hex'), coverUpperBound: deadline - 1 }),
    () => ({ signatureHash: hash, coverUpperBound: -1 }),
    () => ({ signatureHash: hash, coverUpperBound: 1.5 }),
    () => ({ signatureHash: hash, coverUpperBound: String(deadline - 1) }),
    () => Promise.resolve({ signatureHash: hash, coverUpperBound: deadline - 1 }),
    () => ({ get signatureHash() { throw new Error('getter'); }, coverUpperBound: deadline - 1 }),
    'not a function',
  ]) assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage }),
    failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: 'soon' }), failure('INVALID', CLASSICAL_DEADLINE_INVALID));
});

test('a v2 ES256 document signature needs its own coverage', () => {
  const entry = historicalCase('explicit-device-document-key'), deadline = entry.stateTime;
  const roles = [];
  const covered = evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: input => {
    roles.push(input.role); return { signatureHash: input.signatureHash, coverUpperBound: deadline - 1 };
  } });
  assert.equal(covered.overall, 'VALID');
  assert.deepEqual(roles, ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
  assert.deepEqual(covered.classicalCoverage.map(item => item.role), ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
  assert.deepEqual(covered.classicalCoverage[1].signatureHash, sha512(decode(bytes(entry.signature))[3]));
  const issuerHash = sha512(issuerSignature(entry));
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: input =>
    input.role === 'ISSUER_AUTH' ? { signatureHash: input.signatureHash, coverUpperBound: deadline - 1 } : undefined }),
  failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: () =>
    ({ signatureHash: issuerHash, coverUpperBound: deadline - 1 }) }), failure('INDETERMINATE', CLASSICAL_DEADLINE_NO_POE));
});

test('a v2 ES256 holder signature at the deadline needs coverage', () => {
  const holder = selection.holder, certificate = bytes(holder.certificate);
  const verifyAt = extra => verifyHolderAuthentication(bytes(holder.deviceSigned), bytes(holder.credential), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey, at: holder.at,
    sessionTranscript: bytes(holder.sessionTranscript), docType: holder.docType,
    profileID: holder.profileID, allowLegacyClassical: true, ...extra });
  assert.equal(verifyAt({ classicalDeadline: holder.at + 1 }).holderProof.classicalCoverage, undefined);
  assert.throws(() => verifyAt({ classicalDeadline: holder.at }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  const roles = [];
  const verified = verifyAt({ classicalDeadline: holder.at, classicalCoverage: echo(holder.at - 1, roles) });
  assert.deepEqual(roles.map(input => input.role), ['ISSUER_AUTH', 'HOLDER_SIGNATURE']);
  assert.deepEqual(verified.issuerFacts.classicalCoverage.map(item => item.role), ['ISSUER_AUTH']);
  const proof = verified.holderProof;
  assert.equal(proof.classicalCoverage.role, 'HOLDER_SIGNATURE');
  assert.deepEqual(proof.classicalCoverage.signatureHash, sha512(proof.signature));
  assert.throws(() => verifyAt({ classicalDeadline: holder.at, classicalCoverage: echo(holder.at) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
});

test('the v3 ML-DSA path ignores the classical deadline', () => {
  const item = presented.base, trust = presented.trust, certificate = bytes(item.certificate);
  const result = evaluatePresentedSignedDocument(bytes(item.document), bytes(item.signature), bytes(item.credential),
    bytes(item.deviceSigned), bytes(item.sessionTranscript), {
      certificate, issuerKey: new X509Certificate(certificate).publicKey,
      trustAnchorCertificate: bytes(trust.rootCertificate), profileID: item.profileID,
      documentKeyMode: item.documentKeyMode, stateTime: item.stateTime, knowledgeTime: item.knowledgeTime,
      statusEvidence: item.statusEvidence, authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.statusURI }),
      classicalDeadline: 0, classicalCoverage: () => { throw new Error('not consulted'); },
    });
  assert.equal(result.overall, 'VALID');
  assert.equal(result.classicalCoverage, undefined);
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
  assert.deepEqual(evaluateHistorical(entry, { classicalDeadline: deadline, classicalCoverage: echo(deadline - 1) }),
    failure('INVALID', 'COSE_SIGNATURE'));
});
