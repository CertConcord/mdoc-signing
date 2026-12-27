import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, issueIssuerSigned, prepareDocumentSignature, prepareIssuerSigned, readCertifiedKeys, SIGNING_NAMESPACE,
  verifyDocumentSignature, verifyIssuerSigned, verifySignedDocument, verifySigningCredential } from './base.mjs';
import { decode, encode, encodeBounded } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { makeDocumentApprovalRequest, readDocumentApprovalRequest } from './openid4vp-transaction.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url)));
const saved = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url))).base;
const bytes = value => Buffer.from(value, 'hex'), MiB = 1024 * 1024, BASE_PROFILE = 'MDOC-SIGNING-PERSON-PQ-v3', V2 = 'MDOC-SIGNING-PERSON-PQ-v2';
const spki = key => key.export({ type: 'spki', format: 'der' }), key = der => createPublicKey({ key: bytes(der), format: 'der', type: 'spki' });
const certificate = bytes(base.certificate), issuerKey = new X509Certificate(certificate).publicKey, trustAnchorCertificate = bytes(base.trustAnchorCertificate);
const document = bytes(base.document), session = bytes(base.sessionTranscript), credential = bytes(base.credential), signature = bytes(base.signature);
const deviceSigned = bytes(base.deviceSigned), publicKey = key(base.documentPublicKeyDER), holderPublicKey = key(base.holderPublicKeyDER), { at } = base;
const statuses = { GOOD: { overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }, MISSING: { overall: 'INDETERMINATE', status: 'MISSING' } };
const pinned = { certificate, issuerKey }, accept = () => ({ overall: 'VALID' });
const options = { ...pinned, trustAnchorCertificate, stateTime: at, knowledgeTime: at, authorizeIssuer: accept, resolveStatus: () => statuses.GOOD };
const holderOptions = { ...pinned, at, sessionTranscript: session };
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const evaluated = ({ overall, reason }) => ({ overall, ...(reason === undefined ? {} : { reason }) });

const issuance = entry => {
  const selected = { certificate: bytes(entry.certificate), holderJWK: holderPublicKey.export({ format: 'jwk' }), signed: at, validFrom: at, validUntil: at + 3600,
    namespaces: { [SIGNING_NAMESPACE]: { element: 1 } } };
  assert.deepEqual(outcome(() => prepareIssuerSigned(selected)), entry.expected);
  // Without a chain, issuance does not check the signature of the certificate, so a test key can take the place of the saved one.
  const other = generateKeyPairSync('ml-dsa-65');
  spki(other.publicKey).copy(selected.certificate, selected.certificate.indexOf(spki(issuerKey)));
  return outcome(() => issueIssuerSigned({ ...selected, privateKey: other.privateKey }));
};
const runs = {
  credential: entry => {
    const value = bytes(entry.credential), results = [
      () => verifyIssuerSigned(value, { ...pinned, at }), () => verifySigningCredential(value, options),
      () => verifySignedDocument(document, signature, value, options), () => verifyHolderAuthentication(deviceSigned, value, holderOptions),
      () => verifyPresentedSignedDocument(document, signature, value, deviceSigned, session, options),
      () => readCertifiedKeys({ credential: value, ...pinned, trustAnchorCertificate, at, profileID: BASE_PROFILE })].map(outcome);
    for (const result of results) assert.deepEqual(result, results[0]);
    return results[0];
  },
  selection: entry => outcome(() => verifySigningCredential(bytes(entry.credential), { ...options, ...entry.options })),
  holder: entry => outcome(() => verifyHolderAuthentication(bytes(entry.deviceSigned), entry.credential ? bytes(entry.credential) : credential,
    { ...holderOptions, ...entry.options, ...(entry.sessionTranscript ? { sessionTranscript: bytes(entry.sessionTranscript) } : {}) })),
  presentation: entry => {
    const values = [document, signature, credential, bytes(entry.deviceSigned), entry.sessionTranscript ? bytes(entry.sessionTranscript) : session,
      { ...options, resolveStatus: () => statuses[entry.status] }];
    const result = outcome(() => verifyPresentedSignedDocument(...values));
    assert.deepEqual(evaluated(evaluatePresentedSignedDocument(...values)), result);
    return result;
  },
  issuance,
  complete: entry => outcome(() => verifySigningCredential(bytes(entry.credential), { ...options, certificate: bytes(entry.certificate) })),
  status: entry => {
    const { overall, status } = verifyPqStatusToken({ evidence: entry.evidence, reference: { uri: base.statusListURI, idx: 0 }, certificate, stateTime: at,
      knowledgeTime: at, statusAlgorithm: 'ML-DSA-65' }, { selectedURI: base.statusListURI });
    return { overall, reason: status };
  },
};
for (const entry of cases) test('PQ check order: ' + entry.id, () => assert.deepEqual(runs[entry.kind](entry), entry.expected));

// The deadline table is fixed before a callback runs. These tests use the saved v2 evidence, and nothing is signed.
const deadline = saved.stateTime + 2, later = saved.stateTime + 1000, NO_POE = { overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_DEADLINE_NO_POE' };
const v2Bytes = ['document', 'signature', 'credential', 'deviceSigned', 'sessionTranscript'].map(name => bytes(saved[name]));
const v2Pinned = { certificate: bytes(saved.certificate), issuerKey: new X509Certificate(bytes(saved.certificate)).publicKey, profileID: saved.profileID,
  allowLegacyClassical: true };
// `change` names the callback that moves the deadline in the table of the caller; `covered` lists the signatures with coverage.
function deadlineOptions(change, covered) {
  const classicalDeadlines = { 'ecdsa-p256': deadline }, called = [];
  const callback = (name, result) => input => {
    called.push(name);
    if (name === change) classicalDeadlines['ecdsa-p256'] = later;
    return result(input);
  };
  return { called, options: { ...v2Pinned, documentKeyMode: saved.documentKeyMode, stateTime: saved.stateTime, knowledgeTime: saved.stateTime + 3, classicalDeadlines,
    authorizeIssuer: callback('authorizeIssuer', accept),
    resolveStatus: callback('resolveStatus', () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' })),
    classicalCoverage: callback('classicalCoverage', ({ role }) => covered.includes(role) ? { coverUpperBound: 1 } : undefined) } };
}
for (const change of [undefined, 'authorizeIssuer', 'resolveStatus', 'classicalCoverage']) {
  const name = change === undefined ? 'no callback changes the deadline table' : change + ' changes the deadline table';
  test('v2 deadline table: ' + name + ' during a document check', () => {
    for (const run of [values => outcome(() => verifySignedDocument(...values)), values => evaluated(evaluateSignedDocument(...values))]) {
      const { called, options } = deadlineOptions(change, ['ISSUER_AUTH']);
      assert.deepEqual(run([...v2Bytes.slice(0, 3), options]), NO_POE);
      assert(change === undefined || called.includes(change));
    }
  });
  test('v2 deadline table: ' + name + ' during a presentation', () => {
    for (const run of [values => outcome(() => verifyPresentedSignedDocument(...values)), values => evaluated(evaluatePresentedSignedDocument(...values))]) {
      const { called, options } = deadlineOptions(change, ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']);
      assert.deepEqual(run([...v2Bytes, options]), NO_POE);
      assert(change === undefined || called.includes(change));
    }
  });
}
for (const change of [undefined, 'classicalCoverage']) test('v2 deadline table: ' + (change ?? 'no callback') + ' changes it during a holder check', () => {
  const { called, options: { classicalDeadlines, classicalCoverage } } = deadlineOptions(change, ['ISSUER_AUTH']);
  const run = coverage => outcome(() => verifyHolderAuthentication(v2Bytes[3], v2Bytes[2], { ...v2Pinned, at: saved.stateTime + 3, sessionTranscript: v2Bytes[4],
    classicalDeadlines, classicalCoverage: coverage }));
  assert.deepEqual(run(classicalCoverage), NO_POE);
  assert.deepEqual(called, ['classicalCoverage', 'classicalCoverage']);
});
test('v2 deadline table: pending results keep the deadline that was selected', () => {
  for (const [run, roles] of [[value => verifySigningCredential(v2Bytes[2], value), ['ISSUER_AUTH', 'STATUS_JWS']],
    [value => verifySignedDocument(...v2Bytes.slice(0, 3), value), ['ISSUER_AUTH', 'STATUS_JWS', 'DOCUMENT_SIGNATURE']]]) {
    const { options: { resolveStatus, classicalCoverage, ...selected } } = deadlineOptions('authorizeIssuer', []);
    const { s2Pending } = run({ ...selected, historicalS2: 'DEFERRED_V2', statusEvidence: saved.statusEvidence, authorizeStatusIssuer: accept });
    assert.deepEqual(s2Pending.map(item => [item.role, item.deadline]), roles.map(role => [role, deadline]));
    assert.equal(selected.classicalDeadlines['ecdsa-p256'], later);
  }
});

// The size of the inputs comes before the options, and the approval mode before every other check of the credential.
const large = Buffer.alloc(8 * MiB + 1), small = encode(5), MODE = unsupported('MDOC_HOLDER_APPROVAL_MODE');
const modeEntries = {
  verifySigningCredential: value => outcome(() => verifySigningCredential(value, { ...options, holderApproval: 'other' })),
  verifySignedDocument: value => outcome(() => verifySignedDocument(document, signature, value, { ...options, holderApproval: 'other' })),
  evaluateSignedDocument: value => evaluated(evaluateSignedDocument(document, signature, value, { ...options, holderApproval: 'other' })),
  verifyHolderAuthentication: value => outcome(() => verifyHolderAuthentication(deviceSigned, value, { ...holderOptions, holderApproval: 'other' })),
  verifyPresentedSignedDocument: value => outcome(() => verifyPresentedSignedDocument(document, signature, value, deviceSigned, session, { ...options, holderApproval: 'other' })),
};
for (const [name, run] of Object.entries(modeEntries)) {
  test('approval mode: ' + name + ' refuses a credential above 8 MiB before it reads the option', () => assert.deepEqual(run(large), invalid('CBOR_SIZE')));
  test('approval mode: ' + name + ' refuses the option before a malformed credential', () => assert.deepEqual(run(small), MODE));
}

const refuses = (name, expected, run) => test('check order: ' + name, () => assert.deepEqual(outcome(run), expected));
const DEADLINE = invalid('MDOC_CLASSICAL_DEADLINE_CONFIG');
const prepare = more => () => prepareDocumentSignature(document, { credential, publicKey, ...more });
refuses('the document algorithm before a document given twice', unsupported('MDOC_DOCUMENT_ALGORITHM'), prepare({ documentPayload: 'HASH_ENVELOPE',
  documentDigest: Buffer.alloc(64), publicKey: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey }));
// The protected header is just below 8 MiB, so only the whole signature is above it.
const check = { profileID: BASE_PROFILE, ...pinned, trustAnchorCertificate, at };
const header = size => new Map([['other', Buffer.alloc(size)]]), extended = bytes(cases.find(entry => entry.id === 'pqc-check-order-extension-only').credential);
refuses('the size of the signature before the check of the credential', invalid('CBOR_SIZE'),
  prepare({ requiredProtectedHeaders: header(8 * MiB - 1000), credentialCheck: check, credential: extended }));
refuses('the check of that credential alone', unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), prepare({ credentialCheck: check, credential: extended }));
refuses('the received document algorithm before the header option', unsupported('MDOC_DOCUMENT_ALGORITHM'), () => verifyDocumentSignature(
  encode([encode(new Map([[1, -37]])), new Map(), null, Buffer.alloc(1)]), document, { credential, publicKey, requiredProtectedHeaders: 5 }));
refuses('the payload mode before the deadline option', unsupported('MDOC_DOCUMENT_PAYLOAD_MODE'),
  () => verifySignedDocument(document, signature, credential, { ...options, profileID: V2, documentPayload: 'HASH_ENVELOPE', classicalDeadlines: 5 }));
refuses('the deadline option before the status evidence', DEADLINE,
  () => verifySigningCredential(credential, { ...options, classicalDeadlines: 5, statusEvidence: new Date() }));
// The document and presentation entries copy the status evidence before any validation, so evidence that cannot be copied
// comes first there. The error of the copy is not a component error.
test('check order: the document and presentation entries copy the status evidence before the deadline option', () => {
  const both = { ...options, classicalDeadlines: 5, statusEvidence: new Date() }, values = [document, signature, credential], presented = [...values, deviceSigned, session];
  assert.throws(() => verifySignedDocument(...values, both));
  assert.throws(() => verifyPresentedSignedDocument(...presented, both));
  assert.deepEqual(evaluateSignedDocument(...values, both), invalid('MDOC_MALFORMED'));
  assert.deepEqual(evaluatePresentedSignedDocument(...presented, both), invalid('MDOC_MALFORMED'));
  const table = { ...options, classicalDeadlines: 5 };
  assert.deepEqual(evaluateSignedDocument(...values, table), DEADLINE);
  assert.deepEqual(evaluatePresentedSignedDocument(...presented, table), DEADLINE);
});
// The holder entry compares the claim first. A complete entry reads two options before it, and they refuse an unknown profile.
test('check order: an unknown profile ID at the holder entry and at the presentation entry', () => {
  const HASH = { documentPayload: 'HASH_ENVELOPE' }, APPROVAL = { holderApproval: 'DOCUMENT_SIGNATURE_INPUT' };
  const holder = more => outcome(() => verifyHolderAuthentication(deviceSigned, credential, { ...holderOptions, profileID: 'other', ...more }));
  const presentation = more => outcome(() => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session, { ...options, profileID: 'other', ...more }));
  assert.deepEqual([holder(), holder(HASH)], [invalid('MDOC_HOLDER_PROFILE'), invalid('MDOC_HOLDER_PROFILE')]);
  assert.deepEqual([presentation(), presentation(HASH), presentation(APPROVAL)],
    [invalid('MDOC_PROFILE'), unsupported('MDOC_DOCUMENT_PAYLOAD_MODE'), unsupported('MDOC_HOLDER_APPROVAL_MODE')]);
});
const holder = more => () => verifyHolderAuthentication(deviceSigned, credential, { ...holderOptions, ...more });
refuses('the approval mode before the deadline option of the holder proof', MODE, holder({ holderApproval: 'other', classicalDeadlines: 5 }));
refuses('the deadline option before the historical mode of the holder proof', DEADLINE, holder({ historicalS2: 'other', classicalDeadlines: 5 }));
refuses('the deferred mode with a v3 profile before the credential of the holder proof', unsupported('MDOC_HISTORICAL_S2_MODE'), holder({ historicalS2: 'DEFERRED_V2' }));
refuses('the approval mode before the deadline option of a presentation', MODE, () => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session,
  { ...options, holderApproval: 'other', classicalDeadlines: 5 }));
const revoked = target => { const { proxy, revoke } = Proxy.revocable(target, {}); revoke(); return proxy; };
refuses('a deadline table that is a revoked Proxy', DEADLINE, () => verifySigningCredential(credential, { ...options, classicalDeadlines: revoked({}) }));
refuses('credential IDs that are a revoked Proxy', invalid('MDOC_TRANSACTION_DATA'), () => makeDocumentApprovalRequest({ credentialIds: revoked([]), document }));
refuses('a credential ID that is an object', invalid('MDOC_TRANSACTION_DATA'), () => readDocumentApprovalRequest(Buffer.from(JSON.stringify({
  type: 'org.certconcord.signer.1.document_approval', credential_ids: [{}], document_payload: 'DOCUMENT', document_digest: Buffer.alloc(64).toString('base64url') })).toString('base64url')));
refuses('a session transcript of null for preparation', invalid('MDOC_SESSION_TRANSCRIPT'), () => prepareHolderAuthentication(encode(null), { holderPublicKey }));
// 1n and 1 are different keys of a Map and the same CBOR key. The equal keys are not next to each other.
for (const [name, write] of Object.entries({ encode, encodeBounded }))
  refuses(name + ' with the keys 1, 2 and 1n', invalid('CBOR_DUPLICATE'), () => write(new Map([[1, 'a'], [2, 'b'], [1n, 'c']])));
test('check order: a property that is not enumerable does not count as an item', () => {
  const value = Object.fromEntries(Array.from({ length: 49_999 }, (_, i) => ['k' + i, 0]));
  const { length } = encodeBounded(value);
  assert.equal(encodeBounded(Object.defineProperty(value, 'hidden', { value: 0, enumerable: false })).length, length);
});
test('check order: the number of a tag is not a length', () => {
  const { tag, value } = decode(bytes('d81840'), { maxBytes: 3 });
  assert.deepEqual([tag, value.length], [24, 0]);
});
