import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature, prepareIssuerSigned, readCertifiedKeys,
  SIGNING_NAMESPACE, verifyIssuerSigned, verifySignedDocumentForApproval, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get, Tag, unembed } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const { trust, base, parameterSets, directIssuerCertificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-path-constraints.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex'), publicKey = hex => createPublicKey({ key: bytes(hex), type: 'spki', format: 'der' });
const find = id => cases.find(entry => entry.id === 'pqc-path-constraints-' + id);
const changed = (value, at) => { const copy = Buffer.from(value); copy.writeUInt8(copy.readUInt8(at) ^ 1, at); return copy; };
const refusal = run => { try { run(); return 'ACCEPTED'; } catch (error) { return error.overall + '/' + error.code; } };
const short = ({ overall, reason }) => reason ? overall + '/' + reason : overall;
const CONSTRAINT = 'UNSUPPORTED/MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED', STATUS = 'UNSUPPORTED/MDOC_STATUS_UNSUPPORTED';
const document = bytes(base.document), transcript = bytes(base.transcript), approval = { holderApproval: 'DOCUMENT_SIGNATURE_INPUT' };

// `token` is '', 'Revoked', or null for no evidence. `later` moves the time at which the evidence is judged.
function selected(entry, { token = '', wrongToken = false, later = 0, authorize = { overall: 'VALID' }, resolveStatus, anchor = true } = {}) {
  const set = parameterSets[entry.parameterSet], credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  const chain = auth[1].get(33), root = bytes(entry.trustAnchorCertificate ?? set.trustAnchorCertificate), calls = { issuer: 0, status: 0 }, own = entry.mode === 'issuer';
  const reference = Object.fromEntries(unembed(decode(auth[2])).get('status').get('status_list'));
  const statusOptions = { selectedURI: trust.statusURI, ...(own ? {} : { externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: root, sharedIntermediateCertificate: chain[1],
    certificate: bytes(entry.mode === 'trust-point' ? entry.listCertificate : entry.statusCertificate),
    ...(entry.mode === 'trust-point' ? { trustPoint: 'reference' } : {}), authorize: () => { calls.status++; return true; } } }) };
  const evidence = token === null ? undefined : bytes(set.tokens[(own ? 'issuer' : 'external') + token]);
  const times = { stateTime: base.stateTime, knowledgeTime: base.knowledgeTime + later }, statusEvidence = wrongToken ? changed(evidence, evidence.length - 1) : evidence;
  const pinned = { certificate: chain[0], issuerKey: publicKey(set.issuerPublicKeyDER) };
  const selection = { statusReference: 'MSO', ...(entry.mode === 'trust-point' ? { statusTrustPoint: 'MSO' } : {}) };
  const options = { ...pinned, ...times, ...selection, ...(anchor ? { trustAnchorCertificate: root } : {}), profileID: set.profileID, documentKeyMode: base.documentKeyMode, statusEvidence,
    ...(authorize ? { authorizeIssuer: () => { calls.issuer++; return authorize; } } : {}), resolveStatus: resolveStatus ?? (request => verifyPqStatusCwt(request, statusOptions)) };
  return { set, credential, chain, calls, pinned, reference, options, check: { profileID: set.profileID, ...pinned, trustAnchorCertificate: root, at: base.stateTime, ...selection },
    direct: () => verifyPqStatusCwt({ ...times, evidence: statusEvidence, reference, issuer: trust.issuer, certificate: chain[0], certificateChain: chain,
      trustAnchorCertificate: root, documentPublicKey: bytes(set.documentPublicKeyDER), holderPublicKey: bytes(set.holderPublicKeyDER),
      statusAlgorithm: entry.parameterSet, statusReference: 'MSO' }, statusOptions) };
}
const signedResult = (entry, run, wrong) => { const signature = bytes(entry.signature);
  return evaluateSignedDocument(document, wrong ? changed(signature, signature.length - 1) : signature, run.credential, run.options); };
const present = (entry, run, { wrongDocument, wrongHolder } = {}) => {
  const signature = bytes(entry.signature), device = bytes(entry.deviceSigned ?? run.set.deviceSigned);
  return evaluatePresentedSignedDocument(document, wrongDocument ? changed(signature, signature.length - 1) : signature, run.credential,
    wrongHolder ? changed(device, device.length >> 1) : device, transcript, { ...run.options, ...(entry.deviceSigned ? approval : {}) });
};
const member = ({ status, unprocessedConstraint }) => unprocessedConstraint === undefined ? { status } : { status, unprocessedConstraint };

for (const entry of cases) test('PQ path constraint: ' + entry.id, () => {
  const run = selected(entry), { overall, reason } = entry.expected, { calls, pinned, credential } = run, at = base.stateTime;
  // A constraint that is not critical is reported last, so the callbacks run. They run for no critical extension that they follow.
  const critical = reason === 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED', refused = entry.statusResult.status === 'UNSUPPORTED' && !entry.statusResult.unprocessedConstraint, statusCalls = !critical && entry.mode !== 'issuer' && !refused ? 1 : 0;
  for (const evaluate of [...(entry.deviceSigned ? [] : [() => signedResult(entry, run)]), () => present(entry, run)]) {
    calls.issuer = calls.status = 0;
    assert.equal(short(evaluate()), short(entry.expected));
    assert.deepEqual(calls, { issuer: critical ? 0 : 1, status: statusCalls });
  }
  if (!entry.deviceSigned) assert.equal(refusal(() => verifySigningCredential(credential, run.options)), overall === 'VALID' ? 'ACCEPTED' : overall + '/' + reason);
  const direct = run.direct();
  assert.deepEqual(member(direct), entry.statusResult);
  assert.equal(Object.hasOwn(direct, 'unprocessedConstraint'), Object.hasOwn(entry.statusResult, 'unprocessedConstraint'));
  // The entries that pin one certificate establish no path.
  for (const enter of [() => verifyIssuerSigned(credential, { ...pinned, at }), () => inspectIssuerSigned(credential, pinned),
    () => verifyHolderAuthentication(bytes(run.set.deviceSigned), credential, { ...pinned, at, sessionTranscript: transcript, profileID: run.set.profileID })])
    if (!entry.deviceSigned) assert.equal(refusal(enter), 'ACCEPTED');
});

// The result without a constraint, then with one on the document path and with one only on the status path.
const scenarios = [
  ['a proved revocation', { token: 'Revoked' }, {}, 'INVALID/MDOC_STATUS_REVOKED'],
  ['a wrong signature of the status list', { wrongToken: true }, {}, 'INVALID/MDOC_STATUS_INVALID'],
  ['a wrong signature of the document', {}, { wrongDocument: true }, 'INVALID/MDOC_DOCUMENT_SIGNATURE'],
  ['no evidence and a wrong signature of the document', { token: null }, { wrongDocument: true }, 'INVALID/MDOC_DOCUMENT_SIGNATURE'],
  ['a refused issuer', { authorize: { overall: 'INVALID' } }, {}, 'INVALID/MDOC_ISSUER_AUTHORIZATION'],
  ['an unsupported issuer', { authorize: { overall: 'UNSUPPORTED' } }, {}, 'UNSUPPORTED/MDOC_ISSUER_AUTHORIZATION'],
  ['a stale list', { later: 300 }, {}, 'INDETERMINATE/MDOC_STATUS_STALE', CONSTRAINT, STATUS],
  ['a stale list and a wrong signature of the document', { later: 300 }, { wrongDocument: true }, 'INDETERMINATE/MDOC_STATUS_STALE', CONSTRAINT, STATUS],
  // Without evidence and without the decision of the policy, no certificate of the status path is read.
  ['no evidence', { token: null }, {}, 'INDETERMINATE/MDOC_STATUS_MISSING', CONSTRAINT],
  ['an undecided issuer', { authorize: { overall: 'INDETERMINATE' } }, {}, 'INDETERMINATE/MDOC_ISSUER_AUTHORIZATION', CONSTRAINT],
  ['no policy', { authorize: null }, {}, 'INDETERMINATE/MDOC_ISSUER_AUTHORIZATION_MISSING', CONSTRAINT],
  // Without the anchor there is no path yet.
  ['no anchor', { anchor: false }, {}, 'INDETERMINATE/MDOC_PQC_TRUST_ANCHOR_MISSING'],
];
const onDocument = ['intermediate-name-constraints', 'issuer-policy-constraints', 'second-intermediate-inhibit-any-policy', 'external-intermediate-policy-constraints', 'trust-point-and-issuer-policy-constraints'];
const onStatus = ['status-policy-constraints', 'trust-point-name-constraints', 'trust-point-policy-constraints', 'trust-point-inhibit-any-policy'];
for (const [name, inputs, wrong, plain, document = plain, status = plain] of scenarios) test('path constraints: ' + name, () => {
  for (const [ids, expected] of [[['control', 'status-control', 'trust-point-control'], plain], [onDocument, document], [onStatus, status]]) for (const id of ids) {
    const entry = find(id), run = selected(entry, inputs);
    assert.equal(short(signedResult(entry, run, wrong.wrongDocument)), expected, id);
    assert.equal(short(present(entry, run, wrong)), expected, id);
    if (!wrong.wrongDocument) assert.equal(refusal(() => verifySigningCredential(run.credential, run.options)), expected, id);
  }
});

test('path constraints: a wrong signature or approval of the holder keeps its result', () => {
  for (const id of ['control', ...onDocument, ...onStatus, 'approval-control', 'approval-intermediate-policy-constraints']) for (const token of ['', null])
    assert.equal(short(present(find(id), selected(find(id), { token }), { wrongHolder: true })), 'INVALID/MDOC_HOLDER_SIGNATURE', id);
  // The same credential with the proof of a holder that approved nothing.
  const entry = find('approval-intermediate-policy-constraints'), run = selected(entry);
  assert.equal(short(present({ ...entry, deviceSigned: run.set.deviceSigned }, run)), 'INVALID/MDOC_HOLDER_APPROVAL');
});

test('path constraints: the document part of an approved presentation is not left pending', () => {
  for (const [id, expected] of [['approval-control', 'INDETERMINATE/MDOC_HOLDER_APPROVAL_PENDING'], ['approval-intermediate-policy-constraints', CONSTRAINT]]) {
    const entry = find(id), run = selected(entry); let found;
    const refused = refusal(() => { found = verifySignedDocumentForApproval(document, bytes(entry.signature), run.credential, run.options); });
    assert.equal(refused === 'ACCEPTED' ? short(found) : refused, expected);
  }
});

test('path constraints: the status call keeps INVALID, REVOKED and MISSING without the member', () => {
  for (const id of ['issuer-policy-constraints', ...onStatus, 'external-intermediate-policy-constraints']) {
    for (const [inputs, status] of [[{ token: 'Revoked' }, 'REVOKED'], [{ wrongToken: true }, 'INVALID'], [{ token: null }, 'MISSING']]) {
      const direct = selected(find(id), inputs).direct();
      assert.equal(direct.status, status); assert.equal(Object.hasOwn(direct, 'unprocessedConstraint'), false);
    }
    const { status, overall, unprocessedConstraint } = selected(find(id), { later: 300 }).direct();
    assert.deepEqual({ status, overall, unprocessedConstraint }, { status: 'UNSUPPORTED', overall: 'UNSUPPORTED', unprocessedConstraint: 'STALE' });
  }
});

test('path constraints: a status callback cannot reach VALID with the member', () => {
  const entry = find('control'), algorithm = 'ML-DSA-65', signature = 'INVALID/MDOC_DOCUMENT_SIGNATURE', values = ['VALID', 'constructor', '', undefined, null, true, 0, {}, ['GOOD']];
  const states = { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID', STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE', SUSPENDED: 'INDETERMINATE', CONFLICTING: 'INDETERMINATE', UNSUPPORTED: 'UNSUPPORTED' };
  const outcome = decision => { const run = selected(entry, { resolveStatus: () => decision });
    const found = [short(signedResult(entry, run)), short(present(entry, run)), refusal(() => verifySigningCredential(run.credential, run.options)).replace('ACCEPTED', 'VALID')];
    const wrong = [short(signedResult(entry, run, true)), short(present(entry, run, { wrongDocument: true }))];
    assert.equal(new Set(found).size, 1); assert.equal(new Set(wrong).size, 1); return [found[0], wrong[0]]; };
  assert.deepEqual(outcome({ status: 'GOOD', overall: 'VALID', algorithm }), ['VALID', signature]);
  for (const [status, overall] of Object.entries(states)) for (const unprocessedConstraint of [...Object.keys(states), ...values]) {
    // Only GOOD and an undecided status are read, and only beside UNSUPPORTED. A revocation in the member proves nothing.
    const own = overall === 'INVALID' ? 'INVALID/MDOC_STATUS_' + status : STATUS;
    const reached = status === 'UNSUPPORTED' ? ['GOOD', 'MISSING'].includes(unprocessedConstraint) : ['GOOD', 'MISSING'].includes(status);
    assert.deepEqual(outcome({ status, overall, algorithm, unprocessedConstraint }), [own, reached ? signature : own], status + ' ' + String(unprocessedConstraint));
  }
  for (const [status, overall] of [['UNSUPPORTED', 'VALID'], ['GOOD', 'UNSUPPORTED']])
    assert.deepEqual(outcome({ status, overall, algorithm, unprocessedConstraint: 'GOOD' }), ['INVALID/MDOC_STATUS_RESULT', 'INVALID/MDOC_STATUS_RESULT']);
  // GOOD in the member needs the algorithm of the profile. An own GOOD without it stays INVALID.
  for (const other of [{}, { algorithm: 'ML-DSA-87' }, { algorithm: 'ES256' }]) {
    assert.deepEqual(outcome({ status: 'UNSUPPORTED', overall: 'UNSUPPORTED', unprocessedConstraint: 'GOOD', ...other }), [STATUS, STATUS]);
    assert.equal(outcome({ status: 'GOOD', overall: 'VALID', unprocessedConstraint: 'GOOD', ...other })[0], 'INVALID/MDOC_PQC_STATUS_REQUIRED');
  }
});

test('path constraints: a wrapper that drops the member hides a later fault', () => {
  for (const id of [...onStatus, 'issuer-policy-constraints']) for (const whole of [true, false]) {
    const entry = find(id), run = selected(entry), { resolveStatus } = run.options;
    run.options.resolveStatus = request => { const { unprocessedConstraint, ...rest } = resolveStatus(request); return whole ? { ...rest, unprocessedConstraint } : rest; };
    assert.equal(short(signedResult(entry, run, true)), whole ? 'INVALID/MDOC_DOCUMENT_SIGNATURE' : STATUS, id);
    assert.equal(short(signedResult(entry, run)), whole && !onStatus.includes(id) ? CONSTRAINT : STATUS, id);
  }
});

test('path constraints: no signer is asked for a constraint', () => {
  for (const entry of cases.filter(({ deviceSigned }) => !deviceSigned)) {
    const { set, chain, credential, check } = selected(entry), at = base.stateTime, refused = entry.expected.overall === 'UNSUPPORTED' && entry.expected.reason !== 'MDOC_STATUS_UNSUPPORTED';
    const common = { holderJWK: publicKey(set.holderPublicKeyDER).export({ format: 'jwk' }), certificate: chain[0], certificateChain: chain.slice(1), signed: at, validFrom: at, validUntil: at + 60 };
    for (const [prepare, code] of [[() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { issuer: trust.issuer } }, ...common }), 'COSE_SIGNATURE'],
      [() => prepareDocumentSignature(document, { credential, publicKey: publicKey(set.documentPublicKeyDER), credentialCheck: check }), 'MDOC_DOCUMENT_SIGNATURE'],
      [() => prepareHolderAuthentication(transcript, { holderPublicKey: publicKey(set.holderPublicKeyDER), profileID: set.profileID, credentialCheck: { credential, ...check } }), 'MDOC_HOLDER_SIGNATURE']]) {
      let asked = 0;
      const signer = tbs => { asked++; return Buffer.alloc(tbs.length); }; // a wrong signature
      const found = refusal(() => { const { tbs, finish } = prepare(); finish(signer(tbs)); });
      assert.deepEqual([asked, found], refused ? [0, 'UNSUPPORTED/' + entry.expected.reason] : [1, 'INVALID/' + code], entry.id);
    }
  }
});

// A certificate of the corpus with the public key of this run, signed again: issuance needs private keys, which no vector file holds.
const certify = (template, key, signer) => {
  const der = Buffer.from(template), spki = value => value.export({ format: 'der', type: 'spki' });
  spki(key.publicKey).copy(der, der.indexOf(spki(new X509Certificate(der).publicKey)));
  sign(null, der.subarray(4, 8 + der.readUInt16BE(6)), signer.privateKey).copy(der, der.length - 3309);
  return der;
};
const newKeys = (...names) => Object.fromEntries(names.map(name => [name, generateKeyPairSync('ml-dsa-65')]));

const others = Object.fromEntries(['ml-dsa-65', 'ml-dsa-87'].map(type => [type, generateKeyPairSync(type).publicKey]));
test('path constraints: the checks before a signature report a constraint last', () => {
  for (const entry of cases.filter(({ deviceSigned }) => !deviceSigned)) {
    const { set, credential, check } = selected(entry), reason = entry.expected.reason, wrongKey = others[entry.parameterSet.toLowerCase()];
    // These checks read no status, so a constraint only on the status path is not seen.
    const expected = reason === undefined || reason === 'MDOC_STATUS_UNSUPPORTED' ? 'ACCEPTED' : 'UNSUPPORTED/' + reason, critical = reason === 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED';
    assert.equal(refusal(() => readCertifiedKeys({ credential, ...check })), expected, entry.id);
    const sign = key => refusal(() => prepareDocumentSignature(document, { credential, publicKey: key, credentialCheck: check }));
    const hold = key => refusal(() => prepareHolderAuthentication(transcript, { holderPublicKey: key, profileID: set.profileID, credentialCheck: { credential, ...check } }));
    assert.equal(sign(publicKey(set.documentPublicKeyDER)), expected, entry.id);
    assert.equal(hold(publicKey(set.holderPublicKeyDER)), expected, entry.id);
    assert.equal(sign(wrongKey), critical ? expected : 'INVALID/MDOC_DOCUMENT_SIGNATURE', entry.id);
    assert.equal(hold(wrongKey), critical ? expected : 'INVALID/MDOC_HOLDER_SIGNATURE', entry.id);
  }
});

test('path constraints: issueIssuerSigned reports a constraint too', () => {
  const at = base.stateTime, keys = newKeys('upper', 'issuer', 'holder'), chainOf = id => selected(find(id)).chain;
  const issue = (chained, issuerFrom, upperFrom) => {
    const upper = certify(chainOf(upperFrom)[1], keys.upper, keys.upper), certificate = certify(chainOf(issuerFrom)[0], keys.issuer, keys.upper);
    return refusal(() => issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { issuer: trust.issuer } }, holderJWK: keys.holder.publicKey.export({ format: 'jwk' }),
      certificate, privateKey: keys.issuer.privateKey, signed: at, validFrom: at, validUntil: at + 60, ...(chained ? { certificateChain: [upper] } : {}) }));
  };
  assert.equal(issue(true, 'control', 'control'), 'ACCEPTED');
  assert.equal(issue(false, 'issuer-policy-constraints', 'control'), 'ACCEPTED');
  assert.equal(issue(true, 'issuer-policy-constraints', 'control'), CONSTRAINT);
  assert.equal(issue(true, 'control', 'intermediate-policy-constraints'), CONSTRAINT);
});

test('path constraints: a complete entry refuses what issuance does not check', () => {
  // Without a chain and a profile, issuance signs with an issuer certificate that has a constraint. It does so for a trust point too.
  const at = base.stateTime, uri = trust.statusURI, keys = newKeys('root', 'issuer', 'holder', 'document', 'point', 'status');
  const pointOf = id => selected(find(id)).reference.certificate, { plain, policyConstraints } = directIssuerCertificates;
  const root = certify(bytes(parameterSets['ML-DSA-65'].trustAnchorCertificate), keys.root, keys.root), status = certify(bytes(find('trust-point-control').listCertificate), keys.status, keys.point);
  const key = keys.document.publicKey.export({ format: 'der', type: 'spki' });
  const claims = { subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2), issuer: trust.issuer, signing_key: key, signing_key_id: createHash('sha512').update(key).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: parameterSets['ML-DSA-65'].profileID };
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt']]));
  const body = encode(new Map([[1, trust.statusIssuer], [2, uri], [4, at + 290], [6, at], [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from([0]))]])], [65534, 300]]));
  const token = encode(new Tag(18, [header, new Map(), body, sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), keys.status.privateKey)]));
  for (const [issuerFrom, pointFrom, expected] of [[plain, 'trust-point-control', 'VALID'], [policyConstraints, 'trust-point-control', CONSTRAINT], [plain, 'trust-point-policy-constraints', STATUS]]) {
    const certificate = certify(bytes(issuerFrom), keys.issuer, keys.root), point = certify(pointOf(pointFrom), keys.point, keys.point);
    const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: keys.holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: keys.issuer.privateKey,
      signed: at, validFrom: at, validUntil: at + 60, statusList: { uri, idx: 0, certificate: point } });
    const { tbs, finish } = prepareDocumentSignature(document, { credential, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
    const statusOptions = { selectedURI: uri, externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: root, trustPoint: 'reference', certificate: status, authorize: () => true } };
    assert.equal(short(evaluateSignedDocument(document, finish(sign(null, tbs, keys.document.privateKey)), credential, { certificate, issuerKey: keys.issuer.publicKey, trustAnchorCertificate: root,
      stateTime: at, knowledgeTime: at, statusReference: 'MSO', statusTrustPoint: 'MSO', profileID: claims.profile_id, documentKeyMode: 'INDEPENDENT_PQ', statusEvidence: token,
      authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: request => verifyPqStatusCwt(request, statusOptions) })), expected);
  }
});

test('path constraints: issuance reports a constraint last', () => {
  const at = base.stateTime, uri = trust.statusURI;
  for (const entry of cases) {
    const { set, chain, reference, credential } = selected(entry), reason = entry.expected.reason, last = entry.id.includes('issuer-');
    const items = get(decode(credential), 'nameSpaces').get(SIGNING_NAMESPACE).map(unembed);
    const claims = Object.fromEntries(items.map(item => [item.get('elementIdentifier'), item.get('elementValue')]));
    const issue = more => refusal(() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: publicKey(set.holderPublicKeyDER).export({ format: 'jwk' }),
      certificate: chain[0], signed: at, validFrom: at, validUntil: at + 60, statusList: { uri, idx: 0 }, ...more }));
    const expected = reason === undefined || reason === 'MDOC_STATUS_UNSUPPORTED' ? 'ACCEPTED' : 'UNSUPPORTED/' + reason, profile = { profileID: set.profileID }, above = { certificateChain: chain.slice(1) };
    // Without a chain and without a profile the extensions of the issuer certificate are left to the verifier.
    assert.equal(issue({}), 'ACCEPTED', entry.id);
    assert.equal(issue(profile), last ? expected : 'ACCEPTED', entry.id);
    assert.equal(issue(above), expected, entry.id);
    assert.equal(issue({ ...profile, ...above }), expected, entry.id);
    // The trust point that issuance writes into the MSO is also left to the verifier.
    if (reference.certificate) assert.equal(issue({ statusList: { uri, idx: 0, certificate: reference.certificate } }), 'ACCEPTED', entry.id);
    if (reason === 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED') continue;
    for (const more of [above, { ...profile, ...above }]) {
      assert.equal(issue({ ...more, namespaces: 5 }), 'INVALID/MDOC_NAMESPACES', entry.id);
      assert.equal(issue({ ...more, statusList: { uri, idx: -1 } }), 'INVALID/MDOC_STATUS_REFERENCE', entry.id);
    }
    assert.equal(issue({ ...profile, ...above, namespaces: { [SIGNING_NAMESPACE]: { issuer: trust.issuer } } }), 'INVALID/MDOC_IDENTIFIER', entry.id);
  }
});
