import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, SIGNING_NAMESPACE, verifyIssuerSignedForApproval, verifySignedDocument,
  verifySignedDocumentForApproval, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication,
  verifyPresentedSignedDocument } from './holder-auth.mjs';
import { decode, encode, get, unembed } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { trust, base, documents, credentials, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-holder-approval.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(trust.certificate), sessionTranscript = bytes(base.sessionTranscript);
const issuerKey = new X509Certificate(certificate).publicKey;
const find = id => cases.find(entry => entry.id === 'pqc-holder-approval-' + id);
const signed = entry => [bytes(documents[entry.document]), bytes(entry.signature), bytes(credentials[entry.credential])];
const presented = entry => [...signed(entry), bytes(entry.deviceSigned), sessionTranscript];
const optionsOf = (entry, selection = {}) => ({ certificate, issuerKey,
  trustAnchorCertificate: bytes(trust.trustAnchorCertificate), profileID: base.profileID,
  documentKeyMode: base.documentKeyMode, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
  ...(entry.statusMissing ? {} : { statusEvidence: base.statusEvidence }),
  requiredProtectedHeaders: new Map(Object.entries(entry.requiredHeaders ?? {})),
  authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
  resolveStatus: request => verifyPqStatusToken(request, { selectedURI: trust.listURI }), ...selection });
const selected = { holderApproval: base.holderApproval };
const short = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });
const mode = { overall: 'UNSUPPORTED', reason: 'MDOC_HOLDER_APPROVAL_MODE' };
const refused = { code: mode.reason, overall: mode.overall };

for (const entry of cases) test('PQ holder approval: ' + entry.id, () => {
  const result = evaluatePresentedSignedDocument(...presented(entry), optionsOf(entry, selected));
  assert.deepEqual(short(result), entry.expected);
  assert.equal(result.holderApproval, entry.expected.overall === 'VALID' ? base.holderApproval : undefined);
  const without = evaluatePresentedSignedDocument(...presented(entry), optionsOf(entry));
  assert.deepEqual(short(without), entry.withoutApproval);
  assert(!Object.hasOwn(without, 'holderApproval') && !Object.hasOwn(without, 'approvalGranted'));
  assert.deepEqual(short(evaluateSignedDocument(...signed(entry), optionsOf(entry))), entry.documentOnly);
  // The document entry does not see the holder proof, so it refuses the option for every input.
  assert.deepEqual(short(evaluateSignedDocument(...signed(entry), optionsOf(entry, selected))), mode);
});

test('the approved value is the SHA-512 of the verified document signature input', () => {
  for (const id of ['approved', 'approved-first', 'approved-87', 'approved-header']) {
    const entry = find(id), result = verifyPresentedSignedDocument(...presented(entry), optionsOf(entry, selected));
    const names = unembed(get(decode(bytes(entry.deviceSigned)), 'nameSpaces'));
    assert.deepEqual([...names.get(HOLDER_APPROVAL_NAMESPACE)],
      [[HOLDER_APPROVAL_ELEMENT, createHash('sha512').update(result.documentSignature.tbs).digest()]]);
  }
});

test('the entries that admit a grant leave the result open', () => {
  const entry = find('approved'), pending = { overall: 'INDETERMINATE', reason: 'MDOC_HOLDER_APPROVAL_PENDING' }, pinned = { certificate, issuerKey, at: base.stateTime };
  const credential = bytes(credentials[entry.credential]);
  assert.deepEqual(short(verifyIssuerSignedForApproval(credential, pinned)), pending);
  assert.deepEqual(short(verifySignedDocumentForApproval(...signed(entry), optionsOf(entry))), pending);
  const partial = decode(credential);
  get(partial, 'nameSpaces').get(SIGNING_NAMESPACE).pop();
  assert.throws(() => verifyIssuerSignedForApproval(encode(partial), pinned), { code: 'MDOC_INCOMPLETE_ISSUANCE', overall: 'INVALID' });
});

test('an option that throws when it is read gives a named result', () => {
  const options = { get requiredProtectedHeaders() { throw new Error('The caller has no headers'); } };
  assert.deepEqual(evaluatePresentedSignedDocument(...presented(find('approved')), options), { overall: 'INVALID', reason: 'MDOC_MALFORMED' });
});

test('every entry without the holder proof refuses the option', () => {
  const entry = find('session-only'), credential = bytes(credentials[entry.credential]);
  const direct = { issuerKey, certificate, at: base.stateTime, sessionTranscript };
  assert.equal(verifySigningCredential(credential, optionsOf(entry)).overall, 'VALID');
  assert.equal(verifyHolderAuthentication(bytes(entry.deviceSigned), credential, direct).holderProof.signature.length, 3309);
  for (const holderApproval of [base.holderApproval, false, null, 'other']) {
    const options = { holderApproval };
    assert.throws(() => verifySigningCredential(credential, optionsOf(entry, options)), refused);
    assert.throws(() => verifySignedDocument(...signed(entry), optionsOf(entry, options)), refused);
    assert.throws(() => verifyHolderAuthentication(bytes(entry.deviceSigned), credential, { ...direct, ...options }), refused);
  }
});

test('the presentation entry needs the exact option value and the v3 profile', () => {
  const entry = find('approved');
  for (const holderApproval of [[base.holderApproval], 'document_signature_input', 'DOCUMENT', true, false, null, ''])
    assert.deepEqual(short(evaluatePresentedSignedDocument(...presented(entry), optionsOf(entry, { holderApproval }))), mode);
  assert.deepEqual(short(evaluatePresentedSignedDocument(...presented(entry), optionsOf(entry,
    { ...selected, profileID: 'MDOC-SIGNING-PERSON-DEVICE-v2', allowLegacyClassical: true }))), mode);
});

test('policy callbacks run once and only for an admitted grant', () => {
  for (const [id, wanted] of [['approved', 1], ['other-document', 1], ['not-granted', 1], ['grant-namespace', 0], ['grant-empty', 0]]) {
    const entry = find(id), options = optionsOf(entry, selected), calls = { authorizeIssuer: 0, resolveStatus: 0 };
    for (const name of Object.keys(calls)) {
      const callback = options[name];
      options[name] = request => { calls[name]++; return callback(request); };
    }
    evaluatePresentedSignedDocument(...presented(entry), options);
    assert.deepEqual(calls, { authorizeIssuer: wanted, resolveStatus: wanted });
  }
});

test('preparation copies the approved input and refuses another type', () => {
  const holder = generateKeyPairSync('ml-dsa-65'), options = { holderPublicKey: holder.publicKey };
  const input = Buffer.from('fixture'), wanted = createHash('sha512').update(input).digest();
  const prepared = prepareHolderAuthentication(sessionTranscript, { ...options, approvedSignatureInput: input, credentialCheck: 'NOT_CHECKED' });
  input.fill(0);
  const proof = decode(prepared.finish(sign(null, prepared.tbs, holder.privateKey)));
  assert.deepEqual(unembed(get(proof, 'nameSpaces')).get(HOLDER_APPROVAL_NAMESPACE).get(HOLDER_APPROVAL_ELEMENT), wanted);
  for (const approvedSignatureInput of [null, '', 'fixture', Buffer.alloc(0), [1]])
    assert.throws(() => prepareHolderAuthentication(sessionTranscript, { ...options, approvedSignatureInput }),
      { code: 'MDOC_HOLDER_APPROVAL', overall: 'INVALID' });
});
