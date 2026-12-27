import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, createSecretKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { decode, get } from './cbor.mjs';
import { prepareHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';

const { documents, sessionTranscript, profiles, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-holder-preparation.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), session = bytes(sessionTranscript), mode = 'DOCUMENT_SIGNATURE_INPUT';
const keyOf = value => createPublicKey({ key: bytes(value), type: 'spki', format: 'der' });
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const checkOption = invalid('MDOC_CREDENTIAL_CHECK_OPTION'), documentOption = invalid('MDOC_APPROVED_DOCUMENT_OPTION');
const present = value => Object.fromEntries(Object.entries(value).filter(([, member]) => member !== undefined));
const notCalled = () => assert.fail('preparation calls no policy');
const headersOf = form => form.headers && new Map(Object.entries(form.headers));
const signatureOf = deviceSigned => get(get(decode(deviceSigned), 'deviceAuth'), 'deviceSignature')[3];
function inputOf(entry) {
  const profile = profiles[entry.profile], { profileID } = profile, certificate = bytes(profile.certificates.leaf);
  const { docType, statusReference, shown } = entry, document = shown && bytes(documents[shown.document]);
  const credentialCheck = present({ credential: bytes(profile.credentials[entry.credential]), profileID, certificate, statusReference,
    issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(profile.certificates[entry.trustAnchor]), at: entry.at });
  const options = present({ holderPublicKey: keyOf(profile.keys[entry.key]), profileID, docType,
    approvedSignatureInput: entry.approvedSignatureInput && bytes(entry.approvedSignatureInput),
    authorizeIssuer: notCalled, resolveStatus: notCalled });
  const approvedDocument = shown && present({ documentPayload: shown.documentPayload, requiredProtectedHeaders: headersOf(shown),
    ...(shown.documentInput === 'DIGEST' ? { documentDigest: createHash('sha512').update(document).digest() } : { document }) });
  return { options, checked: present({ ...options, credentialCheck, approvedDocument }) };
}
const find = id => cases.find(entry => entry.id === 'pqc-holder-preparation-' + id);
const prepare = options => prepareHolderAuthentication(session, options);

for (const entry of cases) test('PQ holder preparation: ' + entry.id, () => {
  const { options, checked } = inputOf(entry), { credential, at, ...shared } = checked.credentialCheck, { presented } = entry;
  const { issuer } = profiles[entry.profile], time = entry.stateTime ?? at, status = entry.status ?? 'GOOD', deviceSigned = bytes(entry.deviceSigned);
  assert.deepEqual(failure(() => verifyPresentedSignedDocument(bytes(documents[presented.document]), bytes(entry.signature), credential, deviceSigned, session, {
    ...shared, stateTime: time, knowledgeTime: time, ...present({ docType: entry.verifierDocType === 'DEFAULT' ? undefined : entry.docType,
      holderApproval: entry.holderApproval ? mode : undefined, documentPayload: presented.documentPayload, requiredProtectedHeaders: headersOf(presented) }),
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer && entry.authorized !== false ? 'VALID' : 'INVALID' }),
    resolveStatus: request => ({ status, overall: status === 'GOOD' ? 'VALID' : 'INVALID', algorithm: request.statusAlgorithm }) })), entry.expected);
  // With NOT_CHECKED, preparation accepts the same input.
  const plain = prepare({ ...options, credentialCheck: 'NOT_CHECKED' }), expected = entry.preparation ?? entry.expected;
  assert.deepEqual(plain.finish(signatureOf(deviceSigned)), deviceSigned);
  // With it, a refused input returns nothing to sign, and an accepted one the same bytes.
  let prepared;
  assert.deepEqual(failure(() => { prepared = prepare(checked); }), expected);
  if (expected.overall !== 'VALID') return assert.equal(prepared, undefined);
  assert.deepEqual(prepared.tbs, plain.tbs);
  assert.deepEqual(prepared.finish(signatureOf(deviceSigned)), deviceSigned);
});

test('PQ holder preparation: with NOT_CHECKED and no approved document, other names have no effect', () => {
  const { options: given, checked } = inputOf(find('v3-control-approval')), options = { ...given, credentialCheck: 'NOT_CHECKED' };
  const plain = prepare(options).tbs;
  const names = [...Object.keys(checked.credentialCheck), 'document', 'documentDigest', 'documentPayload', 'requiredProtectedHeaders', 'holderApproval'];
  const unread = Object.fromEntries(names.filter(name => !Object.hasOwn(options, name)).map(name => [name, { get: () => assert.fail('not read') }]));
  assert.deepEqual(prepare(Object.defineProperties({ ...options }, unread)).tbs, plain);
  assert.deepEqual(prepare({ ...options, approvedDocument: undefined }).tbs, plain);
  for (const absent of [given, { ...given, credentialCheck: undefined, approvedDocument: undefined }])
    assert.deepEqual(failure(() => prepare(absent)), invalid('MDOC_CREDENTIAL_CHECK_REQUIRED'));
});

const trap = () => assert.fail('no trap runs'), revoked = Proxy.revocable({}, {});
revoked.revoke();
const traps = Object.fromEntries(['ownKeys', 'get', 'has', 'getPrototypeOf', 'getOwnPropertyDescriptor'].map(name => [name, trap]));
const notObjects = [null, true, 0, 'fixture', 1n, Symbol('fixture'), () => {}, []];
const unknown = (value, name, enumerable) => Object.defineProperty({ ...value }, name, { enumerable, get: () => assert.fail('the value is not read') });

test('PQ holder preparation: the form of the check of the credential', () => {
  const { checked } = inputOf(find('v3-control')), { credentialCheck: check } = checked;
  // The form comes before every other option.
  const refuses = (credentialCheck, expected = checkOption) => {
    assert.deepEqual(failure(() => prepare({ ...checked, credentialCheck })), expected);
    assert.deepEqual(failure(() => prepare({ credentialCheck })), expected);
  };
  for (const value of [...notObjects, {}, new Proxy(check, {}), new Proxy(check, traps), revoked.proxy]) refuses(value);
  for (const name of ['docType', 'authorizeIssuer', 'resolveStatus', 'namespace', 'stateTime', 'Credential', '', Symbol('at')])
    for (const enumerable of [true, false]) refuses(unknown(check, name, enumerable));
  for (const name of ['credential', 'profileID', 'certificate', 'issuerKey', 'trustAnchorCertificate', 'at']) {
    const { [name]: _, ...rest } = check;
    refuses(rest);
    refuses({ ...check, [name]: undefined });
  }
  for (const credential of [null, 'fixture', new Uint8Array(check.credential), decode(check.credential)]) refuses({ ...check, credential });
  for (const name of ['certificate', 'trustAnchorCertificate']) refuses({ ...check, [name]: 'fixture' });
  refuses({ ...check, issuerKey: createSecretKey(Buffer.alloc(32)) });
  for (const profileID of ['MDOC-SIGNING-PERSON-PQ-v2', 'MDOC-SIGNING-PERSON-DEVICE-v2', 'MDOC-SIGNING-PERSON-ASSOCIATED-v2', 'other', null])
    refuses({ ...check, profileID }, { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' });
  assert.deepEqual(failure(() => prepare({ ...checked, credentialCheck: { ...check, at: -1 } })), invalid('MDOC_VALIDATION_TIME'));
  assert.deepEqual(failure(() => prepare({ ...checked, credentialCheck: { ...check, statusReference: undefined, statusTrustPoint: undefined } })), VALID);
  // The profile of the check is that of the credential, so a profile that differs from the option `profileID` never passes.
  assert.deepEqual(failure(() => prepare({ ...checked, credentialCheck: { ...check, profileID: profiles.pq87.profileID } })), invalid('MDOC_PROFILE'));
  assert.deepEqual(failure(() => prepareHolderAuthentication(null, { credentialCheck: null })), invalid('MDOC_SESSION_TRANSCRIPT'));
});

test('PQ holder preparation: the form of the approved document', () => {
  const { checked } = inputOf(find('v3-control-approval')), { approvedDocument: approved } = checked, { document } = approved;
  const refuses = (approvedDocument, expected = documentOption) => assert.deepEqual(failure(() => prepare({ ...checked, approvedDocument })), expected);
  for (const value of [...notObjects, new Proxy(approved, {}), new Proxy(approved, traps), revoked.proxy]) refuses(value);
  for (const name of ['credential', 'publicKey', 'signature', 'Document', '', Symbol('document')])
    for (const enumerable of [true, false]) refuses(unknown(approved, name, enumerable));
  // With the check, an approval and its document come together, and a document comes only with both.
  refuses(undefined);
  for (const name of ['approvedSignatureInput', 'credentialCheck']) assert.deepEqual(failure(() => prepare({ ...checked, [name]: undefined })), documentOption);
  const digest = createHash('sha512').update(document).digest(), input = invalid('MDOC_DOCUMENT_INPUT'), envelope = { documentPayload: 'HASH_ENVELOPE' };
  refuses({}, invalid('MDOC_DOCUMENT_BYTES'));
  refuses({ documentDigest: digest }, input);
  refuses({ document, documentDigest: digest }, input);
  refuses({ ...envelope }, input);
  refuses({ ...envelope, document, documentDigest: digest }, input);
  refuses({ document, documentPayload: 'OTHER' }, { overall: 'UNSUPPORTED', reason: 'MDOC_DOCUMENT_PAYLOAD_MODE' });
  refuses({ document, requiredProtectedHeaders: {} }, invalid('MDOC_REQUIRED_HEADERS'));
  refuses({ document, documentDigest: undefined, documentPayload: undefined, requiredProtectedHeaders: undefined }, VALID);
  // The credential and the holder key come before the members of the approved document.
  const wrong = { ...checked, approvedDocument: { documentDigest: digest } }, { credentialCheck } = checked, holderPublicKey = keyOf(profiles.v3.keys.other);
  assert.deepEqual(failure(() => prepare({ ...wrong, holderPublicKey })), invalid('MDOC_HOLDER_SIGNATURE'));
  assert.deepEqual(failure(() => prepare({ ...wrong, credentialCheck: { ...credentialCheck, at: credentialCheck.at + 3600 } })), invalid('MDOC_EXPIRED'));
});

test('PQ holder preparation: the check keeps its first values', () => {
  const { options, checked } = inputOf(find('v3-control-approval')), plain = prepare({ ...options, credentialCheck: 'NOT_CHECKED' }).tbs, { credentialCheck: check } = checked;
  const requiredProtectedHeaders = new Map(), changing = { ...checked, approvedDocument: { ...checked.approvedDocument, requiredProtectedHeaders } };
  // Iterating the expected headers runs caller code before the comparison.
  let runs = 0;
  Object.defineProperty(requiredProtectedHeaders, Symbol.iterator, { value: () => {
    runs++;
    for (const value of [check.credential, check.certificate, check.trustAnchorCertificate, checked.approvedSignatureInput, checked.approvedDocument.document]) value.fill(0);
    return [][Symbol.iterator]();
  } });
  assert.deepEqual(prepare(changing).tbs, plain);
  assert.equal(runs, 1);
  // So does a getter of the approved document, which runs after the credential is selected.
  const second = inputOf(find('v3-control-approval')).checked, { document } = second.approvedDocument;
  const approvedDocument = { get document() { second.credentialCheck.credential.fill(0); return document; } };
  assert.deepEqual(prepare({ ...second, approvedDocument }).tbs, plain);
});

test('PQ holder preparation: an input that is refused without the check keeps its result', () => {
  const { options, checked } = inputOf(find('v3-credential-purpose')), { profileID: pq87, keys } = profiles.pq87;
  for (const changes of [{ holderPublicKey: undefined }, { holderPublicKey: keyOf(keys.holder) }, { profileID: pq87 }, { profileID: 'other' },
    { approvedSignatureInput: Buffer.alloc(0) }, { approvedSignatureInput: 'fixture' }, { docType: '' }]) {
    const plain = failure(() => prepare({ ...options, ...changes }));
    assert.notEqual(plain.overall, 'VALID');
    assert.deepEqual(failure(() => prepare({ ...checked, ...changes })), plain);
  }
});
