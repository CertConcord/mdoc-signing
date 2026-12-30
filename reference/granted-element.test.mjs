import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  BASE_PROFILE, PQ87_PROFILE, HOLDER_APPROVAL_NAMESPACE, NOT_CHECKED, SIGNING_DOCTYPE, SIGNING_NAMESPACE,
  certifiedKeys, evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature,
  prepareIssuerSigned, readCertifiedKeys, verifyDocumentSignature, verifyIssuerSigned, verifyIssuerSignedDeferred,
  verifyIssuerSignedForApproval, verifySignedDocument, verifySignedDocumentForApproval, verifySignedDocumentPart,
  verifySelectedIssuerSigned, verifySelectedIssuerSignedDeferred,
  verifySigningCredential,
} from './base.mjs';
import { decode, embedded, encode, unembed } from './cbor.mjs';
import { makeDeviceResponse, readDeviceResponse } from './device-response.mjs';
import {
  evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument,
} from './holder-auth.mjs';
import { openid4vpSessionTranscript } from './openid4vp-session.mjs';
import { makeDocumentApprovalRequest } from './openid4vp-transaction.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const grantedElement = { namespace: 'org.example.device', elementIdentifier: 'distance' };
const otherElement = { ...grantedElement, elementIdentifier: 'speed' };
const otherNamespace = { ...grantedElement, namespace: 'org.example.other' };
const approval = 'DOCUMENT_SIGNATURE_INPUT';
const selectionError = { code: 'MDOC_GRANT_SELECTION', overall: 'INVALID' };
const modeError = { code: 'MDOC_GRANT_SELECTION_MODE', overall: 'UNSUPPORTED' };
const extension = { code: 'MDOC_MSO_EXTENSION_UNSUPPORTED', overall: 'UNSUPPORTED' };
const fields = { code: 'MDOC_FIELDS', overall: 'INVALID' };
const authorization = elements => new Map([['dataElements', new Map(elements)]]);
const grant = ({ namespace, elementIdentifier }) => authorization([[namespace, [elementIdentifier]]]);
const document = Buffer.from('Grant fixture');
const transcript = encode([null, null, 'session']);
const historical = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url))).base;
const historicalCredential = Buffer.from(historical.credential, 'hex');
const historicalCertificate = Buffer.from(historical.certificate, 'hex');
const historicalOptions = {
  certificate: historicalCertificate, issuerKey: new X509Certificate(historicalCertificate).publicKey, at: historical.stateTime,
  classicalDeadlines: { 'ecdsa-p256': historical.stateTime + 1 },
};
const { base: { stateTime: at }, certificates } =
  JSON.parse(readFileSync(new URL('../vectors/pqc-profile-87.json', import.meta.url)));

// Keep the saved PQ certificate's layout and constraints, with fresh same-suite keys in a private copy.
function signCertificateCopy(template, publicKey, signer) {
  const saved = new X509Certificate(Buffer.from(template, 'hex'));
  const der = Buffer.from(saved.raw);
  const spki = saved.publicKey.export({ format: 'der', type: 'spki' });
  const replacement = publicKey.export({ format: 'der', type: 'spki' });
  assert.equal(replacement.length, spki.length);
  assert.deepEqual(der.subarray(0, 2), Buffer.from([0x30, 0x82]));
  assert.deepEqual(der.subarray(4, 6), Buffer.from([0x30, 0x82]));
  const tbsEnd = 8 + der.readUInt16BE(6), offset = der.indexOf(spki);
  assert(offset >= 8 && offset + spki.length <= tbsEnd);
  replacement.copy(der, offset);
  const signature = sign(null, der.subarray(4, tbsEnd), signer.privateKey);
  const signatureStart = der.length - signature.length;
  const bitString = der.subarray(signatureStart - 5, signatureStart);
  assert(signatureStart - 5 > tbsEnd);
  assert.deepEqual([...bitString], [0x03, 0x82, (signature.length + 1) >> 8, (signature.length + 1) & 255, 0]);
  signature.copy(der, signatureStart);
  assert(new X509Certificate(der).verify(signer.publicKey));
  return der;
}

function suite(parameterSet, profileID) {
  const algorithm = 'ml-dsa-' + parameterSet;
  const [issuer, holder, root, documentKey] = Array.from({ length: 4 }, () => generateKeyPairSync(algorithm));
  const certificate = signCertificateCopy(certificates[`issuer-${parameterSet}-under-${parameterSet}`], issuer.publicKey, root);
  const trustAnchorCertificate = signCertificateCopy(certificates[`root-${parameterSet}`], root.publicKey, root);
  const signing_key = documentKey.publicKey.export({ format: 'der', type: 'spki' });
  const issuance = {
    certificate, holderJWK: holder.publicKey.export({ format: 'jwk' }), profileID,
    signed: at, validFrom: at, validUntil: at + 10,
    namespaces: { [SIGNING_NAMESPACE]: {
      subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2), issuer: 'https://issuer.example',
      profile_id: profileID, allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ',
      signing_key, signing_key_id: createHash('sha512').update(signing_key).digest(),
      status: { status_list: { uri: 'https://issuer.example/list', idx: 0 } },
    } },
  };
  const pinned = { certificate, issuerKey: issuer.publicKey, at };
  const checked = { ...pinned, trustAnchorCertificate, profileID };
  const complete = {
    ...checked, stateTime: at, knowledgeTime: at,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: ({ statusAlgorithm }) => ({ overall: 'VALID', status: 'GOOD', algorithm: statusAlgorithm }),
  };
  const write = changes => issueIssuerSigned({ ...issuance, privateKey: issuer.privateKey, ...changes });
  const prepare = changes => prepareIssuerSigned({ ...issuance, ...changes });
  const finish = prepared => prepared.finish(sign(null, prepared.tbs, issuer.privateKey));
  const plain = write();
  function withAuthorization(value) {
    const credential = decode(plain), auth = credential.get('issuerAuth');
    const mso = unembed(decode(auth[2]));
    mso.get('deviceKeyInfo').set('keyAuthorizations', value);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
    return encode(credential);
  }
  return { issuer, holder, documentKey, issuance, pinned, checked, complete, write, prepare, finish, plain, withAuthorization };
}

const suites = [
  ['ML-DSA-65', suite(65, BASE_PROFILE)],
  ['ML-DSA-87', suite(87, PQ87_PROFILE)],
];
const readers = { inspectIssuerSigned, verifyIssuerSigned };
const forms = [
  ['other element', grant(otherElement), extension],
  ['other namespace', grant(otherNamespace), extension],
  ['extra element', authorization([[grantedElement.namespace, ['distance', 'speed']]]), extension],
  ['extra namespace', authorization([[grantedElement.namespace, ['distance']], [otherNamespace.namespace, ['distance']]]), extension],
  ['whole namespace', new Map([['nameSpaces', [grantedElement.namespace]]]), extension],
  ['whole namespace beside dataElements', new Map([...grant(grantedElement), ['nameSpaces', [otherNamespace.namespace]]]), extension],
  ['malformed map', new Map([['dataElements', new Map([[grantedElement.namespace, 'distance']])]]), fields],
];
const keyAuthorizationsOf = credential => unembed(decode(decode(credential).get('issuerAuth')[2]))
  .get('deviceKeyInfo').get('keyAuthorizations');

for (const [profile, fixture] of suites) {
  const issued = fixture.write({ grantedElement });
  for (const [name, read] of Object.entries(readers)) {
    test(`${profile} ${name}: only the exact selected element is admitted`, () => {
      const selected = { ...fixture.pinned, grantedElement };
      assert.equal(read(issued, selected).elementGranted, true);
      assert.equal(read(fixture.plain, selected).elementGranted, false);
      assert(!Object.hasOwn(read(fixture.plain, fixture.pinned), 'elementGranted'));
      assert.throws(() => read(issued, fixture.pinned), extension);
      for (const [form, value, expected] of forms) {
        const credential = fixture.withAuthorization(value);
        assert.throws(() => read(credential, selected), expected, form);
        assert.throws(() => read(credential, fixture.pinned), expected, form + ' without selection');
      }
    });
  }
  for (const [entry, issue] of [
    ['issueIssuerSigned', fixture.write],
    ['prepareIssuerSigned', changes => fixture.finish(fixture.prepare(changes))],
  ]) {
    test(`${profile} ${entry}: writes just the selected singleton`, () => {
      const plain = issue();
      assert.equal(keyAuthorizationsOf(plain), undefined);
      assert.equal(verifyIssuerSigned(plain, { ...fixture.pinned, grantedElement }).elementGranted, false);
      for (const selected of [grantedElement, otherElement, otherNamespace, { ...grantedElement, namespace: '__proto__' }]) {
        const credential = issue({ grantedElement: selected });
        assert.deepEqual(keyAuthorizationsOf(credential), grant(selected));
        assert.equal(verifyIssuerSigned(credential, { ...fixture.pinned, grantedElement: selected }).elementGranted, true);
        if (selected !== grantedElement)
          assert.throws(() => verifyIssuerSigned(credential, { ...fixture.pinned, grantedElement }), extension);
      }
    });
  }
}

const fixture = suites[0][1];
const { pinned, checked, complete, plain } = fixture;
const issued = fixture.write({ grantedElement });
const selectionEntries = {
  inspectIssuerSigned: value => inspectIssuerSigned(issued, { ...pinned, grantedElement: value }),
  verifyIssuerSigned: value => verifyIssuerSigned(issued, { ...pinned, grantedElement: value }),
  verifyIssuerSignedDeferred: value => verifyIssuerSignedDeferred(historicalCredential, { ...historicalOptions, grantedElement: value }),
  prepareIssuerSigned: value => fixture.prepare({ grantedElement: value }),
  issueIssuerSigned: value => fixture.write({ grantedElement: value }),
};
const trap = () => assert.fail('selection Proxy trap ran');
const invalidSelections = [
  null, 'distance', true, [], {}, { namespace: grantedElement.namespace },
  { elementIdentifier: grantedElement.elementIdentifier }, { ...grantedElement, alias: undefined },
  { ...grantedElement, [Symbol('selection')]: true }, { ...grantedElement, namespace: 0 },
  { ...grantedElement, elementIdentifier: new String('distance') }, { ...grantedElement, namespace: '' },
  { ...grantedElement, elementIdentifier: '' }, { ...grantedElement, namespace: HOLDER_APPROVAL_NAMESPACE },
  Object.create(grantedElement), Object.assign(new class Selection {}(), grantedElement),
  new Proxy(grantedElement, { get: trap, getPrototypeOf: trap, ownKeys: trap }),
  { ...grantedElement, get elementIdentifier() { throw new Error('unreadable selection'); } },
];
for (const [name, run] of Object.entries(selectionEntries)) {
  test(`${name}: invalid selection forms`, () => {
    for (const value of invalidSelections) assert.throws(() => run(value), selectionError);
  });
}

// Grants in ES256 credentials are in historical-v2-refused-inputs.test.mjs, which holds the signing for v2.
test('deferred verification selects a grant on a merged ES256 credential without one', () => {
  const selected = verifyIssuerSignedDeferred(historicalCredential, { ...historicalOptions, grantedElement });
  assert.equal(selected.elementGranted, false);
  assert.equal(selected.reason, 'MDOC_CLASSICAL_S2_PENDING');
  const old = verifyIssuerSignedDeferred(historicalCredential, historicalOptions);
  assert(!Object.hasOwn(old, 'elementGranted'));
  const { elementGranted, ...unchanged } = selected;
  assert.deepEqual(unchanged, old);
  for (const read of Object.values(readers))
    assert.equal(read(historicalCredential, { ...historicalOptions, grantedElement }).elementGranted, false);
});

test('a selection passed by position is checked like the option', () => {
  const reserved = { namespace: HOLDER_APPROVAL_NAMESPACE, elementIdentifier: 'document_approval' };
  for (const run of [
    () => verifySelectedIssuerSigned(plain, pinned, reserved),
    () => verifySelectedIssuerSignedDeferred(historicalCredential, historicalOptions, reserved),
    () => verifySignedDocumentPart(document, signature, plain, complete, false, {}, reserved),
  ]) assert.throws(run, selectionError);
});

test('deferred holder authentication keeps the selection on a merged ES256 proof', () => {
  const base = historical;
  const read = grant => verifyHolderAuthentication(Buffer.from(base.deviceSigned, 'hex'), Buffer.from(base.credential, 'hex'), {
    certificate: Buffer.from(base.certificate, 'hex'), issuerKey: new X509Certificate(Buffer.from(base.certificate, 'hex')).publicKey,
    sessionTranscript: Buffer.from(base.sessionTranscript, 'hex'), at: base.stateTime, profileID: base.profileID,
    allowLegacyClassical: true, historicalS2: 'DEFERRED_V2', classicalDeadlines: { 'ecdsa-p256': base.stateTime + 1 },
    ...(grant ? { grantedElement: grant } : {}),
  }).issuerFacts;
  assert.equal(read(grantedElement).elementGranted, false);
  assert.equal(read(grantedElement).reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert(!Object.hasOwn(read(), 'elementGranted'));
});

function changingSelection() {
  const reads = { option: 0, namespace: 0, element: 0 };
  const value = Object.create(null);
  Object.defineProperties(value, {
    namespace: { configurable: true, get: () => ++reads.namespace === 1 ? grantedElement.namespace : otherNamespace.namespace },
    elementIdentifier: { configurable: true, get: () => ++reads.element === 1 ? grantedElement.elementIdentifier : otherElement.elementIdentifier },
  });
  return {
    reads, value,
    add(options) {
      return Object.defineProperty(options, 'grantedElement', { configurable: true, get: () => ++reads.option === 1 ? value : otherElement });
    },
  };
}

for (const [name, read, credential, options] of [
  ...Object.entries(readers).map(([name, read]) => [name, read, issued, pinned]),
  ['verifyIssuerSignedDeferred', verifyIssuerSignedDeferred, historicalCredential, historicalOptions],
]) {
  test(`${name}: selects once after credential byte limits and before other option getters`, () => {
    const changing = changingSelection();
    const config = changing.add({ ...options, get issuerKey() {
      Object.defineProperty(changing.value, 'elementIdentifier', { value: 'replacement' });
      return options.issuerKey;
    } });
    assert.throws(() => read(Buffer.alloc(8 * 1024 * 1024 + 1), config), { code: 'CBOR_SIZE' });
    assert.equal(changing.reads.option, 0);
    assert.equal(read(credential, config).elementGranted, credential === issued);
    assert.deepEqual(changing.reads, { option: 1, namespace: 1, element: 1 });
    assert.throws(() => read(encode(null), { ...options, grantedElement: false }), selectionError);
  });
}

test('issuance reads the selection once and finish retains it', () => {
  for (const entry of [prepareIssuerSigned, issueIssuerSigned]) {
    const changing = changingSelection();
    const namespaces = new Map(Object.entries(fixture.issuance.namespaces));
    namespaces[Symbol.iterator] = function () {
      Object.defineProperty(changing.value, 'namespace', { value: otherNamespace.namespace });
      return Map.prototype[Symbol.iterator].call(this);
    };
    const options = { ...fixture.issuance, namespaces,
      ...(entry === issueIssuerSigned ? { privateKey: fixture.issuer.privateKey } : {}) };
    const result = entry(changing.add(options));
    const credential = entry === prepareIssuerSigned ? fixture.finish(result) : result;
    assert.deepEqual(keyAuthorizationsOf(credential), grant(grantedElement));
    assert.deepEqual(changing.reads, { option: 1, namespace: 1, element: 1 });
  }
});

test('issuance refuses both options and gives an invalid holder approval value priority', () => {
  for (const issue of [fixture.prepare, fixture.write]) {
    assert.throws(() => issue({ grantedElement, holderApproval: approval }), selectionError);
    assert.throws(() => issue({ grantedElement: false, holderApproval: false }),
      { code: 'MDOC_HOLDER_APPROVAL_MODE', overall: 'UNSUPPORTED' });
  }
});

test('issuer authentication still precedes judgment of the selected grant', () => {
  const value = decode(fixture.withAuthorization(grant(otherElement)));
  value.get('issuerAuth')[3][0] ^= 1;
  for (const read of Object.values(readers))
    assert.throws(() => read(encode(value), { ...pinned, grantedElement }), { code: 'COSE_SIGNATURE', overall: 'INVALID' });
});

const docPrepared = prepareDocumentSignature(document, {
  credential: plain, publicKey: fixture.documentKey.publicKey, credentialCheck: NOT_CHECKED,
});
const signature = docPrepared.finish(sign(null, docPrepared.tbs, fixture.documentKey.privateKey));
const holderPrepared = prepareHolderAuthentication(transcript, {
  holderPublicKey: fixture.holder.publicKey, credentialCheck: NOT_CHECKED,
});
const deviceSigned = holderPrepared.finish(sign(null, holderPrepared.tbs, fixture.holder.privateKey));
const response = makeDeviceResponse({ credential: plain, deviceSigned });
const documentOptions = { credential: plain, publicKey: fixture.documentKey.publicKey };
const presentationOptions = { ...complete, sessionTranscript: transcript };

const refused = {
  verifyIssuerSignedForApproval: () => verifyIssuerSignedForApproval(plain, { ...pinned, grantedElement }),
  verifyDocumentSignature: () => verifyDocumentSignature(signature, document, { ...documentOptions, grantedElement }),
  verifySignedDocumentForApproval: () => verifySignedDocumentForApproval(document, signature, plain, { ...complete, grantedElement }),
  verifySignedDocumentPart: () => verifySignedDocumentPart(document, signature, plain, { ...complete, grantedElement }, false, {}),
  prepareDocumentSignature: () => prepareDocumentSignature(document, { ...documentOptions, credentialCheck: NOT_CHECKED, grantedElement }),
  prepareHolderAuthentication: () => prepareHolderAuthentication(transcript, { holderPublicKey: fixture.holder.publicKey,
    credentialCheck: NOT_CHECKED, grantedElement }),
  certifiedKeys: () => certifiedKeys(plain, { ...complete, grantedElement }, {}),
  readDeviceResponse: () => readDeviceResponse(response, { grantedElement }),
  makeDeviceResponse: () => makeDeviceResponse({ credential: plain, deviceSigned, grantedElement }),
};
for (const [name, run] of Object.entries(refused))
  test(`${name}: refuses a selection`, () => assert.throws(run, modeError));

test('a refusal of a selection comes after the byte checks and before every policy call', () => {
  let calls = 0;
  const counting = { ...complete, grantedElement: false,
    authorizeIssuer: () => { calls++; return { overall: 'VALID' }; },
    resolveStatus: ({ statusAlgorithm }) => { calls++; return { overall: 'VALID', status: 'GOOD', algorithm: statusAlgorithm }; } };
  for (const run of [
    () => verifySigningCredential(plain, counting),
    () => verifySignedDocument(document, signature, plain, counting),
    () => verifyPresentedSignedDocument(document, signature, plain, deviceSigned, transcript, counting),
  ]) assert.throws(run, selectionError);
  assert.equal(calls, 0);
  const large = Buffer.alloc(8 * 1024 * 1024 + 1);
  for (const run of [
    () => verifySigningCredential(large, counting),
    () => verifySignedDocument(document, signature, large, counting),
    () => verifyHolderAuthentication(deviceSigned, large, { ...presentationOptions, grantedElement }),
    () => readDeviceResponse(large, { grantedElement }),
  ]) assert.throws(run, { code: 'CBOR_SIZE' });
});

test('an undefined selection is no selection', () => {
  for (const read of Object.values(readers)) {
    assert.deepEqual(read(plain, { ...pinned, grantedElement: undefined }), read(plain, pinned));
    assert.throws(() => read(issued, { ...pinned, grantedElement: undefined }), extension);
  }
  for (const credential of [fixture.write({ grantedElement: undefined }), fixture.finish(fixture.prepare({ grantedElement: undefined }))])
    assert.equal(keyAuthorizationsOf(credential), undefined);
});

test('the exact grant does not admit another unselected member', () => {
  const value = decode(issued), auth = value.get('issuerAuth');
  for (const add of [mso => mso.set('other', 1), mso => mso.get('deviceKeyInfo').set('other', 1),
    mso => mso.get('deviceKeyInfo').set('keyInfo', new Map([[1, 1]])), mso => mso.get('validityInfo').set('other', 1)]) {
    const mso = unembed(decode(auth[2]));
    add(mso);
    const payload = encode(embedded(mso));
    const changed = encode(new Map([...value, ['issuerAuth', [auth[0], auth[1], payload,
      sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), payload]), fixture.issuer.privateKey)]]]));
    for (const read of Object.values(readers)) assert.throws(() => read(changed, { ...pinned, grantedElement }), extension);
  }
});

test('every full entry refuses an invalid selection', () => {
  const proof = { credential: plain, signature, device: deviceSigned };
  for (const selection of invalidSelections) {
    const options = { ...complete, grantedElement: selection,
      authorizeIssuer: () => assert.fail('issuer policy called for an invalid selection'),
      resolveStatus: () => assert.fail('status policy called for an invalid selection') };
    for (const run of fullGrantCalls(proof, options))
      assert.deepEqual(observed(run), { overall: 'INVALID', reason: 'MDOC_GRANT_SELECTION' });
  }
});

test('closed option lists keep their existing refusal', () => {
  assert.throws(() => openid4vpSessionTranscript({ clientId: 'client', nonce: 'nonce', encryptionKeyThumbprint: null,
    responseUri: 'https://issuer.example/response', grantedElement }), { code: 'MDOC_OPENID4VP_SESSION' });
  assert.throws(() => makeDocumentApprovalRequest({ credentialIds: ['credential'], document, grantedElement }),
    { code: 'MDOC_TRANSACTION_DATA' });
});

test('without a selection the grant stays an unsupported extension', () => {
  assert.throws(() => verifyIssuerSignedForApproval(issued, pinned), extension);
  assert.throws(() => verifySigningCredential(issued, complete), extension);
  assert.throws(() => verifyHolderAuthentication(deviceSigned, issued, presentationOptions), extension);
  assert.throws(() => readCertifiedKeys({ ...checked, credential: issued }), extension);
  assert.throws(() => prepareDocumentSignature(document, { ...documentOptions, credential: issued, credentialCheck: checked }), extension);
  assert.throws(() => prepareHolderAuthentication(transcript, { holderPublicKey: fixture.holder.publicKey,
    credentialCheck: { ...checked, credential: issued } }), extension);
  const expected = { overall: 'UNSUPPORTED', reason: extension.code };
  assert.deepEqual(evaluateSignedDocument(document, signature, issued, complete), expected);
  assert.deepEqual(evaluatePresentedSignedDocument(document, signature, issued, deviceSigned, transcript, complete), expected);
});

function observed(run) {
  try {
    const value = run(), facts = value.issuerFacts ?? value;
    return value.reason ? { overall: value.overall, reason: value.reason } : {
      overall: value.overall ?? 'RETURNED',
      ...(Object.hasOwn(facts, 'elementGranted') ? { elementGranted: facts.elementGranted } : {}),
    };
  } catch (error) {
    if (!error.overall || !error.code) throw error;
    return { overall: error.overall, reason: error.code };
  }
}

function fullGrantProofs(fixture, profileID, credential) {
  const prepared = prepareDocumentSignature(document, {
    credential, publicKey: fixture.documentKey.publicKey, credentialCheck: NOT_CHECKED,
  });
  const signature = prepared.finish(sign(null, prepared.tbs, fixture.documentKey.privateKey));
  const holder = prepareHolderAuthentication(transcript, {
    profileID, holderPublicKey: fixture.holder.publicKey, credentialCheck: NOT_CHECKED,
  });
  return { credential, signature, device: holder.finish(sign(null, holder.tbs, fixture.holder.privateKey)) };
}

function fullGrantCalls({ credential, signature, device }, options) {
  return [
    () => verifyPresentedSignedDocument(document, signature, credential, device, transcript, options),
    () => evaluatePresentedSignedDocument(document, signature, credential, device, transcript, options),
    () => verifySignedDocument(document, signature, credential, options),
    () => evaluateSignedDocument(document, signature, credential, options),
    () => verifySigningCredential(credential, options),
    () => verifyHolderAuthentication(device, credential, { ...options, sessionTranscript: transcript }),
  ];
}

const grantEntryNames = ['verifyPresentedSignedDocument', 'evaluatePresentedSignedDocument',
  'verifySignedDocument', 'evaluateSignedDocument', 'verifySigningCredential', 'verifyHolderAuthentication'];
const grantFaults = ['none', 'issuer signature', 'item digest', 'document signature', 'holder signature',
  'missing status', 'revoked status', 'issuer signature and missing status',
  'document signature and missing status', 'holder signature and missing status'];
const grantVerdicts = {
  V: { overall: 'VALID' }, F: { overall: 'RETURNED' },
  I: { overall: 'INVALID', reason: 'COSE_SIGNATURE' }, G: { overall: 'INVALID', reason: 'MDOC_DIGEST' },
  D: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' }, H: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' },
  M: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' }, R: { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' },
  U: { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' }, B: { overall: 'INVALID', reason: 'MDOC_FIELDS' },
};
const grantTable = {
  none: ['VVVVVF', 'IIIIII', 'GGGGGG', 'DDDD--', 'HH---H', 'MMMMM-', 'RRRRR-', 'IIIII-', 'DDDD--', 'HH----'],
  exact: ['VVVVVF', 'IIIIII', 'GGGGGG', 'DDDD--', 'HH---H', 'MMMMM-', 'RRRRR-', 'IIIII-', 'DDDD--', 'HH----'],
  another: ['UUUUUU', 'IIIIII', 'GGGGGG', 'UUUU--', 'UU---U', 'UUUUU-', 'UUUUU-', 'IIIII-', 'UUUU--', 'UU----'],
  malformed: ['BBBBBB', 'IIIIII', 'GGGGGG', 'BBBB--', 'BB---B', 'BBBBB-', 'BBBBB-', 'IIIII-', 'BBBB--', 'BB----'],
};

function corruptGrantProof(value, signature) {
  const decoded = decode(value);
  signature(decoded)[0] ^= 1;
  return encode(decoded);
}

function grantFaultProofs(fixture, profileID, credential, fault) {
  if (fault.startsWith('issuer signature'))
    credential = corruptGrantProof(credential, decoded => decoded.get('issuerAuth')[3]);
  if (fault === 'item digest') {
    const decoded = decode(credential), items = decoded.get('nameSpaces').get(SIGNING_NAMESPACE);
    const changed = unembed(items[0]);
    changed.set('elementValue', 'Changed after signing');
    items[0] = embedded(changed);
    credential = encode(decoded);
  }
  const proof = fullGrantProofs(fixture, profileID, credential);
  if (fault.startsWith('document signature')) proof.signature = corruptGrantProof(proof.signature, cose => cose[3]);
  if (fault.startsWith('holder signature')) proof.device = corruptGrantProof(proof.device, decoded =>
    decoded.get('deviceAuth').get('deviceSignature')[3]);
  return proof;
}

function grantStatusOptions(fixture, fault) {
  if (fault.includes('missing status'))
    return { ...fixture.complete, resolveStatus: () => ({ overall: 'INDETERMINATE', status: 'MISSING' }) };
  if (fault === 'revoked status')
    return { ...fixture.complete, resolveStatus: () => ({ overall: 'INVALID', status: 'REVOKED' }) };
  return fixture.complete;
}

for (const [profile, fixture] of suites) {
  const profileID = fixture.complete.profileID;
  const credentials = {
    none: fixture.plain,
    exact: fixture.write({ grantedElement }),
    another: fixture.write({ grantedElement: otherElement }),
    malformed: fixture.withAuthorization(authorization([[grantedElement.namespace, grantedElement.elementIdentifier]])),
  };
  for (const [authorizationKind, credential] of Object.entries(credentials)) {
    for (const [index, fault] of grantFaults.entries()) {
      const proof = grantFaultProofs(fixture, profileID, credential, fault);
      const calls = fullGrantCalls(proof, { ...grantStatusOptions(fixture, fault), grantedElement });
      for (const [entry, code] of [...grantTable[authorizationKind][index]].entries()) {
        if (code === '-') continue;
        test(`${profile} full grant table: ${authorizationKind}, ${fault}, ${grantEntryNames[entry]}`, () => {
          const expected = ['V', 'F'].includes(code)
            ? { ...grantVerdicts[code], elementGranted: authorizationKind === 'exact' } : grantVerdicts[code];
          assert.deepEqual(observed(calls[entry]), expected);
        });
      }
    }
  }

  test(`${profile} exact grant checks the wrong holder signature even with missing status`, () => {
    const proof = grantFaultProofs(fixture, profileID, credentials.exact, 'holder signature');
    const [present] = fullGrantCalls(proof, { ...grantStatusOptions(fixture, 'missing status'), grantedElement });
    assert.deepEqual(observed(present), grantVerdicts.H);
  });

  test(`${profile} a different grant stops before document or holder signatures, including with missing status`, () => {
    for (const fault of ['document signature', 'holder signature', 'document signature and missing status', 'holder signature and missing status']) {
      const proof = grantFaultProofs(fixture, profileID, credentials.another, fault);
      const [present] = fullGrantCalls(proof, { ...grantStatusOptions(fixture, fault), grantedElement });
      assert.deepEqual(observed(present), grantVerdicts.U);
    }
  });

  test(`${profile} holder approval keeps precedence over the grant selection`, () => {
    const proof = fullGrantProofs(fixture, profileID, credentials.exact);
    const holderMode = { overall: 'UNSUPPORTED', reason: 'MDOC_HOLDER_APPROVAL_MODE' };
    for (const holderApproval of [approval, false]) for (const selection of [grantedElement, false]) {
      const options = { ...fixture.complete, holderApproval, grantedElement: selection };
      for (const [index, run] of fullGrantCalls(proof, options).entries())
        assert.deepEqual(observed(run), holderApproval === approval && index < 2
          ? { overall: 'UNSUPPORTED', reason: 'MDOC_GRANT_SELECTION_MODE' } : holderMode);
    }
  });

  test(`${profile} a granted device element is unsupported with GOOD status and does not replace MISSING`, () => {
    const proof = fullGrantProofs(fixture, profileID, credentials.exact), device = decode(proof.device);
    const cose = device.get('deviceAuth').get('deviceSignature');
    const names = embedded(new Map([[grantedElement.namespace, new Map([[grantedElement.elementIdentifier, 'value']])]]));
    device.set('nameSpaces', names);
    const payload = encode(embedded(['DeviceAuthentication', decode(transcript), SIGNING_DOCTYPE, names]));
    cose[3] = sign(null, encode(['Signature1', cose[0], Buffer.alloc(0), payload]), fixture.holder.privateKey);
    for (const [status, expected] of [
      ['none', { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_NAMESPACES_UNSUPPORTED' }],
      ['missing status', grantVerdicts.M],
    ]) {
      const [present] = fullGrantCalls({ ...proof, device: encode(device) }, { ...grantStatusOptions(fixture, status), grantedElement });
      assert.deepEqual(observed(present), expected);
    }
  });

  test(`${profile} the presentation keeps the selection when policy changes the caller option`, () => {
    const proof = fullGrantProofs(fixture, profileID, credentials.exact);
    const snapshot = changingSelection();
    const options = snapshot.add({ ...fixture.complete, authorizeIssuer() {
      Object.defineProperty(options, 'grantedElement', { value: otherElement });
      return { overall: 'VALID' };
    } });
    assert.deepEqual(observed(fullGrantCalls(proof, options)[0]), { overall: 'VALID', elementGranted: true });
    assert.deepEqual(snapshot.reads, { option: 1, namespace: 1, element: 1 });
  });

  test(`${profile} the credential keeps the selection when the stateTime getter changes it`, () => {
    const selection = { ...grantedElement };
    const options = { ...fixture.complete, grantedElement: selection,
      get stateTime() { selection.elementIdentifier = otherElement.elementIdentifier; return fixture.complete.stateTime; } };
    assert.deepEqual(observed(() => verifySigningCredential(credentials.exact, options)), { overall: 'VALID', elementGranted: true });
  });
}

for (const [profile, fixture] of suites) {
  const profileID = fixture.complete.profileID;
  const credentials = {
    none: fixture.plain,
    exact: fixture.write({ grantedElement }),
    another: fixture.write({ grantedElement: otherElement }),
    malformed: fixture.withAuthorization(authorization([[grantedElement.namespace, grantedElement.elementIdentifier]])),
  };
  function checks(credential, check) {
    return [
      () => prepareDocumentSignature(document, { credential, publicKey: fixture.documentKey.publicKey, credentialCheck: check }),
      () => prepareHolderAuthentication(transcript, { profileID, holderPublicKey: fixture.holder.publicKey,
        credentialCheck: { ...check, credential } }),
      () => readCertifiedKeys({ ...check, credential }),
    ];
  }
  for (const [kind, credential] of Object.entries(credentials)) for (const selected of [false, true]) {
    test(`${profile} checked grant: ${kind}, ${selected ? 'selected' : 'unselected'}`, () => {
      const runs = checks(credential, { ...fixture.checked, ...(selected ? { grantedElement } : {}) });
      const expected = { none: 'F', exact: selected ? 'F' : 'U', another: 'U', malformed: 'B' }[kind];
      for (const [i, run] of runs.entries())
        assert.deepEqual(observed(run), expected === 'F' && i === 2 && selected
          ? { ...grantVerdicts.F, elementGranted: kind === 'exact' } : grantVerdicts[expected]);
    });
  }
  test(`${profile} a selection does not admit the approval grant before a signature`, () => {
    const approving = fixture.write({ holderApproval: approval });
    assert.equal(readCertifiedKeys({ ...fixture.checked, credential: approving }).holderApprovalGranted, true);
    for (const run of checks(approving, { ...fixture.checked, grantedElement })) assert.throws(run, extension);
  });
  test(`${profile} certified keys come with both holder facts`, () => {
    const keys = readCertifiedKeys({ ...fixture.checked, credential: credentials.none, grantedElement });
    assert.deepEqual(Object.keys(keys), ['documentPublicKey', 'holderPublicKey', 'holderApprovalGranted', 'elementGranted']);
    assert.equal(keys.holderApprovalGranted, false);
    const der = key => key.export({ type: 'spki', format: 'der' });
    assert.deepEqual(der(keys.documentPublicKey), der(fixture.documentKey.publicKey));
    assert.deepEqual(der(keys.holderPublicKey), der(fixture.holder.publicKey));
    assert.throws(() => certifiedKeys(credentials.none, {}, {}, { namespace: HOLDER_APPROVAL_NAMESPACE,
      elementIdentifier: 'document_approval' }), selectionError);
  });
  test(`${profile} checked grant keeps the selection when the profile getter changes it`, () => {
    const selection = { ...grantedElement };
    const options = { ...fixture.checked, credential: credentials.exact, grantedElement: selection,
      get profileID() { selection.elementIdentifier = otherElement.elementIdentifier; return profileID; } };
    assert.deepEqual(observed(() => readCertifiedKeys(options)), { overall: 'RETURNED', elementGranted: true });
    for (const run of checks(credentials.none, { ...fixture.checked, grantedElement: false }))
      assert.throws(run, selectionError);
  });
}

for (const [profile, fixture] of suites) test(`${profile} each full entry reads the selection and its members once`, () => {
  const proof = fullGrantProofs(fixture, fixture.complete.profileID, fixture.write({ grantedElement }));
  for (const index of grantEntryNames.keys()) {
    const reads = { option: 0, namespace: 0, element: 0 };
    const selection = Object.defineProperties({}, {
      namespace: { enumerable: true, get: () => (reads.namespace++, grantedElement.namespace) },
      elementIdentifier: { enumerable: true, get: () => (reads.element++, grantedElement.elementIdentifier) },
    });
    const options = Object.defineProperty({ ...grantStatusOptions(fixture, 'none') }, 'grantedElement',
      { enumerable: false, get: () => (reads.option++, selection) });
    // The holder entry also needs the transcript in the same object, so that the getter stays.
    const run = index === 5 ? () => verifyHolderAuthentication(proof.device, proof.credential,
      Object.assign(options, { sessionTranscript: transcript })) : fullGrantCalls(proof, options)[index];
    assert.equal(observed(run).elementGranted, true, grantEntryNames[index]);
    assert.deepEqual(reads, { option: 1, namespace: 1, element: 1 }, grantEntryNames[index]);
  }
});

const savedGrant = JSON.parse(readFileSync(new URL('../vectors/pqc-presented-grant.json', import.meta.url)));
for (const entry of savedGrant.cases) test(entry.id, () => {
  const input = { ...savedGrant.base, ...savedGrant.profiles[entry.suite], ...entry };
  const bytes = key => Buffer.from(input[key], 'hex');
  const certificate = bytes('certificate');
  const issuerKey = new X509Certificate(certificate).publicKey;
  const trustAnchorCertificate = bytes('trustAnchorCertificate');
  const root = new X509Certificate(trustAnchorCertificate);
  const options = { certificate, issuerKey, trustAnchorCertificate, profileID: input.profileID,
    stateTime: input.stateTime, knowledgeTime: input.knowledgeTime, grantedElement: input.grantedElement,
    statusEvidence: input.statusEvidence ?? undefined,
    authorizeIssuer: request => ({
      overall: request.issuer === input.issuer && request.purpose === 'DOCUMENT_SIGN' &&
        root.ca && root.verify(root.publicKey) && new X509Certificate(request.certificate).verify(root.publicKey)
        ? 'VALID' : 'INVALID',
    }),
    resolveStatus: request => verifyPqStatusToken(request, { selectedURI: input.statusURI }),
  };
  assert.deepEqual(observed(() => evaluatePresentedSignedDocument(bytes('document'), bytes('signature'),
    bytes('credential'), bytes('deviceSigned'), bytes('sessionTranscript'), options)), entry.expected);
});
