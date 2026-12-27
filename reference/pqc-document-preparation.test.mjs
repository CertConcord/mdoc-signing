import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, createSecretKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE, verifySignedDocument } from './base.mjs';
import { decode, get, Tag, unembed } from './cbor.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { document: savedDocument, profiles, cases } = load('pqc-document-preparation');
const bytes = value => Buffer.from(value, 'hex'), document = bytes(savedDocument);
const keyOf = der => createPublicKey({ key: der, type: 'spki', format: 'der' });
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const VALID = { overall: 'VALID' }, option = { overall: 'INVALID', reason: 'MDOC_CREDENTIAL_CHECK_OPTION' };
const notCalled = () => assert.fail('preparation calls no policy');
const callbacks = { authorizeIssuer: notCalled, resolveStatus: notCalled, authorizeStatusIssuer: notCalled };
const signatureOf = signature => { const value = decode(signature); return (value instanceof Tag ? value.value : value)[3]; };
const present = value => Object.fromEntries(Object.entries(value).filter(([, member]) => member !== undefined));
function inputOf(entry) {
  const profile = profiles[entry.profile], certificate = bytes(profile.certificates[entry.certificate]);
  const { docType, statusReference, statusTrustPoint, documentPayload } = entry, digested = entry.documentInput === 'DIGEST';
  const check = present({ profileID: profile.profileID, certificate, trustAnchorCertificate: bytes(profile.certificates[entry.trustAnchor]),
    issuerKey: entry.issuerKey ? keyOf(bytes(profile.keys[entry.issuerKey])) : new X509Certificate(certificate).publicKey,
    at: entry.at, docType, statusReference, statusTrustPoint });
  return { check, credential: bytes(profile.credentials[entry.credential]), selected: digested ? undefined : document,
    options: { credential: bytes(profile.credentials[entry.credential]), publicKey: keyOf(bytes(profile.keys[entry.key])), ...callbacks,
      ...present({ documentPayload }), ...(digested ? { documentDigest: createHash('sha512').update(document).digest() } : {}) } };
}
const find = id => cases.find(entry => entry.id === 'pqc-document-preparation-' + id);

for (const entry of cases) test('PQ document preparation: ' + entry.id, () => {
  const { check, credential, selected, options } = inputOf(entry), signature = bytes(entry.signature), { at, ...shared } = check;
  const { issuer } = profiles[entry.profile], time = entry.stateTime ?? at, status = entry.status ?? 'GOOD';
  assert.deepEqual(failure(() => verifySignedDocument(document, signature, credential, { ...shared, stateTime: time, knowledgeTime: time,
    ...present({ documentPayload: entry.documentPayload }),
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer && entry.authorized !== false ? 'VALID' : 'INVALID' }),
    resolveStatus: request => ({ status, overall: status === 'GOOD' ? 'VALID' : 'INVALID', algorithm: request.statusAlgorithm }) })), entry.expected);
  // With NOT_CHECKED, preparation accepts the same input.
  const plain = prepareDocumentSignature(selected, { ...options, credentialCheck: 'NOT_CHECKED' });
  assert.deepEqual(plain.finish(signatureOf(signature)), signature);
  // With it, a refused input returns nothing to sign, and an accepted one the same bytes.
  let prepared;
  assert.deepEqual(failure(() => { prepared = prepareDocumentSignature(selected, { ...options, credentialCheck: check }); }), entry.preparation ?? entry.expected);
  if ((entry.preparation ?? entry.expected).overall !== 'VALID') return assert.equal(prepared, undefined);
  assert.deepEqual(prepared.tbs, plain.tbs);
  assert.deepEqual(prepared.finish(signatureOf(signature)), signature);
});

// The complete entries accept these saved documents, with every status form and holder approval, in the test of that file.
test('PQ document preparation: every saved document of the issuer vectors passes the check', () => {
  const { base, profiles: source, cases: saved } = load('pqc-issuer-preparation'), issued = saved.filter(entry => entry.credential && entry.signature);
  assert(issued.some(entry => entry.holderApproval && entry.statusList?.certificate) && issued.some(entry => entry.profile === 'pq87'));
  for (const entry of issued) {
    const { certificates, profileID } = source[entry.profile], credential = bytes(entry.credential), certificate = bytes(certificates[entry.certificate]);
    const items = get(decode(credential), 'nameSpaces').get(SIGNING_NAMESPACE).map(unembed);
    const publicKey = keyOf(items.find(item => item.get('elementIdentifier') === 'signing_key').get('elementValue'));
    const wanted = entry.statusList ?? entry.identifierList;
    const credentialCheck = present({ profileID, certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(certificates.root),
      at: base.validFrom, statusReference: entry.statusList ? 'MSO' : entry.identifierList ? 'MSO_IDENTIFIER_LIST' : undefined,
      statusTrustPoint: wanted?.certificate ? 'MSO' : undefined });
    const signature = bytes(entry.signature);
    assert.deepEqual(prepareDocumentSignature(bytes(base.document), { credential, publicKey, credentialCheck }).finish(signatureOf(signature)), signature, entry.id);
  }
});

test('PQ document preparation: with NOT_CHECKED, names of the members of the check have no effect', () => {
  const { check, options: given } = inputOf(find('v3-control')), options = { ...given, credentialCheck: 'NOT_CHECKED' };
  const plain = prepareDocumentSignature(document, options).tbs;
  const unread = Object.fromEntries([...Object.keys(check), 'docType', 'statusReference', 'statusTrustPoint'].map(name => [name, { get: () => assert.fail('not read') }]));
  assert.deepEqual(prepareDocumentSignature(document, Object.defineProperties({ ...options }, unread)).tbs, plain);
  assert.deepEqual(prepareDocumentSignature(document, { ...options, ...check, profileID: 'other' }).tbs, plain);
  for (const absent of [given, { ...given, credentialCheck: undefined }])
    assert.deepEqual(failure(() => prepareDocumentSignature(document, absent)), { overall: 'INVALID', reason: 'MDOC_CREDENTIAL_CHECK_REQUIRED' });
});

test('PQ document preparation: the form of the check is judged before every other input', () => {
  const { check, options } = inputOf(find('v3-control')), refuses = (credentialCheck, expected = option) => {
    assert.deepEqual(failure(() => prepareDocumentSignature(document, { ...options, credentialCheck })), expected);
    assert.deepEqual(failure(() => prepareDocumentSignature(null, { credentialCheck })), expected);
  };
  const trap = () => assert.fail('no trap runs'), revoked = Proxy.revocable({}, {});
  revoked.revoke();
  const traps = Object.fromEntries(['ownKeys', 'get', 'has', 'getPrototypeOf', 'getOwnPropertyDescriptor'].map(name => [name, trap]));
  for (const value of [null, true, 0, 'fixture', 1n, Symbol('fixture'), () => {}, [], {}, new Proxy(check, {}), new Proxy(check, traps), revoked.proxy]) refuses(value);
  for (const name of ['authorizeIssuer', 'resolveStatus', 'namespace', 'documentKeyMode', 'stateTime', 'knowledgeTime', 'profileId', '', Symbol('at')])
    for (const enumerable of [true, false]) refuses(Object.defineProperty({ ...check }, name, { enumerable, get: () => assert.fail('the value is not read') }));
  for (const name of ['profileID', 'certificate', 'issuerKey', 'trustAnchorCertificate', 'at']) {
    const { [name]: _, ...rest } = check;
    refuses(rest);
    refuses({ ...check, [name]: undefined });
  }
  for (const name of ['certificate', 'trustAnchorCertificate']) for (const value of [null, 'fixture', [1], new ArrayBuffer(4)]) refuses({ ...check, [name]: value });
  for (const issuerKey of [null, {}, spkiLike(check.issuerKey), createSecretKey(Buffer.alloc(32))]) refuses({ ...check, issuerKey });
  for (const profileID of ['MDOC-SIGNING-PERSON-PQ-v2', 'MDOC-SIGNING-PERSON-DEVICE-v2', 'MDOC-SIGNING-PERSON-ASSOCIATED-v2', 'other', '', null, 0, [BASE_PROFILE]])
    refuses({ ...check, profileID }, { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' });
});
const spkiLike = key => ({ type: 'public', asymmetricKeyType: key.asymmetricKeyType, export: value => key.export(value) });

test('PQ document preparation: the time is a nonnegative integer that the caller gives', () => {
  const { check, options } = inputOf(find('v3-control'));
  for (const at of [-1, 0.5, NaN, String(check.at), BigInt(check.at), null, new Date(check.at * 1000)])
    assert.deepEqual(failure(() => prepareDocumentSignature(document, { ...options, credentialCheck: { ...check, at } })), { overall: 'INVALID', reason: 'MDOC_VALIDATION_TIME' });
});

test('PQ document preparation: optional members with the value undefined are absent, and the check keeps its first values', () => {
  const { check, options } = inputOf(find('v3-control')), plain = prepareDocumentSignature(document, { ...options, credentialCheck: 'NOT_CHECKED' }).tbs;
  const credentialCheck = { ...check, docType: undefined, statusReference: undefined, statusTrustPoint: undefined };
  assert.deepEqual(failure(() => prepareDocumentSignature(document, { ...options, credentialCheck })), VALID);
  // Iterating the required headers runs caller code after the check was read.
  const requiredProtectedHeaders = new Map(), certificate = Buffer.from(check.certificate), anchor = Buffer.from(check.trustAnchorCertificate);
  const changing = { ...check, certificate, trustAnchorCertificate: anchor };
  Object.defineProperty(requiredProtectedHeaders, Symbol.iterator, { value: () => {
    certificate.fill(0); anchor.fill(0); changing.at = -1; options.credential.fill(0);
    return [][Symbol.iterator]();
  } });
  assert.deepEqual(prepareDocumentSignature(document, { ...options, requiredProtectedHeaders, credentialCheck: changing }).tbs, plain);
});

test('PQ document preparation: an input that is refused without the check keeps its result', () => {
  const { check, options } = inputOf(find('v3-purpose-other')), credentialCheck = check;
  for (const [selected, changes] of [[null, {}], [document, { credential: 'fixture' }], [document, { publicKey: undefined }],
    [document, { requiredProtectedHeaders: new Map([[1, -49]]) }], [document, { documentPayload: 'OTHER' }],
    [document, { requiredProtectedHeaders: new Map([['fixture', Buffer.alloc(8 * 2 ** 20)]]) }]]) {
    const plain = failure(() => prepareDocumentSignature(selected, { ...options, ...changes }));
    assert.notEqual(plain.overall, 'VALID');
    assert.deepEqual(failure(() => prepareDocumentSignature(selected, { ...options, ...changes, credentialCheck })), plain);
  }
});
