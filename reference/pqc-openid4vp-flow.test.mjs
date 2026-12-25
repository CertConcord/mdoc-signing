import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, createSecretKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { types } from 'node:util';
import { inspectIssuerSigned, prepareDocumentSignature, readCertifiedKeys, SIGNING_NAMESPACE } from './base.mjs';
import { decode, get, Tag, unembed } from './cbor.mjs';
import { readDeviceResponse } from './device-response.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication } from './holder-auth.mjs';
import { openid4vpSessionTranscript } from './openid4vp-session.mjs';
import { makeDocumentApprovalRequest, readDocumentApprovalRequest } from './openid4vp-transaction.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { base, profiles, flows, cases } = load('pqc-openid4vp-flow'), { now } = base;
const bytes = value => Buffer.from(value, 'hex'), document = bytes(base.document), sha512 = value => createHash('sha512').update(value).digest();
const spki = key => key.export({ type: 'spki', format: 'der' }), keyOf = value => createPublicKey({ key: bytes(value), type: 'spki', format: 'der' });
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), option = invalid('MDOC_CREDENTIAL_CHECK_OPTION');
const present = value => Object.fromEntries(Object.entries(value).filter(([, member]) => member !== undefined));
const signatureOf = signature => { const value = decode(signature); return (value instanceof Tag ? value.value : value)[3]; };
function pinnedOf({ profile, certificate: id, statusReference }) {
  const { profileID, certificates } = profiles[profile], certificate = bytes(certificates[id]);
  return present({ profileID, certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(certificates.root), statusReference });
}
const checkOf = flow => ({ ...pinnedOf(flow), credential: bytes(profiles[flow.profile].credentials[flow.credential]), at: now });

for (const [id, flow] of Object.entries(flows)) test('PQ OpenID4VP flow, holder and document signer: ' + id, () => {
  const { documentKey, holderKey } = profiles[flow.profile], check = checkOf(flow), { credential, ...rest } = check, { documentPayload } = flow;
  assert.equal(makeDocumentApprovalRequest({ credentialIds: ['signer'], document, documentPayload }), flow.approvalRequest);
  const request = readDocumentApprovalRequest(flow.approvalRequest);
  assert.deepEqual(request.documentDigest, sha512(document));
  // The holder software takes the keys from the credential, and refuses the request here without the grant.
  const keys = readCertifiedKeys(check), { documentPublicKey, holderPublicKey, holderApprovalGranted } = keys;
  assert.deepEqual(Object.keys(keys), ['documentPublicKey', 'holderPublicKey', 'holderApprovalGranted']);
  assert.deepEqual([spki(documentPublicKey), spki(holderPublicKey), holderApprovalGranted], [bytes(documentKey), bytes(holderKey), flow.granted]);
  // The other entries still refuse a credential with the grant.
  assert.deepEqual(failure(() => inspectIssuerSigned(credential, { issuerKey: check.issuerKey, certificate: check.certificate })),
    flow.granted ? { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' } : VALID);
  const signature = bytes(flow.documentSignature), prepared = prepareDocumentSignature(document, { credential, publicKey: documentPublicKey, documentPayload: request.documentPayload, credentialCheck: rest });
  assert.deepEqual(prepared.finish(signatureOf(signature)), signature);
  const { deviceSigned } = readDeviceResponse(bytes(flow.deviceResponse));
  let proof;
  assert.deepEqual(failure(() => { proof = prepareHolderAuthentication(openid4vpSessionTranscript(base.request), { holderPublicKey, profileID: check.profileID, approvedSignatureInput: prepared.tbs,
    credentialCheck: check, approvedDocument: { document, documentPayload: request.documentPayload } }); }), flow.granted ? VALID : invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED'));
  if (flow.granted) assert.deepEqual(proof.finish(get(get(decode(deviceSigned), 'deviceAuth'), 'deviceSignature')[3]), deviceSigned);
});

for (const entry of cases) test('PQ OpenID4VP flow, relying party: ' + entry.id, () => {
  const flow = flows[entry.flow], { issuer, statusURI, statusTokens, credentials } = profiles[flow.profile], request = { ...base.request, nonce: entry.nonce ?? base.request.nonce };
  const { credential, deviceSigned } = readDeviceResponse(bytes(flow.deviceResponse));
  assert.deepEqual(credential, bytes(credentials[flow.credential]));
  const { overall, reason } = evaluatePresentedSignedDocument(document, bytes(flow.documentSignature), credential, deviceSigned, openid4vpSessionTranscript(request), {
    ...pinnedOf(flow), ...present({ documentPayload: flow.documentPayload }), holderApproval: 'DOCUMENT_SIGNATURE_INPUT', stateTime: now, knowledgeTime: now,
    statusEvidence: entry.statusToken === null ? undefined : statusTokens[entry.statusToken],
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer && facts.purpose === 'DOCUMENT_SIGN' ? 'VALID' : 'INVALID' }),
    resolveStatus: value => verifyPqStatusToken(value, { selectedURI: statusURI }) });
  assert.deepEqual(present({ overall, reason }), entry.expected);
});

test('PQ certified keys: a credential that the presentation entry refuses for its policy still gives its keys', () => {
  // The function sees no status and asks no policy. The cases above refuse the same credential as revoked.
  const revoked = cases.find(entry => entry.id === 'pqc-openid4vp-flow-v3-document-revoked');
  assert.deepEqual(revoked.expected, invalid('MDOC_STATUS_REVOKED'));
  const keys = readCertifiedKeys(checkOf(flows[revoked.flow]));
  assert.deepEqual(spki(keys.documentPublicKey), bytes(profiles.v3.documentKey));
  assert.equal(Object.hasOwn(keys, 'overall'), false);
});

const read = value => { let keys; const result = failure(() => { keys = readCertifiedKeys(value); }); assert.equal(keys !== undefined, result.overall === 'VALID'); return { keys, result }; };

test('PQ certified keys: the same refusals as document preparation with the check', () => {
  const source = load('pqc-document-preparation');
  let passed = 0;
  for (const entry of source.cases) {
    const profile = source.profiles[entry.profile], certificate = bytes(profile.certificates[entry.certificate]), credential = bytes(profile.credentials[entry.credential]);
    const { at, docType, statusReference, statusTrustPoint } = entry;
    const check = present({ profileID: profile.profileID, certificate, trustAnchorCertificate: bytes(profile.certificates[entry.trustAnchor]), at, docType, statusReference, statusTrustPoint,
      issuerKey: entry.issuerKey ? keyOf(profile.keys[entry.issuerKey]) : new X509Certificate(certificate).publicKey });
    const { keys, result } = read({ ...check, credential }), publicKey = keys?.documentPublicKey ?? keyOf(profile.keys[entry.key]);
    assert.deepEqual(failure(() => prepareDocumentSignature(bytes(source.document), { credential, publicKey, credentialCheck: check })), result, entry.id);
    // Only a comparison with the key of the caller can refuse more.
    if (keys && spki(keyOf(profile.keys[entry.key])).equals(spki(publicKey))) assert.deepEqual(result, entry.preparation ?? entry.expected, entry.id);
    if (keys) passed++;
  }
  assert.ok(passed > 0 && passed < source.cases.length);
});

test('PQ certified keys: the same refusals as holder preparation with the check', () => {
  const source = load('pqc-holder-preparation'), session = bytes(source.sessionTranscript), grants = new Set();
  let passed = 0;
  for (const entry of source.cases) {
    const profile = source.profiles[entry.profile], certificate = bytes(profile.certificates.leaf), { docType } = entry;
    const check = present({ profileID: profile.profileID, certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(profile.certificates[entry.trustAnchor]),
      at: entry.at, statusReference: entry.statusReference, credential: bytes(profile.credentials[entry.credential]) });
    const { keys, result } = read({ ...check, ...present({ docType }) }), holderPublicKey = keys?.holderPublicKey ?? keyOf(profile.keys.holder);
    // Without an approval, preparation refuses a credential with the grant after every other check.
    const expected = keys?.holderApprovalGranted ? invalid('MDOC_HOLDER_APPROVAL') : result;
    assert.deepEqual(failure(() => prepareHolderAuthentication(session, present({ holderPublicKey, profileID: profile.profileID, docType, credentialCheck: check }))), expected, entry.id);
    if (keys) { passed++; grants.add(keys.holderApprovalGranted); }
  }
  assert.ok(passed > 0 && passed < source.cases.length);
  assert.deepEqual([...grants].sort(), [false, true]);
});

test('PQ certified keys: the refused credentials of the complete entry', () => {
  const source = load('pqc-refused-credentials');
  // The function has no option for another key mode, and refuses every other profile first.
  const selected = source.cases.filter(entry => entry.entry !== 'issuer' && entry.documentKeyMode === undefined && entry.allowLegacyClassical === undefined &&
    [undefined, profiles.v3.profileID, profiles.pq87.profileID].includes(entry.profileID));
  assert.ok(selected.length > 40);
  for (const entry of selected) {
    const certificate = bytes(source.certificates[entry.certificate]);
    const { result } = read({ credential: bytes(entry.credential), certificate, issuerKey: new X509Certificate(certificate).publicKey, at: source.base.stateTime,
      trustAnchorCertificate: bytes(source.certificates[entry.trustAnchorCertificate]), profileID: entry.profileID ?? profiles.v3.profileID });
    assert.deepEqual(result, entry.expected, entry.id);
  }
});

test('PQ certified keys: every saved credential of the issuer vectors gives its own keys', () => {
  const { base: issued, profiles: source, cases: saved } = load('pqc-issuer-preparation');
  for (const entry of saved.filter(value => value.credential && value.signature)) {
    const { certificates, profileID } = source[entry.profile], credential = bytes(entry.credential), certificate = bytes(certificates[entry.certificate]), wanted = entry.statusList ?? entry.identifierList;
    const { keys } = read(present({ credential, profileID, certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate: bytes(certificates.root), at: issued.validFrom,
      statusReference: entry.statusList ? 'MSO' : entry.identifierList ? 'MSO_IDENTIFIER_LIST' : undefined, statusTrustPoint: wanted?.certificate ? 'MSO' : undefined }));
    const items = get(decode(credential), 'nameSpaces').get(SIGNING_NAMESPACE).map(unembed);
    assert.deepEqual(spki(keys.documentPublicKey), items.find(item => item.get('elementIdentifier') === 'signing_key').get('elementValue'), entry.id);
    assert.equal(keys.holderApprovalGranted, entry.holderApproval !== undefined, entry.id);
  }
});

test('PQ certified keys: the form of the input', () => {
  const check = checkOf(flows['v3-document']), refuses = (value, expected = option) => assert.deepEqual(read(value).result, expected);
  const trap = () => assert.fail('no trap runs'), traps = Object.fromEntries(['ownKeys', 'get', 'has', 'getPrototypeOf', 'getOwnPropertyDescriptor'].map(name => [name, trap]));
  for (const value of [undefined, null, true, 0, 'fixture', () => {}, [], {}, new Proxy(check, {}), new Proxy(check, traps)]) refuses(value);
  for (const name of ['namespace', 'stateTime', 'authorizeIssuer', 'publicKey', 'Credential', '', Symbol('at')]) for (const enumerable of [true, false])
    refuses(Object.defineProperty({ ...check }, name, { enumerable, get: () => assert.fail('the value is not read') }));
  for (const name of ['credential', 'profileID', 'certificate', 'issuerKey', 'trustAnchorCertificate', 'at']) refuses({ ...check, [name]: undefined });
  for (const credential of [null, 'fixture', new Uint8Array(check.credential), decode(check.credential)]) refuses({ ...check, credential });
  refuses({ ...check, issuerKey: createSecretKey(Buffer.alloc(32)) });
  refuses({ ...check, profileID: 'MDOC-SIGNING-PERSON-PQ-v2' }, { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' });
  refuses({ ...check, at: -1 }, invalid('MDOC_VALIDATION_TIME'));
  refuses({ ...check, docType: 'org.example.other' }, invalid('MDOC_DOCTYPE'));
  for (const same of [{ docType: undefined, statusReference: undefined, statusTrustPoint: undefined }, { docType: 'org.certconcord.signer.1' }]) assert.deepEqual(read({ ...check, ...same }).result, VALID);
});

test('PQ certified keys: the caller cannot change a later result', () => {
  const check = checkOf(flows['v3-document']), first = readCertifiedKeys(check), names = ['documentPublicKey', 'holderPublicKey'];
  for (const name of names) {
    assert.ok(types.isKeyObject(first[name]) && first[name].type === 'public');
    first[name].export = () => assert.fail('a replaced method');
    first[name].changed = true;
  }
  first.holderApprovalGranted = false;
  const second = readCertifiedKeys(check);
  for (const name of names) { assert.notEqual(second[name], first[name]); assert.equal(second[name].changed, undefined); }
  assert.deepEqual([spki(second.documentPublicKey), spki(second.holderPublicKey), second.holderApprovalGranted], [bytes(profiles.v3.documentKey), bytes(profiles.v3.holderKey), true]);
  // The returned keys do not use the bytes of the caller.
  for (const value of [check.credential, check.certificate, check.trustAnchorCertificate]) value.fill(0);
  assert.deepEqual(spki(second.documentPublicKey), bytes(profiles.v3.documentKey));
});
