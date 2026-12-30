import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, inspectIssuerSigned, issueIssuerSigned, NOT_CHECKED, prepareDocumentSignature, prepareIssuerSigned,
  readCertifiedKeys, SIGNING_DOCTYPE, SIGNING_NAMESPACE, verifyIssuerSigned, verifyIssuerSignedDeferred, verifySignedDocument,
  verifySigningCredential } from './base.mjs';
import { coseKey, coseKeyForType, decode, encode, get, Tag, unembed } from './cbor.mjs';
import { certificateExtensionsReadable } from './certificate-extensions.mjs';
import { requireClassicalCoverage } from './classical-deadline.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { documentKeyRelation } from './key-relation.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';

const { base } = JSON.parse(readFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), trustAnchorCertificate = bytes(base.trustAnchorCertificate), { at } = base;
const credential = bytes(base.credential), document = bytes(base.document), signature = bytes(base.signature);
const session = bytes(base.sessionTranscript), deviceSigned = bytes(base.deviceSigned);
const pin = { certificate, issuerKey: new X509Certificate(certificate).publicKey, at };
const valid = { overall: 'VALID' }, good = { ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' };
const invalid = reason => ({ overall: 'INVALID', reason });
const options = { ...pin, trustAnchorCertificate, stateTime: at, knowledgeTime: at,
  authorizeIssuer: () => valid, resolveStatus: () => good };
const result = run => {
  try { run(); return valid; } catch (error) {
    const failure = validationFailure(error);
    assert.ok(failure, error);
    return failure;
  }
};

const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), leaf = pair(), holder = pair(), own = pair();
const spki = key => key.export({ type: 'spki', format: 'der' });
function withKey(template, key) {
  const der = Buffer.from(template), previous = spki(new X509Certificate(der).publicKey);
  const offset = der.indexOf(previous), replacement = spki(key);
  assert.ok(offset >= 0 && replacement.length === previous.length);
  assert.equal(der[5], 0x82);
  replacement.copy(der, offset);
  const signed = sign(null, der.subarray(4, 8 + der.readUInt16BE(6)), root.privateKey);
  signed.copy(der, der.length - signed.length);
  assert.ok(new X509Certificate(der).verify(root.publicKey));
  return der;
}
const leafDER = withKey(certificate, leaf.publicKey), rootDER = withKey(trustAnchorCertificate, root.publicKey);
const namespace = 'org.example.alternate-signing', signingKey = spki(own.publicKey);
const claims = new Map([...inspectIssuerSigned(credential, pin).claims.get(SIGNING_NAMESPACE), ['signing_key', signingKey],
  ['signing_key_id', createHash('sha512').update(signingKey).digest()]]);
const holderJWK = holder.publicKey.export({ format: 'jwk' });
const issue = { certificate: leafDER, privateKey: leaf.privateKey, holderJWK, signed: at, validFrom: at, validUntil: at + 60,
  namespaces: new Map([[namespace, claims]]) };
const { privateKey, ...issuance } = issue;
const check = { profileID: BASE_PROFILE, certificate: leafDER, issuerKey: leaf.publicKey, trustAnchorCertificate: rootDER, at };
const alternate = issueIssuerSigned(issue);

function der(tag, ...parts) {
  const body = Buffer.concat(parts), n = body.length;
  return Buffer.concat([Buffer.from([tag, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255])]), body]);
}
function certificateWithExtensions(...extensions) {
  const tbsEnd = 8 + certificate.readUInt16BE(6), tbs = certificate.subarray(8, tbsEnd);
  let offset = 0;
  while (offset < tbs.length && tbs[offset] !== 0xa3) {
    const first = tbs[offset + 1], width = first < 128 ? 0 : first - 128;
    offset += 2 + width + (width ? tbs.readUIntBE(offset + 2, width) : first);
  }
  assert.equal(tbs[offset], 0xa3);
  return der(0x30, der(0x30, tbs.subarray(0, offset), der(0xa3, der(0x30, ...extensions))), certificate.subarray(tbsEnd));
}
const aia = (method, location) => der(0x30, bytes('06082b06010505070101'), der(4, der(0x30, der(0x30, method, location))));
const noRevAvail = bytes('30090603551d3804020500'), caIssuers = bytes('06082b06010505073002');

test('A: an Extensions field has at least one extension', () => {
  assert.equal(certificateExtensionsReadable(certificateWithExtensions()), false);
});
test('A: AIA uses an OID and a GeneralName choice', () => {
  const uri = der(0x86, Buffer.from('https://ca.example/'));
  const read = (method, name) => certificateExtensionsReadable(certificateWithExtensions(noRevAvail, aia(method, name)));
  assert.equal(read(caIssuers, uri), true);
  assert.deepEqual([read(caIssuers, bytes('160161')), read(caIssuers, bytes('8900')), read(bytes('0600'), uri)], [false, false, false]);
});

const oversized = Buffer.alloc(8 * 1024 * 1024 + 1);
test('B: finish checks issuer signature length before assembly', () => {
  const prepared = prepareIssuerSigned(issuance);
  assert.deepEqual(result(() => prepared.finish(oversized)), invalid('COSE_SIGNATURE'));
  assert.ok(prepared.finish(sign(null, prepared.tbs, privateKey)));
});

const checked = input => {
  const selected = check;
  return {
    document: () => prepareDocumentSignature(document, { credential: input, publicKey: own.publicKey, credentialCheck: selected }),
    holder: () => prepareHolderAuthentication(session, { holderPublicKey: holder.publicKey, credentialCheck: { ...selected, credential: input } }),
    reader: () => readCertifiedKeys({ ...selected, credential: input }),
  };
};
for (const [entry, run] of Object.entries(checked(oversized))) test(`C: ${entry} rejects before copying an oversized credential`, () => {
  const original = Buffer.alloc;
  let copies = 0;
  Buffer.alloc = function (size, ...rest) {
    if (size === oversized.length) copies++;
    return original.call(this, size, ...rest);
  };
  try { assert.deepEqual(result(run), invalid('CBOR_SIZE')); }
  finally { Buffer.alloc = original; }
  assert.equal(copies, 0);
});

for (const [entry, read] of Object.entries({ inspectIssuerSigned, verifyIssuerSigned, verifyIssuerSignedDeferred }))
  test(`D: ${entry} requires a Boolean allowPartial`, () => {
    const partial = decode(credential);
    partial.get('nameSpaces').get(SIGNING_NAMESPACE).pop();
    const encoded = encode(partial);
    assert.deepEqual(result(() => read(encoded, { ...pin, allowPartial: 'false' })), invalid('MDOC_ALLOW_PARTIAL_OPTION'));
    for (const allowPartial of [false, undefined])
      assert.deepEqual(result(() => read(encoded, { ...pin, allowPartial })), invalid('MDOC_INCOMPLETE_ISSUANCE'));
    if (entry !== 'verifyIssuerSignedDeferred') assert.deepEqual(result(() => read(encoded, { ...pin, allowPartial: true })), valid);
  });

for (const [entry, read] of Object.entries({
  credential: selected => verifySigningCredential(credential, selected),
  document: selected => verifySignedDocument(document, signature, credential, selected),
  presentation: selected => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session, selected),
})) test(`E: ${entry} gives both callbacks their original receiver`, () => {
  const selected = Object.assign(Object.create({
    authorizeIssuer() { assert.equal(this, selected); return this.authorization; },
    resolveStatus() { assert.equal(this, selected); return this.status; },
  }), options, { authorization: valid, status: good });
  delete selected.authorizeIssuer;
  delete selected.resolveStatus;
  assert.deepEqual(result(() => read(selected)), valid);
});

test('F: issuance does not re-read kty to select a classical key', () => {
  const publicJWK = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' });
  let reads = 0;
  const changing = { ...publicJWK, get kty() { return reads++ === 0 ? undefined : 'EC'; } };
  assert.deepEqual(result(() => prepareIssuerSigned({ ...issuance, holderJWK: changing })), invalid('COSE_KEY'));
  assert.equal(reads, 1);
  reads = 0;
  const selected = { ...holderJWK, get kty() { return reads++ === 0 ? 'AKP' : 'EC'; } };
  assert.deepEqual(result(() => issueIssuerSigned({ ...issue, holderJWK: selected })), valid);
  assert.equal(reads, 1);
});

const falseLength = Object.defineProperty(Buffer.alloc(0), 'length', { value: 1 });
test('G: holder approval requires actual bytes', () => {
  assert.deepEqual(result(() => prepareHolderAuthentication(session,
    { holderPublicKey: holder.publicKey, credentialCheck: NOT_CHECKED, approvedSignatureInput: falseLength })), invalid('MDOC_HOLDER_APPROVAL'));
});
test('G: an identifier list request requires actual identifier bytes', () => {
  const uri = 'https://status.example/identifiers';
  const header = encode(new Map([[1, -49], [16, 'application/identifierlist+cwt']]));
  const payload = encode(new Map([[1, uri], [2, uri], [4, at + 60], [6, at], [65534, 60], [65530, { identifiers: new Map() }]]));
  const signed = sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), leaf.privateKey);
  const evidence = encode(new Tag(18, [header, new Map(), payload, signed]));
  const request = { certificate: leafDER, evidence, reference: { uri, id: Buffer.from([1]) },
    stateTime: at, knowledgeTime: at, statusAlgorithm: 'ML-DSA-65' };
  const read = id => verifyPqIdentifierListCwt({ ...request, reference: { uri, id } }, { selectedURI: uri });
  assert.deepEqual(read(request.reference.id), good);
  assert.deepEqual(read(falseLength), { overall: 'INVALID', status: 'INVALID' });
});

test('E: the coverage callback receives the options it came from', () => {
  const selected = { at, algorithm: 'ecdsa-p256', deadlines: { 'ecdsa-p256': at }, role: 'DOCUMENT_SIGNATURE',
    signature: Buffer.alloc(64), coverUpperBound: at - 1,
    coverage() { assert.equal(this, selected); return { coverUpperBound: this.coverUpperBound }; } };
  assert.deepEqual(result(() => requireClassicalCoverage(selected)), valid);
});
test('I: a classical coverage decision has an enumerable data property', () => {
  const decide = coverage => result(() => requireClassicalCoverage({ coverage, at, algorithm: 'ecdsa-p256',
    deadlines: { 'ecdsa-p256': at }, role: 'DOCUMENT_SIGNATURE', signature: Buffer.alloc(64) }));
  assert.deepEqual(decide(() => Object.defineProperty({}, 'coverUpperBound', { value: at - 1 })), invalid('MDOC_CLASSICAL_COVERAGE_DECISION'));
  assert.deepEqual(decide(() => ({ coverUpperBound: at - 1 })), valid);
});
test('J: CBOR size and declared length have separate limits', () => {
  assert.deepEqual(result(() => decode(oversized)), invalid('CBOR_SIZE'));
  assert.deepEqual(result(() => decode(bytes('5a00800001'))), invalid('CBOR_LENGTH'));
});
test('K: empty MSO capability text is invalid', () => {
  for (const member of ['version', 'digestAlgorithm']) {
    const issued = decode(alternate), auth = get(issued, 'issuerAuth');
    const mso = unembed(decode(auth[2]));
    auth[2] = encode(new Tag(24, encode(mso.set(member, ''))));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.privateKey);
    assert.deepEqual(result(() => inspectIssuerSigned(encode(issued), check)), invalid('MDOC_CAPABILITY_STRUCTURE'));
  }
});
test('L: independent PQ key relation refuses a key outside both parameter sets', () => {
  const classical = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey;
  assert.deepEqual(result(() => documentKeyRelation('INDEPENDENT_PQ', spki(classical), spki(holder.publicKey))),
    invalid('DOCUMENT_INDEPENDENT_PQ_KEY'));
});
test('L: a key that passes the relation can still fail the selected profile', () => {
  const saved = JSON.parse(readFileSync(new URL('../vectors/pqc-profile-87.json', import.meta.url)));
  const entry = saved.cases.find(value => value.id === 'pqc-profile-87-87-other-document-key');
  const fixture = saved.fixtures.find(value => value.id === entry.fixture), certificate = bytes(saved.certificates[fixture.certificate]);
  const selected = { ...options, certificate, issuerKey: new X509Certificate(certificate).publicKey, profileID: entry.profileID,
    documentKeyMode: saved.base.documentKeyMode, trustAnchorCertificate: bytes(saved.certificates[entry.trustAnchor]),
    stateTime: saved.base.stateTime, knowledgeTime: saved.base.knowledgeTime };
  assert.deepEqual(result(() => verifySigningCredential(bytes(fixture.credential), selected)), invalid('MDOC_PQC_DOCUMENT_KEY_REQUIRED'));
});
test('M: preparation limits protected header depth', () => {
  let value = 0;
  for (let i = 0; i < 32; i++) value = [value];
  assert.deepEqual(result(() => prepareDocumentSignature(document, { credential: alternate, publicKey: own.publicKey,
    credentialCheck: NOT_CHECKED, requiredProtectedHeaders: new Map([['nested', value]]) })), invalid('CBOR_DEPTH'));
});

test('issuer-signed facts refuse the same salt in two namespaces', () => {
  const issued = issueIssuerSigned({ ...issue, namespaces: new Map([[namespace, claims], ['other', { item: 1 }]]) });
  const value = decode(issued), spaces = get(value, 'nameSpaces'), other = spaces.get('other');
  const item = unembed(other[0]).set('random', unembed(spaces.get(namespace)[0]).get('random'));
  other[0] = new Tag(24, encode(item));
  const auth = get(value, 'issuerAuth'), mso = unembed(decode(auth[2]));
  mso.get('valueDigests').get('other').set(item.get('digestID'), createHash('sha256').update(encode(other[0])).digest());
  auth[2] = encode(new Tag(24, encode(mso)));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.privateKey);
  assert.deepEqual(result(() => inspectIssuerSigned(encode(value), check)), invalid('MDOC_ITEM'));
});
test('policy requests carry the selected document facts and credential ID', () => {
  const docType = `${SIGNING_DOCTYPE}.alternate`;
  const issued = issueIssuerSigned({ ...issue, docType });
  const expected = { docType, namespace, documentKeyMode: 'INDEPENDENT_PQ', credentialID: claims.get('credential_id') };
  const calls = [];
  const authorizeIssuer = request => { calls.push(request); return valid; };
  const resolveStatus = request => { calls.push(request); return good; };
  verifySigningCredential(issued, { ...options, ...check, docType, namespace, documentKeyMode: expected.documentKeyMode, authorizeIssuer, resolveStatus });
  assert.equal(calls.length, 2);
  for (const request of calls) assert.deepEqual(Object.fromEntries(Object.keys(expected).map(key => [key, request[key]])), expected);
});

const completeOptions = { ...options, ...check, namespace };
const documentPreparation = (issued, credentialCheck, publicKey = own.publicKey) =>
  prepareDocumentSignature(document, { credential: issued, publicKey, credentialCheck });
const holderPreparation = (issued, credentialCheck, approval = {}) => prepareHolderAuthentication(session, {
  holderPublicKey: holder.publicKey, credentialCheck: { ...credentialCheck, credential: issued }, ...approval,
});
const keyReader = (issued, credentialCheck) => readCertifiedKeys({ ...credentialCheck, credential: issued });
const finish = (prepared, key) => prepared.finish(sign(null, prepared.tbs, key));
const preparations = { documentPreparation, holderPreparation, keyReader };

test('checked preparations and the reader use an alternate signing namespace', () => {
  const selected = { ...check, namespace };
  const signed = finish(documentPreparation(alternate, selected), own.privateKey);
  const shown = finish(holderPreparation(alternate, selected), holder.privateKey);
  const { documentPublicKey, holderPublicKey } = keyReader(alternate, selected);
  assert(documentPublicKey.equals(own.publicKey));
  assert(holderPublicKey.equals(holder.publicKey));
  assert.equal(verifySignedDocument(document, signed, alternate, completeOptions).overall, 'VALID');
  assert.equal(verifyPresentedSignedDocument(document, signed, alternate, shown, session, completeOptions).overall, 'VALID');
});

for (const [name, read] of Object.entries(preparations)) test(`${name} reads the namespace once and only checks the selected claims`, () => {
  let reads = 0;
  const selected = { ...check };
  // Put the getter on the options passed to the entry, after the test helper makes its copy.
  const count = input => Object.defineProperty(input, 'namespace', { get() { reads++; return namespace; } });
  const run = name === 'documentPreparation' ? () => read(alternate, count(selected)) : name === 'holderPreparation' ?
    () => prepareHolderAuthentication(session, { holderPublicKey: holder.publicKey, credentialCheck: count({ ...selected, credential: alternate }) }) :
    () => readCertifiedKeys(count({ ...selected, credential: alternate }));
  assert.deepEqual(result(run), valid);
  assert.equal(reads, 1);
  for (const absent of [undefined, null, '', 1, 'org.example.absent'])
    assert.deepEqual(result(() => read(alternate, { ...check, namespace: absent })), invalid('MDOC_SIGNING_NAMESPACE'));
  assert.deepEqual(result(() => read(alternate, check)), invalid('MDOC_SIGNING_NAMESPACE'));
});

test('checked preparations use the document key of the selected namespace', () => {
  // Another parameter set, so that the approval input of one key differs from that of the other.
  const other = generateKeyPairSync('ml-dsa-87'), otherDER = spki(other.publicKey);
  const defaultClaims = new Map([...claims, ['signing_key', otherDER], ['signing_key_id', createHash('sha512').update(otherDER).digest()]]);
  const both = issueIssuerSigned({ ...issue, namespaces: new Map([[SIGNING_NAMESPACE, defaultClaims], [namespace, claims]]) });
  assert(keyReader(both, { ...check, namespace }).documentPublicKey.equals(own.publicKey));
  assert(keyReader(both, { ...check, namespace: undefined }).documentPublicKey.equals(other.publicKey));
  assert.deepEqual(result(() => documentPreparation(both, { ...check, namespace }, other.publicKey)), invalid('MDOC_DOCUMENT_ALGORITHM_MISMATCH'));
  for (const read of Object.values(preparations))
    for (const meaningless of [null, '', 1, 'org.example.absent'])
      assert.deepEqual(result(() => read(both, { ...check, namespace: meaningless })), invalid('MDOC_SIGNING_NAMESPACE'));
  // The approval is recomputed with the key of the selected namespace.
  const approving = issueIssuerSigned({ ...issue, holderApproval: 'DOCUMENT_SIGNATURE_INPUT',
    namespaces: new Map([[SIGNING_NAMESPACE, defaultClaims], [namespace, claims]]) });
  const input = documentPreparation(approving, { ...check, namespace }).tbs;
  const approval = { approvedDocument: { document }, approvedSignatureInput: input };
  assert.deepEqual(result(() => holderPreparation(approving, { ...check, namespace }, approval)), valid);
  assert.deepEqual(result(() => holderPreparation(approving, check, approval)), invalid('MDOC_HOLDER_APPROVAL'));
  const withoutProfile = new Map(claims);
  withoutProfile.delete('profile_id');
  const credential = issueIssuerSigned({ ...issue, namespaces: new Map([[SIGNING_NAMESPACE, defaultClaims], [namespace, withoutProfile]]) });
  for (const read of Object.values(preparations))
    assert.deepEqual(result(() => read(credential, { ...check, namespace })), invalid('MDOC_PROFILE'));
});

test('holder preparation approves the document from the selected namespace', () => {
  const holderApproval = 'DOCUMENT_SIGNATURE_INPUT';
  const issued = issueIssuerSigned({ ...issue, holderApproval });
  const selected = { ...check, namespace };
  assert.equal(keyReader(issued, selected).holderApprovalGranted, true);
  const prepared = documentPreparation(issued, selected);
  const shown = finish(holderPreparation(issued, selected, { approvedDocument: { document }, approvedSignatureInput: prepared.tbs }), holder.privateKey);
  assert.equal(verifyPresentedSignedDocument(document, finish(prepared, own.privateKey), issued, shown, session,
    { ...completeOptions, holderApproval }).overall, 'VALID');
});

test('unchecked preparations leave an outer namespace unread', () => {
  const unchecked = { credentialCheck: NOT_CHECKED, get namespace() { assert.fail('namespace was read'); } };
  const doc = Object.assign(Object.create(unchecked), { credential: alternate, publicKey: own.publicKey });
  const holderOptions = Object.assign(Object.create(unchecked), { holderPublicKey: holder.publicKey });
  assert.ok(prepareDocumentSignature(document, doc).tbs);
  assert.ok(prepareHolderAuthentication(session, holderOptions).tbs);
});

const historical = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
const saved = historical.base, historicalCertificate = bytes(saved.certificate);
const { stateTime, profileID, documentKeyMode } = saved;
const { knowledgeTime } = historical.cases.find(entry => entry.id === 'before-deadline');
const savedCredential = bytes(saved.credential), savedDevice = bytes(saved.deviceSigned), savedSession = bytes(saved.sessionTranscript);
const historicalInputs = [bytes(saved.document), bytes(saved.signature), savedCredential];
const savedOptions = { certificate: historicalCertificate, issuerKey: new X509Certificate(historicalCertificate).publicKey,
  profileID, documentKeyMode, allowLegacyClassical: true, stateTime, knowledgeTime, at: stateTime, sessionTranscript: savedSession,
  classicalDeadlines: { 'ecdsa-p256': stateTime }, authorizeIssuer: () => valid,
  resolveStatus: () => ({ ...good, algorithm: 'ES256' }) };

for (const [name, read, roles] of [
  ['issuer', more => verifyIssuerSigned(savedCredential, more), ['ISSUER_AUTH']],
  ['credential', more => verifySigningCredential(savedCredential, more), ['ISSUER_AUTH']],
  ['document', more => verifySignedDocument(...historicalInputs, more), ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE']],
  ['holder', more => verifyHolderAuthentication(savedDevice, savedCredential, more), ['ISSUER_AUTH', 'HOLDER_SIGNATURE']],
  ['presentation', more => verifyPresentedSignedDocument(...historicalInputs, savedDevice, savedSession, more),
    ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'HOLDER_SIGNATURE']],
]) test(`${name} gives classical coverage the original options receiver`, () => {
  const seen = [];
  const selected = { ...savedOptions, bound: stateTime - 1, classicalCoverage({ role }) {
    assert.equal(this, selected);
    seen.push(role);
    return { coverUpperBound: this.bound };
  } };
  assert.deepEqual(result(() => read(selected)), valid);
  assert.deepEqual(seen, roles);
});

for (const [name, read] of [
  ['document', more => verifySignedDocument(...historicalInputs, more)],
  ['presentation', more => verifyPresentedSignedDocument(...historicalInputs, savedDevice, savedSession, more)],
]) test(`${name} gives deferred status authorization the original options receiver`, () => {
  const { resolveStatus, ...rest } = savedOptions;
  let calls = 0;
  const selected = { ...rest, historicalS2: 'DEFERRED_V2', statusEvidence: saved.statusEvidence, authorization: valid,
    authorizeStatusIssuer() { assert.equal(this, selected); calls++; return this.authorization; } };
  const actual = read(selected);
  assert.equal(actual.overall, 'INDETERMINATE');
  assert.equal(actual.reason, 'MDOC_CLASSICAL_S2_PENDING');
  assert.equal(calls, 1);
});

test('AKP conversion classifies an absent JWK', () => {
  for (const input of [null, undefined]) {
    assert.deepEqual(result(() => coseKey(input)), invalid('COSE_KEY'));
    assert.deepEqual(result(() => coseKeyForType(input, 'AKP')), invalid('COSE_KEY'));
  }
});

test('CBOR limits also cover the end of input before an item starts', () => {
  for (const input of ['', 'd818']) assert.deepEqual(result(() => decode(bytes(input))), invalid('CBOR_LIMIT'));
  assert.deepEqual(result(() => decode(bytes('9a000186a0'))), invalid('CBOR_ITEM_BUDGET'));
});

test('matching non-PQ key modes fail at profile selection only if the mode is recognized', () => {
  for (const [documentKeyMode, reason] of [['DEVICE_KEY', 'MDOC_PQC_DOCUMENT_KEY_REQUIRED'], ['PASSKEY_KEY', 'MDOC_PQC_DOCUMENT_KEY_REQUIRED'],
    ['OTHER', 'MDOC_KEY_MODE']]) {
    const changed = new Map(claims).set('document_key_mode', documentKeyMode);
    const issued = issueIssuerSigned({ ...issue, namespaces: new Map([[namespace, changed]]) });
    assert.deepEqual(result(() => verifySigningCredential(issued, { ...completeOptions, documentKeyMode })), invalid(reason));
  }
});

test('document preparation reports an oversized credential before bad headers in both modes', () => {
  for (const credentialCheck of [NOT_CHECKED, check]) {
    assert.deepEqual(result(() => prepareDocumentSignature(document,
      { credential: oversized, publicKey: own.publicKey, requiredProtectedHeaders: false, credentialCheck })), invalid('CBOR_SIZE'));
    assert.deepEqual(result(() => prepareDocumentSignature(document,
      { credential: alternate, publicKey: own.publicKey, requiredProtectedHeaders: false, credentialCheck })), invalid('MDOC_REQUIRED_HEADERS'));
  }
});

// A saved historical credential and its saved signatures; only the policy methods are new.
test('the historical status issuer authorization reads its options object', () => {
  const vector = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
  const saved = { ...vector.base, ...vector.cases[0] };
  const certificate = Buffer.from(saved.certificate, 'hex');
  const options = Object.assign(Object.create({ authorizeStatusIssuer() { return this.answer; } }), {
    certificate, issuerKey: new X509Certificate(certificate).publicKey, profileID: saved.profileID,
    documentKeyMode: saved.documentKeyMode, allowLegacyClassical: true, historicalS2: 'DEFERRED_V2',
    stateTime: saved.stateTime, knowledgeTime: saved.knowledgeTime, classicalDeadlines: { 'ecdsa-p256': saved.deadline },
    statusEvidence: saved.statusEvidence, authorizeIssuer: () => ({ overall: 'VALID' }),
    answer: { overall: 'INVALID' },
  });
  assert.throws(() => verifySigningCredential(Buffer.from(saved.credential, 'hex'), options),
    error => validationFailure(error)?.reason === 'MDOC_STATUS_ISSUER_AUTHORIZATION');
});
