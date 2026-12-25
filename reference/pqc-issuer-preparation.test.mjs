import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { readFileSync } from 'node:fs';
import { HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, issueIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE,
  verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { verifyPresentedSignedDocument } from './holder-auth.mjs';
import { decode, encode, get, unembed } from './cbor.mjs';

const { base, profiles, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-issuer-preparation.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const { signed, validFrom, validUntil } = base, times = { signed, validFrom, validUntil };
const find = id => cases.find(entry => entry.id === 'pqc-issuer-preparation-' + id);
const reference = value => value && { ...value, ...(value.id ? { id: bytes(value.id) } : {}),
  ...(value.certificate ? { certificate: bytes(value.certificate) } : {}) };
const certificateOf = (entry, id = entry.certificate) => bytes(profiles[entry.profile].certificates[id]);
const issuerKeyOf = entry => new X509Certificate(certificateOf(entry)).publicKey;
const claimsOf = (entry, status = entry.namespaceStatus) =>
  new Map([...decode(bytes(profiles[entry.profile].claims)), ...(status ? [['status', status]] : [])]);
// Public inputs only, as a caller with an external issuer key has them.
const optionsOf = (entry, changes = {}) => ({ ...times, certificate: certificateOf(entry),
  namespaces: new Map([[SIGNING_NAMESPACE, claimsOf(entry)]]), holderJWK: { ...profiles[entry.profile].holderJWK },
  ...(entry.certificateChain ? { certificateChain: entry.certificateChain.map(id => certificateOf(entry, id)) } : {}),
  ...(entry.statusList ? { statusList: reference(entry.statusList) } : {}),
  ...(entry.identifierList ? { identifierList: reference(entry.identifierList) } : {}),
  ...(entry.holderApproval ? { holderApproval: entry.holderApproval } : {}), ...changes });
const partsOf = credential => {
  const value = decode(credential), [headers, unprotected, payload, signature] = get(value, 'issuerAuth');
  return { value, headers, unprotected, payload, signature, mso: unembed(decode(payload)),
    tbs: encode(['Signature1', headers, Buffer.alloc(0), payload]),
    salts: [...get(value, 'nameSpaces').values()].flat().map(item => unembed(item).get('random')) };
};
// Run one call with the saved salts in place of the random source.
function withSalts(salts, call) {
  const original = crypto.randomBytes, queue = [...salts];
  const install = value => { crypto.randomBytes = value; syncBuiltinESMExports(); };
  install(size => { assert.equal(size, 32); assert(queue.length > 0); return Buffer.from(queue.shift()); });
  try { const result = call(); assert.equal(queue.length, 0); return result; } finally { install(original); }
}
const failure = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const invalid = reason => ({ overall: 'INVALID', reason });
const refuses = (call, expected) => assert.deepEqual(failure(call), expected);

// The verifier reads the reference that issuance wrote. Token verification has its own vectors.
const verifierOf = (entry, changes = {}) => {
  const wanted = reference(entry.statusList ?? entry.identifierList) ?? entry.namespaceStatus.status_list;
  const mode = entry.statusList ? 'MSO' : entry.identifierList ? 'MSO_IDENTIFIER_LIST' : undefined;
  const { profileID, issuer } = profiles[entry.profile];
  return { certificate: certificateOf(entry), issuerKey: issuerKeyOf(entry), trustAnchorCertificate: certificateOf(entry, 'root'),
    profileID, documentKeyMode: 'INDEPENDENT_PQ', stateTime: validFrom, knowledgeTime: validFrom,
    ...(mode ? { statusReference: mode } : {}), ...(wanted.certificate ? { statusTrustPoint: 'MSO' } : {}),
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => {
      assert.deepEqual(request.reference, wanted);
      return { status: 'GOOD', overall: 'VALID', algorithm: request.statusAlgorithm };
    }, ...changes };
};
const issued = cases.filter(entry => entry.credential), chains = cases.filter(entry => entry.verifier);
assert.equal(issued.length + chains.length, cases.length);

for (const entry of issued) test('PQ issuer preparation: ' + entry.id, () => {
  const credential = bytes(entry.credential), parts = partsOf(credential);
  // issueIssuerSigned made the saved credential, so both functions give the same bytes.
  const prepared = withSalts(parts.salts, () => prepareIssuerSigned(optionsOf(entry)));
  assert.deepEqual(prepared.tbs, parts.tbs);
  assert.equal(prepared.algorithm, entry.profile === 'v3' ? -49 : -50);
  assert.deepEqual(prepared.finish(parts.signature), credential);

  assert.deepEqual(parts.unprotected, new Map([[33, [entry.certificate, ...entry.certificateChain].map(id => certificateOf(entry, id))]]));
  const grant = new Map([['dataElements', new Map([[HOLDER_APPROVAL_NAMESPACE, [HOLDER_APPROVAL_ELEMENT]]])]]);
  assert.deepEqual(get(parts.mso, 'deviceKeyInfo').get('keyAuthorizations'), entry.holderApproval ? grant : undefined);
  if (entry.holderApproval) {
    const result = verifyPresentedSignedDocument(bytes(base.document), bytes(entry.signature), credential, bytes(entry.deviceSigned),
      bytes(base.sessionTranscript), verifierOf(entry, { holderApproval: entry.holderApproval }));
    assert.deepEqual([result.overall, result.holderApproval], ['VALID', entry.holderApproval]);
    refuses(() => verifySigningCredential(credential, verifierOf(entry)),
      { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' });
  } else assert.equal(verifySigningCredential(credential, verifierOf(entry)).overall, 'VALID');
});

for (const entry of chains) test('PQ issuer preparation: ' + entry.id, () => {
  const namespaceStatus = { status_list: { uri: profiles[entry.profile].listURI, idx: 8 } };
  const selected = { ...entry, namespaceStatus };
  let reads = 0;
  const namespaces = new Map([[SIGNING_NAMESPACE, claimsOf(selected)]]);
  Object.defineProperty(namespaces, Symbol.iterator, { value() { reads++; return namespaces.entries(); } });
  refuses(() => prepareIssuerSigned(optionsOf(selected, { namespaces })), entry.expected);
  // A refused chain is refused before the claims are read.
  assert.equal(reads, entry.expected.overall === 'VALID' ? 1 : 0);
  // The chain is unprotected: put it into a signed credential of the same leaf and ask the verifier.
  const { value, headers, payload, signature } = partsOf(bytes(profiles[entry.profile].credentials[entry.certificate]));
  value.set('issuerAuth', [headers, new Map([[33, [entry.certificate, ...entry.certificateChain].map(id => certificateOf(entry, id))]]), payload, signature]);
  const presented = { ...selected, statusList: undefined };
  refuses(() => verifySigningCredential(encode(value), verifierOf(presented)), entry.verifier);
  assert.equal(entry.expected.overall, entry.verifier.overall);
});

test('certificateChain is an array of one to seven DER certificates', () => {
  const entry = find('v3-chain'), first = certificateOf(entry, 'first'), bad = invalid('MDOC_CERTIFICATE_CHAIN');
  for (const [certificateChain, expected] of [[[], bad], [null, bad], ['first', bad], [first, bad], [[null], bad], [new Array(1), bad],
    [[new Uint8Array(first)], bad], [{ 0: first, length: 1 }, bad], [[Buffer.alloc(0)], invalid('MDOC_CERTIFICATE')],
    [[Buffer.concat([first, Buffer.alloc(1)])], invalid('MDOC_CERTIFICATE_ENCODING')], [[first.subarray(1)], invalid('MDOC_CERTIFICATE')]])
    refuses(() => prepareIssuerSigned(optionsOf(entry, { certificateChain })), expected);
});

// A saved leaf with a test key: without a chain, issuance does not check the signature of the certificate.
function signer(algorithm = 'ml-dsa-65') {
  const entry = find(algorithm === 'ml-dsa-65' ? 'v3-chain' : 'pq87-chain'), issuer = generateKeyPairSync(algorithm);
  const spki = key => key.export({ type: 'spki', format: 'der' }), certificate = certificateOf(entry);
  spki(issuer.publicKey).copy(certificate, certificate.indexOf(spki(issuerKeyOf(entry))));
  return { issuer, options: optionsOf(entry, { certificate, certificateChain: undefined }) };
}

test('finish admits only a pure ML-DSA signature with an empty context and can run again', () => {
  for (const algorithm of ['ml-dsa-65', 'ml-dsa-87']) {
    const { issuer, options } = signer(algorithm), prepared = prepareIssuerSigned(options);
    const bad = invalid('COSE_SIGNATURE'), good = sign(null, prepared.tbs, issuer.privateKey);
    const changed = Buffer.from(good); changed[0] ^= 1;
    for (const signature of [sign(null, createHash('sha512').update(prepared.tbs).digest(), issuer.privateKey),
      sign(null, prepared.tbs, { key: issuer.privateKey, context: Buffer.from('fixture') }),
      sign(null, prepared.tbs, generateKeyPairSync(algorithm).privateKey), changed, good.subarray(1),
      Buffer.concat([good, Buffer.alloc(1)]), Buffer.alloc(0), new Uint8Array(good), good.toString('hex'), undefined])
      refuses(() => prepared.finish(signature), bad);
    const credentials = [good, sign(null, prepared.tbs, issuer.privateKey)].map(value => partsOf(prepared.finish(value)));
    assert.notDeepEqual(credentials[0].signature, credentials[1].signature);
    assert.deepEqual(credentials[0].salts, credentials[1].salts);
    assert.notDeepEqual(partsOf(issueIssuerSigned({ ...options, privateKey: issuer.privateKey })).salts, credentials[0].salts);
  }
});

test('the prepared credential keeps the inputs of the first call', () => {
  const entry = find('v3-approval-identifier-list'), credential = bytes(entry.credential), { salts, signature } = partsOf(credential);
  const options = optionsOf(entry), claims = options.namespaces.get(SIGNING_NAMESPACE);
  const prepared = withSalts(salts, () => prepareIssuerSigned(options));
  assert.deepEqual(Object.keys(prepared).sort(), ['algorithm', 'finish', 'tbs']);
  for (const value of [options.certificate, ...options.certificateChain, options.identifierList.id,
    options.identifierList.certificate, claims.get('signing_key'), prepared.tbs]) value.fill(0);
  options.certificateChain.length = 0;
  claims.clear();
  options.namespaces.set('org.example', new Map([['other', 1]]));
  for (const name of Object.keys(options)) Object.defineProperty(options, name, { get: () => assert.fail('no input is read again') });
  const supplied = Buffer.from(signature), result = prepared.finish(supplied);
  supplied.fill(0);
  assert.deepEqual(result, credential);
});

test('an unknown option name is refused before every other check', () => {
  const { issuer, options } = signer(), refused = invalid('MDOC_ISSUER_OPTION');
  const both = [[prepareIssuerSigned, options], [issueIssuerSigned, { ...options, privateKey: issuer.privateKey }]];
  for (const [issue, valid] of both) {
    refuses(() => issue(valid), { overall: 'VALID' });
    for (const name of ['status', 'keyAuthorizations', 'x5chain', 'certificatechain', 'profileId', '', Symbol('statusList')]) {
      refuses(() => issue({ ...valid, [name]: undefined }), refused);
      refuses(() => issue({ [name]: 1, holderApproval: 'other', signed: 'other', certificate: null }), refused);
      for (const enumerable of [true, false])
        refuses(() => issue(Object.defineProperty({ ...valid }, name, { enumerable, get: () => assert.fail('the value is not read') })), refused);
    }
    // A known name with the value undefined is absent.
    refuses(() => issue({ ...valid, docType: undefined, certificateChain: undefined, statusList: undefined,
      identifierList: undefined, holderApproval: undefined }), { overall: 'VALID' });
  }
  refuses(() => prepareIssuerSigned({ ...options, privateKey: issuer.privateKey }), refused);
});

test('options that are not an object or are a Proxy are refused before any read', () => {
  const { issuer, options } = signer(), refused = invalid('MDOC_ISSUER_OPTION');
  const trap = () => assert.fail('no trap runs');
  const traps = Object.fromEntries(['ownKeys', 'get', 'has', 'getPrototypeOf', 'getOwnPropertyDescriptor'].map(name => [name, trap]));
  for (const issue of [prepareIssuerSigned, issueIssuerSigned]) {
    for (const value of [undefined, null, 1, 'fixture', true, 1n, Symbol('fixture'), () => {}, []]) refuses(() => issue(value), refused);
    const valid = issue === issueIssuerSigned ? { ...options, privateKey: issuer.privateKey } : options;
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    for (const value of [new Proxy(valid, {}), new Proxy(valid, traps), revoked.proxy]) refuses(() => issue(value), refused);
    refuses(() => issue(Object.assign(Object.create(null), valid)), { overall: 'VALID' });
  }
});

test('issuance writes only the selected holder approval grant', () => {
  const { issuer, options } = signer(), mode = { overall: 'UNSUPPORTED', reason: 'MDOC_HOLDER_APPROVAL_MODE' };
  for (const holderApproval of [true, false, null, '', 'document_signature_input', ['DOCUMENT_SIGNATURE_INPUT'], {}]) {
    refuses(() => prepareIssuerSigned({ ...options, holderApproval }), mode);
    refuses(() => issueIssuerSigned({ ...options, privateKey: issuer.privateKey, holderApproval }), mode);
  }
});

test('one checked MSO status reference, and none beside a status in the signing namespace', () => {
  const { options } = signer(), entry = find('v3-chain'), { listURI: uri } = profiles.v3, bad = invalid('MDOC_STATUS_REFERENCE');
  const id = Buffer.from([1]), certificate = certificateOf(entry, 'status-root');
  const namespaces = new Map([[SIGNING_NAMESPACE, claimsOf(entry, null)]]);
  const run = changes => () => prepareIssuerSigned({ ...options, namespaces, ...changes });
  for (const identifierList of [{ uri, id }, new Map(Object.entries({ uri, id, certificate })), { uri, id, certificate: undefined }])
    refuses(run({ identifierList }), { overall: 'VALID' });
  for (const identifierList of [null, [], 'fixture', {}, { uri }, { id }, { uri, id: Buffer.alloc(0) }, { uri, id: '01' },
    { uri, id: new Uint8Array(id) }, { uri, id, idx: 1 }, { uri: uri + '#', id }, { uri: 'http://issuer.example/', id }, { uri, id, other: 1 }])
    refuses(run({ identifierList }), bad);
  for (const statusList of [null, { uri, idx: 1, id }, { uri, idx: 1n }, { uri, idx: 1.5 }]) refuses(run({ statusList }), bad);
  for (const [value, reason] of [[null, 'MDOC_CERTIFICATE'], [new Uint8Array(certificate), 'MDOC_CERTIFICATE'], [Buffer.from('fixture'), 'MDOC_CERTIFICATE'],
    [Buffer.concat([certificate, Buffer.alloc(1)]), 'MDOC_CERTIFICATE_ENCODING']])
    for (const changes of [{ statusList: { uri, idx: 1, certificate: value } }, { identifierList: { uri, id, certificate: value } }])
      refuses(run(changes), invalid(reason));
  const statusList = { uri, idx: 1 }, identifierList = { uri, id };
  refuses(run({ statusList, identifierList }), bad);
  const duplicate = { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_REFERENCE_DUPLICATE' };
  for (const changes of [{ statusList }, { identifierList }]) {
    refuses(run({ ...changes, namespaces: new Map([[SIGNING_NAMESPACE, claimsOf(entry)]]) }), duplicate);
    // An element of the same name in another namespace is not a reference.
    refuses(run({ ...changes, namespaces: new Map([...namespaces, ['org.example', { status: 1 }]]) }), { overall: 'VALID' });
  }
});

test('preparation refuses unusable input before anything is signed', () => {
  const { issuer, options } = signer(), { notAfter } = { notAfter: new X509Certificate(options.certificate).validToDate.getTime() / 1000 };
  refuses(() => prepareIssuerSigned({ ...options, validUntil: notAfter }), { overall: 'VALID' });
  for (const [changes, reason] of [[{ validUntil: notAfter + 1 }, 'MDOC_EXPIRED'], [{ signed: signed - 61 }, 'MDOC_EXPIRED'],
    [{ validFrom: notAfter, validUntil: notAfter + 1 }, 'MDOC_CERTIFICATE_VALIDITY'], [{ namespaces: {} }, 'MDOC_NAMESPACES'],
    [{ namespaces: { empty: {} } }, 'MDOC_DIGEST_TABLE'], [{ holderJWK: issuer.publicKey.export({ format: 'jwk' }) }, 'MDOC_KEY_ROLE_COLLISION']]) {
    refuses(() => prepareIssuerSigned({ ...options, ...changes }), invalid(reason));
    refuses(() => issueIssuerSigned({ ...options, privateKey: issuer.privateKey, ...changes }), invalid(reason));
  }
  // The verifier has no way to skip the signature.
  const credential = issueIssuerSigned({ ...options, privateKey: issuer.privateKey }), { value } = partsOf(credential);
  get(value, 'issuerAuth')[3] = Buffer.alloc(0);
  refuses(() => verifyIssuerSigned(encode(value), { issuerKey: issuer.publicKey, certificate: options.certificate, at: validFrom, unsigned: true }),
    invalid('COSE_SIGNATURE'));
});
