import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareIssuerSigned, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { certificateSignatureHolds } from './certificate-extensions.mjs';
import { validationFailure } from './errors.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';
import { verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, issuance, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-certificate-keys.json', import.meta.url)));
const { at } = base, bytes = value => Buffer.from(value, 'hex'), certificate = name => bytes(certificates[name]);
// A caller has no key object for a key that the runtime cannot read.
const issuerKey = der => { try { return new X509Certificate(der).publicKey; } catch { return undefined; } };
const outcome = run => {
  try {
    // A refusal is thrown. A normal return that is not VALID matches no expected refusal.
    const { overall = 'VALID' } = run() ?? {};
    return { overall: overall === 'VALID' ? overall : `RETURNED_${overall}` };
  } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const certificatesOf = source => Object.fromEntries(Object.entries(source).map(([name, value]) =>
  [name, /certificate$/i.test(name) ? certificate(value) : /PublicKey$/.test(name) ? bytes(value) : value]));
function statusOf(entry, authorize = () => true) {
  const { reference, certificateChain, ...request } = entry.request, jwt = entry.entry === 'jwt';
  const verify = { jwt: verifyPqStatusToken, cwt: verifyPqStatusCwt, identifier: verifyPqIdentifierListCwt }[entry.entry];
  const { status, overall } = verify({ statusAlgorithm: 'ML-DSA-65', ...certificatesOf(request),
    reference: { ...certificatesOf(reference), ...(reference.id ? { id: bytes(reference.id) } : {}) }, evidence: jwt ? entry.evidence : bytes(entry.evidence),
    ...(certificateChain ? { certificateChain: certificateChain.map(certificate) } : {}) },
  { selectedURI: reference.uri, ...(entry.external ? { externalStatusIssuer: { ...certificatesOf(entry.external), authorize } } : {}) });
  return { overall, status };
}
// Both callbacks run for a valid credential, and neither runs for a refused one.
function complete(entry, resolveStatus) {
  const pinned = certificate(entry.certificate), calls = [];
  const result = outcome(() => verifySigningCredential(bytes(entry.credential), { certificate: pinned, issuerKey: issuerKey(pinned), stateTime: at, knowledgeTime: at,
    ...(entry.profileID ? { profileID: entry.profileID } : {}), trustAnchorCertificate: certificate(entry.trustAnchor ?? issuance.root), authorizeIssuer: () => { calls.push('issuer'); return { overall: 'VALID' }; },
    resolveStatus: resolveStatus ?? (request => { calls.push('status'); return { overall: 'VALID', status: 'GOOD', algorithm: request.statusAlgorithm }; }) }));
  if (!resolveStatus) assert.deepEqual(calls, result.overall === 'VALID' ? ['issuer', 'status'] : []);
  return result;
}
const entries = { jwt: entry => statusOf(entry), cwt: entry => statusOf(entry), identifier: entry => statusOf(entry), credential: entry => complete(entry),
  issuer: entry => outcome(() => verifyIssuerSigned(bytes(entry.credential),
    { certificate: certificate(entry.certificate), issuerKey: issuerKey(certificate(entry.certificate)), at })) };
const find = id => cases.find(entry => entry.id === 'pqc-certificate-key-' + id);
for (const entry of cases) test('PQ certificate key: ' + entry.id, () => {
  assert.deepEqual(entries[entry.entry](entry), entry.expected);
});

test('PQ certificate key: a status signer with an unknown key makes the complete result UNSUPPORTED', () => {
  assert.deepEqual(complete(find('path-control'), () => statusOf(find('status-signer-unknown-jwt'))),
    { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' });
});
test('PQ certificate key: a refused status signer stays INVALID when only the document certificate has an unknown key', () => {
  for (const form of ['jwt', 'cwt']) for (const [authorize, expected] of [[() => true, 'UNSUPPORTED'], [() => false, 'INVALID']])
    assert.equal(statusOf(find('status-document-unknown-' + form), authorize).status, expected);
});

test('PQ certificate key: authorize is not asked when the path of the status signer has a key that is not implemented', () => {
  let calls = 0;
  const count = () => { calls++; return true; };
  assert.equal(statusOf(find('status-trust-point-control-cwt'), count).status, 'GOOD');
  assert.equal(calls, 1);
  for (const id of ['signer-unknown-jwt', 'signer-unknown-cwt', 'intermediate-unknown-jwt', 'anchor-unknown-jwt', 'trust-point-unknown-cwt'])
    assert.equal(statusOf(find('status-' + id), count).status, 'UNSUPPORTED', id);
  assert.equal(calls, 1);
});

// The proofs are those of another credential. The issuer certificate decides before they are verified.
test('PQ certificate key: the presentation entries report the key of the issuer certificate and of the path', () => {
  const { base: other, credentials, cases: proofs } = JSON.parse(readFileSync(new URL('../vectors/pqc-refused-proofs.json', import.meta.url)));
  const device = bytes(proofs.find(entry => entry.id === 'pqc-refused-proof-holder-control').deviceSigned), session = bytes(other.sessionTranscript);
  const present = id => {
    const entry = find(id), pinned = certificate(entry.certificate), options = { certificate: pinned, issuerKey: issuerKey(pinned) };
    const complete = outcome(() => verifyPresentedSignedDocument(bytes(other.document), bytes(credentials.plain.signature), bytes(entry.credential), device, session,
      { ...options, trustAnchorCertificate: certificate(entry.trustAnchor ?? issuance.root), stateTime: at, knowledgeTime: at,
        authorizeIssuer: () => assert.fail('policy'), resolveStatus: () => assert.fail('status') }));
    return [outcome(() => verifyHolderAuthentication(device, bytes(entry.credential), { ...options, at, sessionTranscript: session })), complete];
  };
  const key = { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_KEY_UNSUPPORTED' };
  assert.deepEqual(present('issuer-unknown'), [key, key]);
  assert.deepEqual(present('intermediate-unknown')[1], { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' });
});

// The status entry of historical v2 evidence accepts P-256 only and does not name another algorithm as unsupported.
test('PQ certificate key: the historical v2 status entry keeps INVALID for a key that is not implemented', () => {
  const { base: old } = JSON.parse(readFileSync(new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url)));
  const { sub: uri, iat } = JSON.parse(Buffer.from(old.statusEvidence.split('.')[1], 'base64url'));
  const status = der => verifyLegacyStatusToken({ evidence: old.statusEvidence, reference: { uri, idx: 0 }, certificate: der, stateTime: iat, knowledgeTime: iat });
  assert.equal(status(bytes(old.certificate)).status, 'GOOD');
  for (const name of ['leaf-rsa', 'leaf-unknown'])
    assert.deepEqual(status(certificate(issuance[name])), { status: 'INVALID', overall: 'INVALID' }, name);
});

// Issuance uses the same table for the issuer certificate, the certificates above it and the trust point of the status list.
const holderJWK = createPublicKey({ key: bytes(base.holderPublicKeyDER), type: 'spki', format: 'der' }).export({ format: 'jwk' });
const prepare = options => outcome(() => prepareIssuerSigned({ namespaces: new Map([['n', new Map([['c', 1]])]]), holderJWK, signed: at, validFrom: at,
  validUntil: at + 60, certificate: certificate(issuance.leaf), ...options }));
test('PQ certificate key: issuance reads the key of the issuer certificate', () => {
  assert.deepEqual(prepare({}), { overall: 'VALID' });
  for (const kind of ['unknown', 'ml-dsa-44', 'slh-dsa', 'ml-kem', 'rsa', 'rsa-malformed', 'ed25519', 'p384', 'unknown-curve'])
    assert.deepEqual(prepare({ certificate: certificate(issuance['leaf-' + kind]) }), { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_KEY_UNSUPPORTED' }, kind);
  for (const kind of ['ml-dsa-65-short', 'ml-dsa-87-short', 'ml-dsa-65-long-length', 'p256-off-curve', 'p256-long-length', 'ec-no-curve'])
    assert.deepEqual(prepare({ certificate: certificate(issuance['leaf-' + kind]) }), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE' }, kind);
});
test('PQ certificate key: issuance reads the keys above the issuer certificate', () => {
  const chained = (leaf, upper) => prepare({ certificate: certificate(issuance[leaf]), certificateChain: [certificate(issuance[upper])] });
  assert.deepEqual(chained('chained-leaf', 'upper'), { overall: 'VALID' });
  assert.deepEqual(chained('leaf-other-signature', 'upper-unknown'), { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' });
  assert.deepEqual(chained('leaf-other-signature', 'upper-unknown-critical'), { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' });
  assert.deepEqual(chained('chained-leaf', 'upper-unknown'), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
});
test('PQ certificate key: issuance reads the key of the trust point', () => {
  for (const [list, entry] of [['statusList', { idx: 0 }], ['identifierList', { id: Buffer.from('listed') }]]) {
    const withPoint = name => prepare({ [list]: { uri: 'https://status.example/keys/1', ...entry, certificate: certificate(issuance[name]) } });
    assert.deepEqual(withPoint('point'), { overall: 'VALID' }, list);
    for (const name of ['point-unknown', 'point-rsa'])
      assert.deepEqual(withPoint(name), { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' }, list + ' ' + name);
  }
});

// The next tests change saved certificates that a key which is not implemented has signed. Such a signature is not verified.
const der = (tag, ...parts) => {
  const content = Buffer.concat(parts), size = content.length.toString(16).padStart(4, '0');
  return Buffer.concat([content.length < 128 ? Buffer.from([tag, content.length]) : content.length < 256 ?
    Buffer.from([tag, 0x81, content.length]) : bytes(Buffer.from([tag, 0x82]).toString('hex') + size), content]);
};
function parts(content) {
  const found = [];
  for (let start = 0; start < content.length;) {
    const count = content[start + 1] > 0x80 ? content[start + 1] - 0x80 : 0, from = start + 2 + count;
    const end = from + (count ? content.readUIntBE(start + 2, count) : content[start + 1]);
    found.push({ whole: content.subarray(start, end), value: content.subarray(from, end) });
    start = end;
  }
  return found;
}
// The fields of a TBSCertificate: version, serialNumber, signature, issuer, validity, subject, key, extensions.
function withFields(saved, change) {
  const [tbs, ...rest] = parts(parts(saved)[0].value), fields = parts(tbs.value).map(field => field.whole);
  change(fields);
  return der(0x30, der(0x30, ...fields), ...rest.map(field => field.whole));
}
const VERSION = 0, SERIAL = 1, ISSUER = 3, VALIDITY = 4, SUBJECT = 5, EMPTY = Buffer.from([0x30, 0]);
const LONG_SERIAL = fields => { fields[SERIAL] = Buffer.concat([Buffer.from([2, 0x81]), fields[SERIAL].subarray(1)]); };
const ending = time => fields => {
  const [start] = parts(parts(fields[VALIDITY])[0].value);
  fields[VALIDITY] = der(0x30, start.whole, der(0x17, Buffer.from(new Date(time * 1000).toISOString().slice(2, 19).replace(/[-:T]/g, '') + 'Z')));
};
const unknownKey = value => bytes(value.toString('hex').replace('0609608648016503040312', '060960864801650304037f'));

test('PQ certificate key: the form of a trust anchor with an unknown key is read', () => {
  const entry = find('anchor-unknown'), root = certificate(entry.trustAnchor), pinned = certificate(entry.certificate);
  const { reason } = find('anchor-unknown-ml-dsa-self-signature').expected;
  for (const [name, change, expected] of [['control', () => {}, entry.expected.reason],
    ['a version that is not v3', fields => { fields[VERSION] = bytes('a003020101'); }, reason],
    ['a serial number whose length is not DER', LONG_SERIAL, reason]]) {
    const changed = withFields(root, change), result = outcome(() => verifySigningCredential(bytes(entry.credential), {
      certificate: pinned, issuerKey: issuerKey(pinned), stateTime: at, knowledgeTime: at, trustAnchorCertificate: changed,
      authorizeIssuer: () => assert.fail(name), resolveStatus: () => assert.fail(name) }));
    assert.equal(result.reason, expected, name);
  }
  // The direct call reads the bytes of the first certificate only, so it also takes a form that the X.509 library refuses.
  const anchor = new X509Certificate(root), holds = change => certificateSignatureHolds({ raw: withFields(root, change) }, anchor);
  const emptyPart = der(0x30, der(0x31), parts(parts(parts(root)[0].value)[0].value)[ISSUER].value), first = bytes('020101');
  assert.equal(holds(() => {}), true);
  for (const [name, change] of [['empty issuer', fields => { fields[ISSUER] = EMPTY; }], ['empty part of the issuer', fields => { fields[ISSUER] = emptyPart; }],
    ['empty part of the subject', fields => { fields[SUBJECT] = emptyPart; }], ['no version', fields => { fields.splice(VERSION, 1); }],
    ['another version', fields => { fields[VERSION] = bytes('a003020103'); fields.pop(); }], ['field missing', fields => { fields.splice(SERIAL, 1); }],
    ['field added', fields => { fields.push(first); }], ['fields out of order', fields => { fields.splice(VERSION, 2, fields[SERIAL], fields[VERSION]); }],
    ['length that is not DER', LONG_SERIAL]]) assert.equal(holds(change), false, name);
});

test('PQ certificate key: under an unknown status signer the document certificate is checked at stateTime only', () => {
  const entry = find('status-anchor-unknown-jwt'), { evidence } = find('status-signer-unknown-jwt');
  const { reference, stateTime, knowledgeTime, ...request } = entry.request, external = certificatesOf(entry.external);
  const run = (documentEnd, signerEnd) => {
    let calls = 0;
    const result = verifyPqStatusToken({ statusAlgorithm: 'ML-DSA-65', ...certificatesOf(request), stateTime, knowledgeTime, reference, evidence,
    certificate: withFields(certificate(request.certificate), ending(documentEnd)) }, { selectedURI: reference.uri, externalStatusIssuer: {
    ...external, certificate: withFields(unknownKey(external.certificate), ending(signerEnd)), authorize: () => { calls++; return true; } } });
    assert.equal(calls, 0);
    return result.status;
  };
  const later = knowledgeTime + 60;
  assert(stateTime + 1 < knowledgeTime);
  assert.equal(run(later, later), 'UNSUPPORTED');
  assert.equal(run(stateTime + 1, later), 'UNSUPPORTED');
  assert.equal(run(stateTime, later), 'INVALID');
  assert.equal(run(later, stateTime + 1), 'INVALID');
});

test('PQ certificate key: an unknown status signer needs a trust point that is valid at knowledgeTime', () => {
  const entry = find('status-trust-point-unknown-cwt'), evidence = bytes(find('status-signer-unknown-cwt').evidence);
  const { reference, knowledgeTime, stateTime, ...request } = entry.request, external = certificatesOf(entry.external);
  const run = end => {
    let calls = 0;
    const result = verifyPqStatusCwt({ statusAlgorithm: 'ML-DSA-65', ...certificatesOf(request), knowledgeTime, stateTime, evidence,
    reference: { ...reference, certificate: withFields(certificate(reference.certificate), ending(end)) } }, { selectedURI: reference.uri,
    externalStatusIssuer: { ...external, certificate: unknownKey(external.certificate), authorize: () => { calls++; return true; } } });
    assert.equal(calls, 0);
    return result.status;
  };
  assert.equal(run(knowledgeTime + 1), 'UNSUPPORTED');
  assert.equal(run(knowledgeTime), 'INVALID');
});
