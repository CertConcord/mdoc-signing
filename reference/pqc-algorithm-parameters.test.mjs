import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned,
  verifySigningCredential } from './base.mjs';
import { certificateExtensionsReadable, certificateRolesHold } from './certificate-extensions.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const { trust, base, parameterSets, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-algorithm-parameters.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-algorithm-parameters-' + id);
const publicKey = hex => createPublicKey({ key: bytes(hex), type: 'spki', format: 'der' });
const refusal = run => { try { run(); return 'ACCEPTED'; } catch (error) { return error.overall + '/' + error.code; } };

function selected(entry, token) {
  const set = parameterSets[entry.parameterSet], credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  const chain = auth[1].get(33), root = bytes(entry.trustAnchorCertificate ?? set.trustAnchorCertificate), calls = { issuer: 0, status: 0 };
  const reference = Object.fromEntries(unembed(decode(auth[2])).get('status').get('status_list')), own = entry.mode === 'issuer';
  const statusOptions = { selectedURI: trust.statusURI, ...(own ? {} : { externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: root, sharedIntermediateCertificate: chain[1],
    certificate: bytes(entry.mode === 'trust-point' ? set.listCertificate : entry.statusCertificate ?? set.statusCertificate),
    ...(entry.mode === 'trust-point' ? { trustPoint: 'reference' } : {}), authorize: () => { calls.status++; return true; } } }) };
  const times = { stateTime: base.stateTime, knowledgeTime: base.knowledgeTime };
  const pinned = { certificate: chain[0], issuerKey: publicKey(set.issuerPublicKeyDER) };
  const evidence = bytes(set.tokens[token ?? (own ? 'issuer' : 'external')]);
  return { set, credential, chain, root, calls, pinned, reference,
    options: { ...pinned, ...times, trustAnchorCertificate: root, profileID: set.profileID, documentKeyMode: base.documentKeyMode,
      statusEvidence: evidence, statusReference: 'MSO', ...(entry.mode === 'trust-point' ? { statusTrustPoint: 'MSO' } : {}),
      authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; }, resolveStatus: request => verifyPqStatusCwt(request, statusOptions) },
    direct: () => verifyPqStatusCwt({ ...times, evidence, reference, issuer: trust.issuer, certificate: chain[0], certificateChain: chain,
      trustAnchorCertificate: root, documentPublicKey: bytes(set.documentPublicKeyDER), holderPublicKey: bytes(set.holderPublicKeyDER),
      statusAlgorithm: entry.parameterSet, statusReference: 'MSO' }, statusOptions).status };
}

for (const entry of cases) test('PQ algorithm parameters: ' + entry.id, () => {
  const { set, credential, calls, pinned, options, direct } = selected(entry), at = base.stateTime;
  const document = bytes(base.document), signature = bytes(entry.signature), device = bytes(set.deviceSigned), transcript = bytes(base.transcript);
  const { overall, reason } = entry.expected, atStatus = reason?.startsWith('MDOC_STATUS_') === true;
  for (const evaluate of [() => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential, device, transcript, options)]) {
    calls.issuer = calls.status = 0;
    const actual = evaluate();
    assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
    // No policy sees a refused certificate.
    assert.deepEqual(calls, { issuer: overall === 'VALID' || atStatus ? 1 : 0, status: overall === 'VALID' && entry.mode !== 'issuer' ? 1 : 0 });
  }
  assert.equal(refusal(() => verifySigningCredential(credential, options)), overall === 'VALID' ? 'ACCEPTED' : overall + '/' + reason);
  // The document issuer signs the status list in the first mode, and that call reads no certificate above it.
  const seen = entry.position === 'issuer' || entry.mode !== 'issuer';
  assert.equal(direct(), overall === 'VALID' || !seen ? 'GOOD' : overall);
  // The entries that pin one certificate establish no path and do not apply the rule.
  // They read the public key of the certificate.
  for (const enter of [() => verifyIssuerSigned(credential, { ...pinned, at }), () => inspectIssuerSigned(credential, pinned),
    () => verifyHolderAuthentication(device, credential, { ...pinned, at, sessionTranscript: transcript, profileID: set.profileID })])
    assert.equal(refusal(enter), entry.id.endsWith('issuer-key-null') ? 'INVALID/MDOC_CERTIFICATE' : 'ACCEPTED');
});

test('algorithm parameters: a refused certificate is reported before a proved revocation', () => {
  for (const [id, direct, complete] of [['external-control', 'REVOKED', 'MDOC_STATUS_REVOKED'], ['issuer-null-external-status', 'INVALID', 'MDOC_PQC_TRUST_PATH'],
    ['status-null', 'INVALID', 'MDOC_STATUS_INVALID']]) {
    const entry = find(id), run = selected(entry, 'externalRevoked');
    assert.equal(run.direct(), direct);
    const { overall, reason } = evaluateSignedDocument(bytes(base.document), bytes(entry.signature), run.credential, run.options);
    assert.deepEqual({ overall, reason }, { overall: 'INVALID', reason: complete });
  }
});

test('algorithm parameters: issuance refuses the certificates and gives a reason code', () => {
  const at = base.stateTime, plain = selected(find('control')).chain;
  const prepare = (parameterSet, certificate, options) => refusal(() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { element: 1 } },
    holderJWK: publicKey(parameterSets[parameterSet].holderPublicKeyDER).export({ format: 'jwk' }), certificate, signed: at, validFrom: at, validUntil: at + 60, ...options }));
  for (const entry of cases.filter(({ mode, position }) => mode === 'issuer' && position !== 'anchor')) {
    const { chain } = selected(entry), { overall, reason } = entry.expected, key = reason === 'MDOC_CERTIFICATE';
    const first = entry.position === 'issuer' && overall === 'INVALID';
    // Without a chain, issuance reads only the issuer certificate. It leaves an unprocessed critical extension to the verifier.
    assert.equal(prepare(entry.parameterSet, chain[0]), first ? 'INVALID/' + (key ? reason : 'MDOC_CERTIFICATE_ENCODING') : 'ACCEPTED', entry.id);
    assert.equal(prepare(entry.parameterSet, chain[0], { certificateChain: [chain[1]] }), overall === 'VALID' ? 'ACCEPTED' :
      overall + '/' + (reason === 'MDOC_PQC_TRUST_PATH' ? 'MDOC_CERTIFICATE_CHAIN' : reason), entry.id);
  }
  // The trust point that issuance writes into the MSO is read by the same rule.
  for (const entry of cases.filter(({ mode }) => mode === 'trust-point')) {
    const { certificate } = selected(entry).reference;
    assert.equal(prepare('ML-DSA-65', plain[0], { statusList: { uri: trust.statusURI, idx: 0, certificate } }), entry.expected.overall === 'VALID' ? 'ACCEPTED' :
      'INVALID/' + (entry.id.endsWith('key-null') ? 'MDOC_CERTIFICATE' : 'MDOC_CERTIFICATE_ENCODING'), entry.id);
  }
});

// Certificates from other corpora. Their bytes are changed without a new signature, because the readers verify none.
const corpus = name => readFileSync(new URL(`../vectors/${name}.json`, import.meta.url), 'latin1');
const ECDSA = '300a06082a8648ce3d040302', ML_DSA = { 44: '300b0609608648016503040311', 65: '300b0609608648016503040312', 87: '300b0609608648016503040313' };
function certificates(name) {
  const found = new Set();
  for (const [text] of corpus(name).matchAll(/[0-9a-f]{400,}/g)) for (const start of text.matchAll(/(?=3082)/g)) {
    const size = 8 + 2 * parseInt(text.slice(start.index + 4, start.index + 8), 16), hex = text.slice(start.index, start.index + size);
    if (start.index % 2 || hex.length !== size) continue;
    try { if (new X509Certificate(bytes(hex)).raw.toString('hex') === hex) found.add(hex); } catch { /* Not a certificate. */ }
  }
  return [...found].map(hex => ({ hex, key: new X509Certificate(bytes(hex)).publicKey.asymmetricKeyType,
    // Two of the three AlgorithmIdentifier fields name the signature. The third one names the key.
    signedWith: id => hex.split(id).length === 3 }));
}
const readable = hex => [certificateExtensionsReadable(bytes(hex)), certificateRolesHold([bytes(hex)])];

test('algorithm parameters: the key and the signature can have different algorithms', () => {
  // An ML-DSA-65 key signed with ML-DSA-87, the reverse, and a P-256 key signed with ML-DSA-65.
  for (const [name, key, signed] of [['pqc-parameter-sets', 'ml-dsa-65', ML_DSA[87]], ['pqc-parameter-sets', 'ml-dsa-87', ML_DSA[65]], ['historical-v2-deferred-s2', 'ec', ML_DSA[65]]]) {
    const matching = certificates(name).filter(item => item.key === key && item.signedWith(signed));
    assert(matching.length > 0, name + ' ' + key);
    for (const { hex } of matching) assert.deepEqual(readable(hex), [true, true]);
  }
});

test('algorithm parameters: the rule reads no certificate that names no ML-DSA signature', () => {
  const [{ hex }] = certificates('issuer-facts').filter(item => item.key === 'ec' && item.signedWith(ECDSA));
  const before = readable(hex);
  assert.deepEqual(before, [true, true]);
  // The parts of the certificate, with the lengths written again.
  const der = bytes(hex), read = start => {
    const long = der[start + 1] & 0x80 ? der[start + 1] & 0x7f : 0, size = long ? der.readUIntBE(start + 2, long) : der[start + 1];
    return { from: start + 2 + long, end: start + 2 + long + size };
  };
  const write = (...parts) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 255]), body]); };
  const tbs = read(read(0).from), fields = der.subarray(tbs.from, tbs.end), place = fields.indexOf(bytes(ECDSA)), rest = der.subarray(tbs.end + 12);
  const certificate = (signed, outer) => write(write(fields.subarray(0, place), bytes(signed), fields.subarray(place + 12)), bytes(outer), rest).toString('hex');
  const withNull = '300c06082a8648ce3d0403020500', withMlDsa = '301506082a8648ce3d040302' + ML_DSA[65].slice(4);
  assert.deepEqual(readable(certificate(ECDSA, ECDSA)), before);
  for (const [signed, outer] of [[withNull, withNull], [withNull, ECDSA], [ECDSA, withNull], [withMlDsa, withMlDsa]]) assert.deepEqual(readable(certificate(signed, outer)), before);
  // The same bytes with ML-DSA names. RFC 9881 has three, and ML-DSA-44 has the same form.
  for (const id of Object.values(ML_DSA)) {
    const parameters = '300d' + id.slice(4) + '0500';
    assert.deepEqual(readable(certificate(id, id)), before);
    for (const [signed, outer] of [[parameters, parameters], [parameters, id], [id, parameters], [id, ECDSA], [ECDSA, id]]) assert.deepEqual(readable(certificate(signed, outer)), [false, false]);
  }
});
