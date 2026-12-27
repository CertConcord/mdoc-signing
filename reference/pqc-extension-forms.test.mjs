import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, prepareDocumentSignature, prepareIssuerSigned, readCertifiedKeys,
  SIGNING_NAMESPACE, verifyIssuerSigned, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const { trust, base, parameterSets, cases, values } = JSON.parse(readFileSync(new URL('../vectors/pqc-extension-forms.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex'), publicKey = hex => createPublicKey({ key: bytes(hex), type: 'spki', format: 'der' });
const find = id => cases.find(entry => entry.id === 'pqc-extension-forms-' + id), at = base.stateTime;
const refusal = run => { try { run(); return 'ACCEPTED'; } catch (error) { return error.overall + '/' + error.code; } };
const short = ({ overall, reason }) => reason ? overall + '/' + reason : overall;
const document = bytes(base.document), transcript = bytes(base.transcript);
const PATH = 'INVALID/MDOC_PQC_TRUST_PATH', ENCODING = 'INVALID/MDOC_CERTIFICATE_ENCODING', CHAIN = 'INVALID/MDOC_CERTIFICATE_CHAIN';

// `token` is '' or 'Revoked'. `statusCertificate` replaces the certificate of the status signer.
function selected(entry, { token = '', statusCertificate = entry.statusCertificate } = {}) {
  const set = parameterSets[entry.parameterSet], credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  const chain = auth[1].get(33), root = bytes(entry.trustAnchorCertificate ?? set.trustAnchorCertificate), calls = { issuer: 0, status: 0 }, own = entry.mode === 'issuer';
  const reference = Object.fromEntries(unembed(decode(auth[2])).get('status').get('status_list'));
  const statusOptions = { selectedURI: trust.statusURI, ...(own ? {} : { externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: root, sharedIntermediateCertificate: chain[1],
    certificate: bytes(entry.mode === 'trust-point' ? entry.listCertificate : statusCertificate),
    ...(entry.mode === 'trust-point' ? { trustPoint: 'reference' } : {}), authorize: () => { calls.status++; return true; } } }) };
  const statusEvidence = bytes(set.tokens[(own ? 'issuer' : 'external') + token]);
  const times = { stateTime: base.stateTime, knowledgeTime: base.knowledgeTime };
  const pinned = { certificate: chain[0], issuerKey: publicKey(set.issuerPublicKeyDER) };
  const selection = { statusReference: 'MSO', ...(entry.mode === 'trust-point' ? { statusTrustPoint: 'MSO' } : {}) };
  const options = { ...pinned, ...times, ...selection, trustAnchorCertificate: root, profileID: set.profileID, documentKeyMode: base.documentKeyMode, statusEvidence,
    authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; }, resolveStatus: request => verifyPqStatusCwt(request, statusOptions) };
  return { set, credential, chain, calls, pinned, reference, options, check: { profileID: set.profileID, ...pinned, trustAnchorCertificate: root, at: base.stateTime, ...selection },
    direct: () => verifyPqStatusCwt({ ...times, evidence: statusEvidence, reference, issuer: trust.issuer, certificate: chain[0], certificateChain: chain,
      trustAnchorCertificate: root, documentPublicKey: bytes(set.documentPublicKeyDER), holderPublicKey: bytes(set.holderPublicKeyDER),
      statusAlgorithm: entry.parameterSet, statusReference: 'MSO' }, statusOptions) };
}
const complete = (entry, run) => [short(evaluateSignedDocument(document, bytes(entry.signature), run.credential, run.options)),
  short(evaluatePresentedSignedDocument(document, bytes(entry.signature), run.credential, bytes(run.set.deviceSigned), transcript, run.options)),
  refusal(() => verifySigningCredential(run.credential, run.options)).replace('ACCEPTED', 'VALID')];
// The result with a signer that returns a wrong signature, and how often it was asked.
const asked = prepare => { let count = 0; const found = refusal(() => { const { tbs, finish } = prepare(); count++; finish(Buffer.alloc(tbs.length)); }); return [count, found]; };
const issue = (set, certificate, more) => asked(() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { issuer: trust.issuer } }, holderJWK: publicKey(set.holderPublicKeyDER).export({ format: 'jwk' }),
  certificate, signed: at, validFrom: at, validUntil: at + 60, ...more }));

for (const entry of cases) test('PQ extension form: ' + entry.id, () => {
  const run = selected(entry), { calls, pinned, credential, set } = run, expected = short(entry.expected);
  for (const found of complete(entry, run)) assert.equal(found, expected);
  // Neither callback runs for a malformed document path, and the policy for the status signer runs for no malformed status path.
  const path = expected === PATH, plain = expected === 'VALID' || entry.expected.overall === 'UNSUPPORTED';
  assert.deepEqual(calls, { issuer: path ? 0 : 3, status: plain && entry.mode !== 'issuer' ? 3 : 0 });
  assert.equal(run.direct().status, entry.status);
  // With a list in which the credential is revoked: a malformed certificate on the path of the status signer proves nothing.
  const revoked = selected(entry, { token: 'Revoked' });
  assert.equal(revoked.direct().status, entry.status === 'GOOD' ? 'REVOKED' : 'INVALID');
  for (const found of complete(entry, revoked)) assert.equal(found, expected === 'VALID' || entry.expected.overall === 'UNSUPPORTED' ? 'INVALID/MDOC_STATUS_REVOKED' : expected);
  // The entries that pin one certificate do not read its extensions.
  for (const enter of [() => verifyIssuerSigned(credential, { ...pinned, at }), () => inspectIssuerSigned(credential, pinned),
    () => verifyHolderAuthentication(bytes(set.deviceSigned), credential, { ...pinned, at, sessionTranscript: transcript, profileID: set.profileID })]) assert.equal(refusal(enter), 'ACCEPTED');
});

test('extension forms: a malformed certificate of the status signer does not hide a revocation from another evaluation', () => {
  const malformed = cases.filter(({ mode, status }) => mode === 'external' && status === 'INVALID');
  assert.equal(malformed.length, 14);
  for (const entry of malformed) {
    const run = selected(entry, { token: 'Revoked', statusCertificate: find('status-control').statusCertificate });
    assert.equal(run.direct().status, 'REVOKED', entry.id);
    assert.deepEqual(new Set(complete(entry, run)), new Set(['INVALID/MDOC_STATUS_REVOKED']), entry.id);
  }
});

test('extension forms: no signer is asked for a malformed certificate', () => {
  for (const entry of cases) {
    const { set, chain, credential, check, reference } = selected(entry), expected = short(entry.expected), known = entry.expected.reason !== 'MDOC_STATUS_INVALID' && expected !== 'VALID';
    // These checks read the document path only.
    assert.equal(refusal(() => readCertifiedKeys({ credential, ...check })), known ? expected : 'ACCEPTED', entry.id);
    for (const [prepare, code] of [[() => prepareDocumentSignature(document, { credential, publicKey: publicKey(set.documentPublicKeyDER), credentialCheck: check }), 'MDOC_DOCUMENT_SIGNATURE'],
      [() => prepareHolderAuthentication(transcript, { holderPublicKey: publicKey(set.holderPublicKeyDER), profileID: set.profileID, credentialCheck: { credential, ...check } }), 'MDOC_HOLDER_SIGNATURE']])
      assert.deepEqual(asked(prepare), known ? [0, expected] : [1, 'INVALID/' + code], entry.id);
    // Issuance reads the anchor in no case, the intermediates with a chain, and the certificate that it signs under always.
    const own = entry.id.includes('forms-issuer-') || entry.id.includes('-set-issuer-'), above = known && !own && !entry.id.includes('anchor');
    const signs = [1, 'INVALID/COSE_SIGNATURE'], chained = entry.expected.overall === 'UNSUPPORTED' ? expected : CHAIN;
    assert.deepEqual(issue(set, chain[0], { certificateChain: chain.slice(1) }), known && (own || above) ? [0, chained] : signs, entry.id);
    // Without a chain and a profile, issuance does not check the role of the certificate.
    for (const more of [...(entry.id.includes('issuer-ca-') ? [] : [{}]), { profileID: set.profileID, namespaces: namespacesOf(credential), statusList: { uri: trust.statusURI, idx: 0 } }]) assert.deepEqual(issue(set, chain[0], more), known && own ? [0, entry.id.includes('issuer-ca-') ? PATH : ENCODING] : signs, entry.id);
    if (reference.certificate) assert.deepEqual(issue(set, chain[0], { statusList: { uri: trust.statusURI, idx: 0, certificate: reference.certificate } }), expected === 'VALID' ? signs : [0, ENCODING], entry.id);
  }
});
function namespacesOf(credential) {
  const items = get(decode(credential), 'nameSpaces').get(SIGNING_NAMESPACE).map(unembed);
  return { [SIGNING_NAMESPACE]: Object.fromEntries(items.map(item => [item.get('elementIdentifier'), item.get('elementValue')])) };
}

test('extension forms: issuance accepts only well-formed values', () => {
  const set = parameterSets['ML-DSA-65'], plain = selected(find('control')).chain[0], sides = new Map();
  for (const { extension, form, value, wellFormed, certificate } of values) {
    const der = bytes(certificate), expected = wellFormed ? [1, 'INVALID/COSE_SIGNATURE'] : [0, ENCODING], id = extension + ' ' + form;
    // The certificate holds the value, and the X.509 library reports no fault.
    assert.ok(der.includes(Buffer.concat([Buffer.from([0x04, value.length / 2]), bytes(value)])), id);
    assert.equal(new X509Certificate(der).ca, false);
    assert.deepEqual(issue(set, der, {}), expected, id);
    // The trust point of a status list or an identifier list, beside a well-formed issuer certificate.
    assert.deepEqual(issue(set, plain, { statusList: { uri: trust.statusURI, idx: 0, certificate: der } }), expected, id);
    assert.deepEqual(issue(set, plain, { identifierList: { uri: trust.statusURI, id: Buffer.from([1]), certificate: der } }), expected, id);
    sides.set(extension, (sides.get(extension) ?? new Set()).add(wellFormed));
  }
  assert.equal(sides.size, 6);
  for (const side of sides.values()) assert.equal(side.size, 2);
});

test('extension forms: issuance with a private key signs no credential for a malformed value', () => {
  const [issuer, holder] = [1, 2].map(() => generateKeyPairSync('ml-dsa-65')), spki = key => key.export({ format: 'der', type: 'spki' });
  for (const { extension, form, wellFormed, certificate } of values) {
    // The certificate of the corpus with the public key of this run, signed again: no vector file holds a private key.
    const der = bytes(certificate);
    spki(issuer.publicKey).copy(der, der.indexOf(spki(new X509Certificate(der).publicKey)));
    sign(null, der.subarray(4, 8 + der.readUInt16BE(6)), issuer.privateKey).copy(der, der.length - 3309);
    assert.equal(refusal(() => issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { issuer: trust.issuer } }, privateKey: issuer.privateKey, certificate: der,
      holderJWK: holder.publicKey.export({ format: 'jwk' }), signed: at, validFrom: at, validUntil: at + 60 })), wellFormed ? 'ACCEPTED' : ENCODING, extension + ' ' + form);
  }
});
