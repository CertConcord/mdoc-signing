import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, inspectIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned,
  verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, get, unembed } from './cbor.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const { trust, base, parameterSets, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-empty-names.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-empty-names-' + id);
const publicKey = hex => createPublicKey({ key: bytes(hex), type: 'spki', format: 'der' });
const refusal = run => { try { run(); return 'ACCEPTED'; } catch (error) { return error.overall + '/' + error.code; } };

function selected(entry, token) {
  const set = parameterSets[entry.parameterSet], credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  const chain = auth[1].get(33), root = bytes(entry.trustAnchorCertificate ?? set.trustAnchorCertificate), calls = { issuer: 0, status: 0 };
  const reference = Object.fromEntries(unembed(decode(auth[2])).get('status').get('status_list')), own = entry.mode === 'issuer';
  const statusOptions = { selectedURI: trust.statusURI, ...(own ? {} : { externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate: root, sharedIntermediateCertificate: chain[1],
    certificate: bytes(entry.mode === 'trust-point' ? entry.listCertificate : entry.statusCertificate),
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

for (const entry of cases) test('PQ empty names: ' + entry.id, () => {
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
  assert.equal(direct(), entry.statusResult);
  // The entries that pin one certificate establish no path and do not apply the rule.
  for (const enter of [() => verifyIssuerSigned(credential, { ...pinned, at }), () => inspectIssuerSigned(credential, pinned),
    () => verifyHolderAuthentication(device, credential, { ...pinned, at, sessionTranscript: transcript, profileID: set.profileID })])
    assert.equal(refusal(enter), 'ACCEPTED');
});

test('empty names: a refused certificate is reported before a proved revocation', () => {
  for (const [id, direct, complete] of [['status-control', 'REVOKED', 'MDOC_STATUS_REVOKED'], ['intermediate-empty-external-status', 'INVALID', 'MDOC_PQC_TRUST_PATH'],
    ['status-empty', 'INVALID', 'MDOC_STATUS_INVALID']]) {
    const entry = find(id), run = selected(entry, 'externalRevoked');
    assert.equal(run.direct(), direct);
    const { overall, reason } = evaluateSignedDocument(bytes(base.document), bytes(entry.signature), run.credential, run.options);
    assert.deepEqual({ overall, reason }, { overall: 'INVALID', reason: complete });
  }
});

const at = base.stateTime, plain = selected(find('control')).chain;
const prepare = (certificate, options, parameterSet = 'ML-DSA-65') => refusal(() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { element: 1 } },
  holderJWK: publicKey(parameterSets[parameterSet].holderPublicKeyDER).export({ format: 'jwk' }), certificate, signed: at, validFrom: at, validUntil: at + 60, ...options }));
const prepareWithTrustPoint = certificate => prepare(plain[0], { statusList: { uri: trust.statusURI, idx: 0, certificate } });

test('empty names: issuance refuses the certificates and gives a reason code', () => {
  for (const entry of cases.filter(({ mode }) => mode === 'issuer')) {
    const { chain } = selected(entry), { overall, reason } = entry.expected;
    // Without a chain, issuance reads only the issuer certificate, as the status call does. It leaves an unprocessed critical extension to the verifier.
    assert.equal(prepare(chain[0], {}, entry.parameterSet), entry.statusResult === 'INVALID' ? 'INVALID/MDOC_CERTIFICATE_ENCODING' : 'ACCEPTED', entry.id);
    // Issuance does not know the anchor: the name of the anchor in the last certificate is only checked for its form.
    const unseen = entry.id.endsWith('anchor-empty-subject-only');
    assert.equal(prepare(chain[0], { certificateChain: [chain[1]] }, entry.parameterSet), overall === 'VALID' || unseen ? 'ACCEPTED' :
      overall + '/' + (reason === 'MDOC_PQC_TRUST_PATH' ? 'MDOC_CERTIFICATE_CHAIN' : reason), entry.id);
  }
  // The trust point that issuance writes into the MSO. A name in the certificate below it is not seen.
  for (const entry of cases.filter(({ mode }) => mode === 'trust-point'))
    assert.equal(prepareWithTrustPoint(selected(entry).reference.certificate), entry.expected.overall === 'VALID' ? 'ACCEPTED' : 'INVALID/MDOC_CERTIFICATE_ENCODING', entry.id);
});

test('empty names: the rule does not depend on the algorithm of the certificate', () => {
  // An ES256 certificate from another corpus. Its names are replaced without a new signature, because issuance verifies none.
  const text = readFileSync(new URL('../vectors/issuer-facts.json', import.meta.url), 'latin1');
  const found = [...text.matchAll(/(?=3082)/g)].map(({ index }) => bytes(text.slice(index, index + 8 + 2 * parseInt(text.slice(index + 4, index + 8), 16)))).find(der => {
    try { const certificate = new X509Certificate(der); return certificate.raw.equals(der) && certificate.publicKey.asymmetricKeyType === 'ec'; } catch { return false; }
  });
  const read = (der, from) => {
    const long = der[from + 1] & 0x80 ? der[from + 1] & 0x7f : 0, start = from + 2 + long;
    return { from, start, end: start + (long ? der.readUIntBE(from + 2, long) : der[from + 1]) };
  };
  const sequence = (...parts) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from([0x30, 0x82, body.length >> 8, body.length & 255]), body]); };
  const tbs = read(found, read(found, 0).start), fields = [];
  for (let from = tbs.start; from < tbs.end; from = read(found, from).end) fields.push(found.subarray(from, read(found, from).end));
  const certificate = replaced => sequence(sequence(...fields.map((field, index) => replaced[index] ?? field)), found.subarray(tbs.end));
  // Fields 3 and 5 are issuer and subject.
  const empty = bytes('3000');
  assert.equal(prepareWithTrustPoint(found), 'ACCEPTED');
  assert.equal(prepareWithTrustPoint(certificate({})), 'ACCEPTED');
  for (const replaced of [{ 3: empty }, { 5: empty }, { 3: empty, 5: empty }])
    assert.equal(prepareWithTrustPoint(certificate(replaced)), 'INVALID/MDOC_CERTIFICATE_ENCODING');
});
