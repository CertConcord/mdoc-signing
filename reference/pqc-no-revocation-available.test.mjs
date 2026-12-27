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

const { trust, base, parameterSets, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-no-revocation-available.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-no-revocation-' + id);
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
  const pinned = { certificate: chain[0], issuerKey: new X509Certificate(chain[0]).publicKey };
  const evidence = bytes(set.tokens[token ?? (own ? 'issuer' : 'external')]);
  return { set, credential, chain, root, calls, pinned, reference,
    options: { ...pinned, ...times, trustAnchorCertificate: root, profileID: set.profileID, documentKeyMode: base.documentKeyMode,
      statusEvidence: evidence, statusReference: 'MSO', ...(entry.mode === 'trust-point' ? { statusTrustPoint: 'MSO' } : {}),
      authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; }, resolveStatus: request => verifyPqStatusCwt(request, statusOptions) },
    direct: () => verifyPqStatusCwt({ ...times, evidence, reference, issuer: trust.issuer, certificate: chain[0], certificateChain: chain,
      trustAnchorCertificate: root, documentPublicKey: bytes(set.documentPublicKeyDER), holderPublicKey: bytes(set.holderPublicKeyDER),
      statusAlgorithm: entry.parameterSet, statusReference: 'MSO' }, statusOptions).status };
}

for (const entry of cases) test('PQ noRevAvail: ' + entry.id, () => {
  const { set, credential, chain, root, calls, pinned, options, direct } = selected(entry), at = base.stateTime;
  // The signatures and names of the path hold, so the extensions decide the result.
  const path = [...chain, root].map(der => new X509Certificate(der));
  path.forEach((item, index) => {
    const parent = path[index + 1] ?? path[index];
    assert(item.verify(parent.publicKey) && item.issuer === parent.subject);
  });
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
  // The document issuer signs the status list in the first mode, and the intermediate is not on the path of that call.
  const seen = entry.position !== 'intermediate' || entry.mode !== 'issuer';
  assert.equal(direct(), overall === 'VALID' || !seen ? 'GOOD' : overall);
  // The entries that pin one certificate establish no path and do not apply the rule.
  verifyIssuerSigned(credential, { ...pinned, at });
  inspectIssuerSigned(credential, pinned);
  assert(verifyHolderAuthentication(device, credential, { ...pinned, at, sessionTranscript: transcript, profileID: set.profileID }).holderProof);
});

test('noRevAvail: a refused certificate is reported before a proved revocation', () => {
  for (const [id, direct, complete] of [['external-control', 'REVOKED', 'MDOC_STATUS_REVOKED'], ['issuer-external-status', 'INVALID', 'MDOC_PQC_TRUST_PATH'],
    ['status-crl-points', 'INVALID', 'MDOC_STATUS_INVALID'],
    // A wrong key usage has the same results.
    ['issuer-other-key-usage', 'INVALID', 'MDOC_PQC_TRUST_PATH'], ['status-other-key-usage', 'INVALID', 'MDOC_STATUS_INVALID'],
    ['status-alone', 'REVOKED', 'MDOC_STATUS_REVOKED']]) {
    const entry = find(id), run = selected(entry, 'externalRevoked');
    assert.equal(run.direct(), direct);
    const { overall, reason } = evaluateSignedDocument(bytes(base.document), bytes(entry.signature), run.credential, run.options);
    assert.deepEqual({ overall, reason }, { overall: 'INVALID', reason: complete });
  }
});

test('noRevAvail: issuance refuses the certificates that every complete entry refuses', () => {
  const at = base.stateTime, plain = selected(find('control')).chain;
  const prepare = (parameterSet, certificate, options) => refusal(() => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { element: 1 } },
    holderJWK: publicKey(parameterSets[parameterSet].holderPublicKeyDER).export({ format: 'jwk' }), certificate, signed: at, validFrom: at, validUntil: at + 60, ...options }));
  for (const entry of cases.filter(({ mode, position }) => mode === 'issuer' && position !== 'anchor')) {
    const { chain } = selected(entry), refused = entry.expected.overall === 'INVALID', critical = entry.expected.overall === 'UNSUPPORTED';
    // Without a chain, issuance reads only the issuer certificate. It leaves an unprocessed critical extension to the verifier.
    assert.equal(prepare(entry.parameterSet, chain[0]), refused && entry.position === 'issuer' ? 'INVALID/MDOC_CERTIFICATE_ENCODING' : 'ACCEPTED', entry.id);
    assert.equal(prepare(entry.parameterSet, chain[0], { certificateChain: [chain[1]] }), refused ? 'INVALID/MDOC_CERTIFICATE_CHAIN' :
      critical ? 'UNSUPPORTED/MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' : 'ACCEPTED', entry.id);
  }
  // The trust point that issuance writes into the MSO is read by the same rule.
  for (const [id, result] of [['trust-point-control', 'ACCEPTED'], ['trust-point-only-crl-points', 'ACCEPTED'], ['trust-point-alone', 'INVALID/MDOC_CERTIFICATE_ENCODING']]) {
    const { certificate } = selected(find(id)).reference;
    assert.equal(prepare('ML-DSA-65', plain[0], { statusList: { uri: trust.statusURI, idx: 0, certificate } }), result);
  }
});

// Certificates made here exercise the reader alone, and issuance with a private key.
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag, ...(value.length < 128 ? [value.length] : [0x82, value.length >> 8, value.length & 255])]), value]);
};
const [subject, holder] = [1, 2].map(() => generateKeyPairSync('ml-dsa-65'));
const algorithm = tlv(0x30, tlv(6, bytes('608648016503040312'))), name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, [0x55, 4, 3]), tlv(0x0c, Buffer.from('subject')))));
const extension = (id, value) => tlv(0x30, tlv(6, bytes(id)), tlv(4, value));
const certificate = (...extensions) => {
  const tbs = tlv(0x30, tlv(0xa0, [2, 1, 2]), [2, 1, 1], algorithm, name, tlv(0x30, ...['260101000000Z', '270101000000Z'].map(value => tlv(0x17, Buffer.from(value)))),
    name, subject.publicKey.export({ type: 'spki', format: 'der' }), tlv(0xa3, tlv(0x30, ...extensions)));
  return tlv(0x30, tbs, algorithm, tlv(3, [0], sign(null, tbs, subject.privateKey)));
};
const none = extension('551d38', [5, 0]), location = tlv(0x86, Buffer.from('http://ca.example/'));
const OCSP = tlv(6, bytes('2b06010505073001')), ISSUERS = tlv(6, bytes('2b06010505073002')), access = (...value) => extension('2b06010505070101', Buffer.concat(value));

test('noRevAvail: authority information access is read only beside the extension', () => {
  const accepted = [tlv(0x30, tlv(0x30, ISSUERS, location)), tlv(0x30, tlv(0x30, ISSUERS, location), tlv(0x30, ISSUERS, location))];
  const refused = [tlv(0x30, tlv(0x30, OCSP, location)), tlv(0x30, tlv(0x30, OCSP, location), tlv(0x30, ISSUERS, location)),
    tlv(0x30, tlv(0x30, ISSUERS, location), tlv(0x30, OCSP, location)),
    // Not an AuthorityInfoAccessSyntax: no AccessDescription, the outer tag, an octet after it, the inner tag, the method, a missing and an added field.
    tlv(0x30), tlv(0x31, tlv(0x30, ISSUERS, location)), Buffer.concat([accepted[0], Buffer.from([0])]), tlv(0x30, tlv(0x31, ISSUERS, location)),
    tlv(0x30, tlv(0x30, tlv(4, bytes('2b06010505073002')), location)), tlv(0x30, tlv(0x30)), tlv(0x30, tlv(0x30, ISSUERS)), tlv(0x30, tlv(0x30, ISSUERS, location, location))];
  for (const value of [...accepted, ...refused]) assert.equal(certificateRolesHold([certificate(access(value))]), true);
  for (const value of accepted) assert.equal(certificateRolesHold([certificate(none, access(value))]), true);
  for (const value of refused) for (const order of [[none, access(value)], [access(value), none]]) {
    assert.equal(certificateRolesHold([certificate(...order)]), false);
    assert.equal(certificateExtensionsReadable(certificate(...order)), false);
  }
});

test('noRevAvail: issuance with a private key signs no credential with a conflict', () => {
  const at = base.stateTime, issue = (...extensions) => refusal(() => issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { element: 1 } }, privateKey: subject.privateKey,
    certificate: certificate(...extensions), holderJWK: holder.publicKey.export({ format: 'jwk' }), signed: at, validFrom: at, validUntil: at + 60 }));
  assert.equal(issue(none), 'ACCEPTED');
  const points = extension('551d1f', bytes('300b3009a007a0058603612f62'));
  assert.equal(issue(points), 'ACCEPTED');
  assert.equal(issue(none, points), 'INVALID/MDOC_CERTIFICATE_ENCODING');
  assert.equal(issue(extension('551d38', [4, 0])), 'INVALID/MDOC_CERTIFICATE_ENCODING');
});
