// Test-only reconstruction of historical ES256 artifacts. No classical signing is
// available through reference/; only public signed bytes are written to vectors/.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';
import { SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { issueLegacyIssuerSigned, prepareLegacyDocumentSignature,
  prepareLegacyHolderAuthentication } from './legacy-classical.mjs';

const h = 1797000000;
const issuer = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const holder = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const documentKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const root = generateKeyPairSync('ml-dsa-65');
const hex = value => Buffer.from(value).toString('hex');
const hash = (algorithm, value) => createHash(algorithm).update(value).digest();
const spki = key => key.export({ type: 'spki', format: 'der' });
const length = size => size < 128 ? Buffer.from([size]) : (() => {
  const bytes = [];
  for (let value = size; value; value = Math.floor(value / 256)) bytes.unshift(value & 255);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
})();
const tlv = (tag, value) => Buffer.concat([Buffer.from([tag]), length(value.length), value]);
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const set = (...values) => tlv(0x31, Buffer.concat(values));
const oid = dotted => {
  const arcs = dotted.split('.').map(Number);
  const arc = value => {
    const out = [value & 127];
    for (let n = Math.floor(value / 128); n; n = Math.floor(n / 128)) out.unshift((n & 127) | 0x80);
    return out;
  };
  return tlv(0x06, Buffer.from([...arc(arcs[0] * 40 + arcs[1]), ...arcs.slice(2).flatMap(arc)]));
};
const name = value => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(value)))));
const utc = value => {
  const date = new Date(value * 1000).toISOString();
  return tlv(0x17, Buffer.from(date.slice(2, 4) + date.slice(5, 7) + date.slice(8, 10) +
    date.slice(11, 13) + date.slice(14, 16) + date.slice(17, 19) + 'Z'));
};
const certAlgorithm = seq(oid('2.16.840.1.101.3.4.3.18'));
const tbsCertificate = seq(tlv(0xa0, tlv(0x02, Buffer.from([2]))),
  tlv(0x02, Buffer.from([2])), certAlgorithm, name('Synthetic PQ fixture root'),
  seq(utc(h - 60), utc(h + 86400)), name('Historical v2 issuer'), spki(issuer.publicKey));
const certificate = seq(tbsCertificate, certAlgorithm,
  tlv(0x03, Buffer.concat([Buffer.from([0]), sign(null, tbsCertificate, root.privateKey)])));
const uri = 'https://historical.example/status/1';
const document = Buffer.from('Historical detached document with a distinct P-256 key.\n');
const documentSPKI = spki(documentKey.publicKey);
const claims = {
  subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2),
  issuer: 'https://historical.example/', signing_key: documentSPKI,
  signing_key_id: hash('sha512', documentSPKI), document_key_mode: 'PASSKEY_KEY',
  allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: 'MDOC-SIGNING-PERSON-ASSOCIATED-v2',
  status: { status_list: { uri, idx: 1 } },
};
const credential = issueLegacyIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: h - 10, validFrom: h - 2, validUntil: h + 500 });
const documentPrepared = prepareLegacyDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey });
const documentSignature = documentPrepared.finish(sign('sha256', documentPrepared.tbs,
  { key: documentKey.privateKey, dsaEncoding: 'ieee-p1363' }));
const alternateDocumentPrepared = prepareLegacyDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey,
    requiredProtectedHeaders: new Map([['urn:example:unselected', true]]) });
const alternateDocumentSignature = alternateDocumentPrepared.finish(sign('sha256',
  alternateDocumentPrepared.tbs,
  { key: documentKey.privateKey, dsaEncoding: 'ieee-p1363' }));
const sameKeySPKI = spki(holder.publicKey);
const sameKeyCredential = issueLegacyIssuerSigned({
  namespaces: { [SIGNING_NAMESPACE]: { ...claims, signing_key: sameKeySPKI,
    signing_key_id: hash('sha512', sameKeySPKI), document_key_mode: 'DEVICE_KEY' } },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: h - 10, validFrom: h - 2, validUntil: h + 500 });
const sameKeyPrepared = prepareLegacyDocumentSignature(document,
  { credential: sameKeyCredential, publicKey: holder.publicKey });
const sameKeySignature = sameKeyPrepared.finish(sign('sha256', sameKeyPrepared.tbs,
  { key: holder.privateKey, dsaEncoding: 'ieee-p1363' }));
const holderCoordinates = holder.publicKey.export({ format: 'jwk' });
const pointX = Buffer.from(holderCoordinates.x, 'base64url');
const pointY = Buffer.from(holderCoordinates.y, 'base64url');
const compressedHolderSPKI = seq(
  seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')),
  tlv(0x03, Buffer.concat([Buffer.from([0, pointY.at(-1) & 1 ? 3 : 2]), pointX])));
const alternatePointCredential = issueLegacyIssuerSigned({
  namespaces: { [SIGNING_NAMESPACE]: { ...claims, signing_key: compressedHolderSPKI,
    signing_key_id: hash('sha512', compressedHolderSPKI), document_key_mode: 'PASSKEY_KEY' } },
  holderJWK: holderCoordinates, certificate,
  privateKey: issuer.privateKey, signed: h - 10, validFrom: h - 2, validUntil: h + 500 });
const alternatePointPrepared = prepareLegacyDocumentSignature(document,
  { credential: alternatePointCredential, publicKey: holder.publicKey });
const alternatePointSignature = alternatePointPrepared.finish(sign('sha256',
  alternatePointPrepared.tbs,
  { key: holder.privateKey, dsaEncoding: 'ieee-p1363' }));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 7)]);
const holderPrepared = prepareLegacyHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey });
const deviceSigned = holderPrepared.finish(sign('sha256', holderPrepared.tbs,
  { key: holder.privateKey, dsaEncoding: 'ieee-p1363' }));
const header = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'statuslist+jwt' })).toString('base64url');
const payload = Buffer.from(JSON.stringify({ iss: uri, sub: uri, iat: h, exp: h + 300, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
const statusSign = encodedPayload => header + '.' + encodedPayload + '.' +
  sign('sha256', Buffer.from(header + '.' + encodedPayload),
    { key: issuer.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const statusEvidence = statusSign(payload);
const selectedStatusClaims = JSON.parse(Buffer.from(payload, 'base64url'));
const changedStatus = patch => statusSign(Buffer.from(JSON.stringify({
  ...selectedStatusClaims, ...patch,
})).toString('base64url'));
const issuerCose = decode(credential).get('issuerAuth');
const documentCose = decode(documentSignature);
const holderCose = decode(deviceSigned).get('deviceAuth').get('deviceSignature');
const signatureHashes = {
  ISSUER_AUTH: hex(hash('sha256', issuerCose[3])),
  DOCUMENT_SIGNATURE: hex(hash('sha256', documentCose[3])),
  STATUS_JWS: hex(hash('sha256', Buffer.from(statusEvidence.split('.')[2], 'base64url'))),
  HOLDER_SIGNATURE: hex(hash('sha256', holderCose[3])),
};
const corruptCbor = (input, signatureAt) => {
  const decoded = decode(input);
  signatureAt(decoded)[0] ^= 1;
  return hex(encode(decoded));
};
const badIssuer = corruptCbor(credential, value => value.get('issuerAuth')[3]);
const badDocument = corruptCbor(documentSignature, value => value[3]);
const badHolder = corruptCbor(deviceSigned,
  value => value.get('deviceAuth').get('deviceSignature')[3]);
const badStatusSegments = statusEvidence.split('.');
const badStatusSignature = Buffer.from(badStatusSegments[2], 'base64url');
badStatusSignature[0] ^= 1;
badStatusSegments[2] = badStatusSignature.toString('base64url');
const otherStatusSegments = statusEvidence.split('.');
otherStatusSegments[2] = sign('sha256', Buffer.from(header + '.' + payload),
  { key: documentKey.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
const cases = [
  { id: 'before-deadline', knowledgeTime: h + 1, deadline: h + 3, cover: 'none', expected: 'VALID' },
  { id: 'crossed-no-cover', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', expected: 'INDETERMINATE' },
  { id: 'crossed-covered', knowledgeTime: h + 3, deadline: h + 2, cover: 'before', expected: 'VALID' },
  { id: 'crossed-existing-full-cover', knowledgeTime: h + 3, deadline: h + 2,
    cover: 'none', derivedRoles: ['ISSUER_AUTH', 'STATUS_JWS', 'DOCUMENT_SIGNATURE'], expected: 'VALID' },
  { id: 'crossed-existing-partial-cover', knowledgeTime: h + 3, deadline: h + 2,
    cover: 'before', derivedRoles: ['ISSUER_AUTH', 'STATUS_JWS'], expected: 'VALID' },
  { id: 'crossed-at-deadline', knowledgeTime: h + 3, deadline: h + 2, cover: 'equal', expected: 'INDETERMINATE' },
  { id: 'crossed-malformed', knowledgeTime: h + 3, deadline: h + 2, cover: 'malformed', expected: 'INVALID' },
  { id: 'historical-at-deadline-covered', knowledgeTime: h + 1, deadline: h, cover: 'before', expected: 'VALID' },
  { id: 'historical-at-deadline-no-cover', knowledgeTime: h + 1, deadline: h, cover: 'none', expected: 'INDETERMINATE' },
  { id: 'only-issuer-uncovered', knowledgeTime: h + 3, deadline: h + 2, cover: 'issuer-missing', expected: 'INDETERMINATE' },
  { id: 'only-document-uncovered', knowledgeTime: h + 3, deadline: h + 2, cover: 'document-missing', expected: 'INDETERMINATE' },
  { id: 'only-status-uncovered', knowledgeTime: h + 3, deadline: h + 2, cover: 'status-missing', expected: 'INDETERMINATE' },
  { id: 'bad-issuer-before-cover', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', credential: badIssuer, expected: 'INVALID', reason: 'COSE_SIGNATURE' },
  { id: 'bad-document-before-cover', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', signature: badDocument, expected: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' },
  { id: 'same-holder-document-key', knowledgeTime: h + 3, deadline: h + 2,
    cover: 'none', credential: hex(sameKeyCredential), signature: hex(sameKeySignature),
    documentKeyMode: 'DEVICE_KEY', expected: 'INVALID', reason: 'MDOC_KEY_ROLE_COLLISION' },
  { id: 'same-holder-point-different-spki', knowledgeTime: h + 3, deadline: h + 2,
    cover: 'none', credential: hex(alternatePointCredential),
    signature: hex(alternatePointSignature), documentKeyMode: 'PASSKEY_KEY',
    expected: 'INVALID', reason: 'MDOC_KEY_ROLE_COLLISION' },
  { id: 'document-unselected-protected-header', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', signature: hex(alternateDocumentSignature), expected: 'INVALID', reason: 'MDOC_DOCUMENT_PROTECTED_HEADERS' },
  { id: 'bad-status-before-cover', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', statusEvidence: badStatusSegments.join('.'), expected: 'INVALID', reason: 'MDOC_STATUS_INVALID' },
  { id: 'bad-status-other-signer', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', statusEvidence: otherStatusSegments.join('.'), expected: 'INVALID', reason: 'MDOC_STATUS_INVALID' },
  { id: 'status-wrong-signed-uri', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', statusEvidence: changedStatus({ sub: 'https://other.example/status/1' }), expected: 'INVALID', reason: 'MDOC_STATUS_INVALID' },
  { id: 'status-unselected-two-bit-list', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', statusEvidence: changedStatus({ status_list: { ...selectedStatusClaims.status_list, bits: 2 } }), expected: 'INVALID', reason: 'MDOC_STATUS_INVALID' },
  { id: 'status-trailing-zlib-byte', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', statusEvidence: changedStatus({ status_list: { bits: 1, lst: Buffer.concat([deflateSync(Buffer.alloc(16)), Buffer.from([0])]).toString('base64url') } }), expected: 'INVALID', reason: 'MDOC_STATUS_INVALID' },
  { id: 'bad-holder-before-cover', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', deviceSigned: badHolder, expected: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' },
  { id: 'unselected-v2', knowledgeTime: h + 3, deadline: h + 2, cover: 'none', allowLegacyClassical: false, expected: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
  { id: 'historical-state-before-status-iat', stateTime: h - 1, knowledgeTime: h + 1,
    deadline: h + 3, cover: 'none', expected: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' },
  { id: 'historical-state-at-status-iat', stateTime: h, knowledgeTime: h + 1,
    deadline: h + 3, cover: 'none', expected: 'VALID' },
  { id: 'deferred-status-stale', knowledgeTime: h + 300, deadline: h + 2, cover: 'none', expected: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' },
];
const base = { document: hex(document), credential: hex(credential), signature: hex(documentSignature),
  deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
  certificate: hex(certificate), statusEvidence, profileID: claims.profile_id,
  documentKeyMode: 'PASSKEY_KEY', stateTime: h, signatureHashes,
  certificateHash: hex(hash('sha256', certificate)) };
const catalogCases = cases.map(entry => {
  const { expected, reason, ...fields } = entry;
  const selectedReason = reason ?? (expected === 'INDETERMINATE' ?
    (entry.id === 'deferred-status-stale' ? 'MDOC_STATUS_STALE' :
      'CLASSICAL_DEADLINE_NO_POE') :
    entry.id === 'crossed-malformed' ? 'CLASSICAL_COVERAGE_DECISION' : undefined);
  const final = { overall: expected,
    ...(selectedReason ? { reason: selectedReason } : {}) };
  const pending = { overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_S2_PENDING' };
  const componentFailure = entry.id.startsWith('bad-') ||
    entry.id.startsWith('document-') ||
    entry.id.startsWith('status-') ||
    ['unselected-v2', 'deferred-status-stale', 'same-holder-document-key',
      'same-holder-point-different-spki',
      'historical-state-before-status-iat'].includes(entry.id);
  return { ...fields,
    componentDocumentExpected: componentFailure && entry.id !== 'bad-holder-before-cover' ?
      final : pending,
    componentPresentationExpected: componentFailure ? final : pending,
    expected: final };
});
writeFileSync(process.argv[2] ?? new URL('../vectors/historical-v2-deferred-s2.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-historical-v2-deferred-s2-experiment',
    base, cases: catalogCases }, null, 2) + '\n');
