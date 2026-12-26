import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { encode, Tag } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Each credential names a trust point for its status list. Issuance writes the certificate, and only the keyUsage of that certificate differs.
const at = 1795770000, idx = 8, issuerURI = 'https://issuer.example/pq/trust-point-usage/', statusURI = issuerURI + '1', statusIssuer = 'https://status-authority.example/pq/trust-point-usage/';
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const [root, issuer, trustPoint, statusSigner, holder, documentKey] = Array.from({ length: 6 }, () => generateKeyPairSync('ml-dsa-65'));
let serial = 1500;
const certify = (key, subject, signer, name, options) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey, subject, issuer: name, serial: ++serial, at, ...options });
const rootName = 'Trust point usage document CA', trustName = 'Trust point usage list CA';
const anchor = certify(root, rootName, root, rootName, { ca: true }), certificate = certify(issuer, 'Trust point usage document issuer', root, rootName, { ca: false });
const statusCertificate = certify(statusSigner, 'Trust point usage status issuer', trustPoint, trustName, { ca: false, extendedKeyUsage: '1.3.6.1.5.5.7.3.45' });

function token(list) {
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt'], [33, statusCertificate]]));
  const body = encode(new Map([[1, statusIssuer], [2, statusURI], [4, at + 290], [6, at - 10], [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from(list))]])], [65534, 300]]));
  return hex(encode(new Tag(18, [header, new Map(), body, sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), statusSigner.privateKey)])));
}
const tokens = { good: token([0, 0]), revoked: token([0, 1]) };

const cases = [];
function add(id, usages, expected, listed, status) {
  const trustPointCertificate = certify(trustPoint, trustName, trustPoint, trustName, { extensions: [ext.basicConstraints(true), ext.keyUsage(['keyCertSign', ...usages])] });
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { subject_id: Buffer.alloc(32, 0xd1), credential_id: Buffer.alloc(32, 0xd2), issuer: issuerURI, signing_key: spki(documentKey),
    signing_key_id: createHash('sha512').update(spki(documentKey)).digest(), document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE } },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600, statusList: { uri: statusURI, idx, certificate: trustPointCertificate } });
  cases.push({ id: 'pqc-status-trust-point-usage-' + id, trustPointCertificate: hex(trustPointCertificate), credential: hex(credential), expected, listed, status });
}
const read = ['GOOD', 'REVOKED'], valid = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
add('control', [], valid, invalid('MDOC_STATUS_REVOKED'), read);
add('digital-signature', ['digitalSignature'], valid, invalid('MDOC_STATUS_REVOKED'), read);
// RFC 9881 section 5: these five bits must not be set in a certificate with an ML-DSA key.
for (const [id, usage] of Object.entries({ 'key-encipherment': 'keyEncipherment', 'data-encipherment': 'dataEncipherment', 'key-agreement': 'keyAgreement', 'encipher-only': 'encipherOnly', 'decipher-only': 'decipherOnly' }))
  add(id, [usage], invalid('MDOC_STATUS_INVALID'), invalid('MDOC_STATUS_INVALID'), ['INVALID', 'INVALID']);

writeFileSync(new URL('../vectors/pqc-status-trust-point-usage.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-trust-point-usage',
  scope: 'Synthetic ML-DSA-65 credentials that name a trust point for their status list; every signature is mathematically valid and only the keyUsage of the trust point differs',
  trust: { issuer: issuerURI, statusIssuer, statusURI, trustAnchorCertificate: hex(anchor), certificate: hex(certificate) },
  base: { idx, stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' }, tokens, cases,
}, null, 2) + '\n');
