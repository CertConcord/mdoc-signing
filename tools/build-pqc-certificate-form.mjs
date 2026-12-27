import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid; only certificate extensions and their encoding differ between cases.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const issuerURI = 'https://issuer.example/pq/certificate-form/';
const statusIssuerURI = 'https://status-authority.example/pq/certificate-form/';
const statusURI = 'https://issuer.example/pq/status/certificate-form';
const documentEKU = ext.extendedKeyUsage('1.0.18013.5.1.2');
const statusEKU = ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45');
const transcript = encode([null, null, ['certificate-form-challenge']]);
const document = Buffer.from('PQ certificate form fixture.\n');
const [root, upper, leaf, statusLeaf, holder, documentKey] =
  Array.from({ length: 6 }, () => generateKeyPairSync('ml-dsa-65'));
const names = { root: 'PQ certificate form root CA', upper: 'PQ certificate form upper CA' };
const caExtensions = [ext.basicConstraints(true), ext.keyCertSign];
const leafExtensions = [ext.basicConstraints(false), ext.digitalSignature, documentEKU];
const statusExtensions = [ext.basicConstraints(false), ext.digitalSignature, statusEKU];
let serial = 9500;
const certify = (subjectKey, signer, subject, issuer, extensions, extensionsTag) => syntheticPqcCertificate({
  subjectKey: subjectKey.publicKey, signerKey: signer.privateKey, subject, issuer,
  serial: serial++, at, extensions, extensionsTag });
const rootCertificate = certify(root, root, names.root, names.root, caExtensions);
const upperCertificate = certify(upper, root, names.upper, names.root, caExtensions);
const leafCertificate = certify(leaf, upper, 'PQ certificate form issuer', names.upper, leafExtensions);
const statusCertificate = certify(statusLeaf, upper, 'PQ certificate form status issuer', names.upper, statusExtensions);

const claims = { subject_id: Buffer.alloc(32, 0xa1), credential_id: Buffer.alloc(32, 0xa2),
  issuer: issuerURI, signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
function token(iss, signer) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss, sub: statusURI,
    iat: at, exp: at + 300, ttl: 300,
    status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } });
  return input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
}

// The tag [3] of the extensions field in the long form of X.690 section 8.1.2.4; DER uses the octet a3.
const LONG_FORM = [0xbf, 0x03];
const leafWithUsage = value => [ext.basicConstraints(false), value, documentEKU];
const caWithUsage = value => [ext.basicConstraints(true), value];
const statusWithUsage = value => [ext.basicConstraints(false), value, statusEKU];
const crlSign = ext.keyUsage(['cRLSign']);
const invalidPath = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' };
const invalidStatus = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
const unsupportedPath = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' };
const unsupportedStatus = { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' };
const valid = { overall: 'VALID' };
function signedCase(id, expected, issuerAuthorizations, selected = {}) {
  const { upperWith, leafWith, statusWith, tag, statusResult } = selected;
  const upperDER = upperWith ? certify(upper, root, names.upper, names.root, upperWith, tag) : upperCertificate;
  const certificate = leafWith ? certify(leaf, upper, 'PQ certificate form issuer', names.upper, leafWith, tag) :
    leafCertificate;
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: leafCertificate, privateKey: leaf.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  // Issuance refuses some of these certificates, so the certificate of the case is bound and signed here.
  const issuerAuth = get(issued, 'issuerAuth');
  issuerAuth[0] = encode(new Map([[1, -49], [34, [-16, createHash('sha256').update(certificate).digest()]]]));
  issuerAuth[1].set(33, [certificate, upperDER]);
  issuerAuth[3] = sign(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]), leaf.privateKey);
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, trustAnchorCertificate: hex(rootCertificate), certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    ...(statusResult ? { statusCertificate: hex(statusWith ?
      certify(statusLeaf, upper, 'PQ certificate form status issuer', names.upper, statusWith, tag) : statusCertificate) } : {}),
    issuerAuthorizations, ...(statusResult ? { statusResult } : {}), expected };
}

writeFileSync(new URL('../vectors/pqc-certificate-form.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-certificate-form',
  scope: 'Synthetic ML-DSA-65 certificate paths that differ only in X.509 extensions and their encoding, DER and not DER; every certificate, credential, status, holder and document signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    statusEvidence: token(statusURI, leaf), externalStatusEvidence: token(statusIssuerURI, statusLeaf),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-certificate-form-control', valid, 1),
    signedCase('pqc-certificate-form-leaf-long-form-tag', invalidPath, 0,
      { leafWith: leafExtensions, tag: LONG_FORM }),
    signedCase('pqc-certificate-form-leaf-crl-sign', invalidPath, 0,
      { leafWith: leafWithUsage(crlSign) }),
    signedCase('pqc-certificate-form-leaf-crl-sign-long-form-tag', invalidPath, 0,
      { leafWith: leafWithUsage(crlSign), tag: LONG_FORM }),
    signedCase('pqc-certificate-form-leaf-unrecognized-critical', unsupportedPath, 0,
      { leafWith: [...leafExtensions, ext.example(true)] }),
    signedCase('pqc-certificate-form-leaf-unrecognized-critical-long-form-tag', invalidPath, 0,
      { leafWith: [...leafExtensions, ext.example(true)], tag: LONG_FORM }),
    signedCase('pqc-certificate-form-intermediate-crl-sign', invalidPath, 0,
      { upperWith: caWithUsage(crlSign) }),
    signedCase('pqc-certificate-form-intermediate-crl-sign-long-form-tag', invalidPath, 0,
      { upperWith: caWithUsage(crlSign), tag: LONG_FORM }),
    signedCase('pqc-certificate-form-external-status-control', valid, 1,
      { statusResult: 'GOOD' }),
    signedCase('pqc-certificate-form-status-leaf-crl-sign', invalidStatus, 1,
      { statusWith: statusWithUsage(crlSign), statusResult: 'INVALID' }),
    signedCase('pqc-certificate-form-status-leaf-crl-sign-long-form-tag', invalidStatus, 1,
      { statusWith: statusWithUsage(crlSign), tag: LONG_FORM, statusResult: 'INVALID' }),
    signedCase('pqc-certificate-form-status-leaf-unrecognized-critical', unsupportedStatus, 1,
      { statusWith: [...statusExtensions, ext.example(true)], statusResult: 'UNSUPPORTED' }),
    signedCase('pqc-certificate-form-status-leaf-unrecognized-critical-long-form-tag', invalidStatus, 1,
      { statusWith: [...statusExtensions, ext.example(true)], tag: LONG_FORM, statusResult: 'INVALID' }),
    signedCase('pqc-certificate-form-leaf-key-usage-trailing-zero-bits', invalidPath, 0,
      { leafWith: leafWithUsage(ext.keyUsageOctets(0, 0x80)) }),
    signedCase('pqc-certificate-form-leaf-key-usage-trailing-zero-octet', invalidPath, 0,
      { leafWith: leafWithUsage(ext.keyUsageOctets(7, 0x80, 0x00)) }),
    signedCase('pqc-certificate-form-intermediate-key-usage-trailing-zero-bits', invalidPath, 0,
      { upperWith: caWithUsage(ext.keyUsageOctets(0, 0x04)) }),
    signedCase('pqc-certificate-form-status-leaf-key-usage-trailing-zero-bits', invalidStatus, 1,
      { statusWith: statusWithUsage(ext.keyUsageOctets(0, 0x80)), statusResult: 'INVALID' }),
  ],
}, null, 2) + '\n');
