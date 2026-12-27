import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid; only certificate extensions differ between cases, mostly keyUsage.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const issuerURI = 'https://issuer.example/pq/key-usage/';
const statusIssuerURI = 'https://status-authority.example/pq/key-usage/';
const statusURI = 'https://issuer.example/pq/status/key-usage';
const documentEKU = ext.extendedKeyUsage('1.0.18013.5.1.2');
const statusEKU = ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45');
const transcript = encode([null, null, ['key-usage-challenge']]);
const document = Buffer.from('PQ certificate key usage fixture.\n');
const [root, upper, leaf, statusLeaf, holder, documentKey] =
  Array.from({ length: 6 }, () => generateKeyPairSync('ml-dsa-65'));
const names = { root: 'PQ key usage root CA', upper: 'PQ key usage upper CA' };
const caExtensions = [ext.basicConstraints(true), ext.keyCertSign];
const leafExtensions = [ext.basicConstraints(false), ext.digitalSignature, documentEKU];
const statusExtensions = [ext.basicConstraints(false), ext.digitalSignature, statusEKU];
let serial = 9300;
const certify = (subjectKey, signer, subject, issuer, extensions) => syntheticPqcCertificate({
  subjectKey: subjectKey.publicKey, signerKey: signer.privateKey, subject, issuer,
  serial: serial++, at, extensions });
const rootCertificate = certify(root, root, names.root, names.root, caExtensions);
const upperCertificate = certify(upper, root, names.upper, names.root, caExtensions);
const leafCertificate = certify(leaf, upper, 'PQ key usage issuer', names.upper, leafExtensions);
const statusCertificate = certify(statusLeaf, upper, 'PQ key usage status issuer', names.upper, statusExtensions);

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

const invalidPath = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' };
const invalidStatus = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
const valid = { overall: 'VALID' };
function signedCase(id, expected, issuerAuthorizations, selected = {}) {
  const { rootWith, upperWith, leafWith, statusWith, statusResult } = selected;
  const anchor = rootWith ? certify(root, root, names.root, names.root, rootWith) : rootCertificate;
  const upperDER = upperWith ? certify(upper, root, names.upper, names.root, upperWith) : upperCertificate;
  const certificate = leafWith ? certify(leaf, upper, 'PQ key usage issuer', names.upper, leafWith) :
    leafCertificate;
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: leaf.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  get(issued, 'issuerAuth')[1].set(33, [certificate, upperDER]);
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, trustAnchorCertificate: hex(anchor), certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    ...(statusResult ? { statusCertificate: hex(statusWith ?
      certify(statusLeaf, upper, 'PQ key usage status issuer', names.upper, statusWith) : statusCertificate) } : {}),
    issuerAuthorizations, ...(statusResult ? { statusResult } : {}), expected };
}

writeFileSync(new URL('../vectors/pqc-certificate-key-usage.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-certificate-key-usage',
  scope: 'Synthetic ML-DSA-65 certificate paths that differ only in X.509 extensions, mostly keyUsage bits; every certificate, credential, status, holder and document signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    statusEvidence: token(statusURI, leaf), externalStatusEvidence: token(statusIssuerURI, statusLeaf),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-key-usage-control', valid, 1),
    signedCase('pqc-key-usage-leaf-key-encipherment', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyEncipherment']), documentEKU] }),
    signedCase('pqc-key-usage-leaf-key-agreement', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyAgreement']), documentEKU] }),
    signedCase('pqc-key-usage-leaf-decipher-only', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'decipherOnly']), documentEKU] }),
    signedCase('pqc-key-usage-leaf-noncritical-key-encipherment', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyEncipherment'], false), documentEKU] }),
    signedCase('pqc-key-usage-intermediate-data-encipherment', invalidPath, 0,
      { upperWith: [ext.basicConstraints(true), ext.keyUsage(['keyCertSign', 'dataEncipherment'])] }),
    signedCase('pqc-key-usage-intermediate-encipher-only', invalidPath, 0,
      { upperWith: [ext.basicConstraints(true), ext.keyUsage(['keyCertSign', 'encipherOnly'])], statusResult: 'INVALID' }),
    signedCase('pqc-key-usage-status-leaf-key-agreement', invalidStatus, 1,
      { statusWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyAgreement']), statusEKU], statusResult: 'INVALID' }),
    signedCase('pqc-key-usage-leaf-cert-sign', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyCertSign']), documentEKU] }),
    signedCase('pqc-key-usage-leaf-cert-sign-without-basic-constraints', invalidPath, 0,
      { leafWith: [ext.keyUsage(['digitalSignature', 'keyCertSign']), documentEKU] }),
    signedCase('pqc-key-usage-status-leaf-cert-sign', invalidStatus, 1,
      { statusWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyCertSign']), statusEKU], statusResult: 'INVALID' }),
    signedCase('pqc-key-usage-leaf-non-repudiation', valid, 1,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'nonRepudiation']), documentEKU] }),
    signedCase('pqc-key-usage-leaf-crl-sign', valid, 1,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'cRLSign']), documentEKU] }),
    signedCase('pqc-key-usage-anchor-key-agreement', valid, 1,
      { rootWith: [ext.basicConstraints(true), ext.keyUsage(['keyCertSign', 'keyAgreement'])] }),
    signedCase('pqc-key-usage-forbidden-bit-before-unsupported', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyUsage(['digitalSignature', 'keyEncipherment']), documentEKU, ext.example(true)] }),
    signedCase('pqc-key-usage-external-status-control', valid, 1,
      { statusResult: 'GOOD' }),
  ],
}, null, 2) + '\n');
