import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid; only certificate extensions differ between cases.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const issuerURI = 'https://issuer.example/pq/certificate-extensions/';
const statusIssuerURI = 'https://status-authority.example/pq/certificate-extensions/';
const statusURI = 'https://issuer.example/pq/status/certificate-extensions';
const documentEKU = ext.extendedKeyUsage('1.0.18013.5.1.2');
const statusEKU = ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45');
const serverEKU = ext.extendedKeyUsage('1.3.6.1.5.5.7.3.1');
const transcript = encode([null, null, ['certificate-extensions-challenge']]);
const document = Buffer.from('PQ certificate extension fixture.\n');
const [root, upper, lower, leaf, statusLeaf, holder, documentKey] =
  Array.from({ length: 7 }, () => generateKeyPairSync('ml-dsa-65'));
const names = { root: 'PQ extension root CA', upper: 'PQ extension upper CA', lower: 'PQ extension lower CA' };
const caExtensions = [ext.basicConstraints(true), ext.keyCertSign];
const leafExtensions = [ext.basicConstraints(false), ext.digitalSignature, documentEKU];
const statusExtensions = [ext.basicConstraints(false), ext.digitalSignature, statusEKU];
let serial = 9100;
const certify = (subjectKey, signer, subject, issuer, extensions) => syntheticPqcCertificate({
  subjectKey: subjectKey.publicKey, signerKey: signer.privateKey, subject, issuer,
  serial: serial++, at, extensions });
const rootCertificate = certify(root, root, names.root, names.root, caExtensions);
const upperCertificate = certify(upper, root, names.upper, names.root, caExtensions);
const leafCertificate = certify(leaf, upper, 'PQ extension issuer', names.upper, leafExtensions);
const statusCertificate = certify(statusLeaf, upper, 'PQ extension status issuer', names.upper, statusExtensions);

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

const unsupported = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' };
const invalidPath = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' };
const valid = { overall: 'VALID' };
function signedCase(id, expected, issuerAuthorizations, selected = {}) {
  const { rootWith, upperWith, lowerWith, leafWith, statusWith, statusResult } = selected;
  const anchor = rootWith ? certify(root, root, names.root, names.root, rootWith) : rootCertificate;
  const upperDER = upperWith ? certify(upper, root, names.upper, names.root, upperWith) : upperCertificate;
  const lowerDER = lowerWith && certify(lower, upper, names.lower, names.upper, lowerWith);
  const certificate = lowerWith || leafWith ? certify(leaf, lowerWith ? lower : upper, 'PQ extension issuer',
    lowerWith ? names.lower : names.upper, leafWith ?? leafExtensions) : leafCertificate;
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: leaf.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  get(issued, 'issuerAuth')[1].set(33, [certificate, ...(lowerDER ? [lowerDER] : []), upperDER]);
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, trustAnchorCertificate: hex(anchor), certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    ...(statusResult ? { statusCertificate: hex(statusWith ?
      certify(statusLeaf, upper, 'PQ extension status issuer', names.upper, statusWith) : statusCertificate) } : {}),
    issuerAuthorizations, ...(statusResult ? { statusResult } : {}), expected };
}

writeFileSync(new URL('../vectors/pqc-certificate-extensions.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-certificate-extensions',
  scope: 'Synthetic ML-DSA-65 certificate paths that differ only in X.509 extensions; every certificate, credential, status, holder and document signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    statusEvidence: token(statusURI, leaf), externalStatusEvidence: token(statusIssuerURI, statusLeaf),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-extensions-control', valid, 1),
    signedCase('pqc-extensions-leaf-unrecognized-critical', unsupported, 0,
      { leafWith: [...leafExtensions, ext.example(true)] }),
    signedCase('pqc-extensions-intermediate-unrecognized-critical', unsupported, 0,
      { upperWith: [...caExtensions, ext.example(true)] }),
    signedCase('pqc-extensions-intermediate-critical-name-constraints', unsupported, 0,
      { upperWith: [...caExtensions, ext.permittedDNS('issuer.example')] }),
    signedCase('pqc-extensions-leaf-unrecognized-noncritical', valid, 1,
      { leafWith: [...leafExtensions, ext.example(false)] }),
    signedCase('pqc-extensions-anchor-unrecognized-critical', valid, 1,
      { rootWith: [...caExtensions, ext.example(true)] }),
    signedCase('pqc-extensions-path-length-met', valid, 1,
      { upperWith: [ext.basicConstraints(true, 1), ext.keyCertSign], lowerWith: caExtensions }),
    signedCase('pqc-extensions-path-length-exceeded', invalidPath, 0,
      { upperWith: [ext.basicConstraints(true, 0), ext.keyCertSign], lowerWith: caExtensions }),
    signedCase('pqc-extensions-leaf-ca-without-cert-sign', invalidPath, 0,
      { leafWith: [ext.basicConstraints(true), ext.digitalSignature, documentEKU] }),
    signedCase('pqc-extensions-leaf-without-digital-signature', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyEncipherment, documentEKU] }),
    signedCase('pqc-extensions-invalid-role-before-unsupported', invalidPath, 0,
      { leafWith: [ext.basicConstraints(false), ext.keyEncipherment, documentEKU, ext.example(true)] }),
    signedCase('pqc-extensions-leaf-server-auth-policy-refusal',
      { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION' }, 1,
      { leafWith: [ext.basicConstraints(false), ext.digitalSignature, serverEKU] }),
    signedCase('pqc-extensions-external-status-control', valid, 1, { statusResult: 'GOOD' }),
    signedCase('pqc-extensions-status-leaf-unrecognized-critical',
      { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' }, 1,
      { statusWith: [...statusExtensions, ext.example(true)], statusResult: 'UNSUPPORTED' }),
    signedCase('pqc-extensions-shared-intermediate-unrecognized-critical', unsupported, 0,
      { upperWith: [...caExtensions, ext.example(true)], statusResult: 'UNSUPPORTED' }),
    signedCase('pqc-extensions-status-leaf-without-digital-signature',
      { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }, 1,
      { statusWith: [ext.basicConstraints(false), ext.keyEncipherment, statusEKU], statusResult: 'INVALID' }),
  ],
}, null, 2) + '\n');