import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary only the RFC 9360 x5chain and x5t headers and what those checks precede.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const hash = (name, value) => createHash(name).update(value).digest();
const issuerURI = 'https://issuer.example/pq/issuer-certificate-headers/';
const statusURI = 'https://issuer.example/pq/status/issuer-certificate-headers';
const transcript = encode([null, null, ['issuer-certificate-headers-challenge']]);
const document = Buffer.from('PQ issuer certificate header fixture.\n');
const [root, intermediate, issuer, holder, documentKey] =
  Array.from({ length: 5 }, () => generateKeyPairSync('ml-dsa-65'));
let serial = 9500;
const certify = (subjectKey, signer, subject, issuerName, ca) => syntheticPqcCertificate({
  subjectKey: subjectKey.publicKey, signerKey: signer.privateKey, subject, issuer: issuerName,
  serial: serial++, at, ca });
const names = { root: 'PQ header root CA', intermediate: 'PQ header intermediate CA', issuer: 'PQ header issuer' };
// One issuer key has a certificate directly below the root and another below the intermediate.
const certificates = {
  root: certify(root, root, names.root, names.root, true),
  intermediate: certify(intermediate, root, names.intermediate, names.root, true),
  direct: certify(issuer, root, names.issuer, names.root, false),
  below: certify(issuer, intermediate, names.issuer, names.intermediate, false),
};

const claims = { subject_id: Buffer.alloc(32, 0xb1), credential_id: Buffer.alloc(32, 0xb2),
  issuer: issuerURI, signing_key: spki(documentKey.publicKey),
  signing_key_id: hash('sha512', spki(documentKey.publicKey)),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const statusInput = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss: statusURI,
  sub: statusURI, iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } });
const statusEvidence = statusInput + '.' +
  sign(null, Buffer.from(statusInput), issuer.privateKey).toString('base64url');

const { direct, below } = certificates;
const invalid = reason => ({ overall: 'INVALID', reason });
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const valid = { overall: 'VALID' }, returned = { outcome: 'RETURNED' };
const chain = invalid('MDOC_CERTIFICATE_CHAIN');
const thumbprint = unsupported('MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED');
const critical = unsupported('COSE_CRITICAL_UNSUPPORTED');
const sha256 = [-16, hash('sha256', direct)], sha384 = [-43, hash('sha384', direct)];
const sha512 = [-44, hash('sha512', direct)];
const criticalHeader = [[2, ['urn:example:critical']], ['urn:example:critical', true]];
function signedCase(id, expected, standalone, { leaf = 'direct', x5chain = direct, protectedChain = false,
  x5t = sha256, extra = [], msoVersion, badSignature = false } = {}) {
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: certificates[leaf],
    privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth');
  auth[0] = encode(new Map([[1, -49], ...extra, ...(protectedChain ? [[33, x5chain]] : []), [34, x5t]]));
  auth[1] = protectedChain ? new Map() : new Map([[33, x5chain]]);
  if (msoVersion) auth[2] = encode(embedded(unembed(decode(auth[2])).set('version', msoVersion)));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  if (badSignature) auth[3][0] ^= 1;
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, certificate: leaf, credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    issuerSignatureValid: !badSignature, standalone, expected };
}

writeFileSync(new URL('../vectors/pqc-issuer-certificate-headers.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-issuer-certificate-headers',
  scope: 'Synthetic ML-DSA-65 credentials that vary the issuerAuth x5chain and x5t headers; expected is the result of both complete v3 entries and standalone that of the direct issuer-authentication entries',
  trust: { issuer: issuerURI, statusURI },
  certificates: Object.fromEntries(Object.entries(certificates).map(([name, der]) => [name, hex(der)])),
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-certificate-headers-single-byte-string', valid, returned),
    signedCase('pqc-certificate-headers-two-certificate-array', valid, returned,
      { leaf: 'below', x5chain: [below, certificates.intermediate], x5t: [-16, hash('sha256', below)] }),
    signedCase('pqc-certificate-headers-single-array-unprotected', chain, returned, { x5chain: [direct] }),
    signedCase('pqc-certificate-headers-single-array-protected', chain, returned,
      { x5chain: [direct], protectedChain: true }),
    signedCase('pqc-certificate-headers-single-array-before-critical', chain, critical,
      { x5chain: [direct], extra: criticalHeader }),
    signedCase('pqc-certificate-headers-single-array-before-thumbprint', chain, thumbprint,
      { x5chain: [direct], x5t: sha384 }),
    signedCase('pqc-certificate-headers-thumbprint-sha384', thumbprint, thumbprint, { x5t: sha384 }),
    signedCase('pqc-certificate-headers-thumbprint-sha512', thumbprint, thumbprint, { x5t: sha512 }),
    signedCase('pqc-certificate-headers-thumbprint-text-algorithm', thumbprint, thumbprint,
      { x5t: ['urn:example:hash', hash('sha256', direct)] }),
    signedCase('pqc-certificate-headers-thumbprint-with-protected-chain', thumbprint, thumbprint,
      { protectedChain: true, x5t: sha384 }),
    signedCase('pqc-certificate-headers-thumbprint-after-signature', invalid('COSE_SIGNATURE'),
      invalid('COSE_SIGNATURE'), { x5t: sha384, badSignature: true }),
    signedCase('pqc-certificate-headers-thumbprint-after-critical', critical, critical,
      { x5t: sha384, extra: criticalHeader }),
    signedCase('pqc-certificate-headers-thumbprint-before-mso-version', thumbprint, thumbprint,
      { x5t: sha384, msoVersion: '2.0' }),
    signedCase('pqc-certificate-headers-thumbprint-sha256-mismatch', invalid('MDOC_CERTIFICATE_THUMBPRINT'),
      invalid('MDOC_CERTIFICATE_THUMBPRINT'), { x5t: [-16, hash('sha256', below)] }),
    signedCase('pqc-certificate-headers-thumbprint-text-value', invalid('MDOC_CERTIFICATE_THUMBPRINT'),
      invalid('MDOC_CERTIFICATE_THUMBPRINT'), { x5t: [-43, hash('sha384', direct).toString('hex')] }),
  ],
}, null, 2) + '\n');
