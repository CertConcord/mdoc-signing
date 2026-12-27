import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every path passes the component's own checks; the issuer policy decides on the leaf extendedKeyUsage.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const issuerURI = 'https://issuer.example/pq/certificate-path-policy/';
const statusURI = 'https://issuer.example/pq/status/certificate-path-policy';
const transcript = encode([null, null, ['certificate-path-policy-challenge']]);
const document = Buffer.from('PQ certificate path policy fixture.\n');
const [root, upper, lower, leaf, holder, documentKey] =
  Array.from({ length: 6 }, () => generateKeyPairSync('ml-dsa-65'));
const names = { root: 'PQ path policy root CA', upper: 'PQ path policy upper CA',
  lower: 'PQ path policy lower CA', leaf: 'PQ path policy issuer' };
// basicConstraints(true) carries no pathLenConstraint.
const caExtensions = [ext.basicConstraints(true), ext.keyCertSign];
const leafWithoutEKU = [ext.basicConstraints(false), ext.digitalSignature];
const documentLeaf = [...leafWithoutEKU, ext.extendedKeyUsage('1.0.18013.5.1.2')];
const serverLeaf = [...leafWithoutEKU, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.1')];
let serial = 9300;
const certify = (subjectKey, signer, subject, issuer, extensions) => syntheticPqcCertificate({
  subjectKey: subjectKey.publicKey, signerKey: signer.privateKey, subject, issuer,
  serial: serial++, at, extensions });
const rootCertificate = certify(root, root, names.root, names.root, caExtensions);

const claims = { subject_id: Buffer.alloc(32, 0xb1), credential_id: Buffer.alloc(32, 0xb2),
  issuer: issuerURI, signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const statusInput = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss: statusURI, sub: statusURI,
  iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } });
const statusEvidence = statusInput + '.' + sign(null, Buffer.from(statusInput), leaf.privateKey).toString('base64url');

function signedCase(id, { leafWith = documentLeaf, upperWith = caExtensions, lowerWith } = {}) {
  const upperDER = certify(upper, root, names.upper, names.root, upperWith);
  const lowerDER = lowerWith && certify(lower, upper, names.lower, names.upper, lowerWith);
  const certificate = lowerDER ? certify(leaf, lower, names.leaf, names.lower, leafWith) :
    certify(leaf, upper, names.leaf, names.upper, leafWith);
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: leaf.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  get(issued, 'issuerAuth')[1].set(33, [certificate, ...(lowerDER ? [lowerDER] : []), upperDER]);
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    expected: { overall: 'VALID' } };
}

writeFileSync(new URL('../vectors/pqc-certificate-path-policy.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-00-pqc-certificate-path-policy',
  scope: 'Synthetic ML-DSA-65 certificate paths that pass the component checks; VALID also requires the issuer policy to accept the leaf certificate, including its extendedKeyUsage',
  trust: { issuer: issuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    trustAnchorCertificate: hex(rootCertificate), holderPublicKeyDER: hex(spki(holder.publicKey)),
    documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('pqc-path-policy-leaf-without-extended-key-usage', { leafWith: leafWithoutEKU }),
    signedCase('pqc-path-policy-leaf-critical-server-auth', { leafWith: serverLeaf }),
    signedCase('pqc-path-policy-intermediate-unrecognized-noncritical',
      { upperWith: [...caExtensions, ext.example(false)] }),
    signedCase('pqc-path-policy-two-intermediates-without-path-length', { lowerWith: caExtensions }),
  ],
}, null, 2) + '\n');
