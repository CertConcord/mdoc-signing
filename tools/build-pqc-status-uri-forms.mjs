import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const hex = value => Buffer.from(value).toString('hex');
const ml = () => generateKeyPairSync('ml-dsa-65');
const root = ml(), issuer = ml(), documentKey = ml(), holder = ml(), statusSigner = ml();
const at = 1795720000;
const rootName = 'Synthetic PQ status URI root';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName, serial: 91, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ status URI issuer',
  issuer: rootName, serial: 92, at, ca: false });
const statusCertificate = syntheticPqcCertificate({ subjectKey: statusSigner.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ status URI status signer',
  issuer: rootName, serial: 93, at, ca: false,
  extendedKeyUsage: '1.3.6.1.5.5.7.3.45' });
const issuerURI = 'https://issuer.example/pq/';
const selectedURI = 'https://issuer.example/pq/status/uri';
const statusIssuer = 'https://status.example/pq/signer';
const document = Buffer.from('Post-quantum status URI form fixture.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 91)]);
const holderPreparation = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs, holder.privateKey));
const spki = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const mint = statusURI => {
  const claims = { subject_id: Buffer.alloc(32, 91), credential_id: Buffer.alloc(32, 92),
    issuer: issuerURI, signing_key: spki, signing_key_id: createHash('sha512').update(spki).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
    privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  return { credential: hex(credential), signature: hex(signature) };
};
const statusToken = identity => {
  const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })).toString('base64url');
  const claims = { iss: identity, sub: selectedURI, iat: at, exp: at + 300, ttl: 300,
    status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } };
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signingInput = header + '.' + payload;
  return signingInput + '.' + sign(null, Buffer.from(signingInput), statusSigner.privateKey).toString('base64url');
};
const canonical = mint(selectedURI);
const cases = [
  { id: 'pqc-status-uri-canonical-missing', ...canonical, selectedURI,
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' } },
  { id: 'pqc-status-uri-empty-fragment-rejected', ...mint(selectedURI + '#'),
    selectedURI: selectedURI + '#', expected: { overall: 'INVALID', reason: 'MDOC_STATUS_REFERENCE' } },
  { id: 'pqc-status-issuer-canonical-valid', ...canonical, selectedURI,
    selectedStatusIssuer: statusIssuer, statusEvidence: statusToken(statusIssuer),
    expected: { overall: 'VALID' } },
  { id: 'pqc-status-issuer-empty-fragment-rejected', ...canonical, selectedURI,
    selectedStatusIssuer: statusIssuer + '#', statusEvidence: statusToken(statusIssuer + '#'),
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
];
writeFileSync(new URL('../vectors/pqc-status-uri-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-status-uri-forms',
  rootCertificate: hex(rootCertificate), certificate: hex(certificate),
  statusCertificate: hex(statusCertificate), issuerURI, selectedURI, statusIssuer,
  document: hex(document), sessionTranscript: hex(sessionTranscript), deviceSigned: hex(deviceSigned),
  stateTime: at, knowledgeTime: at, cases,
}, null, 2) + '\n');
