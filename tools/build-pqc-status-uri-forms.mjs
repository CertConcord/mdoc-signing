import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const hex = value => Buffer.from(value).toString('hex');
const ml = () => generateKeyPairSync('ml-dsa-65');
const root = ml(), issuer = ml(), documentKey = ml(), holder = ml();
const at = 1795720000;
const rootName = 'Synthetic PQ status URI root';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName, serial: 91, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ status URI issuer',
  issuer: rootName, serial: 92, at, ca: false });
const issuerURI = 'https://issuer.example/pq/';
const selectedURI = 'https://issuer.example/pq/status/uri';
const document = Buffer.from('Post-quantum status URI form fixture.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 91)]);
const holderPreparation = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey });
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
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  return { credential: hex(credential), signature: hex(signature) };
};
const cases = [
  { id: 'pqc-status-uri-canonical-missing', ...mint(selectedURI), selectedURI,
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' } },
  { id: 'pqc-status-uri-empty-fragment-rejected', ...mint(selectedURI + '#'),
    selectedURI: selectedURI + '#', expected: { overall: 'INVALID', reason: 'MDOC_STATUS_REFERENCE' } },
];
writeFileSync(new URL('../vectors/pqc-status-uri-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-03-pqc-status-uri-forms',
  rootCertificate: hex(rootCertificate), certificate: hex(certificate), issuerURI,
  document: hex(document), sessionTranscript: hex(sessionTranscript), deviceSigned: hex(deviceSigned),
  stateTime: at, knowledgeTime: at, cases,
}, null, 2) + '\n');
