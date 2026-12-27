import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const source = JSON.parse(readFileSync(new URL('../vectors/pqc-base.json', import.meta.url)));
const hex = value => Buffer.from(value).toString('hex');
const fromBase = id => source.cases.find(entry => entry.id === id);
const changedDevice = decode(Buffer.from(source.base.deviceSigned, 'hex'));
get(get(changedDevice, 'deviceAuth'), 'deviceSignature')[3][0] ^= 1;
const changedTranscript = encode([null, null, Buffer.alloc(32, 8)]);
const tokenParts = source.base.statusEvidence.split('.');
const changedTokenSignature = Buffer.from(tokenParts[2], 'base64url');
changedTokenSignature[0] ^= 1;
const changedToken = tokenParts.slice(0, 2).concat(changedTokenSignature.toString('base64url')).join('.');

// A second saved chain carries an application-required document header.
const ml = () => generateKeyPairSync('ml-dsa-65');
const root = ml(), issuer = ml(), holder = ml(), documentKey = ml();
const at = source.base.stateTime;
const rootName = 'Synthetic PQ presentation CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName, serial: 31, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic PQ presentation signer',
  issuer: rootName, serial: 32, at, ca: false });
const spki = key => key.export({ type: 'spki', format: 'der' });
const statusURI = 'https://issuer.example/pq/presentation-status/1';
const issuerURI = 'https://issuer.example/pq/';
const claims = {
  subject_id: Buffer.alloc(32, 31), credential_id: Buffer.alloc(32, 32), issuer: issuerURI,
  signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
};
const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
const document = Buffer.from('Post-quantum presentation with a required document header.\n');
const requiredProtectedHeaders = new Map([['urn:example:presentation:intent', 'document-signing']]);
const documentPreparation = prepareDocumentSignature(document, {
  credential, publicKey: documentKey.publicKey, requiredProtectedHeaders, credentialCheck: 'NOT_CHECKED' });
const signature = documentPreparation.finish(sign(null, documentPreparation.tbs, documentKey.privateKey));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 31)]);
const holderPreparation = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = holderPreparation.finish(sign(null, holderPreparation.tbs, holder.privateKey));
const statusToken = ttl => {
  const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI, iat: at,
    exp: at + 300, ttl,
    status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } })).toString('base64url');
  return header + '.' + payload + '.' +
    sign(null, Buffer.from(header + '.' + payload), issuer.privateKey).toString('base64url');
};
const headerFixture = { trust: { rootCertificate: hex(rootCertificate), issuer: issuerURI, statusURI },
  credential: hex(credential), certificate: hex(certificate), signature: hex(signature),
  document: hex(document), sessionTranscript: hex(sessionTranscript), deviceSigned: hex(deviceSigned),
  statusEvidence: statusToken(300), profileID: BASE_PROFILE,
  documentKeyMode: 'INDEPENDENT_PQ', stateTime: at, knowledgeTime: at,
  requiredProtectedHeaders: hex(encode(requiredProtectedHeaders)) };
const cases = [
  { id: 'presented-pq-complete-ml-dsa-65', expected: { overall: 'VALID' } },
  { ...fromBase('pqc-complete-ml-dsa-87-document'), id: 'presented-pq-complete-ml-dsa-87-document',
    expected: { overall: 'VALID' } },
  { id: 'presented-pq-holder-signature-changed', deviceSigned: hex(encode(changedDevice)),
    expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' } },
  { id: 'presented-pq-session-changed', sessionTranscript: hex(changedTranscript),
    expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' } },
  { id: 'presented-pq-holder-missing', deviceSigned: '',
    expected: { overall: 'INVALID', reason: 'CBOR_LIMIT' } },
  { ...fromBase('pqc-invalid-issuer-signature'), id: 'presented-pq-issuer-signature-changed',
    expected: { overall: 'INVALID', reason: 'COSE_SIGNATURE' } },
  { ...fromBase('pqc-changed-document'), id: 'presented-pq-document-changed',
    expected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } },
  { ...fromBase('pqc-status-revoked'), id: 'presented-pq-status-revoked',
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' } },
  { ...fromBase('pqc-status-missing'), id: 'presented-pq-status-missing',
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' } },
  { id: 'presented-pq-missing-status-document-bytes-changed',
    combines: ['presented-pq-document-changed', 'presented-pq-status-missing'],
    expected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' },
    documentExpected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } },
  { id: 'presented-pq-missing-status-holder-signature-bytes-changed',
    combines: ['presented-pq-holder-signature-changed', 'presented-pq-status-missing'],
    expected: { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' },
    documentExpected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' } },
  { id: 'presented-pq-missing-status-document-bytes-and-holder-signature-bytes-changed',
    combines: ['presented-pq-document-changed', 'presented-pq-holder-signature-changed',
      'presented-pq-status-missing'],
    expected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' },
    documentExpected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } },
  { ...fromBase('pqc-status-stale'), id: 'presented-pq-status-expired',
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
  { id: 'presented-pq-status-uri-mismatch', selectedStatusURI: 'https://issuer.example/pq/other-status',
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
  { id: 'presented-pq-status-signature-changed', statusEvidence: changedToken,
    expected: { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' } },
  { id: 'presented-pq-required-header-complete', fixture: 'headerFixture',
    expected: { overall: 'VALID' } },
  { id: 'presented-pq-status-ttl-stale', fixture: 'headerFixture',
    statusEvidence: statusToken(60), knowledgeTime: at + 100,
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' } },
  { ...fromBase('pqc-reject-classic-holder'), id: 'presented-pq-classical-holder',
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' } },
  { ...fromBase('pqc-reject-classic-holder'), id: 'presented-pq-classical-holder-legacy-flag',
    allowLegacyClassical: true,
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' } },
  { ...fromBase('pqc-trust-anchor-substitution'), id: 'presented-pq-wrong-anchor',
    expected: { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' } },
];
writeFileSync(new URL('../vectors/pqc-presented-document.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-presented-pq',
    trust: source.trust, base: source.base, headerFixture, cases }, null, 2) + '\n');
