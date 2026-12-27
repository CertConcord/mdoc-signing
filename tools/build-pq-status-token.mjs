import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const at = 1795710000;
const selectedURI = 'https://issuer.example/pq/selected-status/1';
const root = generateKeyPairSync('ml-dsa-65');
const issuer = generateKeyPairSync('ml-dsa-65');
const holder = generateKeyPairSync('ml-dsa-65');
const documentKey = generateKeyPairSync('ml-dsa-65');
const rootName = 'Synthetic selected status CA';
const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
  signerKey: root.privateKey, subject: rootName, issuer: rootName,
  serial: 61, at, ca: true });
const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
  signerKey: root.privateKey, subject: 'Synthetic selected status signer',
  issuer: rootName, serial: 62, at, ca: false });
const signer = new X509Certificate(certificate).publicKey;
const issuerURI = 'https://issuer.example/pq/selected-status/';
const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const claims = {
  subject_id: Buffer.alloc(32, 61), credential_id: Buffer.alloc(32, 62),
  issuer: issuerURI, signing_key: documentSPKI,
  signing_key_id: createHash('sha512').update(documentSPKI).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: selectedURI, idx: 1 } },
};
const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
  holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
const document = Buffer.from('Selected PQ status token with independent document key.\n');
const preparedDocument = prepareDocumentSignature(document,
  { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
const documentSignature = preparedDocument.finish(sign(null, preparedDocument.tbs,
  documentKey.privateKey));
const sessionTranscript = encode([null, null, Buffer.alloc(32, 61)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs,
  holder.privateKey));
const list = deflateSync(Buffer.alloc(16)).toString('base64url');
const header = JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' });
const payload = JSON.stringify({ iss: selectedURI, sub: selectedURI,
  iat: at - 10, exp: at + 290, ttl: 300,
  status_list: { bits: 1, lst: list } });
const token = (protectedJson, payloadJson) => {
  const input = Buffer.from(Buffer.from(protectedJson).toString('base64url') + '.' +
    Buffer.from(payloadJson).toString('base64url'));
  const signature = sign(null, input, issuer.privateKey);
  if (!verify(null, input, signer, signature))
    throw new Error('Selected status token signature did not verify');
  return input.toString() + '.' + signature.toString('base64url');
};
const invalid = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
const selectedGoodToken = token(header, payload);
const notBeforeToken = token(header, payload.replace('"ttl":300',
  '"ttl":300,"nbf":' + (at + 1)));
const cases = [
  { id: 'pq-status-token-selected-good', evidence: selectedGoodToken,
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-no-nbf-knowledge-plus-one', evidence: selectedGoodToken,
    knowledgeTime: at + 1,
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-no-nbf-knowledge-plus-two', evidence: selectedGoodToken,
    knowledgeTime: at + 2,
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-duplicate-protected-alg',
    evidence: token('{"alg":"ML-DSA-65","alg":"ML-DSA-65","typ":"statuslist+jwt"}', payload),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-escaped-duplicate-alg',
    evidence: token('{"\\u0061lg":"ML-DSA-65","alg":"ML-DSA-65","typ":"statuslist+jwt"}', payload),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-unencoded-payload-header',
    evidence: token(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt', b64: false }), payload),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-explicit-encoded-payload-header',
    evidence: token(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt', b64: true }), payload),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-duplicate-issued-at',
    evidence: token(header, payload.replace('"iat":' + (at - 10),
      '"iat":' + (at - 10) + ',"iat":' + (at - 10))),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-duplicate-list-bits',
    evidence: token(header, payload.replace('"bits":1', '"bits":1,"bits":1')),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-unselected-bits',
    evidence: token(header, payload.replace('"bits":1', '"bits":2')),
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-unselected-audience',
    evidence: token(header, payload.replace('"ttl":300',
      '"ttl":300,"aud":"https://other.example/rp"')),
    selectedAudience: 'https://selected.example/rp',
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-selected-audience',
    evidence: token(header, payload.replace('"ttl":300',
      '"ttl":300,"aud":["https://other.example/rp","https://selected.example/rp"]')),
    selectedAudience: 'https://selected.example/rp',
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-not-before-knowledge',
    evidence: notBeforeToken,
    expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-token-nbf-at-knowledge', evidence: notBeforeToken,
    knowledgeTime: at + 1,
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-nbf-before-knowledge', evidence: notBeforeToken,
    knowledgeTime: at + 2,
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-token-after-state', evidence: token(header,
    payload.replace('"iat":' + (at - 10), '"iat":' + (at + 10))
      .replace('"exp":' + (at + 290), '"exp":' + (at + 300))),
    knowledgeTime: at + 10,
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' },
    status: 'UNKNOWN', nativeMath: true },
  { id: 'pq-status-token-ttl-stale', evidence: token(header,
    payload.replace('"ttl":300', '"ttl":60')), knowledgeTime: at + 50,
    expected: { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' },
    status: 'STALE', nativeMath: true },
];
const valid = cases[0].evidence;
cases.push({ id: 'pq-status-token-non-exact-certificate',
  evidence: valid, certificateSuffix: '00',
  expected: invalid,
  completeExpected: { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_ENCODING' },
  status: 'INVALID', nativeMath: true });
const signature = Buffer.from(valid.split('.')[2], 'base64url');
signature[0] ^= 1;
cases.push({ id: 'pq-status-token-damaged-signature',
  evidence: valid.split('.').slice(0, 2).join('.') + '.' + signature.toString('base64url'),
  expected: invalid, status: 'INVALID', nativeMath: false });
writeFileSync(new URL('../vectors/pq-status-token.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-selected-status-token',
    rootCertificate: rootCertificate.toString('hex'),
    certificate: certificate.toString('hex'), selectedURI,
    reference: { uri: selectedURI, idx: 1 },
    stateTime: at, knowledgeTime: at,
    base: { credential: credential.toString('hex'), document: document.toString('hex'),
      signature: documentSignature.toString('hex'), deviceSigned: deviceSigned.toString('hex'),
      sessionTranscript: sessionTranscript.toString('hex'),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ', issuerURI },
    cases }, null, 2) + '\n');
const trailingList = Buffer.concat([deflateSync(Buffer.alloc(16)), Buffer.from([0])])
  .toString('base64url');
const zlibCases = [
  { id: 'pq-status-zlib-selected-good', evidence: token(header, payload),
    expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-zlib-trailing-bytes',
    evidence: token(header, payload.replace('"lst":"' + list + '"',
      '"lst":"' + trailingList + '"')),
    expected: invalid, status: 'INVALID', nativeMath: true },
];
writeFileSync(new URL('../vectors/pq-status-zlib.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-selected-status-zlib',
    rootCertificate: rootCertificate.toString('hex'),
    certificate: certificate.toString('hex'), selectedURI,
    reference: { uri: selectedURI, idx: 1 }, stateTime: at, knowledgeTime: at,
    base: { credential: credential.toString('hex'), document: document.toString('hex'),
      signature: documentSignature.toString('hex'), deviceSigned: deviceSigned.toString('hex'),
      sessionTranscript: sessionTranscript.toString('hex'),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ', issuerURI },
    cases: zlibCases }, null, 2) + '\n');
const expiration = at + 290;
const nbfEqualsExp = token(header, payload.replace('"ttl":300',
  '"ttl":300,"nbf":' + expiration));
const nbfAfterExp = token(header, payload.replace('"ttl":300',
  '"ttl":300,"nbf":' + (expiration + 1)));
const stale = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' };
const windowCases = [
  { id: 'pq-status-nbf-equals-exp-before', evidence: nbfEqualsExp,
    knowledgeTime: expiration - 1, expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-nbf-equals-exp-at-exp', evidence: nbfEqualsExp,
    knowledgeTime: expiration, expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-nbf-greater-exp-at-exp', evidence: nbfAfterExp,
    knowledgeTime: expiration, expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-nbf-greater-exp-at-nbf', evidence: nbfAfterExp,
    knowledgeTime: expiration + 1, expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-nbf-greater-exp-after-nbf', evidence: nbfAfterExp,
    knowledgeTime: expiration + 2, expected: invalid, status: 'INVALID', nativeMath: true },
  { id: 'pq-status-nbf-valid-before-exp', evidence: notBeforeToken,
    knowledgeTime: at + 1, expected: { overall: 'VALID' }, status: 'GOOD', nativeMath: true },
  { id: 'pq-status-nbf-valid-at-exp', evidence: notBeforeToken,
    knowledgeTime: expiration, expected: stale, status: 'STALE', nativeMath: true },
  { id: 'pq-status-no-nbf-at-exp', evidence: selectedGoodToken,
    knowledgeTime: expiration, expected: stale, status: 'STALE', nativeMath: true },
];
writeFileSync(new URL('../vectors/pq-status-nbf-exp.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-03-selected-status-nbf-exp',
    rootCertificate: rootCertificate.toString('hex'),
    certificate: certificate.toString('hex'), selectedURI,
    reference: { uri: selectedURI, idx: 1 }, stateTime: at, knowledgeTime: at,
    base: { credential: credential.toString('hex'), document: document.toString('hex'),
      signature: documentSignature.toString('hex'), deviceSigned: deviceSigned.toString('hex'),
      sessionTranscript: sessionTranscript.toString('hex'),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ', issuerURI },
    cases: windowCases }, null, 2) + '\n');
