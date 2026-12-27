import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// The keys exist only while regenerating the isolated synthetic fixtures.
const epoch = 1795710000;
const key = () => generateKeyPairSync('ml-dsa-65');
const hex = value => Buffer.from(value).toString('hex');
const seconds = date => date.getTime() / 1000;

function buildFixture(boundary) {
  const atEnd = boundary === 'end';
  const id = atEnd ? 'leaf-end' : 'leaf-start';
  const root = key(), issuer = key(), holder = key(), documentKey = key();
  const rootName = 'Synthetic selected status ' + id + ' CA';
  const rootCertificate = syntheticPqcCertificate({ subjectKey: root.publicKey,
    signerKey: root.privateKey, subject: rootName, issuer: rootName,
    serial: atEnd ? 91 : 61, at: atEnd ? epoch + 100 : epoch - 100,
    ca: true });
  const certificate = syntheticPqcCertificate({ subjectKey: issuer.publicKey,
    signerKey: root.privateKey, subject: 'Synthetic selected status ' + id + ' signer',
    issuer: rootName, serial: atEnd ? 92 : 62, at: epoch, ca: false });
  const rootX509 = new X509Certificate(rootCertificate);
  const leafX509 = new X509Certificate(certificate);
  assert(rootX509.ca && rootX509.verify(rootX509.publicKey));
  assert(!leafX509.ca && leafX509.verify(rootX509.publicKey));
  assert(leafX509.keyUsage.includes('1.0.18013.5.1.2'));
  const leafStart = seconds(leafX509.validFromDate);
  const leafEnd = seconds(leafX509.validToDate);
  assert.equal(leafStart, epoch - 60);
  assert.equal(leafEnd, epoch + 86400);

  const selectedURI = atEnd ? 'https://issuer.example/pq/selected-status/leaf-end' :
    'https://issuer.example/pq/selected-status/1';
  const issuerURI = 'https://issuer.example/pq/selected-status/';
  const stateTime = atEnd ? leafEnd - 1 : epoch;
  const knowledgeTime = atEnd ? leafEnd : epoch;
  assert(seconds(rootX509.validFromDate) <= stateTime &&
    stateTime < seconds(rootX509.validToDate));
  assert(leafStart <= stateTime && stateTime < leafEnd);

  const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
  const claims = {
    subject_id: Buffer.alloc(32, atEnd ? 91 : 61),
    credential_id: Buffer.alloc(32, atEnd ? 92 : 62),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: selectedURI, idx: 1 } },
  };
  const documentSignedAt = atEnd ? leafEnd - 200 : epoch;
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
    privateKey: issuer.privateKey, signed: documentSignedAt,
    validFrom: documentSignedAt, validUntil: atEnd ? leafEnd : epoch + 3600 });
  const document = Buffer.from(atEnd ? 'Selected PQ status leaf end boundary.\n' :
    'Selected PQ status token with independent document key.\n');
  const preparedDocument = prepareDocumentSignature(document,
    { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const documentSignature = preparedDocument.finish(sign(null, preparedDocument.tbs,
    documentKey.privateKey));
  const sessionTranscript = encode([null, null, Buffer.alloc(32, atEnd ? 91 : 61)]);
  const preparedHolder = prepareHolderAuthentication(sessionTranscript,
    { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
  const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs,
    holder.privateKey));

  const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }))
    .toString('base64url');
  const list = deflateSync(Buffer.alloc(16)).toString('base64url');
  function token(iat, exp, ttl = 300) {
    const payload = Buffer.from(JSON.stringify({ iss: selectedURI, sub: selectedURI,
      iat, exp, ttl, status_list: { bits: 1, lst: list } })).toString('base64url');
    const input = Buffer.from(header + '.' + payload);
    const signature = sign(null, input, issuer.privateKey);
    assert(verify(null, input, leafX509.publicKey, signature));
    return input.toString() + '.' + signature.toString('base64url');
  }
  const makeCase = (caseID, evidence, status, expected) =>
    ({ fixture: id, id: caseID, evidence, status, expected, nativeMath: true });
  const cases = atEnd ? [
    makeCase('pq-status-leaf-last-valid-second', token(stateTime, leafEnd + 200),
      'GOOD', { overall: 'VALID' }),
    makeCase('pq-status-leaf-at-not-after', token(leafEnd, leafEnd + 200),
      'INVALID', { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }),
    makeCase('pq-status-leaf-window-ttl-stale',
      token(stateTime - 150, stateTime + 100, 100), 'STALE',
      { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_STALE' }),
  ] : [
    makeCase('pq-status-leaf-before-not-before', token(leafStart - 10, epoch + 200),
      'INVALID', { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }),
    makeCase('pq-status-leaf-in-window', token(epoch - 10, epoch + 200),
      'GOOD', { overall: 'VALID' }),
  ];
  const fixture = { id, rootCertificate: hex(rootCertificate),
    certificate: hex(certificate), selectedURI,
    reference: { uri: selectedURI, idx: 1 }, stateTime, knowledgeTime,
    base: { credential: hex(credential), document: hex(document),
      signature: hex(documentSignature), deviceSigned: hex(deviceSigned),
      sessionTranscript: hex(sessionTranscript), profileID: BASE_PROFILE,
      documentKeyMode: 'INDEPENDENT_PQ', issuerURI } };
  return { fixture, cases };
}

const start = buildFixture('start');
const end = buildFixture('end');
writeFileSync(new URL('../vectors/pq-status-leaf-iat.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1,
    profile: 'mdoc-signing-draft-03-selected-pq-status-leaf-iat',
    scope: 'Experimental authenticated token issue time must fall within the selected signing leaf certificate validity window',
    fixtures: [start.fixture, end.fixture], cases: [...start.cases, ...end.cases],
  }, null, 2) + '\n');
console.log(JSON.stringify({ fixtures: 2, cases: start.cases.length + end.cases.length }));
