import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, evaluateSignedDocument, issueIssuerSigned,
  prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { evaluatePresentedSignedDocument,
  prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { verifyPqStatusToken } from '../reference/pq-status-token.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// These certificates and signatures are regenerated only in an isolated publication check.
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/same-root/';
const statusURI = 'https://issuer.example/pq/same-root-status/1';
const documentSigningEKU = '1.0.18013.5.1.2';
const key = () => generateKeyPairSync('ml-dsa-65');
const hex = value => Buffer.from(value).toString('hex');
const spki = publicKey => publicKey.export({ type: 'spki', format: 'der' });
const classify = result => ({ overall: result.overall,
  ...(result.reason ? { reason: result.reason } : {}) });

function buildSuite(withIntermediate) {
  const root = key(), intermediate = withIntermediate ? key() : null;
  const issuer = key(), holder = key(), documentKey = key();
  const parent = intermediate ?? root;
  const rootName = 'PQ issuer role root CA';
  const intermediateName = 'PQ issuer role intermediate CA';
  const parentName = withIntermediate ? intermediateName : rootName;
  const certificate = ({ subjectKey, signerKey, subject, issuerName, serial, ca }) =>
    syntheticPqcCertificate({ subjectKey, signerKey, subject, issuer: issuerName,
      serial, at, ca, extendedKeyUsage: documentSigningEKU });
  const rootDER = certificate({ subjectKey: root.publicKey, signerKey: root.privateKey,
    subject: rootName, issuerName: rootName, serial: 8001, ca: true });
  const intermediateDER = intermediate && certificate({ subjectKey: intermediate.publicKey,
    signerKey: root.privateKey, subject: intermediateName, issuerName: rootName,
    serial: 8010, ca: true });
  const issuerDER = certificate({ subjectKey: issuer.publicKey,
    signerKey: parent.privateKey, subject: 'Distinct document issuer',
    issuerName: parentName, serial: 8002, ca: false });
  const reusedDER = certificate({ subjectKey: parent.publicKey,
    signerKey: parent.privateKey, subject: 'CA key reused as document issuer',
    issuerName: parentName, serial: 9101, ca: false });
  const rootCert = new X509Certificate(rootDER);
  const parentCert = intermediateDER ? new X509Certificate(intermediateDER) : rootCert;
  assert(rootCert.ca && rootCert.verify(rootCert.publicKey));
  if (intermediateDER) assert(parentCert.ca && parentCert.verify(rootCert.publicKey));
  for (const bytes of [issuerDER, reusedDER]) {
    const leaf = new X509Certificate(bytes);
    assert(!leaf.ca && leaf.verify(parentCert.publicKey));
    assert(leaf.keyUsage.includes(documentSigningEKU));
  }

  const documentPublicKey = spki(documentKey.publicKey);
  const claims = {
    subject_id: Buffer.alloc(32, 81), credential_id: Buffer.alloc(32, 82),
    issuer: issuerURI, signing_key: documentPublicKey,
    signing_key_id: createHash('sha512').update(documentPublicKey).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } },
  };
  const document = Buffer.from('Independent ML-DSA-65 document and issuer CA keys.\n');
  const sessionTranscript = encode([null, null, Buffer.alloc(32, 81)]);
  const holderPrepared = prepareHolderAuthentication(sessionTranscript,
    { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
  const deviceSigned = holderPrepared.finish(sign(null, holderPrepared.tbs, holder.privateKey));
  const header = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65',
    typ: 'statuslist+jwt' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ iss: statusURI, sub: statusURI,
    iat: at - 10, exp: at + 290, ttl: 300,
    status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') },
  })).toString('base64url');
  const tokenInput = Buffer.from(header + '.' + payload);

  function signedCase(id, leafDER, privateKey, reused) {
    const leaf = new X509Certificate(leafDER);
    const issued = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
      holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: leafDER,
      privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
    let credential = issued;
    if (intermediateDER) {
      const decoded = decode(issued);
      decoded.get('issuerAuth')[1].set(33, [leafDER, intermediateDER]);
      credential = encode(decoded);
    }
    const prepared = prepareDocumentSignature(document,
      { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
    const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
    const statusSignature = sign(null, tokenInput, privateKey);
    assert(verify(null, tokenInput, leaf.publicKey, statusSignature));
    return { id, certificate: hex(leafDER), credential: hex(credential),
      signature: hex(signature),
      statusEvidence: tokenInput.toString() + '.' + statusSignature.toString('base64url'),
      [withIntermediate ? 'issuerEqualsIntermediate' : 'issuerEqualsRoot']: reused,
      expected: reused ? { overall: 'INVALID', reason: 'MDOC_KEY_ROLE_COLLISION' } :
        { overall: 'VALID' } };
  }

  const cases = withIntermediate ? [
    signedCase('distinct-intermediate-and-issuer-keys', issuerDER, issuer.privateKey, false),
    signedCase('intermediate-ca-key-reused-as-issuer-leaf', reusedDER, parent.privateKey, true),
  ] : [
    signedCase('distinct-root-and-issuer-keys', issuerDER, issuer.privateKey, false),
    signedCase('root-ca-key-reused-as-issuer-leaf', reusedDER, parent.privateKey, true),
  ];
  const base = { trustAnchorCertificate: hex(rootDER),
    ...(intermediateDER ? { intermediateCertificate: hex(intermediateDER) } : {}),
    document: hex(document), documentPublicKey: hex(documentPublicKey),
    deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
    stateTime: at, knowledgeTime: at };
  const vector = { schemaVersion: 1,
    description: withIntermediate ?
      'Signed intermediate-CA versus issuer-leaf key-role cases' :
      'Signed root-CA versus issuer-leaf key-role cases',
    trust: { issuer: issuerURI, statusURI, documentSigningEKU }, base, cases };

  for (const entry of cases) {
    const leaf = new X509Certificate(Buffer.from(entry.certificate, 'hex'));
    const options = { issuerKey: leaf.publicKey,
      certificate: Buffer.from(entry.certificate, 'hex'),
      trustAnchorCertificate: rootDER, profileID: BASE_PROFILE,
      documentKeyMode: 'INDEPENDENT_PQ', stateTime: at, knowledgeTime: at,
      statusEvidence: entry.statusEvidence,
      authorizeIssuer: facts => ({ overall: facts.issuer === issuerURI &&
        facts.certificate.equals(Buffer.from(entry.certificate, 'hex')) &&
        facts.trustAnchorCertificate.equals(rootDER) &&
        facts.certificateChain.length === (intermediateDER ? 2 : 1) &&
        (!intermediateDER || facts.certificateChain[1].equals(intermediateDER)) &&
        facts.purpose === 'DOCUMENT_SIGN' ? 'VALID' : 'INVALID' }),
      resolveStatus: request => verifyPqStatusToken(request, { selectedURI: statusURI }),
    };
    const signature = Buffer.from(entry.signature, 'hex');
    const credential = Buffer.from(entry.credential, 'hex');
    const actual = [
      evaluateSignedDocument(document, signature, credential, options),
      evaluatePresentedSignedDocument(document, signature, credential,
        deviceSigned, sessionTranscript, options),
    ];
    for (const result of actual) assert.deepEqual(classify(result), entry.expected);
  }
  return vector;
}

const root = buildSuite(false);
const intermediate = buildSuite(true);
writeFileSync(new URL('../vectors/pqc-root-issuer-key-role.json', import.meta.url),
  JSON.stringify(root, null, 2) + '\n');
writeFileSync(new URL('../vectors/pqc-intermediate-issuer-key-role.json', import.meta.url),
  JSON.stringify(intermediate, null, 2) + '\n');
console.log(JSON.stringify({ rootCases: root.cases.length,
  intermediateCases: intermediate.cases.length }));
