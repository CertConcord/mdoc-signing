import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, prepareIssuerSigned, verifyDocumentSignature, verifyIssuerSigned,
  verifyIssuerSignedForApproval } from './base.mjs';
import { decode, encode, get } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-certificate-encoding.json', import.meta.url)));
const { base, trust, evidence, credentials, cases } = vectors;
const bytes = hex => Buffer.from(hex, 'hex');
const certificates = Object.fromEntries(Object.entries(vectors.certificates).map(([name, der]) => [name, bytes(der)]));
const document = bytes(base.document), root = certificates.root;
const publicKey = der => createPublicKey({ key: bytes(der), type: 'spki', format: 'der' });
const holderJWK = publicKey(base.holderPublicKeyDER).export({ format: 'jwk' });
const spki = der => new X509Certificate(der).publicKey.export({ type: 'spki', format: 'der' });
function outcome(run) {
  try { const { overall = 'VALID', reason } = run(); return { overall, ...(reason ? { reason } : {}) }; }
  catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
}

test('PQ certificate encoding: every signature is valid', () => {
  // The certificates of one role have one key, so the version, the extensions and their encoding alone decide a result.
  const roles = { root: root, upper: root, leaf: certificates.upper, status: certificates.upper };
  for (const [name, der] of Object.entries(certificates)) {
    const role = name.split('-')[0], item = new X509Certificate(der), parent = new X509Certificate(roles[role]);
    assert(item.verify(parent.publicKey) && item.issuer === parent.subject && item.raw.equals(der), name);
    assert.deepEqual(spki(der), spki(certificates[role]), name);
  }
  for (const { default: byLeaf, external } of Object.values(evidence))
    for (const [tokens, signer] of [[byLeaf, certificates.leaf], [external, certificates.status]]) for (const token of tokens) {
      const [header, payload, signature] = token.split('.');
      assert(verify(null, Buffer.from(header + '.' + payload), new X509Certificate(signer).publicKey, Buffer.from(signature, 'base64url')));
    }
  for (const [name, { credential, signature }] of Object.entries(credentials)) {
    const auth = get(decode(bytes(credential)), 'issuerAuth');
    assert(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), new X509Certificate(certificates.leaf).publicKey, auth[3]), name);
    assert(verifyDocumentSignature(bytes(signature), document, { credential: bytes(credential), publicKey: publicKey(base.documentPublicKeyDER) }), name);
  }
});

for (const entry of cases) test('PQ certificate encoding: ' + entry.id, () => {
  const certificate = certificates[entry.certificate], intermediate = certificates[entry.intermediate], chain = [certificate, intermediate];
  const credential = bytes(credentials[entry.credential].credential), signature = bytes(credentials[entry.credential].signature);
  assert.deepEqual(get(decode(credential), 'issuerAuth')[1].get(33), chain);
  const calls = { issuer: 0, status: 0 };
  const externalStatusIssuer = { identity: trust.statusIssuer, documentIssuer: trust.issuer, certificate: certificates[entry.statusCertificate],
    trustAnchorCertificate: root, sharedIntermediateCertificate: intermediate, authorize: () => { calls.status++; return true; } };
  const selected = mode => ({ selectedURI: trust.statusURI, ...(mode === 'external' ? { externalStatusIssuer } : {}) });
  const tokens = evidence[entry.token];

  // The complete entries, with the entry of the credential not revoked and then revoked.
  const issuerKey = new X509Certificate(certificate).publicKey;
  for (const [index, expected] of [entry.expected, entry.listed].entries()) {
    const options = { certificate, issuerKey, trustAnchorCertificate: root, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: tokens[entry.statusMode][index],
      authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; },
      resolveStatus: request => verifyPqStatusToken(request, selected(entry.statusMode)) };
    for (const run of [() => evaluateSignedDocument(document, signature, credential, options),
      () => evaluatePresentedSignedDocument(document, signature, credential, bytes(base.deviceSigned), bytes(base.transcript), options)]) {
      calls.issuer = 0;
      assert.deepEqual(outcome(run), expected);
      assert.equal(calls.issuer, expected.reason === 'MDOC_PQC_TRUST_PATH' ? 0 : 1);
    }
  }

  // The status entry in both modes: not revoked, revoked, and not revoked after the token has expired.
  for (const mode of ['default', 'external']) {
    const actual = [[0, base.knowledgeTime], [1, base.knowledgeTime], [0, base.expiredKnowledgeTime]].map(([index, knowledgeTime]) => {
      calls.status = 0;
      const { status } = verifyPqStatusToken({ evidence: tokens[mode][index], reference: { uri: trust.statusURI, idx: 1 }, issuer: trust.issuer,
        certificate, certificateChain: chain, trustAnchorCertificate: root, documentPublicKey: bytes(base.documentPublicKeyDER),
        holderPublicKey: bytes(base.holderPublicKeyDER), stateTime: base.stateTime, knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, selected(mode));
      if (status === 'INVALID') assert.equal(calls.status, 0);
      return status;
    });
    assert.deepEqual(actual, entry.status[mode], mode);
  }

  // The standalone entries pin the leaf and do not judge its version or its extensions.
  const pinned = { issuerKey, certificate, at: base.stateTime };
  verifyIssuerSigned(credential, pinned);
  assert(verifyHolderAuthentication(bytes(base.deviceSigned), credential, { ...pinned, sessionTranscript: bytes(base.transcript) }).holderProof);
  assert.deepEqual(outcome(() => verifyIssuerSignedForApproval(credential, pinned)), { overall: 'INDETERMINATE', reason: 'MDOC_HOLDER_APPROVAL_PENDING' });

  // Issuance, before it returns bytes to sign.
  const prepare = changes => outcome(() => prepareIssuerSigned({ namespaces: { x: { y: 'z' } }, holderJWK, certificate: certificates.leaf,
    signed: base.stateTime, validFrom: base.stateTime, validUntil: base.stateTime + 60, ...changes }) && {});
  const { withoutChain, withChain, inReference } = entry.issuance;
  if (withoutChain) assert.deepEqual(prepare({ certificate }), withoutChain);
  if (withChain) assert.deepEqual(prepare({ certificate, certificateChain: [intermediate] }), withChain);
  if (inReference) {
    const changed = [entry.certificate, entry.intermediate, entry.statusCertificate].find(name => name.includes('-')) ?? 'leaf';
    for (const reference of [{ statusList: { uri: trust.statusURI, idx: 1, certificate: certificates[changed] } },
      { identifierList: { uri: trust.statusURI, id: Buffer.alloc(1), certificate: certificates[changed] } }])
      assert.deepEqual(prepare(reference), inReference);
  }
});
