import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { BASE_PROFILE, evaluateSignedDocument, SIGNING_NAMESPACE,
  verifyIssuerSigned } from './base.mjs';
import { evaluatePresentedSignedDocument,
  verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-issuer-authority-times.json',
  import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.trust.rootCertificate));
const leaf = new X509Certificate(bytes(vectors.base.certificate));
const document = bytes(vectors.base.document);
const statusParts = vectors.base.statusEvidence.split('.');

test('synthetic issuer authority-time signatures and selected path are valid', () => {
  assert.equal(root.ca, true);
  assert.equal(leaf.ca, false);
  assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert(root.verify(root.publicKey));
  assert(leaf.verify(root.publicKey));
  assert.equal(leaf.issuer, root.subject);
  assert.equal(statusParts.length, 3);
  assert(verify(null, Buffer.from(statusParts[0] + '.' + statusParts[1]),
    leaf.publicKey, Buffer.from(statusParts[2], 'base64url')));
  const statusClaims = JSON.parse(Buffer.from(statusParts[1], 'base64url'));
  assert.equal(statusClaims.iss, vectors.trust.statusURI);
  assert.equal(statusClaims.sub, vectors.trust.statusURI);
});

for (const entry of vectors.cases)
  test('signed PQ issuer authority time: ' + entry.id, () => {
    const credential = bytes(entry.credential), signature = bytes(entry.signature);
    const issuerAuth = get(decode(credential), 'issuerAuth');
    assert.deepEqual(issuerAuth[1].get(33), bytes(vectors.base.certificate));
    assert.equal(decode(issuerAuth[0]).get(1), -49);
    assert(verify(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0),
      issuerAuth[2]]), leaf.publicKey, issuerAuth[3]));
    const issuerFacts = verifyIssuerSigned(credential, { issuerKey: leaf.publicKey,
      certificate: bytes(vectors.base.certificate), at: vectors.base.stateTime });
    assert.deepEqual(issuerFacts.validity, entry.msoValidity);
    const documentKeyDER = issuerFacts.claims.get(SIGNING_NAMESPACE).get('signing_key');
    const documentKey = createPublicKey({ key: documentKeyDER,
      format: 'der', type: 'spki' });
    assert.equal(documentKey.asymmetricKeyType, 'ml-dsa-65');
    assert.notDeepEqual(documentKeyDER, leaf.publicKey.export({ format: 'der', type: 'spki' }));
    const documentCose = decode(signature);
    assert.equal(decode(documentCose[0]).get(1), -49);
    assert(verify(null, encode(['Signature1', documentCose[0], Buffer.alloc(0), document]),
      documentKey, documentCose[3]));
    assert(verifyHolderAuthentication(bytes(vectors.base.deviceSigned), credential, {
      issuerKey: leaf.publicKey, certificate: bytes(vectors.base.certificate),
      at: vectors.base.stateTime, sessionTranscript: bytes(vectors.base.transcript),
    }).holderProof);
    const calls = { issuer: 0, status: 0 }, seen = [], policyResults = [];
    const options = { issuerKey: leaf.publicKey,
      certificate: bytes(vectors.base.certificate),
      trustAnchorCertificate: bytes(vectors.trust.rootCertificate),
      profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
      stateTime: vectors.base.stateTime, knowledgeTime: vectors.base.knowledgeTime,
      statusEvidence: vectors.base.statusEvidence,
      authorizeIssuer(context) {
        calls.issuer++;
        seen.push(context);
        const time = context.msoValidity.signed;
        const window = vectors.trust.issuerAuthorityWindow;
        const overall = time < window.start ? 'INDETERMINATE' :
          time < window.end ? 'VALID' : 'INVALID';
        policyResults.push(overall);
        return { overall };
      },
      resolveStatus(request) {
        calls.status++;
        return verifyPqStatusToken(request, { selectedURI: vectors.trust.statusURI });
      },
    };
    const actual = [
      evaluateSignedDocument(document, signature, credential, options),
      evaluatePresentedSignedDocument(document, signature, credential,
        bytes(vectors.base.deviceSigned), bytes(vectors.base.transcript), options),
    ];
    for (const result of actual)
      assert.deepEqual({ overall: result.overall,
        ...(result.reason ? { reason: result.reason } : {}) }, entry.expected);
    assert.deepEqual(calls, { issuer: 2, status: entry.expected.overall === 'VALID' ? 2 : 0 });
    assert.deepEqual(policyResults, [entry.expected.overall, entry.expected.overall]);
    assert.equal(seen.length, 2);
    assert.notStrictEqual(seen[0].msoValidity, seen[1].msoValidity);
    for (const context of seen) {
      assert.equal(context.issuer, vectors.trust.issuer);
      assert.equal(context.stateTime, vectors.base.stateTime);
      assert.equal(context.knowledgeTime, vectors.base.knowledgeTime);
      assert.deepEqual(context.certificate, leaf.raw);
      assert.deepEqual(context.certificateChain, [leaf.raw]);
      assert.deepEqual(context.trustAnchorCertificate, root.raw);
      assert.deepEqual(context.msoValidity, entry.msoValidity);
      assert.deepEqual(Object.keys(context.msoValidity).sort(),
        ['signed', 'validFrom', 'validUntil'].sort());
      assert.notStrictEqual(context.msoValidity, issuerFacts.validity);
    }
    assert(entry.msoValidity.signed < entry.msoValidity.validFrom);
    assert(entry.msoValidity.validFrom < vectors.base.stateTime);
    assert(vectors.base.stateTime < vectors.base.knowledgeTime);
    assert(vectors.base.knowledgeTime < entry.msoValidity.validUntil);
  });

test('issuer policy cannot rewrite authenticated MSO validity returned by verification', () => {
  const entry = vectors.cases.find(value =>
    value.id === 'pqc-issuer-authority-signed-within-window');
  const credential = bytes(entry.credential);
  const actual = evaluateSignedDocument(document, bytes(entry.signature), credential, {
    issuerKey: leaf.publicKey, certificate: bytes(vectors.base.certificate),
    trustAnchorCertificate: bytes(vectors.trust.rootCertificate),
    profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ',
    stateTime: vectors.base.stateTime, knowledgeTime: vectors.base.knowledgeTime,
    statusEvidence: vectors.base.statusEvidence,
    authorizeIssuer(context) {
      assert.deepEqual(context.msoValidity, entry.msoValidity);
      context.msoValidity.signed = 0;
      context.msoValidity.validFrom = 0;
      return { overall: 'VALID' };
    },
    resolveStatus: request => verifyPqStatusToken(request,
      { selectedURI: vectors.trust.statusURI }),
  });
  assert.equal(actual.overall, 'VALID');
  assert.deepEqual(actual.validity, entry.msoValidity);
});
