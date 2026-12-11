import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-external-status-nbf.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vectors.rootCertificate));
const documentLeaf = new X509Certificate(bytes(vectors.certificate));
const statusLeaf = new X509Certificate(bytes(vectors.statusCertificate));
const spki = certificate => certificate.publicKey.export({ type: 'spki', format: 'der' });

test('external status NBF uses separate certified ML-DSA-65 signing roles', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(!documentLeaf.ca && documentLeaf.verify(root.publicKey));
  assert(!statusLeaf.ca && statusLeaf.verify(root.publicKey));
  for (const certificate of [root, documentLeaf, statusLeaf])
    assert.equal(certificate.publicKey.asymmetricKeyType, 'ml-dsa-65');
  assert(documentLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  assert(!documentLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(statusLeaf.keyUsage.includes(vectors.trust.statusSigningEKU));
  assert(!statusLeaf.keyUsage.includes(vectors.trust.documentSigningEKU));
  const keys = [spki(root), spki(documentLeaf), spki(statusLeaf),
    bytes(vectors.base.documentPublicKey), bytes(vectors.base.holderPublicKey)];
  assert.equal(new Set(keys.map(value => value.toString('hex'))).size, keys.length);
});

const withNbf = vectors.cases.slice(0, 3);
const withoutNbf = vectors.cases.slice(3);
test('each time trio retains exactly one mathematically valid signed token', () => {
  assert.equal(new Set(withNbf.map(value => value.evidence)).size, 1);
  assert.equal(new Set(withoutNbf.map(value => value.evidence)).size, 1);
  assert.notEqual(withNbf[0].evidence, withoutNbf[0].evidence);
  for (const group of [withNbf, withoutNbf]) {
    assert.deepEqual(group.map(value => value.knowledgeTime),
      [vectors.stateTime, vectors.stateTime + 1, vectors.stateTime + 2]);
    const parts = group[0].evidence.split('.');
    assert.equal(parts.length, 3);
    const input = Buffer.from(parts[0] + '.' + parts[1]);
    const signature = Buffer.from(parts[2], 'base64url');
    assert.equal(signature.length, 3309);
    assert(verify(null, input, statusLeaf.publicKey, signature));
    assert(!verify(null, input, documentLeaf.publicKey, signature));
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
    assert.equal(claims.iss, vectors.trust.statusIssuer);
    assert.equal(claims.sub, vectors.trust.selectedURI);
    assert(claims.iat <= vectors.stateTime && vectors.stateTime < claims.exp);
    assert.equal(claims.nbf, group === withNbf ? vectors.stateTime + 1 : undefined);
  }
});

function selectedStatus(item, counts) {
  const externalStatusIssuer = {
    identity: vectors.trust.statusIssuer,
    documentIssuer: vectors.trust.issuerURI,
    certificate: bytes(vectors.statusCertificate),
    trustAnchorCertificate: bytes(vectors.rootCertificate),
    authorize(facts) {
      counts.statusAuthorization++;
      assert.equal(facts.documentIssuer, vectors.trust.issuerURI);
      assert.equal(facts.statusIssuer, vectors.trust.statusIssuer);
      assert.equal(facts.statusURI, vectors.trust.selectedURI);
      assert(facts.documentCertificate.equals(bytes(vectors.certificate)));
      assert(facts.statusCertificate.equals(bytes(vectors.statusCertificate)));
      assert(facts.trustAnchorCertificate.equals(bytes(vectors.rootCertificate)));
      return true;
    },
  };
  const request = {
    evidence: item.evidence, reference: vectors.reference,
    certificate: bytes(vectors.certificate), issuer: vectors.trust.issuerURI,
    trustAnchorCertificate: bytes(vectors.rootCertificate),
    documentPublicKey: bytes(vectors.base.documentPublicKey),
    holderPublicKey: bytes(vectors.base.holderPublicKey),
    stateTime: vectors.stateTime, knowledgeTime: item.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  };
  return { request, externalStatusIssuer };
}

function expectedResult(actual) {
  return { overall: actual.overall,
    ...(actual.reason ? { reason: actual.reason } : {}) };
}

for (const item of vectors.cases) test('external status NBF: ' + item.id, () => {
  const directCounts = { statusAuthorization: 0 };
  const direct = selectedStatus(item, directCounts);
  assert.equal(direct.request.stateTime, vectors.stateTime);
  assert.equal(direct.request.knowledgeTime, item.knowledgeTime);
  const tokenResult = verifyPqStatusToken(direct.request, {
    selectedURI: vectors.trust.selectedURI,
    externalStatusIssuer: direct.externalStatusIssuer,
  });
  assert.equal(tokenResult.status, item.status);
  assert.deepEqual(expectedResult({ overall: tokenResult.overall,
    ...(tokenResult.status === 'GOOD' ? {} : {
      reason: 'MDOC_STATUS_' + tokenResult.status,
    }) }), item.expected);
  const expectedAuthorization = item.id === 'external-nbf-before-knowledge' ? 0 : 1;
  assert.equal(directCounts.statusAuthorization, expectedAuthorization);

  for (const presented of [false, true]) {
    const counts = { issuerAuthorization: 0, statusResolution: 0,
      statusAuthorization: 0 };
    const selected = selectedStatus(item, counts);
    const options = {
      certificate: bytes(vectors.certificate), issuerKey: documentLeaf.publicKey,
      trustAnchorCertificate: bytes(vectors.rootCertificate),
      profileID: vectors.base.profileID,
      documentKeyMode: vectors.base.documentKeyMode,
      stateTime: vectors.stateTime, knowledgeTime: item.knowledgeTime,
      statusEvidence: item.evidence,
      authorizeIssuer(facts) {
        counts.issuerAuthorization++;
        assert.equal(facts.issuer, vectors.trust.issuerURI);
        assert.equal(facts.purpose, 'DOCUMENT_SIGN');
        assert(facts.certificate.equals(bytes(vectors.certificate)));
        assert(facts.trustAnchorCertificate.equals(bytes(vectors.rootCertificate)));
        return { overall: 'VALID' };
      },
      resolveStatus(request) {
        counts.statusResolution++;
        assert.equal(request.stateTime, vectors.stateTime);
        assert.equal(request.knowledgeTime, item.knowledgeTime);
        return verifyPqStatusToken(request, {
          selectedURI: vectors.trust.selectedURI,
          externalStatusIssuer: selected.externalStatusIssuer,
        });
      },
    };
    const common = [bytes(vectors.base.document), bytes(vectors.base.signature),
      bytes(vectors.base.credential)];
    const actual = presented ? evaluatePresentedSignedDocument(...common,
      bytes(vectors.base.deviceSigned), bytes(vectors.base.sessionTranscript), options) :
      evaluateSignedDocument(...common, options);
    assert.deepEqual(expectedResult(actual), item.expected);
    assert.deepEqual(counts, { issuerAuthorization: 1, statusResolution: 1,
      statusAuthorization: expectedAuthorization });
  }
});
