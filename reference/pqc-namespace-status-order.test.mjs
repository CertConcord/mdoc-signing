import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { evaluateSignedDocument, inspectIssuerSigned, SIGNING_NAMESPACE, verifyDocumentSignature,
  verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pqc-namespace-status-order.json', import.meta.url)));
const { base, trust } = vectors;
const bytes = hex => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(base.trustAnchorCertificate));
const leaf = new X509Certificate(bytes(base.certificate));
const statusLeaf = new X509Certificate(bytes(base.statusCertificate));
const fixtureOf = entry => vectors.fixtures.find(value => value.id === entry.fixture);
const namespacesOf = entry => inspectIssuerSigned(bytes(fixtureOf(entry).credential),
  { certificate: leaf.raw, issuerKey: leaf.publicKey }).claims;
const indexOf = claims => claims.get('status')?.get('status_list').get('idx');
const summary = value => ({ overall: value.overall, ...(value.reason ? { reason: value.reason } : {}) });

test('namespace fixtures are signed and differ only in the stated elements', () => {
  assert(root.ca && root.verify(root.publicKey));
  assert(leaf.verify(root.publicKey) && statusLeaf.verify(root.publicKey));
  const publicKey = createPublicKey({ key: bytes(base.documentPublicKey), type: 'spki', format: 'der' });
  const facts = Object.fromEntries(vectors.fixtures.map(fixture => {
    assert(verifyDocumentSignature(bytes(fixture.signature), bytes(base.document),
      { credential: bytes(fixture.credential), publicKey }));
    const claims = namespacesOf({ fixture: fixture.id });
    assert.deepEqual([...claims.keys()].sort(), [SIGNING_NAMESPACE, trust.auxiliaryNamespace].sort());
    const read = value => [value.get('allowed_purposes')?.[0], indexOf(value)];
    return [fixture.id, [read(claims.get(SIGNING_NAMESPACE)), read(claims.get(trust.auxiliaryNamespace))]];
  }));
  const { validIndex: good, revokedIndex: revoked } = trust;
  assert.deepEqual(facts, {
    'auxiliary-other-purpose': [['DOCUMENT_SIGN', good], ['OTHER_SIGN', undefined]],
    'auxiliary-document-purpose': [['OTHER_SIGN', good], ['DOCUMENT_SIGN', undefined]],
    'signing-revoked-auxiliary-valid': [['DOCUMENT_SIGN', revoked], [undefined, good]],
    'signing-valid-auxiliary-revoked': [['DOCUMENT_SIGN', good], [undefined, revoked]],
    'auxiliary-status-only': [['DOCUMENT_SIGN', undefined], [undefined, good]],
  });
});

for (const entry of vectors.cases) test('PQ namespace and status order: ' + entry.id, () => {
  const fixture = fixtureOf(entry), credential = bytes(fixture.credential);
  const [header, payload, signature] = entry.statusEvidence.split('.');
  const signer = entry.external ? statusLeaf : leaf;
  assert(verify(null, Buffer.from(header + '.' + payload), signer.publicKey, Buffer.from(signature, 'base64url')));
  const token = JSON.parse(Buffer.from(payload, 'base64url'));
  const list = inflateSync(Buffer.from(token.status_list.lst, 'base64url'));
  const bit = index => (list[index >> 3] >> (index & 7)) & 1;
  assert.deepEqual([bit(trust.validIndex), bit(trust.revokedIndex)], [0, 1]);
  const signedIndex = indexOf(namespacesOf(entry).get(SIGNING_NAMESPACE));

  function run(knowledgeTime, expected) {
    const calls = { issuer: 0, status: 0, authorize: 0 };
    const options = { certificate: leaf.raw, issuerKey: leaf.publicKey, trustAnchorCertificate: root.raw,
      profileID: base.profileID, documentKeyMode: base.documentKeyMode, namespace: entry.namespace,
      stateTime: entry.stateTime, knowledgeTime, statusEvidence: entry.statusEvidence,
      authorizeIssuer: () => { calls.issuer++; return { overall: 'VALID' }; },
      resolveStatus: request => {
        calls.status++;
        assert.deepEqual(request.reference, { uri: trust.statusURI, idx: signedIndex });
        return verifyPqStatusToken(request, { selectedURI: trust.statusURI, ...(entry.external ? {
          externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer,
            certificate: statusLeaf.raw, trustAnchorCertificate: root.raw,
            authorize: () => { calls.authorize++; return true; } } } : {}) });
      } };
    const document = [bytes(base.document), bytes(fixture.signature), credential];
    for (const evaluate of [
      () => evaluateSignedDocument(...document, options),
      () => evaluatePresentedSignedDocument(...document, bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
      () => { try { return verifySigningCredential(credential, options); }
        catch (error) { return { overall: error.overall, reason: error.code }; } },
    ]) {
      calls.issuer = calls.status = calls.authorize = 0;
      assert.deepEqual(summary(evaluate()), expected);
      assert.deepEqual(calls, { issuer: entry.callbacks, status: entry.callbacks, authorize: entry.external ? 1 : 0 });
    }
  }
  run(entry.knowledgeTime, entry.expected);
  if (entry.beforeCutoff) {
    // Exactly one cutoff has been reached, so each limit is decisive on its own.
    assert.equal([token.exp, token.iat + token.ttl].filter(limit => entry.knowledgeTime >= limit).length, 1);
    run(entry.knowledgeTime - 1, entry.beforeCutoff);
  }
});
