import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pq-status-leaf-iat.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const fixtureByCase = new Map([
  ['pq-status-leaf-before-not-before', 'leaf-start'],
  ['pq-status-leaf-in-window', 'leaf-start'],
  ['pq-status-leaf-last-valid-second', 'leaf-end'],
  ['pq-status-leaf-at-not-after', 'leaf-end'],
  ['pq-status-leaf-window-ttl-stale', 'leaf-end'],
]);
assert.deepEqual(vectors.fixtures.map(fixture => fixture.id).sort(),
  ['leaf-end', 'leaf-start']);
assert.equal(vectors.cases.length, fixtureByCase.size);
assert.equal(new Set(vectors.cases.map(entry => entry.id)).size, fixtureByCase.size);
for (const entry of vectors.cases)
  assert.equal(entry.fixture, fixtureByCase.get(entry.id), `${entry.id}: selected fixture`);
const at = (certificate, time) =>
  certificate.validFromDate.getTime() / 1000 <= time &&
  time < certificate.validToDate.getTime() / 1000;
const knowledgeTimeFor = (entry, fixture) => entry.knowledgeTime ?? fixture.knowledgeTime;
const outcome = value => ({ overall: value.overall,
  ...(value.reason ? { reason: value.reason } :
    value.status && value.overall !== 'VALID' ?
      { reason: 'MDOC_STATUS_' + value.status } : {}) });

for (const fixture of vectors.fixtures) {
  const cases = vectors.cases.filter(item => item.fixture === fixture.id);
  const certificate = bytes(fixture.certificate);
  const rootBytes = bytes(fixture.rootCertificate);
  const leaf = new X509Certificate(certificate);
  const root = new X509Certificate(rootBytes);
  const base = fixture.base;

  test(`${fixture.id}: signed cases isolate iat at the selected leaf boundary`, () => {
    assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-65');
    assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-65');
    assert(root.ca && root.verify(root.publicKey));
    assert(!leaf.ca && leaf.verify(root.publicKey));
    assert.equal(leaf.issuer, root.subject);
    assert(at(root, fixture.stateTime) && at(leaf, fixture.stateTime));
    const boundaryIDs = fixture.id === 'leaf-start' ?
      ['pq-status-leaf-before-not-before', 'pq-status-leaf-in-window'] :
      ['pq-status-leaf-last-valid-second', 'pq-status-leaf-at-not-after'];
    const claims = boundaryIDs.map(id => JSON.parse(Buffer.from(
      cases.find(item => item.id === id).evidence.split('.')[1], 'base64url')));
    const withoutIat = claims.map(({ iat: ignored, ...rest }) => rest);
    assert.deepEqual(withoutIat[0], withoutIat[1]);
    assert(claims[0].iat < claims[1].iat);
    assert(at(root, claims[0].iat) && at(root, claims[1].iat));
    const active = fixture.id === 'leaf-start' ? [false, true] : [true, false];
    assert.equal(at(leaf, claims[0].iat), active[0]);
    assert.equal(at(leaf, claims[1].iat), active[1]);
    if (fixture.id === 'leaf-end') {
      assert.equal(claims[0].iat, leaf.validToDate.getTime() / 1000 - 1);
      assert.equal(claims[1].iat, leaf.validToDate.getTime() / 1000);
      const stale = cases.find(item => item.id === 'pq-status-leaf-window-ttl-stale');
      const staleClaims = JSON.parse(Buffer.from(stale.evidence.split('.')[1], 'base64url'));
      const knowledgeTime = knowledgeTimeFor(stale, fixture);
      assert(at(leaf, staleClaims.iat));
      assert(staleClaims.iat + staleClaims.ttl <= knowledgeTime);
      assert(knowledgeTime < staleClaims.exp);
    } else {
      assert.equal(claims[0].iat, leaf.validFromDate.getTime() / 1000 - 10);
    }
  });

  for (const entry of cases) test(`selected PQ status leaf iat: ${entry.id}`, () => {
    const [protectedPart, payloadPart, signaturePart] = entry.evidence.split('.');
    assert(verify(null, Buffer.from(protectedPart + '.' + payloadPart),
      leaf.publicKey, Buffer.from(signaturePart, 'base64url')));
    const knowledgeTime = knowledgeTimeFor(entry, fixture);
    const stateTime = entry.stateTime ?? fixture.stateTime;
    const result = verifyPqStatusToken({ evidence: entry.evidence,
      reference: fixture.reference, certificate, stateTime, knowledgeTime,
      statusAlgorithm: 'ML-DSA-65' }, { selectedURI: fixture.selectedURI });
    assert.equal(result.status, entry.status);
    assert.deepEqual(outcome(result), entry.expected);

    const options = { certificate, issuerKey: leaf.publicKey,
      trustAnchorCertificate: rootBytes,
      profileID: base.profileID, documentKeyMode: base.documentKeyMode,
      stateTime, knowledgeTime, statusEvidence: entry.evidence,
      authorizeIssuer: context => ({ overall:
        context.issuer === base.issuerURI && context.purpose === 'DOCUMENT_SIGN' &&
        context.statusAlgorithm === 'ML-DSA-65' &&
        context.trustAnchorCertificate.equals(rootBytes) &&
        root.ca && root.verify(root.publicKey) &&
        !leaf.ca && leaf.verify(root.publicKey) &&
        leaf.keyUsage.includes('1.0.18013.5.1.2') ? 'VALID' : 'INVALID' }),
      resolveStatus: context => verifyPqStatusToken(context,
        { selectedURI: fixture.selectedURI }),
    };
    const document = evaluateSignedDocument(bytes(base.document), bytes(base.signature),
      bytes(base.credential), options);
    const presentation = evaluatePresentedSignedDocument(bytes(base.document),
      bytes(base.signature), bytes(base.credential), bytes(base.deviceSigned),
      bytes(base.sessionTranscript), options);
    assert.deepEqual(outcome(document), entry.expected);
    assert.deepEqual(outcome(presentation), entry.expected);
  });
}
