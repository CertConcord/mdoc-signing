import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const vectors = JSON.parse(readFileSync(new URL('../vectors/pq-status-leaf-iat.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const at = (certificate, time) =>
  certificate.validFromDate.getTime() / 1000 <= time &&
  time < certificate.validToDate.getTime() / 1000;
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
    const claims = cases.slice(0, 2).map(item => JSON.parse(Buffer.from(
      item.evidence.split('.')[1], 'base64url')));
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
    } else {
      assert.equal(claims[0].iat, leaf.validFromDate.getTime() / 1000 - 10);
    }
  });

  for (const entry of cases) test(`selected PQ status leaf iat: ${entry.id}`, () => {
    const [protectedPart, payloadPart, signaturePart] = entry.evidence.split('.');
    assert(verify(null, Buffer.from(protectedPart + '.' + payloadPart),
      leaf.publicKey, Buffer.from(signaturePart, 'base64url')));
    const knowledgeTime = entry.knowledgeTime ?? fixture.knowledgeTime;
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
