import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const { trust, base, tokens, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-status-trust-point-usage.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(trust.certificate), trustAnchorCertificate = bytes(trust.trustAnchorCertificate), issuerKey = new X509Certificate(certificate).publicKey;

for (const entry of cases) test('PQ status trust point usage: ' + entry.id, () => {
  const trustPoint = bytes(entry.trustPointCertificate);
  const results = [tokens.good, tokens.revoked].map(statusEvidence => {
    let status;
    const options = { certificate, issuerKey, trustAnchorCertificate, profileID: base.profileID, documentKeyMode: base.documentKeyMode, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      statusEvidence: bytes(statusEvidence), statusReference: 'MSO', statusTrustPoint: 'MSO', authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
      resolveStatus: request => {
        // Issuance wrote the certificate of the trust point without a change.
        assert.deepEqual(request.reference, { uri: trust.statusURI, idx: base.idx, certificate: trustPoint });
        const result = verifyPqStatusCwt(request, { selectedURI: trust.statusURI, externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer, trustAnchorCertificate,
          certificateSource: 'x5chain', trustPoint: 'reference', authorize: facts => facts.statusTrustPointCertificate.equals(trustPoint) } });
        status = result.status;
        return result;
      } };
    let result = { overall: 'VALID' };
    try { verifySigningCredential(bytes(entry.credential), options); } catch (error) { result = validationFailure(error) ?? assert.fail(error); }
    return { result, status };
  });
  assert.deepEqual(results, [{ result: entry.expected, status: entry.status[0] }, { result: entry.listed, status: entry.status[1] }]);
});
