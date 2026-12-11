import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  verify as verifySignature, X509Certificate } from 'node:crypto';
import { issueIssuerSigned, verifyIssuerSigned } from './base.mjs';
import { decode, encode } from './cbor.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/issuer-certificate-snapshot.json', import.meta.url)));
assert.match(vector.source.vector, /^vectors\/[a-z0-9-]+\.json$/);
const sourceBytes = readFileSync(new URL('../' + vector.source.vector, import.meta.url));
const sha256 = bytes => createHash('sha256').update(bytes).digest();
assert.equal(sha256(sourceBytes).toString('hex'), vector.source.sha256);
const source = JSON.parse(sourceBytes);
const certificate = Buffer.from(source.fixture.certificate, 'hex');
const privateKey = createPrivateKey({ key: source.fixture.issuerPrivateJWK, format: 'jwk' });
const issuerKey = createPublicKey(privateKey);
const holderJWK = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
const signed = Math.ceil(new X509Certificate(certificate).validFromDate.getTime() / 1000) + 1;
const validFrom = signed + 1;
const validUntil = signed + 1000;

for (const row of vector.cases) test(row.id, () => {
  const selectedCertificate = Buffer.from(certificate);
  const callerCertificate = Buffer.from(certificate);
  const changedCertificate = Buffer.from(certificate);
  changedCertificate[changedCertificate.length - 1] ^= 1;
  assert.equal(sha256(selectedCertificate).toString('hex'), vector.certificateSHA256);
  assert.equal(sha256(changedCertificate).toString('hex'), vector.changedCertificateSHA256);
  assert.equal(new X509Certificate(selectedCertificate).verify(issuerKey), true);
  assert.equal(new X509Certificate(changedCertificate).verify(issuerKey), false);
  const namespaces = new Map([['test', new Map([['claim', 'value']])]]);
  let iterations = 0;
  if (row.kind === 'iterator-change') namespaces[Symbol.iterator] = function* () {
    iterations++;
    changedCertificate.copy(callerCertificate);
    yield ['test', new Map([['claim', 'value']])];
  };
  else assert.equal(row.kind, 'stable');

  const credential = issueIssuerSigned({ namespaces, holderJWK,
    certificate: callerCertificate, privateKey, signed, validFrom, validUntil });
  assert.equal(row.expected.outcome, 'RETURNED');
  assert.equal(iterations, row.kind === 'iterator-change' ? 1 : 0);
  const facts = verifyIssuerSigned(credential, { issuerKey,
    certificate: selectedCertificate, at: validFrom });
  assert.deepEqual(facts.certificateBytes, selectedCertificate);
  assert.deepEqual(facts.certificateChain[0], selectedCertificate);
  assert.equal(facts.claims.get('test').get('claim'), 'value');
  const issuerAuth = decode(facts.issuerAuthBytes);
  assert.deepEqual(decode(issuerAuth[0]).get(34)[1], sha256(selectedCertificate));
  assert.equal(verifySignature(null,
    encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]),
    issuerKey, issuerAuth[3]), true);
  if (row.kind === 'iterator-change') {
    assert.deepEqual(callerCertificate, changedCertificate);
    assert.throws(() => verifyIssuerSigned(credential, { issuerKey,
      certificate: changedCertificate, at: validFrom }),
    { code: row.expected.changedCertificateReason });
  }
});
