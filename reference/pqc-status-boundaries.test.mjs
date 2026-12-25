import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, certificates, tokens, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-status-boundaries.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const root = bytes(certificates.root), statusLeaf = bytes(certificates['status-leaf']);
function verify(entry) {
  const { stateTime, knowledgeTime, selectedAudience } = { ...base, ...entry }, cwt = entry.format === 'cwt';
  const evidence = tokens[entry.evidence];
  const { status, overall } = (cwt ? verifyPqStatusCwt : verifyPqStatusToken)({ statusAlgorithm: 'ML-DSA-65',
    evidence: cwt ? bytes(evidence) : evidence, reference: { uri: base.selectedURI, idx: 0 }, issuer: base.issuer,
    certificate: bytes(certificates['document-leaf']), trustAnchorCertificate: root, stateTime, knowledgeTime },
  { selectedURI: base.selectedURI, selectedAudience, externalStatusIssuer: { identity: base.statusIssuer,
    documentIssuer: base.issuer, certificate: statusLeaf, trustAnchorCertificate: root, authorize: () => true } });
  return { status, overall };
}
for (const entry of cases) test('PQ status boundary: ' + entry.id, () => {
  assert.deepEqual(verify(entry), { status: entry.status, overall: entry.expected.overall });
});

// Without an external status issuer the certificate of the credential also signs the token. This entry does not check
// the signature of that certificate, so its BIT STRING can fill the certificate up to the limit.
test('PQ status boundary: a certificate of 8 MiB is read and one octet more is refused', () => {
  const signer = generateKeyPairSync('ml-dsa-65'), saved = Buffer.from(bytes(certificates['document-leaf']));
  const spki = key => key.export({ type: 'spki', format: 'der' });
  spki(signer.publicKey).copy(saved, saved.indexOf(spki(new X509Certificate(saved).publicKey)));
  const signedPart = saved.subarray(4, 8 + saved.readUInt16BE(6)), start = 4 + signedPart.length;
  const algorithm = saved.subarray(start, start + 2 + saved[start + 1]);
  const long = (tag, value) => Buffer.concat([Buffer.from([tag, 0x83, value.length >> 16, value.length >> 8 & 0xff, value.length & 0xff]), value]);
  const { stateTime, knowledgeTime, selectedURI } = base, part = value => Buffer.from(value).toString('base64url');
  const input = part('{"alg":"ML-DSA-65","typ":"statuslist+jwt"}') + '.' + part(JSON.stringify({ iss: selectedURI, sub: selectedURI,
    iat: stateTime, exp: stateTime + 300, ttl: 300, status_list: { bits: 1, lst: part(deflateSync(Buffer.alloc(4))) } }));
  const evidence = input + '.' + part(sign(null, Buffer.from(input), signer.privateKey)), limit = 8 * 1024 * 1024;
  for (const [total, status] of [[limit, 'GOOD'], [limit + 1, 'INVALID']]) {
    const certificate = long(0x30, Buffer.concat([signedPart, algorithm, long(0x03, Buffer.alloc(total - 10 - signedPart.length - algorithm.length))]));
    assert.equal(certificate.length, total);
    assert.equal(verifyPqStatusToken({ statusAlgorithm: 'ML-DSA-65', evidence, reference: { uri: selectedURI, idx: 0 }, issuer: base.issuer,
      certificate, stateTime, knowledgeTime }, { selectedURI }).status, status);
  }
});
