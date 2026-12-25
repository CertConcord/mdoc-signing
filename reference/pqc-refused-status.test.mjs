import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { certificates, tokens, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-refused-status.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const verifiers = { jwt: verifyPqStatusToken, cwt: verifyPqStatusCwt, 'identifier-list': verifyPqIdentifierListCwt };
const find = id => cases.find(entry => entry.id === 'pqc-refused-status-' + id);

function argumentsOf(entry) {
  const named = source => Object.fromEntries(Object.entries(source).map(([name, value]) =>
    [name, /certificate$/i.test(name) ? bytes(certificates[value]) : /PublicKey$/.test(name) ? bytes(value) : value]));
  const { reference, certificateChain, ...request } = entry.request, token = tokens[entry.evidence];
  return [{ ...named(request), statusAlgorithm: 'ML-DSA-65', evidence: entry.verifier === 'jwt' ? token : bytes(token),
    reference: { ...named(reference), ...(reference.id ? { id: bytes(reference.id) } : {}) },
    ...(certificateChain ? { certificateChain: certificateChain.map(name => bytes(certificates[name])) } : {}) },
  { ...entry.options, ...(entry.external ? { externalStatusIssuer: { ...named(entry.external), authorize: () => true } } : {}) }];
}
for (const entry of cases) test('PQ refused status: ' + entry.id, () => {
  const result = verifiers[entry.verifier](...argumentsOf(entry));
  assert.equal(result.status, entry.status);
  assert.equal(result.overall, entry.expected.overall);
});

// Values that only a JavaScript caller can supply. Each replaces one input of a control.
const flat = value => new Uint8Array(value);
const alter = (id, changes) => {
  const [request, options] = argumentsOf(find(id));
  changes(request, options, options.externalStatusIssuer);
  return verifiers[find(id).verifier](request, options).status;
};
const other = generateKeyPairSync('ml-dsa-44').publicKey.export({ type: 'spki', format: 'der' });
for (const [name, id, changes] of [
  ['reference is an array', 'jwt-control', request => { request.reference = Object.assign([], request.reference); }],
  ['state time is a fraction', 'jwt-control', request => { request.stateTime += 0.5; }],
  ['knowledge time is a fraction', 'jwt-control', request => { request.knowledgeTime += 0.5; }],
  ['status issuer is an array', 'jwt-control', (request, options, external) => {
    options.externalStatusIssuer = Object.assign([], external); }],
  ['authorize is an object with a call member', 'jwt-control', (request, options, external) => {
    external.authorize = { call: () => true }; }],
  ['no document issuer on either side', 'jwt-control', (request, options, external) => {
    delete request.issuer; delete external.documentIssuer; }],
  ['evidence is an object with a split member', 'jwt-control', request => {
    const { evidence } = request; request.evidence = { length: 1, split: () => evidence.split('.') }; }],
  ['document certificate is a Uint8Array', 'jwt-control', request => { request.certificate = flat(request.certificate); }],
  ['status certificate is a Uint8Array', 'jwt-control', (request, options, external) => { external.certificate = flat(external.certificate); }],
  ['trust anchor has a trailing byte', 'jwt-control', (request, options, external) => {
    request.trustAnchorCertificate = external.trustAnchorCertificate = Buffer.concat([request.trustAnchorCertificate, Buffer.alloc(1)]); }],
  ['document key is a Uint8Array', 'intermediate-control', request => { request.documentPublicKey = flat(request.documentPublicKey); }],
  ['document key has a trailing byte', 'intermediate-control', request => {
    request.documentPublicKey = Buffer.concat([request.documentPublicKey, Buffer.alloc(1)]); }],
  ['document key is ML-DSA-44', 'intermediate-control', request => { request.documentPublicKey = other; }],
  ['certificate chain is an object', 'intermediate-control', request => {
    request.certificateChain = { length: 2, ...request.certificateChain }; }],
  ['identifier is a Uint8Array', 'identifiers-control', request => { request.reference.id = flat(request.reference.id); }],
]) test('PQ status input: ' + name, () => {
  assert.equal(alter(id, () => {}), 'GOOD');
  assert.equal(alter(id, changes), 'INVALID');
});

test('a selected certificate above 8 MiB is refused', () => {
  const entry = find('own-signer-issue-time-last-second'), [request, options] = argumentsOf(entry);
  const spki = key => key.export({ type: 'spki', format: 'der' }), signer = generateKeyPairSync('ml-dsa-65');
  const certificate = Buffer.from(request.certificate);
  spki(signer.publicKey).copy(certificate, certificate.indexOf(spki(new X509Certificate(certificate).publicKey)));
  const [header, claims] = request.evidence.split('.'), input = header + '.' + claims;
  request.evidence = input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
  // The default mode does not check the signature of the certificate, so its BIT STRING can have any length.
  const size = value => Buffer.from([0x83, value >> 16, value >> 8 & 0xff, value & 0xff]);
  const element = (tag, value) => Buffer.concat([Buffer.from([tag]), size(value.length), value]);
  const body = certificate.subarray(4), signed = body.subarray(0, 4 + body.readUInt16BE(2));
  const algorithm = body.subarray(signed.length, signed.length + 2 + body[signed.length + 1]);
  const withSignature = octets => element(0x30, Buffer.concat([signed, algorithm, element(0x03, Buffer.alloc(octets))]));
  for (const [octets, status] of [[1024 * 1024, 'GOOD'], [8 * 1024 * 1024, 'INVALID']]) {
    request.certificate = withSignature(octets);
    assert(new X509Certificate(request.certificate).raw.equals(request.certificate));
    assert.equal(verifyPqStatusToken(request, options).status, status);
  }
});
