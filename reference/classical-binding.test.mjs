import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { evaluateSignedDocument, verifyIssuerSigned } from './base.mjs';
import { coseKey, embedded, encode, Tag } from './cbor.mjs';
import { verifyHolderAuthentication } from './holder-auth.mjs';
import { CLASSICAL_DEADLINE_NO_POE } from './classical-deadline.mjs';

// Certificate binding, certificateHash and issuer or device keys outside the v2 set.
const json = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const historical = json('base.json'), selection = json('legacy-classical-selection.json');
const bytes = hex => Buffer.from(hex, 'hex');
const sha256 = value => createHash('sha256').update(value).digest();
const sha256hex = value => createHash('sha256').update(value).digest('hex');
const at = 1800000000;

// Minimal DER writer for synthetic issuer certificates under an ML-DSA-65 signer.
const length = size => size < 128 ? Buffer.from([size]) : (() => {
  const out = [];
  for (let value = size; value; value = Math.floor(value / 256)) out.unshift(value & 255);
  return Buffer.from([0x80 | out.length, ...out]);
})();
const tlv = (tag, value) => Buffer.concat([Buffer.from([tag]), length(value.length), value]);
const seq = (...values) => tlv(0x30, Buffer.concat(values));
const set = (...values) => tlv(0x31, Buffer.concat(values));
const oid = dotted => {
  const arcs = dotted.split('.').map(Number);
  const arc = value => {
    const out = [value & 127];
    for (let n = Math.floor(value / 128); n; n = Math.floor(n / 128)) out.unshift((n & 127) | 0x80);
    return out;
  };
  return tlv(0x06, Buffer.from([...arc(arcs[0] * 40 + arcs[1]), ...arcs.slice(2).flatMap(arc)]));
};
const name = value => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(value)))));
const utc = seconds => {
  const d = new Date(seconds * 1000).toISOString();
  return tlv(0x17, Buffer.from(d.slice(2, 4) + d.slice(5, 7) + d.slice(8, 10) + d.slice(11, 13) +
    d.slice(14, 16) + d.slice(17, 19) + 'Z'));
};
const root = generateKeyPairSync('ml-dsa-65');
let serial = 2;
function certificateFor(subjectKey) {
  const algorithm = seq(oid('2.16.840.1.101.3.4.3.18'));
  const tbs = seq(tlv(0xa0, tlv(0x02, Buffer.from([2]))), tlv(0x02, Buffer.from([serial++])), algorithm, name('Root'),
    seq(utc(at - 60), utc(at + 86400)), name('Issuer'), subjectKey.export({ type: 'spki', format: 'der' }));
  return seq(tbs, algorithm, tlv(0x03, Buffer.concat([Buffer.from([0]), sign(null, tbs, root.privateKey)])));
}

const stamp = value => new Tag(0, new Date(value * 1000).toISOString().replace('.000Z', 'Z'));
// ES256 issuerAuth with a chosen certificate layout and a raw COSE deviceKey.
function credentialFor({ issuer, certificate, deviceKey, layout = 'x5t' }) {
  const item = embedded({ digestID: 0, random: randomBytes(32), elementIdentifier: 'claim', elementValue: 'value' });
  const mso = { version: '1.0', digestAlgorithm: 'SHA-256', valueDigests: new Map([['test', new Map([[0, sha256(encode(item))]])]]),
    deviceKeyInfo: { deviceKey }, docType: 'org.certconcord.signer.1',
    validityInfo: { signed: stamp(at - 10), validFrom: stamp(at - 10), validUntil: stamp(at + 1000) } };
  const headers = { x5t: [[1, -7], [34, [-16, sha256(certificate)]]], unprotected: [[1, -7]],
    'protected-chain': [[1, -7], [33, certificate]] }[layout];
  const protectedBytes = encode(new Map(headers)), payload = encode(embedded(mso));
  const signature = sign('sha256', encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]),
    { key: issuer.privateKey, dsaEncoding: 'ieee-p1363' });
  const unprotected = layout === 'protected-chain' ? new Map() : new Map([[33, certificate]]);
  return encode({ nameSpaces: new Map([['test', [item]]]), issuerAuth: [protectedBytes, unprotected, payload, signature] });
}

const issuer = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const issuerCertificate = certificateFor(issuer.publicKey);
const device = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const p256Device = coseKey(device.publicKey.export({ format: 'jwk' }));
const recorder = (bound, calls) => input => { calls.push(input); return { coverUpperBound: bound }; };
const standalone = (credential, extra = {}, certificate = issuerCertificate, issuerKey = issuer.publicKey) =>
  verifyIssuerSigned(credential, { certificate, issuerKey, at, ...extra });

const fixture = historical.cases.find(entry => entry.id === 'independent-ml-dsa-65');
function fullPath(credential, certificate = issuerCertificate, issuerKey = issuer.publicKey) {
  const result = evaluateSignedDocument(bytes(fixture.document), bytes(fixture.signature), credential, {
    certificate, issuerKey, profileID: fixture.profileID, documentKeyMode: fixture.documentKeyMode,
    allowLegacyClassical: true, stateTime: at, knowledgeTime: at, statusEvidence: fixture.statusEvidence,
    authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }) });
  return { overall: result.overall, reason: result.reason };
}

test('an unbound ES256 issuerAuth at the deadline is NO_POE without consulting coverage', () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device, layout: 'unprotected' });
  const calls = [];
  assert.throws(() => standalone(credential, { classicalDeadlines: { 'ecdsa-p256': at }, classicalCoverage: recorder(at - 1, calls) }),
    { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.equal(calls.length, 0);
  // The holder path verifies issuerAuth through verifyIssuerSigned and inherits the rule.
  const holder = selection.holder;
  assert.throws(() => verifyHolderAuthentication(bytes(holder.deviceSigned), credential, {
    certificate: issuerCertificate, issuerKey: issuer.publicKey, at, sessionTranscript: bytes(holder.sessionTranscript),
    profileID: holder.profileID, allowLegacyClassical: true,
    classicalDeadlines: { 'ecdsa-p256': at }, classicalCoverage: recorder(at - 1, calls) }),
  { code: CLASSICAL_DEADLINE_NO_POE, overall: 'INDETERMINATE' });
  assert.equal(calls.length, 0);
});

test('a protected x5chain binds the certificate for coverage', () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device, layout: 'protected-chain' });
  const calls = [];
  const covered = standalone(credential, { classicalDeadlines: { 'ecdsa-p256': at }, classicalCoverage: recorder(at - 1, calls) });
  assert.equal(covered.certificateBound, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].certificateHash, sha256hex(issuerCertificate));
  assert.deepEqual(covered.classicalCoverage.map(item => [item.role, item.coverUpperBound]), [['ISSUER_AUTH', at - 1]]);
  // The full entry applies the same binding predicate: it no longer stops at the binding check.
  assert.notEqual(fullPath(credential).reason, 'MDOC_CERTIFICATE_BINDING_REQUIRED');
  assert.deepEqual(fullPath(credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device,
    layout: 'unprotected' })), { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_BINDING_REQUIRED' });
});

test('an unbound ES256 issuerAuth before the deadline is unchanged', () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device, layout: 'unprotected' });
  const calls = [];
  const facts = standalone(credential, { classicalDeadlines: { 'ecdsa-p256': at + 1 }, classicalCoverage: recorder(at - 1, calls) });
  assert.equal(facts.certificateBound, false);
  assert.equal(facts.classicalCoverage, undefined);
  assert.equal(calls.length, 0);
});

test('certificateHash is the SHA-256 of the pinned certificate on ISSUER_AUTH only', () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device });
  const calls = [];
  const covered = standalone(credential, { classicalDeadlines: { 'ecdsa-p256': at }, classicalCoverage: recorder(at - 1, calls) });
  assert.deepEqual(Object.keys(calls[0]).sort(), ['algorithm', 'certificateHash', 'deadline', 'role', 'signatureHash']);
  assert.match(calls[0].certificateHash, /^[0-9a-f]{64}$/);
  assert.equal(calls[0].certificateHash, sha256hex(issuerCertificate));
  assert.equal(covered.classicalCoverage[0].certificateHash, sha256hex(issuerCertificate));
});

const classicalIssuerKeys = {
  rsa: () => generateKeyPairSync('rsa', { modulusLength: 2048 }),
  'rsa-pss': () => generateKeyPairSync('rsa-pss', { modulusLength: 2048 }),
  ed25519: () => generateKeyPairSync('ed25519'),
  ed448: () => generateKeyPairSync('ed448'),
  'p-384': () => generateKeyPairSync('ec', { namedCurve: 'secp384r1' }),
  'p-521': () => generateKeyPairSync('ec', { namedCurve: 'secp521r1' }),
  secp256k1: () => generateKeyPairSync('ec', { namedCurve: 'secp256k1' }),
};
const keyUnsupported = code => ({ overall: 'UNSUPPORTED', reason: code });

for (const [label, generate] of Object.entries(classicalIssuerKeys)) test('issuer key outside the v2 set: ' + label, () => {
  const key = generate().publicKey, certificate = certificateFor(key);
  const credential = credentialFor({ issuer, certificate, deviceKey: p256Device });
  assert.throws(() => standalone(credential, {}, certificate, key),
    { code: 'MDOC_ISSUER_KEY_UNSUPPORTED', overall: 'UNSUPPORTED' });
  assert.deepEqual(fullPath(credential, certificate, key), keyUnsupported('MDOC_ISSUER_KEY_UNSUPPORTED'));
});

test('a pinned RSA certificate that the credential does not carry is INVALID', () => {
  const key = classicalIssuerKeys.rsa().publicKey, certificate = certificateFor(key);
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device });
  assert.throws(() => standalone(credential, {}, certificate, key), { code: 'MDOC_ISSUER_PIN', overall: 'INVALID' });
  assert.deepEqual(fullPath(credential, certificate, key), { overall: 'INVALID', reason: 'MDOC_ISSUER_PIN' });
});

test('an admitted P-256 issuer key that does not match stays INVALID', () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device });
  const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey;
  assert.throws(() => standalone(credential, {}, issuerCertificate, other), { code: 'MDOC_ISSUER_KEY', overall: 'INVALID' });
  assert.deepEqual(fullPath(credential, issuerCertificate, other), { overall: 'INVALID', reason: 'MDOC_ISSUER_KEY' });
});

const point = size => randomBytes(size);
const classicalDeviceKeys = {
  'okp-ed25519': new Map([[1, 1], [-1, 6], [-2, point(32)]]),
  'okp-ed448': new Map([[1, 1], [-1, 7], [-2, point(57)]]),
  'ec2-p-384': new Map([[1, 2], [-1, 2], [-2, point(48)], [-3, point(48)]]),
  'ec2-p-521': new Map([[1, 2], [-1, 3], [-2, point(66)], [-3, point(66)]]),
  'ec2-secp256k1': new Map([[1, 2], [-1, 8], [-2, point(32)], [-3, point(32)]]),
  'ec2-text-curve': new Map([[1, 2], [-1, 'P-384'], [-2, point(48)], [-3, point(48)]]),
  rsa: new Map([[1, 3], [-1, point(256)], [-2, Buffer.from([1, 0, 1])]]),
};

for (const [label, deviceKey] of Object.entries(classicalDeviceKeys)) test('device key outside the v2 set: ' + label, () => {
  const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey });
  assert.throws(() => standalone(credential), { code: 'MDOC_DEVICE_KEY_UNSUPPORTED', overall: 'UNSUPPORTED' });
  assert.deepEqual(fullPath(credential), keyUnsupported('MDOC_DEVICE_KEY_UNSUPPORTED'));
});

test('a malformed P-256 device key stays INVALID', () => {
  const zero = new Map([[1, 2], [-1, 1], [-2, Buffer.alloc(32)], [-3, Buffer.alloc(32)]]);
  const textX = new Map([[1, 2], [-1, 1], [-2, 'x'], [-3, point(32)]]);
  for (const deviceKey of [zero, textX]) {
    const credential = credentialFor({ issuer, certificate: issuerCertificate, deviceKey });
    assert.throws(() => standalone(credential), error => error.overall === 'INVALID' &&
      ['COSE_KEY', 'COSE_POINT'].includes(error.code));
    const result = fullPath(credential);
    assert.equal(result.overall, 'INVALID');
    assert(['COSE_KEY', 'COSE_POINT'].includes(result.reason), result.reason);
  }
});

test('the synthetic issuer certificate is the pinned ES256 issuer', () => {
  assert.equal(issuer.publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
  const facts = standalone(credentialFor({ issuer, certificate: issuerCertificate, deviceKey: p256Device }),
    { classicalException: 'ISO-18013-IDENTITY' });
  assert.equal(facts.issuerAlgorithm, -7);
  assert.equal(facts.certificateBound, true);
});
