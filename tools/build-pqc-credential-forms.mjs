import { writeFileSync } from 'node:fs';
import { at, credential, hex, keys, map, names, plain, rootOf, set } from './pqc-refusal-fixtures.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Each path certificate has one extension that is not in the required form. The signature is made over that form,
// and beside it stands the same extension in DER. The last cases change the credential in place of a certificate.
const root = rootOf(), certificates = { root: hex(root), leaf: hex(plain.leaf), 'chained-leaf': hex(plain.chainedLeaf) }, cases = [];
const PATH = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' }, VALID = { overall: 'VALID' };
const size = n => Buffer.from(n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
const element = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag]), size(value.length), value]);
};
const CONSTRAINTS = 0x13, USAGE = 0x0f;
// A critical extension. `tag` is the tag of extnValue, which is an OCTET STRING.
const extension = (id, value, tag = 0x04) =>
  element(0x30, element(0x06, [0x55, 0x1d, id]), element(0x01, [0xff]), element(tag, value));
const constraintsOf = ca => element(0x30, ca ? element(0x01, [0xff]) : []);
const usageOf = ca => ca ? element(0x03, [2, 4]) : element(0x03, [7, 0x80]);
// A keyUsage of 128 octets with an undefined last bit, so that its length needs more than one octet.
const longUsage = (ca, length) => {
  const bits = Buffer.alloc(128);
  bits[1] = ca ? 4 : 0x80; bits[127] = 1;
  return Buffer.concat([Buffer.from([0x03, ...length]), bits]);
};
let serial = 13000;
function certificate(ca, { constraints = extension(CONSTRAINTS, constraintsOf(ca)), usage = extension(USAGE, usageOf(ca)) }) {
  const [key, subject] = ca ? [keys.upper, names.upper] : [keys.leaf, names.leaf];
  return syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: keys.root.privateKey, subject, issuer: names.root,
    serial: ++serial, at, extensions: [constraints, usage] });
}
function add(id, expected, change, name, options = {}) {
  cases.push({ id: 'pqc-credential-form-' + id, certificate: name, trustAnchorCertificate: 'root', ...options,
    credential: hex(credential(change)), expected });
}
function signer(id, expected, extensions) {
  const value = certificate(false, extensions);
  certificates['signer-' + id] = hex(value);
  add('signer-' + id, expected, { certificate: value }, 'signer-' + id);
}
function intermediate(id, expected, extensions) {
  const value = certificate(true, extensions);
  certificates['intermediate-' + id] = hex(value);
  add('intermediate-' + id, expected, { certificate: plain.chainedLeaf, chain: [value] }, 'chained-leaf');
}
const usage = (ca, length) => ({ usage: extension(USAGE, longUsage(ca, length)) });
const constraints = (value, tag) => ({ constraints: extension(CONSTRAINTS, value, tag) });
signer('control', VALID, {});
for (const [add, ca] of [[signer, false], [intermediate, true]]) {
  add('usage-length', VALID, usage(ca, [0x81, 0x80]));
  add('usage-length-leading-zero', PATH, usage(ca, [0x82, 0, 0x80]));
}
signer('usage-length-indefinite', PATH, usage(false, [0x80]));
signer('constraints-value-past-end', PATH, constraints(element(0x30, [0x01, 0x02, 0x00])));
signer('constraints-additional-field', PATH, constraints(element(0x30, [0x03, 0x00])));
signer('extension-value-constructed', PATH, constraints(constraintsOf(false), 0x24));

// An issuer signature over a deviceKey that is not a map, and a namespace that the presentation withholds.
const issuer = { entry: 'issuer' }, invalid = reason => ({ overall: 'INVALID', reason });
for (const [id, deviceKey] of [['bytes', Buffer.from([1])], ['array', [1]]])
  add('device-key-' + id, invalid('CBOR_FIELD_1'), { mso: set('deviceKeyInfo', map({ deviceKey })) }, 'leaf', issuer);
const second = { tables: set('org.example.other', new Map([[0, Buffer.alloc(32, 7)]])) };
add('namespace-withheld', invalid('MDOC_INCOMPLETE_ISSUANCE'), second, 'leaf', issuer);
add('namespace-withheld-partial', VALID, second, 'leaf', { ...issuer, allowPartial: true });

writeFileSync(new URL('../vectors/pqc-credential-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-credential-forms',
  scope: 'Synthetic ML-DSA-65 credentials: path certificates with one extension that is not in the required form, a device key that is not a map and a withheld namespace; every signature is mathematically valid, and issuer and status policy accept',
  base: { stateTime: at + 5, knowledgeTime: at + 10 }, certificates, cases,
}, null, 2) + '\n');
