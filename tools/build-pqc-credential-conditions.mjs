import { writeFileSync } from 'node:fs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';
import { at, claims, credential, hex, keys, LIST_URI, map, names, plain, set } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Credentials and issuing certificates that break one part of a condition that has several parts, with controls.
const certificates = { root: hex(plain.root), leaf: hex(plain.leaf), 'chained-leaf': hex(plain.chainedLeaf) }, cases = [];
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const PATH = invalid('MDOC_PQC_TRUST_PATH'), ENCODING = invalid('MDOC_CERTIFICATE_ENCODING');
const add = (id, expected, entry) => cases.push({ id: 'pqc-credential-condition-' + id, ...entry, expected });
const issuer = (id, expected, change, options = {}) =>
  add(id, expected, { entry: 'issuer', certificate: 'leaf', credential: hex(credential(change)), ...options });
const complete = (id, expected, change, { certificate = 'leaf', ...more } = {}) =>
  add(id, expected, { entry: 'credential', certificate, credential: hex(credential(change)), ...more });

// The digest table is judged for items that the presentation withholds too.
const withheld = (id, expected, digestID, digest) =>
  issuer('withheld-' + id, expected, { digests: set(digestID, digest) }, { allowPartial: true });
const TABLE = invalid('MDOC_DIGEST_TABLE'), digest = Buffer.alloc(32, 1);
withheld('digest', VALID, 900, digest);
withheld('digest-31-octets', TABLE, 900, digest.subarray(1));
withheld('digest-33-octets', TABLE, 900, Buffer.alloc(33, 1));
withheld('digest-text', TABLE, 900, '1'.repeat(32));
withheld('digest-id-negative', TABLE, -1, digest);
withheld('digest-id-text', TABLE, '900', digest);
issuer('item-without-digest', invalid('MDOC_DIGEST'), { digests: source => new Map([...source].map(([id, value]) => [id || 901, value])) });

// The structure of issuerAuth and of the device key.
// One certificate is a byte string of any length, so this one is refused only because it is not the selected certificate.
complete('certificate-one-octet', invalid('MDOC_ISSUER_PIN'), { certificate: Buffer.from([1]) });
issuer('protected-header-empty', invalid('COSE_ALGORITHM_STRUCTURE'), { headerBytes: () => Buffer.alloc(0) });
issuer('chain-with-text', invalid('MDOC_CERTIFICATE_CHAIN'), { chain: ['x'] });
const device = (id, expected, members) =>
  issuer('device-key-' + id, expected, { mso: set('deviceKeyInfo', map({ deviceKey: new Map(members) })) });
device('unknown-type-with-curve', invalid('COSE_KEY'), [[1, 9], [-1, 6]]);
device('ec2-without-curve', invalid('CBOR_FIELD_-1'), [[1, 2]]);
device('ec2-curve-octets', invalid('COSE_KEY'), [[1, 2], [-1, Buffer.from([1])]]);

// An unselected status_list is read far enough to see its form. Its index can need 64 bits.
const references = map({ identifier_list: map({ id: Buffer.from([1]), uri: LIST_URI }), status_list: map({ uri: LIST_URI, idx: 2n ** 60n }) });
complete('unselected-list-index-64-bit', unsupported('MDOC_MSO_STATUS_UNSUPPORTED'),
  { data: claims({ status: undefined }), mso: set('status', references) }, { options: { statusReference: 'MSO_IDENTIFIER_LIST' } });
complete('unknown-profile', unsupported('MDOC_PROFILE_UNSUPPORTED'), { data: claims({ profile_id: 'example' }) },
  { options: { profileID: 'example', allowLegacyClassical: true } });

// The order of the MSO reference results: malformed, bad value, unselected member, item in the namespace. Each case breaks two rules.
for (const [name, statusReference, member, value] of [['list', 'MSO', 'status_list', { uri: LIST_URI, idx: 1 }],
  ['identifier', 'MSO_IDENTIFIER_LIST', 'identifier_list', { uri: LIST_URI, id: Buffer.from([1]) }]]) {
  const FIELDS = invalid('MDOC_FIELDS'), REFERENCE = invalid('MDOC_STATUS_REFERENCE'), UNSELECTED = unsupported('MDOC_MSO_STATUS_UNSUPPORTED');
  const order = (id, expected, namespaceItem, changes, more = {}) => complete(`order-${name}-${id}`, expected,
    { data: claims(namespaceItem ? {} : { status: undefined }), mso: set('status', map({ [member]: map({ ...value, ...changes }), ...more })) },
    { options: { statusReference } });
  order('malformed-before-unselected', FIELDS, false, { certificate: 'x' }, { other: 1 });
  order('malformed-before-namespace', FIELDS, true, { certificate: 'x' });
  order('value-before-unselected', REFERENCE, false, { uri: 'http://status.example/refusals/1' }, { other: 1 });
  order('value-before-namespace', REFERENCE, true, { uri: 'http://status.example/refusals/1' });
  order('unselected-before-namespace', UNSELECTED, true, {}, { other: 1 });
}

// Certificates: one value inside an extension is not in the required form.
const element = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag, value.length]), value]);
};
const TRUE = [0x01, 0x01, 0xff], extension = (id, value) => element(0x30, element(0x06, [0x55, 0x1d, id]), TRUE, element(0x04, value));
const constraints = (ca, ...more) => element(0x30, ca ? TRUE : [], ...more), pathLength = octets => element(0x02, octets);
let serial = 14000;
function certificate(name, ca, { basic = constraints(ca), usage = ca ? [0x03, 2, 2, 4] : [0x03, 2, 7, 0x80] }) {
  const [key, subject] = ca ? [keys.upper, names.upper] : [keys.leaf, names.leaf];
  const value = syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: keys.root.privateKey, subject, issuer: names.root,
    serial: ++serial, at, extensions: [extension(0x13, basic), extension(0x0f, usage)] });
  certificates[name] = hex(value);
  return value;
}
for (const [id, form] of Object.entries({
  'constraints-trailing-octet': { basic: Buffer.concat([constraints(false), Buffer.alloc(1)]) },
  'constraints-boolean-two-octets': { basic: element(0x30, [0x01, 2, 0, 0]) },
  // A shift count of 32 is the count 0 in JavaScript.
  'usage-32-unused-bits': { usage: [0x03, 3, 32, 0x80, 1] },
})) {
  const name = 'signer-' + id;
  complete(name, PATH, { certificate: certificate(name, false, form) }, { certificate: name });
}
// The integer of pathLenConstraint. 128 needs a leading zero octet, and 257 has two octets without one.
for (const [id, octets] of [['128', [0, 0x80]], ['257', [1, 1]]]) {
  const name = 'intermediate-path-length-' + id, chain = [certificate(name, true, { basic: constraints(true, pathLength(octets)) })];
  complete(name, VALID, { certificate: plain.chainedLeaf, chain }, { certificate: 'chained-leaf' });
}
// Issuance does not judge what the extensions of its certificate permit, but they must be readable.
for (const [id, octets, expected] of [['zero', [0], VALID], ['empty', [], ENCODING], ['negative', [0xff], ENCODING], ['leading-zero', [0, 1], ENCODING]])
  for (const [entry, ca] of [['issuance', false], ['list-reference', true]]) {
    const name = entry + '-path-length-' + id;
    certificate(name, ca, { basic: constraints(ca, pathLength(octets)) });
    add(name, expected, { entry, certificate: name });
  }

writeFileSync(new URL('../vectors/pqc-credential-conditions.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-credential-conditions',
  scope: 'Synthetic ML-DSA-65 credentials and certificates for issuance that break one part of a rule, with controls; every signature is mathematically valid, and issuer and status policy accept',
  base: { stateTime: at + 5, knowledgeTime: at + 10, statusURI: LIST_URI }, certificates, cases,
}, null, 2) + '\n');
