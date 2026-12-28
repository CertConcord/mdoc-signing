import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { prepareDocumentSignature } from '../reference/base.mjs';
import { decode, encode, Tag } from '../reference/cbor.mjs';
import { at, claims, credential, hex, keys, leafOf, plain, set, sha, signed, spki, stamp } from './pqc-refusal-fixtures.mjs';

// One-time synthetic fixtures. Every signature is ML-DSA, also in the certificates whose subject key is classical.
// Private keys are not stored in the vector corpus.
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const certificates = { leaf: hex(plain.leaf), root: hex(plain.root) }, cases = [];
const add = (id, entry, expected, more) => cases.push({ id: 'pqc-value-form-' + id, entry, ...more, expected });
const issued = (id, expected, changes, more) => add(id, 'issuer', expected, { certificate: 'leaf', ...more, credential: hex(credential(changes)) });
const complete = (id, expected, changes, more) => add(id, 'credential', expected, { certificate: 'leaf', ...more, credential: hex(credential(changes)) });

issued('control', VALID);
complete('credential-control', VALID);

// A date or an hour that does not exist. Read as the day after it, it would be inside every period that the credential has to keep.
const text = value => new Tag(0, value), day = seconds => new Date(seconds * 1000).toISOString().slice(0, 10);
const december = '2026-12-01T00:00:00Z', start = Date.parse(december) / 1000, later = leafOf({ start });
certificates['leaf-december'] = hex(later);
for (const [name, value, expected] of [['december-1', december, VALID], ['november-31', '2026-11-31T00:00:00Z', invalid('MDOC_TIME')]])
  issued('date-' + name, expected, { certificate: later,
    validity: () => new Map([['signed', text(value)], ['validFrom', stamp(start)], ['validUntil', stamp(start + 3600)]]) }, { certificate: 'leaf-december', at: start });
for (const [name, value, expected] of [['midnight', day(at + 86400) + 'T00:00:00Z', VALID], ['hour-24', day(at) + 'T24:00:00Z', invalid('MDOC_TIME')]])
  issued('date-' + name, expected, { validity: set('validUntil', text(value)) });

// Values of another CBOR type. The octet string holds the octet 1, which is also a protected label.
for (const [name, value] of [['null', null], ['text', '99'], ['octets', Buffer.from([1])]])
  issued('critical-' + name, invalid('COSE_CRITICAL_STRUCTURE'), { protectedHeader: set(2, value) });
for (const [name, member, wrong, other, reason] of [
  ['version', 'version', { number: 1, null: null, octets: Buffer.from('1.0') }, '1.1', 'MDOC_VERSION_UNSUPPORTED'],
  ['digest', 'digestAlgorithm', { number: -16, null: null, octets: Buffer.from('SHA-256') }, 'SHA-512', 'MDOC_DIGEST_UNSUPPORTED']]) {
  for (const [type, value] of Object.entries(wrong)) issued(`${name}-${type}`, invalid('MDOC_CAPABILITY_STRUCTURE'), { mso: set(member, value) });
  issued(name + '-other', unsupported(reason), { mso: set(member, other) });
}

// The order of signed, validFrom and validUntil, at equal times and one second apart. The entry "inspect" has no evaluation time.
const EXPIRED = invalid('MDOC_EXPIRED');
for (const [name, entry, expected, times] of [['signed-at-valid-from', 'inspect', VALID, [at, at, at + 3600]],
  ['signed-after-valid-from', 'inspect', EXPIRED, [at + 1, at, at + 3600]],
  ['signed-after-valid-from-at-time', 'issuer', EXPIRED, [at + 1, at, at + 3600]],
  ['window-one-second', 'inspect', VALID, [at, at, at + 1]], ['window-empty', 'inspect', EXPIRED, [at, at, at]]])
  add(name, entry, expected, { certificate: 'leaf', credential: hex(credential({
    validity: () => new Map(['signed', 'validFrom', 'validUntil'].map((member, i) => [member, stamp(times[i])])) })) });

// The alg of a document signature. The signature covers the protected header that is sent.
const document = Buffer.from('Value forms fixture.\n'), good = credential(), ALGORITHM = invalid('COSE_ALGORITHM_STRUCTURE');
const [, prepared, , payload] = decode(prepareDocumentSignature(document, { credential: good, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' }).tbs);
for (const [name, expected, value] of [['document-control', VALID, -49], ['algorithm-null', ALGORITHM, null], ['algorithm-boolean', ALGORITHM, true],
  ['algorithm-array', ALGORITHM, [-49]], ['algorithm-octets', ALGORITHM, Buffer.from([1])],
  ['algorithm-text', unsupported('MDOC_DOCUMENT_ALGORITHM'), 'ML-DSA-65']]) {
  const header = encode(set(1, value)(decode(prepared)));
  add(name, 'detached', expected, { signature: hex(encode([header, new Map(), null, signed(keys.document, header, payload)])) });
}

// Certificates with a classical subject key, signed by the ML-DSA root. That key signs nothing. The P-256 one is for issuance, in the tests.
const CLASSICAL = unsupported('MDOC_ISSUER_KEY_UNSUPPORTED');
for (const [name, type, options] of [['rsa', 'rsa', { modulusLength: 2048 }], ['p384', 'ec', { namedCurve: 'secp384r1' }],
  ['ed25519', 'ed25519'], ['p256', 'ec', { namedCurve: 'prime256v1' }]]) {
  const certificate = leafOf({ key: generateKeyPairSync(type, options) }), id = 'leaf-' + name;
  certificates[id] = hex(certificate);
  if (name !== 'p256') issued('issuer-key-' + name, CLASSICAL, { certificate }, { certificate: id });
  if (name === 'p384') complete('issuer-key-p384-complete', CLASSICAL, { certificate }, { certificate: id });
}

// An Ed25519 SubjectPublicKeyInfo of ASCII octets only, as a text string and as an octet string.
const ascii = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.alloc(32, 'A')]);
const signingKey = value => ({ data: claims({ signing_key: value, signing_key_id: sha('sha512', ascii) }) });
complete('signing-key-text', invalid('MDOC_DOCUMENT_KEY'), signingKey(ascii.toString('latin1')));
complete('signing-key-ed25519', invalid('DOCUMENT_INDEPENDENT_PQ_KEY'), signingKey(ascii));

writeFileSync(new URL('../vectors/pqc-value-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-value-forms',
  scope: 'Synthetic ML-DSA inputs in which one value has another CBOR type, names a date that does not exist or is out of order with the times beside it, or in which the issuer certificate has a classical key; and controls. The issuer or the document key signs after the change',
  base: { at, document: hex(document), documentPublicKeyDER: hex(spki(keys.document.publicKey)), credential: hex(good) }, certificates, cases,
}, null, 2) + '\n');
