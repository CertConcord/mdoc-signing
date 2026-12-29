import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, PQ87_PROFILE, prepareDocumentSignature } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { coseKey, encode } from '../reference/cbor.mjs';
import { at, claims, credential, drop, hex, keys, leafOf, pair, plain, rootOf, set, sha, spki, stamp } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// The issuer signs each credential after the change. No classical key signs anything.
const document = Buffer.from('Holder key types fixture.\n'), transcript = encode([null, null, ['holder-key-types-challenge']]);
const invalid = reason => ({ overall: 'INVALID', reason }), VALID = { overall: 'VALID' }, RETURNED = { outcome: 'RETURNED' };
const REQUIRED = invalid('MDOC_PQC_AUTHENTICATION_REQUIRED'), HOLDER = invalid('MDOC_HOLDER_PQC_REQUIRED');
const UNSUPPORTED = { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_KEY_UNSUPPORTED' };
const proofOf = (key, profileID) => {
  const proof = prepareHolderAuthentication(transcript, { holderPublicKey: key.publicKey, profileID, credentialCheck: 'NOT_CHECKED' });
  return hex(proof.finish(sign(null, proof.tbs, key.privateKey)));
};
const deviceSigned = proofOf(keys.holder, BASE_PROFILE), cases = [];
// `expected` is the result of the complete entries, `standalone` that of the entries that select no profile, and `holder`
// that of verifyHolderAuthentication. The holder signature is always one of an ML-DSA key.
function add(id, { expected, standalone, holder = standalone }, { key, parts = {}, badDocumentSignature = false, documentKey = keys.document, ...more } = {}) {
  const bytes = credential({ ...parts, ...(key ? { mso: set('deviceKeyInfo', new Map([['deviceKey', key]])) } : {}) });
  const prepared = prepareDocumentSignature(document, { credential: bytes, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const signature = Buffer.from(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)));
  if (badDocumentSignature) signature[signature.length - 1] ^= 1;
  cases.push({ id: 'pqc-holder-key-type-' + id, ...more, credential: hex(bytes), signature: hex(signature), expected, standalone, holder });
}
const classical = { expected: REQUIRED, standalone: UNSUPPORTED, holder: HOLDER }, good = { expected: VALID, standalone: RETURNED };
const alike = result => ({ expected: result, standalone: result });
const point = generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ format: 'jwk' });
const ec2 = curve => new Map([[1, 2], [-1, curve], [-2, Buffer.from(point.x, 'base64url')], [-3, Buffer.from(point.y, 'base64url')]]);
const okp = new Map([[1, 1], [-1, 6], [-2, Buffer.alloc(32, 7)]]);

add('control', good);
add('okp', classical, { key: okp });
add('rsa', classical, { key: new Map([[1, 3], [-1, Buffer.alloc(256, 7)], [-2, Buffer.from([1, 0, 1])]]) });
add('ec2-p-384', classical, { key: ec2(2) });
add('ec2-curve-text', classical, { key: ec2('P-384') });
// The other post-quantum profile.
{
  const [root, leaf, holder, own] = Array.from({ length: 4 }, () => pair('ml-dsa-87')), rootCertificate = rootOf({ key: root, signer: root });
  const certificate = leafOf({ key: leaf, signer: root });
  const parts = { certificate, signer: leaf, protectedHeader: set(1, -50),
    data: claims({ profile_id: PQ87_PROFILE, signing_key: spki(own.publicKey), signing_key_id: sha('sha512', spki(own.publicKey)) }) };
  const more = { parts, documentKey: own, profileID: PQ87_PROFILE, certificate: hex(certificate), trustAnchor: hex(rootCertificate),
    deviceSigned: proofOf(holder, PQ87_PROFILE) };
  add('ml-dsa-87-control', good, { ...more, key: coseKey(holder.publicKey.export({ format: 'jwk' })) });
  add('ml-dsa-87-okp', classical, { ...more, key: okp });
}
// Another fault that is found later, alone and with an OKP key.
const later = {
  revoked: [invalid('MDOC_STATUS_REVOKED'), { status: 'REVOKED' }],
  'other-anchor': [invalid('MDOC_PQC_TRUST_PATH'), { trustAnchor: hex(rootOf({ key: keys.other, signer: keys.other })) }],
  'document-signature': [invalid('MDOC_DOCUMENT_SIGNATURE'), { badDocumentSignature: true }],
  'issuer-not-authorized': [invalid('MDOC_ISSUER_AUTHORIZATION'), { authorization: 'INVALID' }],
};
for (const [name, [expected, more]] of Object.entries(later)) {
  add(name + '-only', { ...good, expected }, more);
  add('okp-' + name, classical, { ...more, key: okp });
}
// Another fault that is found before the holder key.
const changedDigest = digests => new Map([...digests].map(([id, digest], i) => [id, i ? digest : Buffer.alloc(32)]));
const ended = () => new Map([['signed', stamp(at - 60)], ['validFrom', stamp(at - 60)], ['validUntil', stamp(at)]]);
add('okp-issuer-signature', alike(invalid('COSE_SIGNATURE')), { key: okp, parts: { signer: keys.other } });
add('okp-item-digest', alike(invalid('MDOC_DIGEST')), { key: okp, parts: { digests: changedDigest } });
add('okp-expired', { ...alike(invalid('MDOC_EXPIRED')) }, { key: okp, parts: { validity: ended }, inspection: UNSUPPORTED });
// A key type or a curve that is malformed or that this draft does not name.
const KEY = invalid('COSE_KEY');
add('type-text', alike(KEY), { key: new Map([...okp, [1, 'OKP']]) });
add('type-5', alike(KEY), { key: new Map([...okp, [1, 5]]) });
add('type-missing', alike(invalid('CBOR_FIELD_1')), { key: drop(1)(okp) });
add('ec2-curve-missing', alike(invalid('CBOR_FIELD_-1')), { key: drop(-1)(ec2(2)) });
add('ec2-curve-octets', alike(KEY), { key: ec2(Buffer.from([2])) });
add('ec2-curve-empty-text', alike(KEY), { key: ec2('') });
// The largest integer that is read as a curve, and the next one.
add('ec2-curve-limit', classical, { key: ec2(Number.MAX_SAFE_INTEGER) });
add('ec2-curve-past-limit', alike(KEY), { key: ec2(2n ** 53n) });
// An AKP key of another algorithm.
add('ml-dsa-44', alike(KEY), { key: new Map([[1, 7], [3, -48], [-1, Buffer.alloc(1312, 7)]]) });

writeFileSync(new URL('../vectors/pqc-holder-key-types.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-holder-key-types',
  scope: 'Synthetic ML-DSA-65 and ML-DSA-87 credentials whose holder key is classical, malformed or of another algorithm, alone and beside another fault; expected is the result of both complete entries, standalone that of the entries that select no profile, inspection that of inspectIssuerSigned where it differs, and holder that of verifyHolderAuthentication',
  base: { certificate: hex(plain.leaf), trustAnchor: hex(plain.root), document: hex(document), transcript: hex(transcript), deviceSigned,
    documentPublicKeyDER: hex(spki(keys.document.publicKey)), at, profileID: BASE_PROFILE },
  cases,
}, null, 2) + '\n');
