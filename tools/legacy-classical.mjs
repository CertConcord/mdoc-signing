// Test-only builders for historical ES256 fixtures. The reference package signs ML-DSA
// only; these builders recreate classical v2 bytes so verification-only paths stay
// covered. Nothing here is exported from reference/.
import { createHash, createPublicKey, randomBytes, sign } from 'node:crypto';
import { types } from 'node:util';
import { coseKey, decode, embedded, encode, Tag } from '../reference/cbor.mjs';
import { CREDENTIAL_HEADER, SIGNING_DOCTYPE, issueIssuerSigned, prepareDocumentSignature,
  verifyDocumentSignature, verifyIssuerSigned } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';

const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest();
const stamp = value => new Tag(0, new Date(value * 1000).toISOString().replace('.000Z', 'Z'));
const p256 = key => key?.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
const es256 = (privateKey, bytes) => sign('sha256', bytes, { key: privateKey, dsaEncoding: 'ieee-p1363' });
const entries = value => types.isMap(value) ? [...value] : Object.entries(value);

// ES256 issuerAuth over an MSO, as v2 issuers produced it, or an ML-DSA issuerAuth that
// binds a classical P-256 device key for v3 rejection fixtures.
export function issueLegacyIssuerSigned({ namespaces, holderJWK, certificate, privateKey,
  docType = SIGNING_DOCTYPE, signed, validFrom, validUntil }) {
  const issuerKey = createPublicKey(privateKey);
  const algorithm = p256(issuerKey) ? -7 : { 'ml-dsa-65': -49, 'ml-dsa-87': -50 }[issuerKey.asymmetricKeyType];
  if (!algorithm) throw new Error('unsupported fixture issuer key');
  const nameSpaces = new Map(), valueDigests = new Map();
  for (const [namespace, data] of entries(namespaces)) {
    const items = [], digests = new Map(); let id = 0;
    for (const [elementIdentifier, elementValue] of entries(data)) {
      const item = embedded({ digestID: id, random: randomBytes(32), elementIdentifier, elementValue });
      items.push(item); digests.set(id++, hash('sha256', encode(item)));
    }
    nameSpaces.set(namespace, items); valueDigests.set(namespace, digests);
  }
  const mso = { version: '1.0', digestAlgorithm: 'SHA-256', valueDigests,
    deviceKeyInfo: { deviceKey: coseKey(holderJWK) }, docType,
    validityInfo: { signed: stamp(signed), validFrom: stamp(validFrom), validUntil: stamp(validUntil) } };
  const protectedBytes = encode(new Map([[1, algorithm], [34, [-16, hash('sha256', certificate)]]]));
  const payload = encode(embedded(mso));
  const tbs = encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
  const signature = algorithm === -7 ? es256(privateKey, tbs) : sign(null, tbs, privateKey);
  const credential = encode({ nameSpaces, issuerAuth: [protectedBytes, new Map([[33, certificate]]), payload, signature] });
  // Structural and validity self-check of the fixture, without the S2 deadline.
  verifyIssuerSigned(credential, { issuerKey, certificate, docType, at: validFrom,
    classicalException: 'ISO-18013-IDENTITY' });
  return credential;
}

// Detached ES256 document COSE_Sign1 with the reference header layout.
export function prepareLegacyDocumentSignature(document, { credential, publicKey, requiredProtectedHeaders = new Map() }) {
  if (!p256(publicKey)) throw new Error('legacy document fixtures require a P-256 key');
  const headers = new Map([[1, -7], [2, [CREDENTIAL_HEADER, ...requiredProtectedHeaders.keys()]],
    [3, 'application/certconcord-mdoc-document'], [CREDENTIAL_HEADER, hash('sha512', credential)],
    ...requiredProtectedHeaders]);
  const protectedBytes = encode(headers);
  const tbs = encode(['Signature1', protectedBytes, Buffer.alloc(0), Buffer.from(document)]);
  return { tbs, algorithm: -7, finish(signature) {
    const value = encode([protectedBytes, new Map(), null, Buffer.from(signature)]);
    verifyDocumentSignature(value, document, { credential, publicKey, requiredProtectedHeaders });
    return value;
  } };
}

// v2 ES256 DeviceSignature with empty device namespaces.
export function prepareLegacyHolderAuthentication(sessionTranscript, { holderPublicKey, docType = SIGNING_DOCTYPE }) {
  if (!p256(holderPublicKey)) throw new Error('legacy holder fixtures require a P-256 key');
  const nameSpaces = embedded(new Map()), headers = encode(new Map([[1, -7]]));
  const payload = encode(embedded(['DeviceAuthentication', decode(sessionTranscript), docType, nameSpaces]));
  const tbs = encode(['Signature1', headers, Buffer.alloc(0), payload]);
  return { tbs, finish(signature) {
    return encode({ nameSpaces, deviceAuth: { deviceSignature: [headers, new Map(), null, Buffer.from(signature)] } });
  } };
}

// Route by key suite so mixed generators keep one call shape.
export const issueFixtureIssuerSigned = options =>
  p256(createPublicKey(options.privateKey)) || options.holderJWK?.kty === 'EC' ?
    issueLegacyIssuerSigned(options) : issueIssuerSigned(options);
export const prepareFixtureDocumentSignature = (document, options) =>
  p256(options.publicKey) ? prepareLegacyDocumentSignature(document, options) :
    prepareDocumentSignature(document, { ...options, credentialCheck: 'NOT_CHECKED' });
export const prepareFixtureHolderAuthentication = (sessionTranscript, options) =>
  p256(options.holderPublicKey) ? prepareLegacyHolderAuthentication(sessionTranscript, options) :
    prepareHolderAuthentication(sessionTranscript, { ...options, credentialCheck: 'NOT_CHECKED' });
