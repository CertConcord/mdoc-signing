import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { coseKey, decode, embedded, encode, get, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary only the digest table and issuer items and what their checks precede.
const at = 1795740000, LIMIT = 2 ** 31;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const hash = (name, value) => createHash(name).update(value).digest();
const map = value => new Map(Object.entries(value));
const issuerURI = 'https://issuer.example/pq/issuer-items/';
const statusURI = 'https://issuer.example/pq/status/issuer-items';
const transcript = encode([null, null, ['issuer-items-challenge']]);
const document = Buffer.from('PQ issuer item fixture.\n');
const [root, issuer, holder, documentKey] = Array.from({ length: 4 }, () => generateKeyPairSync('ml-dsa-65'));
const certify = (subjectKey, subject, serial, ca) => syntheticPqcCertificate({ subjectKey: subjectKey.publicKey,
  signerKey: root.privateKey, subject, issuer: 'PQ issuer item root CA', serial, at, ca });
const rootCertificate = certify(root, 'PQ issuer item root CA', 9700, true);
const certificate = certify(issuer, 'PQ issuer item issuer', 9701, false);

const claims = { subject_id: Buffer.alloc(32, 0xd1), credential_id: Buffer.alloc(32, 0xd2),
  issuer: issuerURI, signing_key: spki(documentKey.publicKey),
  signing_key_id: hash('sha512', spki(documentKey.publicKey)),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const statusInput = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss: statusURI,
  sub: statusURI, iat: at, exp: at + 300, ttl: 300,
  status_list: { bits: 1, lst: deflateSync(Buffer.alloc(16)).toString('base64url') } });
const statusEvidence = statusInput + '.' +
  sign(null, Buffer.from(statusInput), issuer.privateKey).toString('base64url');

const invalid = reason => ({ overall: 'INVALID', reason });
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const returned = { outcome: 'RETURNED' };
const table = invalid('MDOC_DIGEST_TABLE'), malformed = invalid('MDOC_FIELDS');
const extension = unsupported('MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED');
// A change receives the MSO and the decoded signing items. Item digests are then recomputed.
const digestID = value => (mso, items) => items[0].set('digestID', value);
const undisclosed = (value, namespace = SIGNING_NAMESPACE) => mso => {
  const digests = mso.get('valueDigests');
  if (!digests.has(namespace)) digests.set(namespace, new Map());
  digests.get(namespace).set(value, Buffer.alloc(32, 1));
};
// Only the first item changes, so a later unchanged item must not hide the result.
const unknownMember = (mso, items) => items[0].set('other', null);
// standalone is the result of the direct entries; partial replaces it under partial disclosure.
function signedCase(id, expected, changes, { standalone = expected, partial, badSignature = false,
  staleDigest = false } = {}) {
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
  const signedItems = get(issued, 'nameSpaces').get(SIGNING_NAMESPACE), items = signedItems.map(unembed);
  const digests = mso.get('valueDigests').get(SIGNING_NAMESPACE), before = items.map(item => item.get('digestID'));
  for (const change of changes) change(mso, items);
  items.forEach((item, index) => {
    signedItems[index] = embedded(item);
    if (staleDigest) return;
    digests.delete(before[index]);
    digests.set(item.get('digestID'), hash('sha256', encode(signedItems[index])));
  });
  auth[2] = encode(embedded(mso));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  if (badSignature) auth[3][0] ^= 1;
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id: 'pqc-issuer-item-' + id, credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    issuerSignatureValid: !badSignature, expected, standalone, ...(partial ? { partial } : {}) };
}

writeFileSync(new URL('../vectors/pqc-issuer-items.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-issuer-items',
  scope: 'Synthetic ML-DSA-65 credentials that vary the digest table and issuer items; expected is the result of both complete v3 entries, standalone that of the direct issuer-authentication entries, and partial that of verifyIssuerSigned and inspectIssuerSigned under partial disclosure where it differs',
  trust: { issuer: issuerURI, statusURI, rootCertificate: hex(rootCertificate) },
  base: { certificate: hex(certificate), document: hex(document), transcript: hex(transcript),
    deviceSigned: hex(deviceSigned), documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('digest-id-largest', { overall: 'VALID' }, [digestID(LIMIT - 1)], { standalone: returned }),
    signedCase('digest-id-at-limit', table, [digestID(LIMIT)]),
    signedCase('digest-id-33-bit', table, [digestID(2 ** 32)]),
    signedCase('digest-id-largest-safe-integer', table, [digestID(Number.MAX_SAFE_INTEGER)]),
    signedCase('undisclosed-digest-id-largest', invalid('MDOC_INCOMPLETE_ISSUANCE'), [undisclosed(LIMIT - 1)],
      { partial: returned }),
    signedCase('undisclosed-digest-id-at-limit', table, [undisclosed(LIMIT)]),
    signedCase('undisclosed-namespace-digest-id-at-limit', table, [undisclosed(LIMIT, 'org.example.other')]),
    signedCase('digest-id-after-signature', invalid('COSE_SIGNATURE'), [digestID(LIMIT)], { badSignature: true }),
    signedCase('unknown-member-in-one-item', extension, [unknownMember]),
    signedCase('unknown-member-in-every-item', extension,
      [(mso, items) => items.forEach(item => item.set('other', 'fixture'))]),
    signedCase('integer-label', malformed, [(mso, items) => items[0].set(1, null)]),
    signedCase('missing-random', malformed, [(mso, items) => items[0].delete('random')]),
    signedCase('with-mso-extension', unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'),
      [unknownMember, mso => mso.set('other', null)]),
    signedCase('with-mso-status', extension, [unknownMember, mso =>
      mso.set('status', map({ status_list: map({ uri: statusURI, idx: 1 }) }))]),
    signedCase('extension-after-signature', invalid('COSE_SIGNATURE'), [unknownMember], { badSignature: true }),
    signedCase('extension-after-item-digest', invalid('MDOC_DIGEST'), [unknownMember], { staleDigest: true }),
    signedCase('extension-after-mso-version', unsupported('MDOC_VERSION_UNSUPPORTED'),
      [unknownMember, mso => mso.set('version', '2.0')]),
    signedCase('extension-after-key-role-collision', invalid('MDOC_KEY_ROLE_COLLISION'), [unknownMember, mso =>
      mso.get('deviceKeyInfo').set('deviceKey', coseKey(issuer.publicKey.export({ format: 'jwk' })))]),
  ],
}, null, 2) + '\n');
