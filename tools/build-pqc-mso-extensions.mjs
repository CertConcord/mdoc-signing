import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { coseKey, decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary only the signed MSO members and what their classification precedes.
const at = 1795740000;
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const hash = (name, value) => createHash(name).update(value).digest();
const map = value => new Map(Object.entries(value));
const issuerURI = 'https://issuer.example/pq/mso-extensions/';
const statusURI = 'https://issuer.example/pq/status/mso-extensions';
const transcript = encode([null, null, ['mso-extensions-challenge']]);
const document = Buffer.from('PQ MSO extension fixture.\n');
const [root, issuer, holder, documentKey] = Array.from({ length: 4 }, () => generateKeyPairSync('ml-dsa-65'));
const certify = (subjectKey, subject, serial, ca) => syntheticPqcCertificate({ subjectKey: subjectKey.publicKey,
  signerKey: root.privateKey, subject, issuer: 'PQ MSO extension root CA', serial, at, ca });
const rootCertificate = certify(root, 'PQ MSO extension root CA', 9600, true);
const certificate = certify(issuer, 'PQ MSO extension issuer', 9601, false);

const claims = { subject_id: Buffer.alloc(32, 0xc1), credential_id: Buffer.alloc(32, 0xc2),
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
const extension = unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), malformed = invalid('MDOC_FIELDS');
const date = seconds => new Tag(0, new Date(seconds * 1000).toISOString().replace('.000Z', 'Z'));
const authorized = map({ nameSpaces: [SIGNING_NAMESPACE] });
const elements = map({ [SIGNING_NAMESPACE]: ['subject_id'] });
const keyInfo = (name, value) => mso => mso.get('deviceKeyInfo').set(name, value);
const authorize = keyInfo('keyAuthorizations', authorized);
const mdocStatus = mso => mso.set('status', map({ status_list: map({ uri: statusURI, idx: 1 }) }));
// standalone is the result of all three direct entries; inspection replaces it for the entry
// that takes no evaluation time.
function signedCase(id, expected, changes, { standalone = expected, inspection, badSignature = false } = {}) {
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 }));
  const auth = get(issued, 'issuerAuth'), mso = unembed(decode(auth[2]));
  for (const change of changes) change(mso);
  auth[2] = encode(embedded(mso));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
  if (badSignature) auth[3][0] ^= 1;
  const credential = encode(issued);
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id: 'pqc-mso-extension-' + id, credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    issuerSignatureValid: !badSignature, expected, standalone, ...(inspection ? { inspection } : {}) };
}

writeFileSync(new URL('../vectors/pqc-mso-extensions.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-mso-extensions',
  scope: 'Synthetic ML-DSA-65 credentials that vary the signed MSO members; expected is the result of both complete v3 entries, standalone that of the direct issuer-authentication entries, and inspection that of inspectIssuerSigned where it differs',
  trust: { issuer: issuerURI, statusURI, rootCertificate: hex(rootCertificate) },
  base: { certificate: hex(certificate), document: hex(document), transcript: hex(transcript),
    deviceSigned: hex(deviceSigned), documentPublicKeyDER: hex(spki(documentKey.publicKey)), statusEvidence,
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  cases: [
    signedCase('none', { overall: 'VALID' }, [], { standalone: returned }),
    signedCase('authorized-namespaces', extension, [authorize]),
    signedCase('authorized-elements', extension, [keyInfo('keyAuthorizations', map({ dataElements: elements }))]),
    signedCase('authorized-repeated-entry', extension,
      [keyInfo('keyAuthorizations', map({ nameSpaces: [SIGNING_NAMESPACE, SIGNING_NAMESPACE] }))]),
    signedCase('authorizations-unknown-member-only', extension, [keyInfo('keyAuthorizations', map({ other: null }))]),
    signedCase('key-info-negative-label', extension, [keyInfo('keyInfo', new Map([[-1, 'fixture']]))]),
    signedCase('key-info-label-zero', extension, [keyInfo('keyInfo', new Map([[0, 'fixture']]))]),
    signedCase('key-info-empty', extension, [keyInfo('keyInfo', new Map())]),
    signedCase('device-key-info-unknown-member', extension, [keyInfo('other', null)]),
    signedCase('mso-unknown-member', extension, [mso => mso.set('other', null)]),
    signedCase('validity-unknown-member-not-a-date', extension, [mso => mso.get('validityInfo').set('other', 'fixture')]),
    signedCase('mso-status-only', unsupported('MDOC_MSO_STATUS_UNSUPPORTED'), [mdocStatus], { standalone: returned }),
    signedCase('with-mso-status', extension, [mdocStatus, authorize]),
    signedCase('authorizations-empty', malformed, [keyInfo('keyAuthorizations', new Map())]),
    signedCase('namespace-authorized-twice', malformed,
      [keyInfo('keyAuthorizations', new Map([...authorized, ['dataElements', elements]]))]),
    signedCase('key-info-text-label', malformed, [keyInfo('keyInfo', map({ other: 1 }))]),
    signedCase('mso-integer-label', malformed, [mso => mso.set(1, null)]),
    signedCase('after-signature', invalid('COSE_SIGNATURE'), [authorize], { badSignature: true }),
    signedCase('after-item-digest', invalid('MDOC_DIGEST'), [authorize, mso =>
      mso.get('valueDigests').get(SIGNING_NAMESPACE).set(0, Buffer.alloc(32))]),
    signedCase('after-expired-validity', invalid('MDOC_EXPIRED'), [authorize, mso => {
      for (const [name, time] of [['signed', at - 30], ['validFrom', at - 30], ['validUntil', at - 10]])
        mso.get('validityInfo').set(name, date(time));
    }], { inspection: extension }),
    signedCase('after-mso-version', unsupported('MDOC_VERSION_UNSUPPORTED'),
      [authorize, mso => mso.set('version', '2.0')]),
    signedCase('after-device-key-type', unsupported('MDOC_DEVICE_KEY_UNSUPPORTED'),
      [authorize, keyInfo('deviceKey', new Map([[1, 1], [-1, 6], [-2, Buffer.alloc(32, 1)]]))]),
    signedCase('after-key-role-collision', invalid('MDOC_KEY_ROLE_COLLISION'),
      [authorize, keyInfo('deviceKey', coseKey(issuer.publicKey.export({ format: 'jwk' })))]),
  ],
}, null, 2) + '\n');
