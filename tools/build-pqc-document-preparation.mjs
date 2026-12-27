import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// prepareDocumentSignature signs every document here without `credentialCheck`. `expected` is the result of the complete
// entry for that signature. Preparation with `credentialCheck` gives the same result, except where `preparation` says otherwise.
const at = 1795750000, validUntil = at + 3600, now = at + 5, document = Buffer.from('Synthetic document of the preparation vectors');
const hex = value => Buffer.from(value).toString('hex');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const profiles = {}, cases = [];

function suite(name, profileID, algorithm, otherAlgorithm, otherProfile) {
  const pair = (selected = algorithm) => generateKeyPairSync(selected);
  const root = pair(), first = pair(), issuer = pair();
  const keys = { document: pair(), other: pair(), 'other-parameter-set': pair(otherAlgorithm), holder: pair(), root };
  const label = value => `Synthetic document preparation ${name} ${value}`, certificates = {}, credentials = {};
  let serial = 1000;
  const certify = (id, subject, key, issuerName, signer, ca = false) => certificates[id] = syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject: label(subject), issuer: label(issuerName), serial: serial++, at, ca });
  certify('root', 'root CA', root, 'root CA', root, true);
  const otherRoot = pair();
  certify('other-root', 'root CA', otherRoot, 'root CA', otherRoot, true);
  certify('first', 'first CA', first, 'root CA', root, true);
  certify('leaf', 'document issuer', issuer, 'root CA', root);
  certify('other-leaf', 'document issuer', issuer, 'root CA', root);
  certify('leaf-below-first', 'document issuer', issuer, 'first CA', first);

  const issuerURI = `https://issuer.example/pq/preparation/${name}/`, uri = issuerURI + '1';
  const keyClaims = key => ({ signing_key: spki(key), signing_key_id: digest('sha512', spki(key)) });
  const claims = { subject_id: Buffer.alloc(32, 151), credential_id: Buffer.alloc(32, 152), issuer: issuerURI, profile_id: profileID,
    allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ', ...keyClaims(keys.document),
    status: { status_list: { uri, idx: 3 } } };
  const issue = (id, changes = {}, { certificate = 'leaf', certificateChain, ...options } = {}) => credentials[id] = issueIssuerSigned({
    signed: at, validFrom: at, validUntil, privateKey: issuer.privateKey, holderJWK: keys.holder.publicKey.export({ format: 'jwk' }),
    namespaces: { [SIGNING_NAMESPACE]: Object.fromEntries(Object.entries({ ...claims, ...changes }).filter(([, value]) => value !== undefined)) },
    certificate: certificates[certificate], certificateChain: certificateChain?.map(value => certificates[value]), ...options });
  // `at` is the time of the check and, without `stateTime`, both times of the complete entry.
  function add(id, expected, { credential = 'control', key = 'document', documentPayload, documentInput, ...rest } = {}) {
    const input = documentInput === 'DIGEST' ? { documentDigest: digest('sha512', document) } : {};
    const prepared = prepareDocumentSignature(documentInput === 'DIGEST' ? undefined : document,
      { credential: credentials[credential], publicKey: keys[key].publicKey, documentPayload, ...input, credentialCheck: 'NOT_CHECKED' });
    cases.push({ id: `pqc-document-preparation-${name}-${id}`, profile: name, credential, key, certificate: 'leaf', trustAnchor: 'root', at: now,
      ...(documentPayload ? { documentPayload } : {}), ...(documentInput ? { documentInput } : {}), ...rest,
      signature: hex(prepared.finish(sign(null, prepared.tbs, keys[key].privateKey))), expected });
  }
  const without = { status: undefined }, purpose = { allowed_purposes: ['OTHER'] };
  const signature = invalid('MDOC_DOCUMENT_SIGNATURE'), expired = invalid('MDOC_EXPIRED');
  issue('control');
  issue('chain', {}, { certificate: 'leaf-below-first', certificateChain: ['first'] });
  issue('status-list', without, { statusList: { uri, idx: 4 } });
  issue('identifier-list', without, { identifierList: { uri, id: Buffer.alloc(16, 153) } });
  issue('holder-approval', {}, { holderApproval: 'DOCUMENT_SIGNATURE_INPUT' });
  add('control', VALID);
  add('control-chain', VALID, { credential: 'chain', certificate: 'leaf-below-first' });
  add('control-status-list', VALID, { credential: 'status-list', statusReference: 'MSO' });
  add('control-identifier-list', VALID, { credential: 'identifier-list', statusReference: 'MSO_IDENTIFIER_LIST' });
  add('control-hash-envelope', VALID, { documentPayload: 'HASH_ENVELOPE' });
  add('control-hash-envelope-digest', VALID, { documentPayload: 'HASH_ENVELOPE', documentInput: 'DIGEST' });
  // The presentation entry with the approval selected accepts this grant; the entry without a holder proof does not.
  add('holder-approval', unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), { credential: 'holder-approval', preparation: VALID });
  add('other-key', signature, { key: 'other' });
  add('other-parameter-set-key', invalid('MDOC_DOCUMENT_ALGORITHM_MISMATCH'), { key: 'other-parameter-set' });
  issue('other-profile', { profile_id: otherProfile });
  add('other-profile', invalid('MDOC_PROFILE'), { credential: 'other-profile' });

  if (name === 'v3') {
    issue('document-key-ml-dsa-87', keyClaims(keys['other-parameter-set']));
    add('control-document-key-ml-dsa-87', VALID, { credential: 'document-key-ml-dsa-87', key: 'other-parameter-set' });
    add('holder-key', signature, { key: 'holder' });

    // The credential, in the order of the checks.
    credentials['not-cbor'] = Buffer.from('not a credential');
    const change = (id, edit) => { const value = decode(credentials.control); edit(value); credentials[id] = encode(value); };
    change('issuer-signature', value => { get(value, 'issuerAuth')[3][0] ^= 1; });
    change('item', value => { get(value, 'nameSpaces').get(SIGNING_NAMESPACE)[0].value[20] ^= 1; });
    issue('purpose', purpose);
    issue('profile-purpose', { ...purpose, profile_id: otherProfile });
    issue('document-key-root', keyClaims(root));
    const path = invalid('MDOC_PQC_TRUST_PATH'), issuerSignature = invalid('COSE_SIGNATURE');
    const status = unsupported('MDOC_MSO_STATUS_UNSUPPORTED');
    add('credential-not-cbor', invalid('CBOR_TRAILING'), { credential: 'not-cbor' });
    add('issuer-key-other', invalid('MDOC_ISSUER_KEY'), { issuerKey: 'other' });
    add('certificate-other', invalid('MDOC_ISSUER_PIN'), { certificate: 'other-leaf' });
    add('issuer-signature-changed', issuerSignature, { credential: 'issuer-signature' });
    add('doctype-other', invalid('MDOC_DOCTYPE'), { docType: 'org.example.other' });
    add('at-valid-from', VALID, { at });
    add('at-before-valid-from', expired, { at: at - 1 });
    add('at-last-second', VALID, { at: validUntil - 1 });
    add('at-valid-until', expired, { at: validUntil });
    add('item-changed', invalid('MDOC_DIGEST'), { credential: 'item' });
    add('status-reference-other', unsupported('MDOC_STATUS_REFERENCE_MODE'), { statusReference: 'OTHER' });
    add('status-trust-point-other', unsupported('MDOC_STATUS_TRUST_POINT_MODE'), { credential: 'status-list', statusReference: 'MSO', statusTrustPoint: 'OTHER' });
    add('status-reference-not-selected', status, { credential: 'status-list' });
    add('status-reference-absent', invalid('MDOC_FIELDS'), { statusReference: 'MSO' });
    add('trust-anchor-other', path, { trustAnchor: 'other-root' });
    add('purpose-other', invalid('MDOC_PURPOSE'), { credential: 'purpose' });
    add('document-key-root', invalid('MDOC_KEY_ROLE_COLLISION'), { credential: 'document-key-root', key: 'root' });

    // Two broken rules each. The first of them gives the result.
    add('order-issuer-signature-time', issuerSignature, { credential: 'issuer-signature', at: validUntil });
    add('order-time-purpose', expired, { credential: 'purpose', at: validUntil });
    add('order-profile-purpose', invalid('MDOC_PROFILE'), { credential: 'profile-purpose' });
    add('order-path-purpose', path, { credential: 'purpose', trustAnchor: 'other-root' });
    add('order-time-key', expired, { key: 'other', at: validUntil });
    add('order-status-key', status, { credential: 'status-list', key: 'other' });
    add('order-purpose-key', invalid('MDOC_PURPOSE'), { credential: 'purpose', key: 'other' });
    add('order-purpose-parameter-set', invalid('MDOC_PURPOSE'), { credential: 'purpose', key: 'other-parameter-set' });

    // Preparation cannot know these.
    add('issuer-not-authorized', invalid('MDOC_ISSUER_AUTHORIZATION'), { authorized: false, preparation: VALID });
    add('status-revoked', invalid('MDOC_STATUS_REVOKED'), { status: 'REVOKED', preparation: VALID });
    add('expired-after-check', expired, { stateTime: validUntil, preparation: VALID });
  }
  const all = (values, convert) => Object.fromEntries(Object.entries(values).map(([id, value]) => [id, hex(convert(value))]));
  profiles[name] = { profileID, issuer: issuerURI, certificates: all(certificates, value => value), keys: all(keys, spki),
    credentials: all(credentials, value => value) };
}
suite('v3', BASE_PROFILE, 'ml-dsa-65', 'ml-dsa-87', PQ87_PROFILE);
suite('pq87', PQ87_PROFILE, 'ml-dsa-87', 'ml-dsa-65', BASE_PROFILE);

writeFileSync(new URL('../vectors/pqc-document-preparation.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-document-preparation',
  scope: 'Synthetic ML-DSA document signatures that preparation accepts without a check of the credential, with the result of the complete entry; preparation with the check gives the same result before it returns the bytes to sign',
  document: hex(document), profiles, cases,
}, null, 2) + '\n');
