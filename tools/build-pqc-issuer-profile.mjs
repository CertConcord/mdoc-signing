import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// issueIssuerSigned signs every credential here without `profileID`. `expected` is the result of the complete entry,
// and issuance with `profileID` gives the same result before it signs, except where `issuance` says otherwise.
// `plain` is the result of issuance without `profileID` when it refuses the chain itself: the chain was added after the signature.
// `times` has the result of the complete entry at other times.
const at = 1795750000, times = { signed: at, validFrom: at, validUntil: at + 3600 };
const hex = value => Buffer.from(value).toString('hex');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const profiles = {}, cases = [];

function suite(name, profileID, algorithm, otherAlgorithm, otherProfile) {
  const pair = (selected = algorithm) => generateKeyPairSync(selected);
  const root = pair(), first = pair(), issuer = pair(), holder = pair(), documentKey = pair(), other = pair(otherAlgorithm);
  const label = value => `Synthetic issuer profile ${name} ${value}`, certificates = {};
  let serial = 900;
  const certify = (id, subject, key, issuerName, signer, options) => certificates[id] = syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject: label(subject), issuer: label(issuerName), serial: serial++, at, ca: false, ...options });
  certify('root', 'root CA', root, 'root CA', root, { ca: true });
  certify('first', 'first CA', first, 'root CA', root, { ca: true });
  certify('leaf', 'document issuer', issuer, 'root CA', root);
  certify('leaf-other-parameter-set', 'document issuer', other, 'root CA', root);
  certify('leaf-below-first', 'document issuer', issuer, 'first CA', first);
  certify('leaf-is-ca', 'document issuer', issuer, 'root CA', root, { ca: true });
  certify('leaf-no-digital-signature', 'document issuer', issuer, 'root CA', root, { extensions: [ext.basicConstraints(false), ext.keyCertSign] });
  certify('leaf-critical-extension', 'document issuer', issuer, 'root CA', root,
    { extensions: [ext.basicConstraints(false), ext.digitalSignature, ext.example(true)] });

  const issuerURI = `https://issuer.example/pq/profile/${name}/`, uri = issuerURI + '1';
  const keyClaims = key => ({ signing_key: spki(key), signing_key_id: digest('sha512', spki(key)) });
  const status = info => ({ status: { status_list: info } }), trailing = Buffer.concat([spki(documentKey), Buffer.alloc(1)]);
  const claims = { subject_id: Buffer.alloc(32, 141), credential_id: Buffer.alloc(32, 142), issuer: issuerURI, profile_id: profileID,
    allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ', ...keyClaims(documentKey), ...status({ uri, idx: 3 }) };
  function add(id, expected, changes = {}, { certificate = 'leaf', certificateChain, holderKey = holder, namespace = SIGNING_NAMESPACE,
    statusList, identifierList, issuance, issuerKey = issuer, plain, times: otherTimes } = {}) {
    const selected = Object.entries({ ...claims, ...changes }).filter(([, value]) => value !== undefined);
    let credential = issueIssuerSigned({ ...times, namespaces: { [namespace]: new Map(selected) }, privateKey: issuerKey.privateKey,
      holderJWK: holderKey.publicKey.export({ format: 'jwk' }), certificate: certificates[certificate],
      certificateChain: plain ? undefined : certificateChain?.map(value => certificates[value]), statusList, identifierList });
    if (plain) {
      const value = decode(credential);
      get(value, 'issuerAuth')[1] = new Map([[33, [certificate, ...certificateChain].map(name => certificates[name])]]);
      credential = encode(value);
    }
    cases.push({ id: `pqc-issuer-profile-${name}-${id}`, profile: name, certificate, ...(certificateChain ? { certificateChain } : {}),
      ...(statusList ? { statusList } : {}), ...(identifierList ? { identifierList: { ...identifierList, id: hex(identifierList.id) } } : {}),
      credential: hex(credential), ...(issuance ? { issuance } : {}), ...(plain ? { plain } : {}), ...(otherTimes ? { times: otherTimes } : {}), expected });
  }
  const none = { status: undefined }, below = { certificate: 'leaf-below-first', certificateChain: ['first'] };
  add('control', VALID);
  add('control-chain', VALID, {}, below);
  add('control-status-list', VALID, none, { statusList: { uri, idx: 4 } });
  add('control-identifier-list', VALID, none, { identifierList: { uri, id: Buffer.alloc(16, 143) } });

  // One broken rule each, in the order of the checks.
  const identifier = invalid('MDOC_IDENTIFIER'), profile = invalid('MDOC_PROFILE'), purpose = invalid('MDOC_PURPOSE');
  const mode = invalid('MDOC_KEY_MODE'), keyID = invalid('MDOC_DOCUMENT_KEY_ID'), relation = invalid('DOCUMENT_INDEPENDENT_PQ_KEY');
  const collision = invalid('MDOC_KEY_ROLE_COLLISION'), fields = invalid('MDOC_FIELDS'), reference = invalid('MDOC_STATUS_REFERENCE');
  const path = invalid('MDOC_PQC_TRUST_PATH'), authentication = invalid('MDOC_PQC_AUTHENTICATION_REQUIRED');
  const documentKeyType = invalid('MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  const critical = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' };
  add('other-parameter-set-holder', authentication, {}, { holderKey: other });
  add('other-parameter-set-issuer', authentication, {}, { certificate: 'leaf-other-parameter-set', issuerKey: other });
  add('profile-id-other', profile, { profile_id: otherProfile });
  add('document-key-root', collision, keyClaims(root), { issuance: VALID });
  if (name === 'pq87') {
    add('document-key-other-parameter-set', documentKeyType, keyClaims(other));
    add('document-key-type-before-collision', documentKeyType, { ...keyClaims(other), ...none });
  } else {
    add('control-document-key-ml-dsa-87', VALID, keyClaims(other));
    // The intermediate certificate ends 20 seconds after validFrom, long before validUntil.
    certify('first-ends-early', 'first CA', first, 'root CA', root, { ca: true, at: at - 86400 + 20 });
    add('intermediate-ends-before-valid-until', VALID, {}, { certificate: 'leaf-below-first', certificateChain: ['first-ends-early'],
      times: [{ stateTime: at + 19, knowledgeTime: at + 19, expected: VALID }, { stateTime: at + 20, knowledgeTime: at + 20, expected: path }] });
    certify('issuer-key-ca', 'issuer key CA', issuer, 'root CA', root, { ca: true });
    certify('leaf-below-issuer-key', 'document issuer', issuer, 'issuer key CA', issuer);
    add('issuer-key-intermediate', collision, {}, { certificate: 'leaf-below-issuer-key', certificateChain: ['issuer-key-ca'], plain: collision });
    add('no-signing-namespace', invalid('MDOC_SIGNING_NAMESPACE'), {}, { namespace: 'org.example.other' });
    add('subject-id-missing', identifier, { subject_id: undefined });
    add('subject-id-31-bytes', identifier, { subject_id: Buffer.alloc(31, 141) });
    add('credential-id-missing', identifier, { credential_id: undefined });
    add('identifiers-equal', invalid('MDOC_IDENTIFIER_REUSED'), { credential_id: claims.subject_id });
    add('issuer-missing', profile, { issuer: undefined });
    add('issuer-empty', profile, { issuer: '' });
    add('profile-id-missing', profile, { profile_id: undefined });
    add('leaf-is-ca', path, {}, { certificate: 'leaf-is-ca' });
    add('leaf-no-digital-signature', path, {}, { certificate: 'leaf-no-digital-signature' });
    add('purposes-missing', purpose, { allowed_purposes: undefined });
    add('purposes-two', purpose, { allowed_purposes: ['DOCUMENT_SIGN', 'OTHER'] });
    add('purposes-other', purpose, { allowed_purposes: ['OTHER'] });
    add('mode-missing', mode, { document_key_mode: undefined });
    add('mode-device-key', mode, { document_key_mode: 'DEVICE_KEY' });
    add('signing-key-missing', invalid('MDOC_DOCUMENT_KEY'), { signing_key: undefined });
    add('signing-key-not-a-key', invalid('MDOC_DOCUMENT_KEY'), { signing_key: Buffer.alloc(8) });
    add('signing-key-trailing-byte', keyID, { signing_key: trailing, signing_key_id: digest('sha512', trailing) });
    add('signing-key-id-missing', keyID, { signing_key_id: undefined });
    add('signing-key-id-sha-256', keyID, { signing_key_id: digest('sha256', claims.signing_key) });
    add('document-key-holder', relation, keyClaims(holder));
    add('document-key-ml-dsa-44', relation, keyClaims(pair('ml-dsa-44')));
    add('document-key-issuer', collision, keyClaims(issuer));
    add('document-key-intermediate', collision, keyClaims(first), below);
    add('status-missing', fields, none);
    add('status-second-member', fields, { status: { ...claims.status, other: 1 } });
    add('status-index-missing', fields, status({ uri }));
    add('status-uri-not-canonical', reference, status({ uri: 'https://status.example', idx: 0 }));
    add('status-uri-http', reference, status({ uri: 'http://status.example/1', idx: 0 }));
    add('status-index-negative', reference, status({ uri, idx: -1 }));
    add('leaf-critical-extension', critical, {}, { certificate: 'leaf-critical-extension' });

    // Two broken rules each: a step of the order and the next one. The first of them gives the result.
    const equal = { credential_id: claims.subject_id }, two = { allowed_purposes: ['DOCUMENT_SIGN', 'OTHER'] };
    const device = { document_key_mode: 'DEVICE_KEY' }, isCA = { certificate: 'leaf-is-ca' };
    add('order-identifier-reuse', identifier, { subject_id: Buffer.alloc(31, 141), credential_id: Buffer.alloc(31, 141) });
    add('order-reuse-profile', invalid('MDOC_IDENTIFIER_REUSED'), { ...equal, profile_id: otherProfile });
    add('order-profile-authentication', profile, { profile_id: otherProfile }, { holderKey: other });
    add('order-authentication-path', authentication, {}, { ...isCA, holderKey: other });
    add('order-path-purpose', path, two, isCA);
    add('order-purpose-mode', purpose, { ...two, ...device });
    add('order-mode-key', mode, { ...device, signing_key: undefined });
    add('order-key-key-id', invalid('MDOC_DOCUMENT_KEY'), { signing_key: Buffer.alloc(8), signing_key_id: undefined });
    add('order-key-id-relation', keyID, { ...keyClaims(holder), signing_key_id: undefined });
    add('order-relation-status', relation, { ...keyClaims(holder), ...none });
    add('order-collision-status', collision, { ...keyClaims(issuer), ...none });
    add('order-status-critical-extension', reference, status({ uri, idx: -1 }), { certificate: 'leaf-critical-extension' });
  }
  profiles[name] = { profileID, issuer: issuerURI, certificates: Object.fromEntries(Object.entries(certificates).map(([id, value]) => [id, hex(value)])) };
}
suite('v3', BASE_PROFILE, 'ml-dsa-65', 'ml-dsa-87', PQ87_PROFILE);
suite('pq87', PQ87_PROFILE, 'ml-dsa-87', 'ml-dsa-65', BASE_PROFILE);

writeFileSync(new URL('../vectors/pqc-issuer-profile.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-issuer-profile',
  scope: 'Synthetic ML-DSA credentials that issuance signs without a profile, with the result of the complete entry; issuance with the profile gives the same result before it signs',
  base: { ...times, stateTime: at + 5, knowledgeTime: at + 10 }, profiles, cases,
}, null, 2) + '\n');
