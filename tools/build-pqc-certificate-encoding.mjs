import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { validationFailure } from '../reference/errors.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. Certificates differ only in their version, extensions and encoding.
const at = 1795740000, FALSE = 'FALSE';
const hex = value => Buffer.from(value).toString('hex');
const spki = value => value.export({ format: 'der', type: 'spki' });
const issuer = 'https://issuer.example/pq/certificate-encoding/';
const statusIssuer = 'https://status-authority.example/pq/certificate-encoding/';
const statusURI = 'https://issuer.example/pq/status/certificate-encoding';
const documentEKU = '1.0.18013.5.1.2', statusEKU = '1.3.6.1.5.5.7.3.45';
const [root, upper, leaf, statusLeaf, holder, documentKey] = Array.from({ length: 6 }, () => generateKeyPairSync('ml-dsa-65'));
const names = { root: 'PQ certificate encoding root CA', upper: 'PQ certificate encoding upper CA',
  leaf: 'PQ certificate encoding issuer', status: 'PQ certificate encoding status issuer' };
let serial = 13500;
const certify = (key, signer, subject, issuer, extensions, version) => syntheticPqcCertificate({ subjectKey: key.publicKey,
  signerKey: signer.privateKey, subject, issuer, serial: serial++, at, extensions, version });
const usage = ext.digitalSignature, caUsage = ext.keyCertSign;
const leafExtensions = [ext.basicConstraints(false), usage, ext.extendedKeyUsage(documentEKU)];
const upperExtensions = [ext.basicConstraints(true), caUsage];
const statusExtensions = [ext.basicConstraints(false), usage, ext.extendedKeyUsage(statusEKU)];
const leafOf = (extensions = leafExtensions, version) => certify(leaf, upper, names.leaf, names.upper, extensions, version);
const upperOf = (extensions = upperExtensions, version) => certify(upper, root, names.upper, names.root, extensions, version);
const statusOf = (extensions = statusExtensions, version) => certify(statusLeaf, upper, names.status, names.upper, extensions, version);
// The content of the version field. An absent field is null.
const version = hexadecimal => Buffer.from(hexadecimal, 'hex');
const v1 = version('020100'), v2 = version('020101'), unknown = version('020103');
const certificates = {
  root: certify(root, root, names.root, names.root, upperExtensions),
  leaf: leafOf(), upper: upperOf(), status: statusOf(),
  'leaf-extended-key-usage-not-critical': leafOf([leafExtensions[0], usage, ext.extendedKeyUsage(documentEKU, false)]),
  'leaf-ca-false': leafOf([ext.basicConstraints(FALSE), ...leafExtensions.slice(1)]),
  'leaf-ca-01': leafOf([ext.basicConstraints(1), ...leafExtensions.slice(1)]),
  'leaf-extended-key-usage-critical-01': leafOf([leafExtensions[0], usage, ext.extendedKeyUsage(documentEKU, 1)]),
  'leaf-basic-constraints-critical-false': leafOf([ext.basicConstraints(false, undefined, FALSE), ...leafExtensions.slice(1)]),
  'leaf-key-usage-critical-false': leafOf([leafExtensions[0], ext.keyUsage(['digitalSignature'], FALSE), leafExtensions[2]]),
  'leaf-extended-key-usage-critical-false': leafOf([leafExtensions[0], usage, ext.extendedKeyUsage(documentEKU, FALSE)]),
  'leaf-unrecognized-critical-false': leafOf([...leafExtensions, ext.example(FALSE)]),
  'leaf-version-1': leafOf(leafExtensions, v1),
  'leaf-version-omitted': leafOf(leafExtensions, null),
  'leaf-version-2': leafOf(leafExtensions, v2),
  'leaf-version-unknown': leafOf(leafExtensions, unknown),
  'leaf-ca-false-and-unrecognized-critical': leafOf([ext.basicConstraints(FALSE), ...leafExtensions.slice(1), ext.example(true)]),
  'leaf-version-1-and-unrecognized-critical': leafOf([...leafExtensions, ext.example(true)], v1),
  'leaf-no-extensions': leafOf([]),
  'leaf-no-extensions-version-omitted': leafOf([], null),
  'leaf-no-extensions-version-1': leafOf([], v1),
  'leaf-no-extensions-version-unknown': leafOf([], unknown),
  'leaf-no-extensions-version-negative': leafOf([], version('0201ff')),
  // The last octet of this version is that of v3.
  'leaf-no-extensions-version-258': leafOf([], version('02020102')),
  'upper-ca-01': upperOf([ext.basicConstraints(1), caUsage]),
  'upper-key-usage-critical-false': upperOf([upperExtensions[0], ext.keyUsage(['keyCertSign'], FALSE)]),
  'upper-version-1': upperOf(upperExtensions, v1),
  'upper-version-omitted': upperOf(upperExtensions, null),
  'upper-version-2': upperOf(upperExtensions, v2),
  'upper-version-unknown': upperOf(upperExtensions, unknown),
  'status-ca-false': statusOf([ext.basicConstraints(FALSE), ...statusExtensions.slice(1)]),
  'status-extended-key-usage-critical-false': statusOf([statusExtensions[0], usage, ext.extendedKeyUsage(statusEKU, FALSE)]),
  'status-version-1': statusOf(statusExtensions, v1),
  'status-version-omitted': statusOf(statusExtensions, null),
  'status-version-2': statusOf(statusExtensions, v2),
  'status-version-unknown': statusOf(statusExtensions, unknown),
  'status-ca-false-and-unrecognized-critical': statusOf([ext.basicConstraints(FALSE), ...statusExtensions.slice(1), ext.example(true)]),
};

const claims = { subject_id: Buffer.alloc(32, 0xc1), credential_id: Buffer.alloc(32, 0xc2),
  issuer, signing_key: spki(documentKey.publicKey),
  signing_key_id: createHash('sha512').update(spki(documentKey.publicKey)).digest(),
  document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
  profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 1 } } };
const document = Buffer.from('PQ certificate encoding fixture.\n');
const transcript = encode([null, null, ['certificate-encoding-challenge']]);
const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const issue = changes => issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
  certificate: certificates.leaf, privateKey: leaf.privateKey, signed: at, validFrom: at, validUntil: at + 3600, ...changes });
const credentials = {};
function credentialFor(leafName, upperName) {
  const name = leafName === 'leaf' ? upperName === 'upper' ? 'control' : upperName : leafName;
  if (credentials[name]) return name;
  const certificate = certificates[leafName], issued = decode(issue());
  // Issuance refuses most of these certificates, so the certificate of the case is bound and signed here.
  const issuerAuth = get(issued, 'issuerAuth');
  issuerAuth[0] = encode(new Map([[1, -49], [34, [-16, createHash('sha256').update(certificate).digest()]]]));
  issuerAuth[1].set(33, [certificate, certificates[upperName]]);
  issuerAuth[3] = sign(null, encode(['Signature1', issuerAuth[0], Buffer.alloc(0), issuerAuth[2]]), leaf.privateKey);
  const credential = encode(issued), prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey });
  credentials[name] = { credential: hex(credential), signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) };
  return name;
}

// The first list has no revoked entry. In the second, entry 1 is revoked. `note` is a claim that the profile does not define.
const lists = [Buffer.alloc(16), Buffer.from([2, ...Buffer.alloc(15)])];
function tokens(iss, signer, note) {
  return lists.map(list => {
    const part = value => Buffer.from(value).toString('base64url');
    const text = JSON.stringify({ iss, sub: statusURI, iat: at, exp: at + 300, ttl: 300,
      status_list: { bits: 1, lst: part(deflateSync(list)) } });
    const payload = note ? Buffer.concat([Buffer.from(text.slice(0, -1) + ',"note":"'), note, Buffer.from('"}')]) : text;
    const input = part(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' + part(payload);
    return input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
  });
}
const evidence = Object.fromEntries([['plain'], ['note-utf-8', Buffer.from('c3a9', 'hex')], ['note-not-utf-8', Buffer.from('c328', 'hex')]]
  .map(([name, note]) => [name, { default: tokens(statusURI, leaf, note), external: tokens(statusIssuer, statusLeaf, note) }]));

const invalid = reason => ({ overall: 'INVALID', reason }), valid = { overall: 'VALID' };
const path = invalid('MDOC_PQC_TRUST_PATH'), status = invalid('MDOC_STATUS_INVALID'), revoked = invalid('MDOC_STATUS_REVOKED');
const chain = invalid('MDOC_CERTIFICATE_CHAIN'), encoding = invalid('MDOC_CERTIFICATE_ENCODING');
const read = ['GOOD', 'REVOKED', 'STALE'], refused = ['INVALID', 'INVALID', 'INVALID'];
const issued = { withoutChain: valid, withChain: valid, inReference: valid };
const cases = [];
// `expected` and `listed` are the results of the complete entries with the first and the second list. `status` holds the
// results of the status entry with the first list, with the second list, and with the first list after the token has expired.
function add(id, { certificate = 'leaf', intermediate = 'upper', statusCertificate = 'status', statusMode = 'external', token = 'plain',
  expected = valid, listed = expected === valid ? revoked : expected, status = { default: read, external: read }, issuance = {} }) {
  cases.push({ id: 'pqc-certificate-encoding-' + id, certificate, intermediate, statusCertificate, statusMode, token,
    credential: credentialFor(certificate, intermediate), expected, listed, status, issuance });
}
const bothRefused = { default: refused, external: refused };
add('control', { issuance: issued });
add('leaf-extended-key-usage-not-critical', { certificate: 'leaf-extended-key-usage-not-critical', issuance: issued });
for (const name of ['ca-false', 'ca-01', 'extended-key-usage-critical-01', 'basic-constraints-critical-false',
  'key-usage-critical-false', 'extended-key-usage-critical-false',
  'unrecognized-critical-false', 'version-1', 'version-omitted', 'version-2', 'version-unknown', 'ca-false-and-unrecognized-critical',
  'version-1-and-unrecognized-critical', 'no-extensions-version-1', 'no-extensions-version-unknown', 'no-extensions-version-negative',
  'no-extensions-version-258'])
  add('leaf-' + name, { certificate: 'leaf-' + name, expected: path, status: bothRefused,
    statusMode: name.startsWith('no-extensions') ? 'default' : 'external',
    issuance: { withoutChain: encoding, withChain: chain, inReference: encoding } });
// An external status issuer needs the document-signing purpose in the document leaf, the default mode does not.
for (const name of ['no-extensions', 'no-extensions-version-omitted'])
  add('leaf-' + name, { certificate: 'leaf-' + name, statusMode: 'default', status: { default: read, external: refused }, issuance: issued });
// The default mode does not receive the intermediate certificate, so its result does not judge that certificate.
for (const name of ['ca-01', 'key-usage-critical-false', 'version-1', 'version-omitted', 'version-2', 'version-unknown'])
  add('intermediate-' + name, { intermediate: 'upper-' + name, expected: path, status: { default: read, external: refused },
    issuance: { withChain: chain, inReference: encoding } });
for (const name of ['ca-false', 'extended-key-usage-critical-false', 'version-1', 'version-omitted', 'version-2', 'version-unknown',
  'ca-false-and-unrecognized-critical'])
  add('status-leaf-' + name, { statusCertificate: 'status-' + name, expected: status, status: { default: read, external: refused },
    issuance: { inReference: encoding } });
add('token-claim-utf-8', { token: 'note-utf-8' });
add('token-claim-not-utf-8', { token: 'note-not-utf-8', expected: status, status: bothRefused });
add('token-claim-not-utf-8-default', { token: 'note-not-utf-8', statusMode: 'default', expected: status, status: bothRefused });

// The private key of the issuer is not stored, so issuance with it is checked here and preparation in the tests.
for (const { id, certificate, intermediate, issuance } of cases)
  for (const [name, changes] of [['withoutChain', {}], ['withChain', { certificateChain: [certificates[intermediate]] }]]) if (issuance[name]) {
    let actual = valid;
    try { issue({ certificate: certificates[certificate], ...changes }); }
    catch (error) { const failure = validationFailure(error); if (!failure) throw error; actual = { overall: failure.overall, reason: failure.reason }; }
    if (JSON.stringify(actual) !== JSON.stringify(issuance[name])) throw new Error(`${id}: issuance ${name} gives ${JSON.stringify(actual)}`);
  }

// Results in an earlier file that no longer hold. That file keeps its bytes, and its test takes these results in place of the earlier ones.
const superseded = Object.entries({ unprotected: { outcome: 'RETURNED' }, protected: { outcome: 'RETURNED' },
  'before-critical': { overall: 'UNSUPPORTED', reason: 'COSE_CRITICAL_UNSUPPORTED' },
  'before-thumbprint': { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED' } })
  .map(([name, earlier]) => ({ vector: 'vectors/pqc-issuer-certificate-headers.json', id: 'pqc-certificate-headers-single-array-' + name,
    member: 'standalone', earlier, result: chain }));

writeFileSync(new URL('../vectors/pqc-certificate-encoding.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-certificate-encoding',
  scope: 'Synthetic ML-DSA-65 certificate paths that differ in a written BOOLEAN or in the version, and status tokens with a claim that is or is not UTF-8; every certificate, credential, status, holder and document signature is mathematically valid',
  trust: { issuer, statusIssuer, statusURI },
  base: { document: hex(document), transcript: hex(transcript), deviceSigned: hex(deviceSigned),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    stateTime: at, knowledgeTime: at, expiredKnowledgeTime: at + 300, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  certificates: Object.fromEntries(Object.entries(certificates).map(([name, der]) => [name, hex(der)])),
  evidence, credentials, superseded, cases,
}, null, 2) + '\n');
