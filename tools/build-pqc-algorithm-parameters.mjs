import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { algorithmIdentifier, certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. The cases differ in the AlgorithmIdentifier fields of one certificate:
// the one in the signed part, the one beside the signature and the one of the public key.
const at = 1795740000, issuerURI = 'https://issuer.example/pq/algorithm-identifier/', statusURI = issuerURI + 'status';
const statusIssuerURI = 'https://status-authority.example/pq/algorithm-identifier/', nextUpdate = at + 290;
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.export({ format: 'der', type: 'spki' });
const sha = (name, value) => createHash(name).update(value).digest(), map = value => new Map(Object.entries(value));
const document = Buffer.from('Algorithm identifier fixture.\n'), transcript = encode([null, null, ['algorithm-identifier-challenge']]);
const caRole = [ext.basicConstraints(true), ext.keyCertSign], leafRole = [ext.basicConstraints(false), ext.digitalSignature];
const documentRole = [...leafRole, ext.extendedKeyUsage('1.0.18013.5.1.2')], statusRole = [...leafRole, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45')];
let serial = 7800;

// One set of keys, plain certificates and tokens for each parameter set.
function suite(profileID, keyType, algorithm) {
  const [root, upper, issuer, status, trustPoint, holder, documentKey] = Array.from({ length: 7 }, () => generateKeyPairSync(keyType));
  const certify = (key, signer, subject, parent, extensions, fields = {}) => syntheticPqcCertificate({ ...fields, subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject, issuer: parent, serial: serial++, at, extensions });
  const make = {
    anchor: (fields, more = []) => certify(root, root, 'Algorithm root CA', 'Algorithm root CA', [...caRole, ...more], fields),
    intermediate: (fields, more = []) => certify(upper, root, 'Algorithm upper CA', 'Algorithm root CA', [...caRole, ...more], fields),
    issuer: (fields, more = []) => certify(issuer, upper, 'Algorithm document issuer', 'Algorithm upper CA', [...documentRole, ...more], fields),
    status: (fields, more = []) => certify(status, upper, 'Algorithm status issuer', 'Algorithm upper CA', [...statusRole, ...more], fields),
    trustPoint: (fields, more = []) => certify(trustPoint, trustPoint, 'Algorithm list CA', 'Algorithm list CA', [...caRole, ...more], fields),
  };
  const plain = Object.fromEntries(Object.entries(make).map(([name, build]) => [name, build({})]));
  const listLeaf = certify(status, trustPoint, 'Algorithm status issuer', 'Algorithm list CA', statusRole);
  const sign1 = (header, body, key) => sign(null, encode(['Signature1', header, Buffer.alloc(0), body]), key.privateKey);
  const token = (identity, key, octet) => {
    const header = encode(new Map([[1, algorithm], [16, 'application/statuslist+cwt']]));
    const body = encode(new Map([[1, identity], [2, statusURI], [4, nextUpdate], [6, at],
      [65533, new Map([['bits', 1], ['lst', deflateSync(Buffer.from([octet]), { level: 9 })]])], [65534, 300]]));
    return encode(new Tag(18, [header, new Map(), body, sign1(header, body, key)]));
  };
  const proof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, profileID, credentialCheck: 'NOT_CHECKED' });
  const claims = { subject_id: Buffer.alloc(32, 0x96), credential_id: Buffer.alloc(32, 0x08), issuer: issuerURI,
    signing_key: spki(documentKey.publicKey), signing_key_id: sha('sha512', spki(documentKey.publicKey)),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: profileID };
  // Issue with the plain certificate, then name the certificates of the case and sign again: issuance refuses some of them.
  function credential({ issuer: leaf, intermediate, trustPoint: point }, named) {
    const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims }, holderJWK: holder.publicKey.export({ format: 'jwk' }),
      certificate: plain.issuer, privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600,
      statusList: { uri: statusURI, idx: 0, ...(named ? { certificate: plain.trustPoint } : {}) } }));
    const auth = get(issued, 'issuerAuth'), header = decode(auth[0]), mso = unembed(decode(auth[2]));
    if (named) mso.get('status').get('status_list').set('certificate', point);
    header.set(34, [-16, sha('sha256', leaf)]);
    auth[0] = encode(header); auth[1].set(33, [leaf, intermediate]); auth[2] = encode(embedded(mso));
    auth[3] = sign1(auth[0], auth[2], issuer);
    return encode(issued);
  }
  return { make, plain, listLeaf, credential, documentKey, base: { profileID, deviceSigned: hex(proof.finish(sign(null, proof.tbs, holder.privateKey))),
    holderPublicKeyDER: hex(spki(holder.publicKey)), documentPublicKeyDER: hex(spki(documentKey.publicKey)),
    trustAnchorCertificate: hex(plain.anchor), issuerPublicKeyDER: hex(spki(issuer.publicKey)), statusCertificate: hex(plain.status), listCertificate: hex(listLeaf),
    tokens: { issuer: hex(token(statusURI, issuer, 0)), external: hex(token(statusIssuerURI, status, 0)), externalRevoked: hex(token(statusIssuerURI, status, 1)) } } };
}
const suites = { 'ML-DSA-65': suite(BASE_PROFILE, 'ml-dsa-65', -49), 'ML-DSA-87': suite(PQ87_PROFILE, 'ml-dsa-87', -50) };

const NULL = Buffer.from([5, 0]), OCTETS = Buffer.from([4, 0]), cases = [], valid = { overall: 'VALID' };
const ids = { 'ML-DSA-65': '2.16.840.1.101.3.4.3.18', 'ML-DSA-87': '2.16.840.1.101.3.4.3.19', ecdsa: '1.2.840.10045.4.3.2' };
const path = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' }, unreadable = { overall: 'INVALID', reason: 'MDOC_CERTIFICATE' }, refusedStatus = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
// `position` names the certificate with the fields. `mode` is who signs the status list: the document issuer, a status
// issuer below the shared intermediate, or one below the trust point that the MSO names.
function add(id, position, fields, expected, { mode = position === 'status' ? 'external' : position === 'trustPoint' ? 'trust-point' : 'issuer',
  parameterSet = 'ML-DSA-65', extensions } = {}) {
  const { make, plain, credential, documentKey } = suites[parameterSet];
  const written = Object.fromEntries(Object.entries(fields).map(([field, [name, parameters]]) => [field, algorithmIdentifier(ids[name], parameters)]));
  const certificates = { ...plain, ...(position ? { [position]: make[position](written, extensions) } : {}) };
  const signed = credential(certificates, mode === 'trust-point');
  const own = prepareDocumentSignature(document, { credential: signed, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-algorithm-parameters-' + id, parameterSet, mode, position, credential: hex(signed),
    signature: hex(own.finish(sign(null, own.tbs, documentKey.privateKey))),
    ...(position === 'anchor' ? { trustAnchorCertificate: hex(certificates.anchor) } : {}),
    ...(position === 'status' ? { statusCertificate: hex(certificates.status) } : {}), expected });
}
const both = (...value) => ({ signedAlgorithm: value, outerAlgorithm: value }), own = 'ML-DSA-65', other = 'ML-DSA-87';
add('control', null, {}, valid);
add('issuer-null', 'issuer', both(own, NULL), path);
add('issuer-octet-string', 'issuer', both(own, OCTETS), path);
add('issuer-signed-null', 'issuer', { signedAlgorithm: [own, NULL] }, path);
add('issuer-outer-null', 'issuer', { outerAlgorithm: [own, NULL] }, path);
add('issuer-signed-other-set', 'issuer', { signedAlgorithm: [other] }, path);
add('issuer-outer-other-set', 'issuer', { outerAlgorithm: [other] }, path);
add('issuer-outer-ecdsa', 'issuer', { outerAlgorithm: ['ecdsa'] }, path);
add('issuer-null-external-status', 'issuer', both(own, NULL), path, { mode: 'external' });
add('issuer-null-critical-extension', 'issuer', both(own, NULL), path, { extensions: [ext.example(true)] });
add('issuer-critical-extension', 'issuer', {}, { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' }, { extensions: [ext.example(true)] });
add('issuer-key-null', 'issuer', { keyAlgorithm: [own, NULL] }, unreadable);
add('intermediate-null', 'intermediate', both(own, NULL), path);
add('intermediate-key-null', 'intermediate', { keyAlgorithm: [own, NULL] }, unreadable);
add('anchor-null', 'anchor', both(own, NULL), valid);
add('anchor-key-null', 'anchor', { keyAlgorithm: [own, NULL] }, unreadable);
add('external-control', null, {}, valid, { mode: 'external' });
add('status-null', 'status', both(own, NULL), refusedStatus);
add('status-null-critical-extension', 'status', both(own, NULL), refusedStatus, { extensions: [ext.example(true)] });
add('status-key-null', 'status', { keyAlgorithm: [own, NULL] }, refusedStatus);
add('trust-point-control', null, {}, valid, { mode: 'trust-point' });
add('trust-point-null', 'trustPoint', both(own, NULL), refusedStatus);
add('trust-point-octet-string', 'trustPoint', both(own, OCTETS), refusedStatus);
add('trust-point-signed-null', 'trustPoint', { signedAlgorithm: [own, NULL] }, refusedStatus);
add('trust-point-outer-null', 'trustPoint', { outerAlgorithm: [own, NULL] }, refusedStatus);
add('trust-point-null-and-octet-string', 'trustPoint', { signedAlgorithm: [own, NULL], outerAlgorithm: [own, OCTETS] }, refusedStatus);
add('trust-point-outer-other-set', 'trustPoint', { outerAlgorithm: [other] }, refusedStatus);
add('trust-point-signed-ecdsa', 'trustPoint', { signedAlgorithm: ['ecdsa'] }, refusedStatus);
add('trust-point-outer-ecdsa', 'trustPoint', { outerAlgorithm: ['ecdsa'] }, refusedStatus);
// The signature of the trust point itself is not verified, so these two names of another algorithm have no effect.
add('trust-point-other-set', 'trustPoint', both(other), valid);
add('trust-point-ecdsa', 'trustPoint', both('ecdsa'), valid);
add('trust-point-key-null', 'trustPoint', { keyAlgorithm: [own, NULL] }, refusedStatus);
const larger = { parameterSet: other };
add('larger-parameter-set-control', null, {}, valid, larger);
add('larger-parameter-set-issuer-null', 'issuer', both(other, NULL), path, larger);
add('larger-parameter-set-issuer-key-null', 'issuer', { keyAlgorithm: [other, NULL] }, unreadable, larger);

writeFileSync(new URL('../vectors/pqc-algorithm-parameters.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-algorithm-parameters',
  scope: 'Synthetic ML-DSA certificate paths that differ in the AlgorithmIdentifier fields of one certificate; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  parameterSets: Object.fromEntries(Object.entries(suites).map(([name, { base }]) => [name, base])), cases,
}, null, 2) + '\n');
