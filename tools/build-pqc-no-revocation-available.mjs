import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, embedded, encode, get, Tag, unembed } from '../reference/cbor.mjs';
import { certificateExtension as ext, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// Every signature is mathematically valid. The cases differ in the noRevAvail extension of one certificate, or in
// the extensions of the same certificate that RFC 9608 section 3 does not permit beside it.
const at = 1795740000, issuerURI = 'https://issuer.example/pq/no-revocation/', statusURI = issuerURI + 'status';
const statusIssuerURI = 'https://status-authority.example/pq/no-revocation/', nextUpdate = at + 290;
const hex = value => Buffer.from(value).toString('hex'), spki = key => key.export({ format: 'der', type: 'spki' });
const sha = (name, value) => createHash(name).update(value).digest(), map = value => new Map(Object.entries(value));
const document = Buffer.from('noRevAvail certificate fixture.\n'), transcript = encode([null, null, ['no-revocation-challenge']]);
const caRole = [ext.basicConstraints(true), ext.keyCertSign], leafRole = [ext.basicConstraints(false), ext.digitalSignature];
const documentRole = [...leafRole, ext.extendedKeyUsage('1.0.18013.5.1.2')], statusRole = [...leafRole, ext.extendedKeyUsage('1.3.6.1.5.5.7.3.45')];
let serial = 7600;

// One set of keys, plain certificates and tokens for each parameter set.
function suite(profileID, keyType, algorithm) {
  const [root, upper, issuer, status, trustPoint, holder, documentKey] = Array.from({ length: 7 }, () => generateKeyPairSync(keyType));
  const certify = (key, signer, subject, parent, extensions) => syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject, issuer: parent, serial: serial++, at, extensions });
  const make = {
    anchor: more => certify(root, root, 'noRevAvail root CA', 'noRevAvail root CA', [...caRole, ...more]),
    intermediate: more => certify(upper, root, 'noRevAvail upper CA', 'noRevAvail root CA', [...caRole, ...more]),
    issuer: (more, role = documentRole) => certify(issuer, upper, 'noRevAvail document issuer', 'noRevAvail upper CA', [...role, ...more]),
    status: (more, role = statusRole) => certify(status, upper, 'noRevAvail status issuer', 'noRevAvail upper CA', [...role, ...more]),
    trustPoint: more => certify(trustPoint, trustPoint, 'noRevAvail list CA', 'noRevAvail list CA', [...caRole, ...more]),
  };
  const plain = Object.fromEntries(Object.entries(make).map(([name, build]) => [name, build([])]));
  const listLeaf = certify(status, trustPoint, 'noRevAvail status issuer', 'noRevAvail list CA', statusRole);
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
    trustAnchorCertificate: hex(plain.anchor), statusCertificate: hex(plain.status), listCertificate: hex(listLeaf),
    tokens: { issuer: hex(token(statusURI, issuer, 0)), external: hex(token(statusIssuerURI, status, 0)), externalRevoked: hex(token(statusIssuerURI, status, 1)) } } };
}
const suites = { 'ML-DSA-65': suite(BASE_PROFILE, 'ml-dsa-65', -49), 'ML-DSA-87': suite(PQ87_PROFILE, 'ml-dsa-87', -50) };

const { noRevAvail, crlDistributionPoints: points, freshestCRL: freshest, authorityInfoAccess: access } = ext;
const NULL = Buffer.from([5, 0]), cases = [], valid = { overall: 'VALID' };
const path = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' }, critical = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' };
const refusedStatus = { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' };
// `position` names the certificate with the extensions. `mode` is who signs the status list: the document issuer, a status
// issuer below the shared intermediate, or one below the trust point that the MSO names.
function add(id, position, extensions, expected, { mode = position === 'status' ? 'external' : position === 'trustPoint' ? 'trust-point' : 'issuer',
  parameterSet = 'ML-DSA-65', role } = {}) {
  const { make, plain, credential, documentKey } = suites[parameterSet];
  const certificates = { ...plain, ...(position ? { [position]: make[position](extensions, role) } : {}) };
  const signed = credential(certificates, mode === 'trust-point');
  const prepared = prepareDocumentSignature(document, { credential: signed, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  cases.push({ id: 'pqc-no-revocation-' + id, parameterSet, mode, position, credential: hex(signed),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))),
    ...(position === 'anchor' ? { trustAnchorCertificate: hex(certificates.anchor) } : {}),
    ...(position === 'status' ? { statusCertificate: hex(certificates.status) } : {}), expected });
}
add('control', null, [], valid);
add('issuer-alone', 'issuer', [noRevAvail(NULL)], valid);
add('issuer-crl-points', 'issuer', [noRevAvail(NULL), points()], path);
add('issuer-crl-points-first', 'issuer', [points(), noRevAvail(NULL)], path);
add('issuer-critical-crl-points', 'issuer', [noRevAvail(NULL), points(true)], path);
add('issuer-freshest-crl', 'issuer', [noRevAvail(NULL), freshest()], path);
add('issuer-ocsp', 'issuer', [noRevAvail(NULL), access(['ocsp'])], path);
add('issuer-ca-issuers-and-ocsp', 'issuer', [noRevAvail(NULL), access(['caIssuers', 'ocsp'])], path);
add('issuer-ca-issuers', 'issuer', [noRevAvail(NULL), access(['caIssuers'])], valid);
add('issuer-malformed-access', 'issuer', [noRevAvail(NULL), access()], path);
add('issuer-empty-access', 'issuer', [noRevAvail(NULL), access([])], path);
add('issuer-only-crl-points', 'issuer', [points()], valid);
add('issuer-only-freshest-crl', 'issuer', [freshest()], valid);
add('issuer-only-ocsp', 'issuer', [access(['ocsp'])], valid);
add('issuer-only-malformed-access', 'issuer', [access()], valid);
add('issuer-value-boolean', 'issuer', [noRevAvail(Buffer.from([1, 1, 0xff]))], path);
add('issuer-value-empty', 'issuer', [noRevAvail(Buffer.alloc(0))], path);
add('issuer-value-with-content', 'issuer', [noRevAvail(Buffer.from([5, 1, 0]))], path);
add('issuer-value-and-octet', 'issuer', [noRevAvail(Buffer.from([5, 0, 0]))], path);
add('issuer-critical', 'issuer', [noRevAvail(NULL, true)], critical);
add('issuer-critical-and-crl-points', 'issuer', [noRevAvail(NULL, true), points()], path);
add('issuer-critical-value-boolean', 'issuer', [noRevAvail(Buffer.from([1, 1, 0xff]), true)], path);
add('issuer-external-status', 'issuer', [noRevAvail(NULL), points()], path, { mode: 'external' });
add('intermediate-alone', 'intermediate', [noRevAvail(NULL)], path);
add('intermediate-critical', 'intermediate', [noRevAvail(NULL, true)], path);
add('intermediate-only-crl-points', 'intermediate', [points()], valid);
add('anchor-alone', 'anchor', [noRevAvail(NULL)], valid);
add('external-control', null, [], valid, { mode: 'external' });
add('status-alone', 'status', [noRevAvail(NULL)], valid);
add('status-crl-points', 'status', [noRevAvail(NULL), points()], refusedStatus);
add('status-freshest-crl', 'status', [noRevAvail(NULL), freshest()], refusedStatus);
add('status-ocsp', 'status', [noRevAvail(NULL), access(['ocsp'])], refusedStatus);
add('status-value-boolean', 'status', [noRevAvail(Buffer.from([1, 1, 0xff]))], refusedStatus);
add('status-critical', 'status', [noRevAvail(NULL, true)], { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' });
add('status-critical-and-crl-points', 'status', [noRevAvail(NULL, true), points()], refusedStatus);
// The same two certificates without noRevAvail, with a keyUsage that does not permit digital signatures.
const otherUse = role => ({ mode: 'external', role: role.map(item => item === ext.digitalSignature ? ext.keyEncipherment : item) });
add('issuer-other-key-usage', 'issuer', [], path, otherUse(documentRole));
add('status-other-key-usage', 'status', [], refusedStatus, otherUse(statusRole));
add('trust-point-control', null, [], valid, { mode: 'trust-point' });
add('trust-point-alone', 'trustPoint', [noRevAvail(NULL)], refusedStatus);
add('trust-point-only-crl-points', 'trustPoint', [points()], valid);
const larger = { parameterSet: 'ML-DSA-87' };
add('larger-parameter-set-control', null, [], valid, larger);
add('larger-parameter-set-issuer-alone', 'issuer', [noRevAvail(NULL)], valid, larger);
add('larger-parameter-set-issuer-crl-points', 'issuer', [noRevAvail(NULL), points()], path, larger);
add('larger-parameter-set-intermediate-alone', 'intermediate', [noRevAvail(NULL)], path, larger);

writeFileSync(new URL('../vectors/pqc-no-revocation-available.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-no-revocation-available',
  scope: 'Synthetic ML-DSA certificate paths that differ in the noRevAvail extension of one certificate and in the extensions beside it; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI },
  base: { document: hex(document), transcript: hex(transcript), stateTime: at, knowledgeTime: at, documentKeyMode: 'INDEPENDENT_PQ' },
  parameterSets: Object.fromEntries(Object.entries(suites).map(([name, { base }]) => [name, base])), cases,
}, null, 2) + '\n');
