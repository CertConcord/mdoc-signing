import { createHash, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { encode, Tag } from '../reference/cbor.mjs';
import { algorithmIdentifier, subjectPublicKeyInfo } from './pqc-certificate.mjs';
import { at, certify, chainedLeafOf, credential, hex, ISSUER, keys, leafOf, LIST_URI, names, plain, signed, spki, statusOf, STATUS_ISSUER,
  unreadableTime } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// In each case but the controls, one certificate has a notBefore or a notAfter that cannot be read. Its signature holds.
const certificates = {}, cases = [];
const save = der => {
  const name = createHash('sha256').update(der).digest('hex').slice(0, 16);
  certificates[name] = hex(der);
  return name;
};
const add = (id, entry, expected, fields) => cases.push({ id: 'pqc-certificate-time-' + id, entry, ...fields, expected });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });

const complete = (id, expected, { leaf = plain.leaf, upper, root = plain.root } = {}) => add(id, 'credential', expected, {
  credential: hex(credential({ certificate: leaf, ...(upper ? { chain: [upper] } : {}) })), certificate: save(leaf), trustAnchor: save(root) });
const chained = { leaf: plain.chainedLeaf, upper: plain.upper }, ends = [['start', false], ['end', true]];
complete('control', VALID);
complete('intermediate-control', VALID, chained);
for (const [name, end] of ends) {
  complete('issuer-' + name, invalid('MDOC_CERTIFICATE_VALIDITY'), { leaf: unreadableTime(plain.leaf, keys.root, end) });
  complete('intermediate-' + name, invalid('MDOC_PQC_TRUST_PATH'), { ...chained, upper: unreadableTime(plain.upper, keys.root, end) });
  complete('anchor-' + name, invalid('MDOC_PQC_TRUST_PATH'), { root: unreadableTime(plain.root, keys.root, end) });
}

// The document issuer certificate signs the JWT, and an external signer the CWT.
const b64 = value => Buffer.from(value).toString('base64url'), lst = deflateSync(Buffer.alloc(4));
const input = b64(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' +
  b64(JSON.stringify({ iss: LIST_URI, sub: LIST_URI, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: b64(lst) } }));
const jwt = input + '.' + b64(sign(null, Buffer.from(input), keys.leaf.privateKey));
const header = encode(new Map([[1, -49], [16, 279]]));
const body = encode(new Map([[1, STATUS_ISSUER], [2, LIST_URI], [6, at], [4, at + 300], [65534, 300], [65533, new Map([['bits', 1], ['lst', lst]])]]));
const cwt = hex(encode(new Tag(18, [header, new Map(), body, signed(keys.status, header, body)])));
const signer = statusOf(), below = { signer: keys.upper, issuer: names.upper }, otherLeaf = chainedLeafOf();
const point = certify({ key: keys.point, signer: keys.point, subject: names.point, issuer: names.point, ca: true });
const status = (id, expected, { own = false, token = own ? jwt : cwt, document = plain.leaf, root = plain.root, status: leaf = signer,
  intermediate, trustPoint } = {}) =>
  add('status-' + id, own ? 'jwt' : 'cwt', expected, {
    evidence: token, request: { stateTime: at + 5, knowledgeTime: at + 10, issuer: ISSUER, certificate: save(document), trustAnchorCertificate: save(root),
      reference: { uri: LIST_URI, idx: 0, ...(trustPoint ? { certificate: save(trustPoint) } : {}) },
      ...(intermediate ? { certificateChain: [save(document), save(intermediate)], documentPublicKey: hex(spki(keys.document.publicKey)),
        holderPublicKey: hex(spki(keys.holder.publicKey)) } : {}) },
    ...(own ? {} : { external: { identity: STATUS_ISSUER, documentIssuer: ISSUER, trustAnchorCertificate: save(root), certificate: save(leaf),
      ...(trustPoint ? { trustPoint: 'reference' } : {}), ...(intermediate ? { sharedIntermediateCertificate: save(intermediate) } : {}) } }) });
const GOOD = { overall: 'VALID', status: 'GOOD' }, WRONG = { overall: 'INVALID', status: 'INVALID' };
const shared = { document: otherLeaf, intermediate: plain.upper, status: statusOf(below) };
const pointed = { trustPoint: point, status: statusOf({ signer: keys.point, issuer: names.point }) };
status('control', GOOD); status('own-control', GOOD, { own: true });
status('intermediate-control', GOOD, shared); status('trust-point-control', GOOD, pointed);
for (const [name, end] of ends) {
  status('own-' + name, WRONG, { own: true, document: unreadableTime(plain.leaf, keys.root, end) });
  status('document-' + name, WRONG, { document: unreadableTime(plain.leaf, keys.root, end) });
  status('signer-' + name, WRONG, { status: unreadableTime(signer, keys.root, end) });
  status('anchor-' + name, WRONG, { root: unreadableTime(plain.root, keys.root, end) });
  status('intermediate-' + name, WRONG, { ...shared, intermediate: unreadableTime(plain.upper, keys.root, end) });
  status('trust-point-' + name, WRONG, { ...pointed, trustPoint: unreadableTime(point, keys.point, end) });
}
// The key of the certificate is not implemented (2.999 is the arc for examples), so the token is not read and only the
// start of the validity is checked. The octets in the place of the signature of the token are not a signature.
const strange = leafOf({ subjectKeyInfo: subjectPublicKeyInfo(algorithmIdentifier('2.999.2'), Buffer.alloc(320, 7)) });
const unknown = { own: true, token: [b64(JSON.stringify({ alg: 'EXAMPLE-SUITE', typ: 'statuslist+jwt' })), input.split('.')[1], b64(Buffer.alloc(64, 0x5a))].join('.') };
const NO = { overall: 'UNSUPPORTED', status: 'UNSUPPORTED' };
status('own-unknown-control', NO, { ...unknown, document: strange });
status('own-unknown-start', WRONG, { ...unknown, document: unreadableTime(strange, keys.root) });
status('own-unknown-end', NO, { ...unknown, document: unreadableTime(strange, keys.root, true) });

writeFileSync(new URL('../vectors/pqc-certificate-times.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-certificate-times',
  scope: 'Synthetic ML-DSA-65 certificates with a notBefore or a notAfter that cannot be read, because one octet is above 0x7f, at each place of the issuer path and of the status paths; and controls',
  base: { at }, certificates, cases,
}, null, 2) + '\n');
