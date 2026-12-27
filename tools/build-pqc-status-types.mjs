import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode, Tag } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary the entry width and the Status Type values of a signed status list.
const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000;
const issuerURI = 'https://issuer.example/pq/status-types/', listURI = issuerURI + '1';
const statusIssuerURI = 'https://status-authority.example/pq/status-types/';
const hex = value => Buffer.from(value).toString('hex');
const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), issuer = pair(), statusSigner = pair(), holder = pair(), documentKey = pair();
const rootName = 'Synthetic status types CA';
let serial = 700;
const certify = (subject, subjectKey, options = {}) => syntheticPqcCertificate({ subjectKey: subjectKey.publicKey,
  signerKey: root.privateKey, subject, issuer: rootName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, { ca: true });
const issuerDER = certify('Synthetic status types document issuer', issuer);
const statusDER = certify('Synthetic status types list signer', statusSigner, { extendedKeyUsage: STATUS_EKU });

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('Status list with more than one bit per entry.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 111)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const fixtures = [];
function fixture(id, idx, mso = false) {
  const reference = { uri: listURI, idx };
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 112), credential_id: Buffer.alloc(32, 113),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'], profile_id: BASE_PROFILE,
    ...(mso ? {} : { status: { status_list: reference } }),
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: issuerDER,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600, ...(mso ? { statusList: reference } : {}) });
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  fixtures.push({ id, idx, credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) });
}
// Index 7 is the last of eight entries for every width, and 8 is the first one outside.
for (const idx of [4, 5, 7, 8]) fixture('index-' + idx, idx);
fixture('mso-4', 4, true); fixture('mso-5', 5, true);

// Entries of 1, 2, 4 or 8 bits, packed from the least significant bit.
function pack(bits, values) {
  const bytes = Buffer.alloc(values.length * bits / 8);
  values.forEach((value, index) => { bytes[Math.floor(index * bits / 8)] |= value << (index * bits % 8); });
  return bytes;
}
// A raw member is the exact encoding of bits in each format, for values that the encoders cannot write.
const members = (bits, bytes) => ({ bits, lst: deflateSync(bytes, { level: 9 }) });
const tokens = { jwt: {}, cwt: {} };
function token(name, { bits, lst, raw }, { external = false, iat = at - 10, ttl = 300 } = {}) {
  const signer = external ? statusSigner : issuer, iss = external ? statusIssuerURI : listURI;
  const part = value => Buffer.from(value).toString('base64url');
  const list = [...(raw?.json ? ['"bits":' + raw.json] : bits === undefined ? [] : ['"bits":' + JSON.stringify(bits)]),
    '"lst":"' + part(lst) + '"'];
  const signed = part(JSON.stringify({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })) + '.' +
    part('{' + JSON.stringify({ iss, sub: listURI, iat, exp: iat + 300, ttl }).slice(1, -1) +
      ',"status_list":{' + list.join() + '}}');
  tokens.jwt[name] = signed + '.' + part(sign(null, Buffer.from(signed), signer.privateKey));
  const entries = [...(raw?.cbor ? [[encode('bits'), raw.cbor]] : bits === undefined ? [] : [[encode('bits'), encode(bits)]]),
    [encode('lst'), encode(lst)]];
  const claims = encode(new Map([[1, iss], [2, listURI], [4, iat + 300], [6, iat], [65534, ttl]]));
  // Append claim 65533 to the five encoded claims.
  const payload = Buffer.concat([Buffer.from([0xa6]), claims.subarray(1), encode(65533),
    Buffer.from([0xa0 | entries.length]), ...entries.flat()]);
  const header = encode(new Map([[1, -49], [16, 'application/statuslist+cwt']]));
  tokens.cwt[name] = hex(encode(new Tag(18, [header, new Map(), payload,
    sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), signer.privateKey)])));
}

const result = { GOOD: { overall: 'VALID' },
  ...Object.fromEntries(['SUSPENDED', 'STALE', 'UNKNOWN'].map(status => [status, 'INDETERMINATE'])
    .concat([['REVOKED', 'INVALID'], ['INVALID', 'INVALID'], ['UNSUPPORTED', 'UNSUPPORTED']])
    .map(([status, overall]) => [status, { overall, reason: 'MDOC_STATUS_' + status }])) };
const cases = [];
// Each input runs in both token formats, with the option (status) and without it (unselected).
function add(name, status, unselected, { credential = 'index-4', list = name, cwt = {}, ...extra } = {}) {
  for (const format of ['jwt', 'cwt']) {
    const selected = format === 'cwt' && cwt.status || status;
    cases.push({ id: 'pqc-status-types-' + name + '-' + format, format, fixture: credential, token: list,
      status: selected, expected: result[selected], unselectedStatus: unselected, unselected: result[unselected], ...extra });
  }
}
const nameOf = value => ['GOOD', 'REVOKED', 'SUSPENDED'][value] ?? 'UNSUPPORTED';
// Entries 4, 5 and 7 are the first, second and last positions; entry 6 always differs from entry 7.
const lists = { 1: { a: [1, 0, 1, 0], b: [0, 1, 0, 1] },
  2: { a: [2, 1, 3, 0], b: [1, 2, 0, 2], c: [0, 3, 1, 3], d: [3, 0, 2, 1] },
  4: { a: [2, 1, 11, 0], b: [12, 2, 0, 15], c: [3, 11, 1, 2], d: [0, 4, 2, 1] },
  8: { a: [2, 1, 11, 0], b: [16, 255, 0, 2], c: [11, 12, 1, 15], d: [3, 0, 2, 1] } };
for (const [bits, variants] of Object.entries(lists)) for (const [variant, values] of Object.entries(variants)) {
  const list = `bits-${bits}-${variant}`;
  token(list, members(Number(bits), pack(Number(bits), [1, 0, 1, 0, ...values])));
  for (const [idx, value] of [[4, values[0]], [5, values[1]], [7, values[3]]])
    add(`${list}-index-${idx}`, nameOf(value), bits === '1' ? nameOf(value) : 'INVALID', { credential: 'index-' + idx, list });
}
for (const bits of [1, 2, 4, 8]) add(`bits-${bits}-outside`, 'INVALID', 'INVALID', { credential: 'index-8', list: `bits-${bits}-a` });
// The issuer assigned five entries; the unused rest of the last byte is zero.
token('padding', members(2, pack(2, [1, 1, 1, 1, 2, 0, 0, 0])));
add('padding-last-assigned', 'SUSPENDED', 'INVALID', { list: 'padding' });
add('padding-unused', 'GOOD', 'INVALID', { credential: 'index-7', list: 'padding' });
add('padding-outside', 'INVALID', 'INVALID', { credential: 'index-8', list: 'padding' });

const suspended = pack(2, [0, 0, 0, 0, 2, 0, 0, 0]), wide = Buffer.concat([suspended, Buffer.alloc(16)]);
for (const [name, bits] of [['zero', 0], ['three', 3], ['sixteen', 16], ['negative', -2], ['text', '2'],
  ['true', true], ['null', null], ['absent', undefined]]) {
  token('bits-' + name, members(bits, wide)); add('bits-' + name, 'INVALID', 'INVALID');
}
// JSON has one number type, so 2.0 is the integer 2. CBOR has a separate floating-point type.
token('bits-float', { ...members(undefined, suspended), raw: { json: '2.0', cbor: Buffer.from('f94000', 'hex') } });
add('bits-float', 'SUSPENDED', 'INVALID', { cwt: { status: 'INVALID' } });
token('trailing-byte', { bits: 2, lst: Buffer.concat([deflateSync(suspended), Buffer.from([0])]) });
add('trailing-byte', 'INVALID', 'INVALID');

token('stale', members(2, pack(2, [0, 0, 0, 0, 2, 3, 0, 0])), { ttl: 10 });
add('suspended-stale', 'STALE', 'INVALID', { list: 'stale' });
add('application-specific-stale', 'STALE', 'INVALID', { credential: 'index-5', list: 'stale' });
add('outside-stale', 'INVALID', 'INVALID', { credential: 'index-8', list: 'stale' });
token('bits-three-stale', members(3, wide), { ttl: 10 }); add('bits-three-stale', 'INVALID', 'INVALID');
token('later', members(2, suspended), { iat: at + 10 });
add('suspended-later', 'UNKNOWN', 'INVALID', { list: 'later', knowledgeTime: at + 20 });

token('external', members(2, pack(2, [0, 0, 0, 0, 2, 3, 0, 0])), { external: true });
add('external-suspended', 'SUSPENDED', 'INVALID', { list: 'external', external: true });
add('external-application-specific', 'UNSUPPORTED', 'INVALID', { credential: 'index-5', list: 'external', external: true });
add('external-good', 'GOOD', 'INVALID', { credential: 'index-7', list: 'external', external: true });
add('external-policy-denied', 'INVALID', 'INVALID', { list: 'external', external: true, denyStatusIssuer: true });

// The status result precedes the document signature check.
add('suspended-wrong-document-signature', 'SUSPENDED', 'INVALID', { list: 'bits-2-a', wrongDocumentSignature: true });
add('good-wrong-document-signature', 'GOOD', 'INVALID', { credential: 'index-7', list: 'bits-2-a', wrongDocumentSignature: true,
  expected: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' } });

// A list that the MSO names has one bit per entry, with and without the option.
const mso = { statusReference: 'MSO' };
add('mso-bits-1-revoked', 'REVOKED', 'REVOKED', { credential: 'mso-4', list: 'bits-1-a', ...mso });
add('mso-bits-1-good', 'GOOD', 'GOOD', { credential: 'mso-5', list: 'bits-1-a', ...mso });
for (const bits of [2, 4, 8]) add(`mso-bits-${bits}`, 'INVALID', 'INVALID', { credential: 'mso-4', list: `bits-${bits}-a`, ...mso });
add('mso-bits-2-good', 'INVALID', 'INVALID', { credential: 'mso-4', list: 'bits-2-c', ...mso });

writeFileSync(new URL('../vectors/pqc-status-types.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-status-types',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, listURI, trustAnchorCertificate: hex(rootDER),
    certificate: hex(issuerDER), statusCertificate: hex(statusDER) },
  base: { document: hex(document), deviceSigned: hex(deviceSigned), sessionTranscript: hex(sessionTranscript),
    stateTime: at, knowledgeTime: at, profileID: BASE_PROFILE, documentKeyMode: 'INDEPENDENT_PQ' },
  tokens, fixtures, cases,
}, null, 2) + '\n');
