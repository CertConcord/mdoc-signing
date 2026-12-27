import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

const STATUS_EKU = '1.3.6.1.5.5.7.3.45';
const at = 1795710000, idx = 8;
const statusURI = 'https://issuer.example/pq/cwt-status/1';
const issuerURI = 'https://issuer.example/pq/cwt-status/';
const statusIssuerURI = 'https://status-authority.example/pq/cwt-status/';
const audience = 'https://relying-party.example/mdoc';
const hex = value => value.toString('hex');
const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), intermediate = pair(), issuer = pair(), statusSigner = pair(),
  otherSigner = pair(), holder = pair(), documentKey = pair();
const rootName = 'Synthetic CWT status CA', intermediateName = 'Synthetic CWT status intermediate';
let serial = 100;
const certify = (subject, subjectKey, issuerName, signer, options = {}) =>
  syntheticPqcCertificate({ subjectKey: subjectKey.publicKey, signerKey: signer.privateKey,
    subject, issuer: issuerName, serial: ++serial, at, ca: false, ...options });
const rootDER = certify(rootName, root, rootName, root, { ca: true });
const intermediateDER = certify(intermediateName, intermediate, rootName, root, { ca: true });
const issuerDER = certify('Synthetic CWT document issuer', issuer, rootName, root);
const chainedIssuerDER = certify('Synthetic CWT chained document issuer', issuer,
  intermediateName, intermediate);
const statusDER = certify('Synthetic CWT status issuer', statusSigner, rootName, root,
  { extendedKeyUsage: STATUS_EKU });
const chainedStatusDER = certify('Synthetic CWT chained status issuer', statusSigner,
  intermediateName, intermediate, { extendedKeyUsage: STATUS_EKU });
const otherDER = certify('Synthetic CWT other signer', otherSigner, rootName, root);

const documentSPKI = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const document = Buffer.from('Selected CWT status token with an independent document key.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 91)]);
const preparedHolder = prepareHolderAuthentication(sessionTranscript,
  { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = preparedHolder.finish(sign(null, preparedHolder.tbs, holder.privateKey));
function fixture(id, certificate, chain) {
  let credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 91), credential_id: Buffer.alloc(32, 92),
    issuer: issuerURI, signing_key: documentSPKI,
    signing_key_id: createHash('sha512').update(documentSPKI).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx } },
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate,
  privateKey: issuer.privateKey, signed: at, validFrom: at, validUntil: at + 3600 });
  if (chain) {
    const decoded = decode(credential);
    decoded.get('issuerAuth')[1].set(33, [certificate, ...chain]);
    credential = encode(decoded);
  }
  const prepared = prepareDocumentSignature(document,
    { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, certificate: hex(certificate), credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) };
}

// Ordered entries keep duplicate labels, an unsorted key order and values the codec cannot write.
class Raw { constructor(bytes) { this.bytes = bytes; } }
const item = value => value instanceof Raw ? value.bytes : encode(value);
const map = entries => new Raw(Buffer.concat([Buffer.from([0xa0 + entries.length]),
  ...entries.flatMap(([key, value]) => [item(key), item(value)])]));
const float = value => {
  const bytes = Buffer.alloc(9);
  bytes[0] = 0xfb; bytes.writeDoubleBE(value, 1);
  return new Raw(bytes);
};
// Replace, append or (with undefined) remove members while keeping the order of the rest.
const change = (entries, changes) => [
  ...entries.map(([key, value]) => changes.has(key) ? [key, changes.get(key)] : [key, value]),
  ...[...changes].filter(([key]) => !entries.some(entry => entry[0] === key)),
].filter(([, value]) => value !== undefined);

const ALG = 1, CRIT = 2, KID = 4, TYP = 16, X5CHAIN = 33;
const ISS = 1, SUB = 2, AUD = 3, EXP = 4, NBF = 5, IAT = 6, CTI = 7, LIST = 65533, TTL = 65534;
const TYPE = 'application/statuslist+cwt';
const zlib = bytes => deflateSync(bytes, { level: 9 });
const clear = zlib(Buffer.alloc(2));
const list = (lst, bits = 1) => map([['bits', bits], ['lst', lst]]);
const baseHeader = [[ALG, -49], [TYP, TYPE]];
const baseClaims = [[ISS, statusURI], [SUB, statusURI], [EXP, at + 290], [IAT, at - 10],
  [LIST, list(clear)], [TTL, 300]];
function token({ header = [], rawHeader, unprotected = [], claims = [], rawClaims, payload,
  signer = issuer, tag = [0xd2], detached = false, finish = value => value } = {}) {
  const protectedBytes = item(map(rawHeader ?? change(baseHeader, new Map(header))));
  const body = payload ?? item(map(rawClaims ?? change(baseClaims, new Map(claims))));
  const signature = sign(null, encode(['Signature1', protectedBytes, Buffer.alloc(0), body]),
    signer.privateKey);
  return finish(Buffer.concat([Buffer.from([...tag, 0x84]), encode(protectedBytes),
    item(map(unprotected)), encode(detached ? null : body), encode(signature)]), { protectedBytes, body });
}
const good = { overall: 'VALID' };
const outcome = status => status === 'GOOD' ? good : { overall:
  { REVOKED: 'INVALID', INVALID: 'INVALID', STALE: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE' }[status],
reason: 'MDOC_STATUS_' + status };
const cases = [];
const add = (id, status, evidence, extra = {}) => cases.push({ id: 'pq-status-cwt-' + id,
  fixture: 'direct-issuer', mode: 'default', status, expected: outcome(status), nativeMath: true,
  ...extra, statusEvidence: hex(evidence) });

const selected = token();
add('media-type', 'GOOD', selected);
add('content-format', 'GOOD', token({ header: [[TYP, 279]] }));
add('selected-audience', 'GOOD', token({ claims: [[AUD, ['https://other.example/rp', audience]]] }));
add('unselected-audience', 'INVALID', token({ claims: [[AUD, 'https://other.example/rp']] }));
add('revoked', 'REVOKED', token({ claims: [[LIST, list(zlib(Buffer.from([0, 1])))]] }));
add('unsorted-map-keys', 'GOOD', token({ rawHeader: [...baseHeader].reverse(),
  rawClaims: [[TTL, 300], [LIST, map([['lst', clear], ['bits', 1]])], [IAT, at - 10],
    [EXP, at + 290], [SUB, statusURI], [ISS, statusURI]] }));
add('extra-claims', 'GOOD', token({ claims: [[CTI, Buffer.from('cwt-status-1')],
  ['private_note', ['unused', 1]]] }));
add('extra-float-claim', 'INVALID', token({ claims: [['private_ratio', float(1.5)]] }));

add('missing-alg', 'INVALID', token({ header: [[ALG, undefined]] }));
add('unprotected-alg', 'INVALID', token({ header: [[ALG, undefined]], unprotected: [[ALG, -49]] }));
add('ml-dsa-87-alg', 'INVALID', token({ header: [[ALG, -50]] }));
add('es256-alg', 'INVALID', token({ header: [[ALG, -7]] }));
add('missing-type', 'INVALID', token({ header: [[TYP, undefined]] }));
add('unprotected-type', 'INVALID', token({ header: [[TYP, undefined]], unprotected: [[TYP, TYPE]] }));
add('jwt-type', 'INVALID', token({ header: [[TYP, 'application/statuslist+jwt']] }));
add('short-type', 'INVALID', token({ header: [[TYP, 'statuslist+cwt']] }));
add('cwt-content-format', 'INVALID', token({ header: [[TYP, 61]] }));
add('critical-header', 'INVALID', token({ header: [[CRIT, [TYP]]] }));
add('unprotected-critical-header', 'INVALID', token({ unprotected: [[CRIT, [TYP]]] }));
add('duplicate-protected-label', 'INVALID', token({ rawHeader: [[ALG, -49], ...baseHeader] }));
add('label-in-both-buckets', 'INVALID', token({ header: [[KID, Buffer.from('1')]],
  unprotected: [[KID, Buffer.from('1')]] }));

const naming = [[KID, Buffer.from('other signer')], [X5CHAIN, otherDER]];
add('other-key-named', 'GOOD', token({ unprotected: naming }));
add('other-key-signed', 'INVALID', token({ unprotected: naming, signer: otherSigner }),
  { nativeMath: false });
add('wrong-subject', 'INVALID', token({ claims: [[SUB, statusURI + '1']] }));
add('missing-subject', 'INVALID', token({ claims: [[SUB, undefined]] }));
add('wrong-issuer', 'INVALID', token({ claims: [[ISS, 'https://other.example/status']] }));
add('missing-issuer', 'INVALID', token({ claims: [[ISS, undefined]] }));
add('damaged-signature', 'INVALID', token({ finish: value => {
  value[value.length - 1] ^= 1;
  return value;
} }), { nativeMath: false });
add('changed-protected-bytes', 'INVALID', token({ finish: (value, { protectedBytes }) => {
  const other = item(map([[ALG, -49], [TYP, 279]]));
  return Buffer.concat([value.subarray(0, 2), encode(other),
    value.subarray(2 + encode(protectedBytes).length)]);
} }), { nativeMath: false });

add('cwt-tag', 'INVALID', token({ tag: [0xd8, 61, 0xd2] }));
add('mac0-tag', 'INVALID', token({ tag: [0xd1] }));
add('embedded-cbor-tag', 'INVALID', token({ tag: [0xd8, 24] }));
add('untagged', 'INVALID', token({ tag: [] }));
const detachedPayload = item(map(baseClaims));
add('detached-payload', 'INVALID', token({ detached: true }), { detachedPayload: hex(detachedPayload) });
add('nested-message', 'INVALID', token({ payload: selected }));
add('trailing-byte', 'INVALID', token({ finish: value => Buffer.concat([value, Buffer.from([0])]) }));

for (const [name, key] of [['issued-at', IAT], ['expiration', EXP], ['ttl', TTL], ['list', LIST]])
  add('missing-' + name, 'INVALID', token({ claims: [[key, undefined]] }));
add('empty-lifetime', 'INVALID', token({ claims: [[EXP, at - 10]] }));
add('long-lifetime', 'INVALID', token({ claims: [[EXP, at + 291]] }));
add('zero-ttl', 'INVALID', token({ claims: [[TTL, 0]] }));
add('long-ttl', 'INVALID', token({ claims: [[TTL, 301]] }));
add('float-issued-at', 'INVALID', token({ claims: [[IAT, float(at - 10)]] }));
const notBefore = token({ claims: [[NBF, at + 1]] });
add('before-nbf', 'INVALID', notBefore);
add('at-nbf', 'GOOD', notBefore, { knowledgeTime: at + 1 });
const shortTtl = token({ claims: [[TTL, 60]] }), shortLife = token({ claims: [[EXP, at + 50]] });
for (const [name, evidence] of [['ttl', shortTtl], ['expiration', shortLife]]) {
  add('before-' + name, 'GOOD', evidence, { knowledgeTime: at + 49 });
  add('at-' + name, 'STALE', evidence, { knowledgeTime: at + 50 });
}
add('issued-after-state', 'UNKNOWN', token({ claims: [[IAT, at + 10], [EXP, at + 300]] }),
  { knowledgeTime: at + 10 });
add('issued-before-leaf', 'INVALID', token({ claims: [[IAT, at - 70], [EXP, at + 230]] }));

add('two-bit-list', 'INVALID', token({ claims: [[LIST, list(clear, 2)]] }));
add('text-list', 'INVALID', token({ claims: [[LIST, list(clear.toString('base64url'))]] }));
add('trailing-list-byte', 'INVALID',
  token({ claims: [[LIST, list(Buffer.concat([clear, Buffer.from([0])]))]] }));
add('list-at-limit', 'GOOD', token({ claims: [[LIST, list(zlib(Buffer.alloc(1024 * 1024)))]] }));
add('list-over-limit', 'INVALID',
  token({ claims: [[LIST, list(zlib(Buffer.alloc(1024 * 1024 + 1)))]] }));
add('index-past-end', 'INVALID', token({ claims: [[LIST, list(zlib(Buffer.alloc(1)))]] }));

const external = token({ claims: [[ISS, statusIssuerURI]], signer: statusSigner });
for (const [mode, fixtureID, statusCertificate] of [
  ['root-direct', 'direct-issuer', statusDER],
  ['shared-intermediate', 'chained-issuer', chainedStatusDER]]) {
  const extra = { fixture: fixtureID, mode, statusCertificate: hex(statusCertificate) };
  add(mode, 'GOOD', external, extra);
  add(mode + '-policy-denied', 'INVALID', external, { ...extra, denyStatusIssuer: true });
  add(mode + '-wrong-issuer', 'INVALID', token({ signer: statusSigner }), extra);
  add(mode + '-document-signer', 'INVALID', token({ claims: [[ISS, statusIssuerURI]] }),
    { ...extra, nativeMath: false });
}

writeFileSync(new URL('../vectors/pq-status-cwt.json', import.meta.url),
  JSON.stringify({ schemaVersion: 1, profile: 'mdoc-signing-draft-01-pq-status-cwt',
    trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI, selectedAudience: audience,
      trustAnchorCertificate: hex(rootDER), intermediateCertificate: hex(intermediateDER) },
    reference: { uri: statusURI, idx }, stateTime: at, knowledgeTime: at,
    base: { document: hex(document), deviceSigned: hex(deviceSigned),
      sessionTranscript: hex(sessionTranscript), profileID: BASE_PROFILE,
      documentKeyMode: 'INDEPENDENT_PQ' },
    fixtures: [fixture('direct-issuer', issuerDER),
      fixture('chained-issuer', chainedIssuerDER, [intermediateDER])],
    cases }, null, 2) + '\n');
