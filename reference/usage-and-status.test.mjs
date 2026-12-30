import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { issueIssuerSigned, NOT_CHECKED, prepareDocumentSignature, SIGNING_NAMESPACE, verifyIssuerSigned, verifySignedDocument } from './base.mjs';
import { decode, encode, Tag } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base } = JSON.parse(readFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), anchor = bytes(base.trustAnchorCertificate), { at } = base;
const document = bytes(base.document), transcript = bytes(base.sessionTranscript), credential = bytes(base.credential);
const signature = bytes(base.signature), deviceSigned = bytes(base.deviceSigned);
const pinned = { certificate, issuerKey: new X509Certificate(certificate).publicKey };
const valid = { overall: 'VALID' }, good = { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' };
const invalidToken = { status: 'INVALID', overall: 'INVALID' };
const options = { ...pinned, trustAnchorCertificate: anchor, stateTime: at, knowledgeTime: at,
  authorizeIssuer: () => valid, resolveStatus: () => good };

// A result that is returned and not VALID, such as a pending approval, is not taken for a success.
function decision(read) {
  try {
    const result = read();
    return result?.overall === undefined || result.overall === 'VALID' ? valid : { overall: result.overall, reason: result.reason };
  } catch (error) {
    const failure = validationFailure(error);
    assert.ok(failure, error);
    return failure;
  }
}

const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), issuer = pair(), holder = pair(), documentKey = pair();
const spki = key => key.export({ format: 'der', type: 'spki' });

// Keep the names, validity and extensions of the saved certificates. Replace the key and sign the TBS again.
function renew(template, key, signer) {
  const der = Buffer.from(template), old = spki(new X509Certificate(der).publicKey), current = spki(key);
  const offset = der.indexOf(old);
  assert.ok(offset >= 0 && current.length === old.length);
  assert.equal(der[5], 0x82);
  current.copy(der, offset);
  const signed = sign(null, der.subarray(4, 8 + der.readUInt16BE(6)), signer);
  signed.copy(der, der.length - signed.length);
  assert.ok(new X509Certificate(der).verify(root.publicKey));
  return der;
}

const syntheticAnchor = renew(anchor, root.publicKey, root.privateKey);
const syntheticLeaf = renew(certificate, issuer.publicKey, root.privateKey);
const namespace = 'org.example.alternate-signing';
const savedClaims = verifyIssuerSigned(credential, { ...pinned, at }).claims.get(SIGNING_NAMESPACE);
const signingKey = spki(documentKey.publicKey);
const claims = new Map([...savedClaims, ['signing_key', signingKey], ['signing_key_id', createHash('sha512').update(signingKey).digest()]]);

function proofs(namespaces) {
  const issued = issueIssuerSigned({ namespaces, certificate: syntheticLeaf, privateKey: issuer.privateKey, signed: at, validFrom: at,
    validUntil: at + 60, holderJWK: holder.publicKey.export({ format: 'jwk' }) });
  const documentProof = prepareDocumentSignature(document, { credential: issued, publicKey: documentKey.publicKey, credentialCheck: NOT_CHECKED });
  const holderProof = prepareHolderAuthentication(transcript, { holderPublicKey: holder.publicKey, credentialCheck: NOT_CHECKED });
  return { issued, signed: documentProof.finish(sign(null, documentProof.tbs, documentKey.privateKey)),
    shown: holderProof.finish(sign(null, holderProof.tbs, holder.privateKey)) };
}

const selected = { ...options, certificate: syntheticLeaf, issuerKey: issuer.publicKey, trustAnchorCertificate: syntheticAnchor, namespace };
const alternate = proofs(new Map([[namespace, claims]]));
const defaultProfileOnly = new Map(claims);
defaultProfileOnly.delete('profile_id');
const defaultOnly = proofs(new Map([[namespace, defaultProfileOnly], [SIGNING_NAMESPACE, new Map([['profile_id', claims.get('profile_id')]])]]));

for (const [name, read, missing] of [
  ['standalone holder', ({ issued, shown }, more) => verifyHolderAuthentication(shown, issued, { ...more, at, sessionTranscript: transcript }),
    'MDOC_HOLDER_PROFILE'],
  ['presentation holder', ({ issued, signed, shown }, more) => verifyPresentedSignedDocument(document, signed, issued, shown, transcript, more),
    'MDOC_PROFILE'],
]) {
  test(`${name} reads the profile in the selected namespace`, () => {
    assert.deepEqual(decision(() => verifySignedDocument(document, alternate.signed, alternate.issued, selected)), valid);
    assert.deepEqual(decision(() => read(alternate, selected)), valid);
  });
  test(`${name} does not borrow a profile from the default namespace`, () => {
    assert.deepEqual(decision(() => read(defaultOnly, selected)), { overall: 'INVALID', reason: missing });
  });
  test(`${name} rejects a namespace absent from the credential`, () => {
    assert.deepEqual(decision(() => read(defaultOnly, { ...selected, namespace: null })),
      { overall: 'INVALID', reason: 'MDOC_SIGNING_NAMESPACE' });
  });
}

test('presentation uses the selected namespace when checking the holder after missing status', () => {
  const shown = decode(alternate.shown);
  shown.get('deviceAuth').get('deviceSignature')[3][0] ^= 1;
  const resolveStatus = () => ({ overall: 'INDETERMINATE', status: 'MISSING' });
  assert.deepEqual(decision(() => verifyPresentedSignedDocument(document, alternate.signed, alternate.issued, encode(shown), transcript,
    { ...selected, resolveStatus })), { overall: 'INVALID', reason: 'MDOC_HOLDER_SIGNATURE' });
});

for (const kind of ['enumerable', 'hidden', 'inherited', 'throwing']) test(`status constraint reads the ${kind} member once`, () => {
  let reads = 0;
  const property = { enumerable: kind === 'enumerable', get() {
    reads++;
    if (kind === 'throwing') throw new Error('status constraint cannot be read');
    return 'GOOD';
  } };
  const status = kind === 'inherited' ? Object.assign(Object.create(Object.defineProperty({}, 'unprocessedConstraint', property)), good) :
    Object.defineProperty({ ...good }, 'unprocessedConstraint', property);
  const expected = kind === 'throwing' ? { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNAVAILABLE' } :
    { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' };
  for (const read of [
    more => verifySignedDocument(document, signature, credential, more),
    more => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, transcript, more),
  ]) {
    reads = 0;
    assert.deepEqual(decision(() => read({ ...options, resolveStatus: () => status })), expected);
    assert.equal(reads, 1);
  }
});

const uri = 'https://status.example/usage-and-status', compressed = deflateSync(Buffer.from([0]));
const tokenOptions = { selectedURI: uri };
const tokenRequest = { reference: { uri, idx: 0 }, certificate: syntheticLeaf, statusAlgorithm: 'ML-DSA-65',
  stateTime: at, knowledgeTime: at };
const part = value => Buffer.from(value).toString('base64url');

function jwt({ iat = String(at), exp = String(at + 300), ttl = '300', bits = '1', nbf, extra = '', header = '' } = {}) {
  const protectedBytes = part(`{"alg":"ML-DSA-65","typ":"statuslist+jwt"${header}}`);
  const payload = part(`{"iss":"${uri}","sub":"${uri}","iat":${iat},"exp":${exp},"ttl":${ttl},` +
    `"status_list":{"bits":${bits},"lst":"${part(compressed)}"}${nbf === undefined ? '' : `,"nbf":${nbf}`}${extra}}`);
  const signed = `${protectedBytes}.${payload}`;
  return `${signed}.${part(sign(null, Buffer.from(signed), issuer.privateKey))}`;
}

for (const [name, fields] of Object.entries({
  bits: { bits: '1.00000000000000001' }, ttl: { ttl: '300.00000000000001' }, iat: { iat: `${at}.00000001` },
  header: { header: ',"extra":{"number":-1.00000000000000001}' },
  claims: { extra: ',"extra":[-1e-99999999999999999999]' },
})) test(`JWT numbers refuse rounding to an integer in ${name}`, () => {
  assert.deepEqual(verifyPqStatusToken({ ...tokenRequest, evidence: jwt(fields) }, tokenOptions), invalidToken);
});

test('a token that its certificate does not cover gives no times', () => {
  const evidence = jwt({ iat: '1', exp: '301' });
  assert.deepEqual(verifyPqStatusToken({ ...tokenRequest, evidence }, { ...tokenOptions, reportTokenTimes: true }), invalidToken);
});

test('a hidden status constraint of GOOD lets the later checks run', () => {
  const status = Object.defineProperty({ status: 'UNSUPPORTED', overall: 'UNSUPPORTED', algorithm: 'ML-DSA-65' },
    'unprocessedConstraint', { value: 'GOOD' });
  const broken = Buffer.from(signature), where = broken.lastIndexOf(bytes('590ced'));
  assert.ok(where >= 0);
  broken[where + 100] ^= 1;
  assert.deepEqual(decision(() => verifySignedDocument(document, broken, credential, { ...options, resolveStatus: () => status })),
    { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' });
});

test('reading another member cannot remove the constraint', () => {
  const status = Object.defineProperty({ ...good, get reason() { delete this.unprocessedConstraint; return undefined; } },
    'unprocessedConstraint', { value: 'GOOD', configurable: true });
  assert.deepEqual(decision(() => verifySignedDocument(document, signature, credential, { ...options, resolveStatus: () => status })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_UNSUPPORTED' });
});

test('JWT numbers keep exact integer spellings and ordinary fractions', () => {
  const evidence = jwt({ bits: '1.0', ttl: '3e2', iat: `${at}.000`, exp: `${(at + 300) / 100}e2`,
    extra: ',"extra":[1.25,0e-99999999999999999999,30000e-2]' });
  assert.deepEqual(verifyPqStatusToken({ ...tokenRequest, evidence }, tokenOptions), good);
});

function cwt(identifierList, nbf) {
  const mediaType = identifierList ? 'application/identifierlist+cwt' : 'application/statuslist+cwt';
  const header = encode(new Map([[1, -49], [16, mediaType]]));
  const claims = new Map([[1, uri], [2, uri], [6, at], [4, at + 300], [65534, 300],
    identifierList ? [65530, { identifiers: new Map() }] : [65533, { bits: 1, lst: compressed }]]);
  if (nbf !== undefined) claims.set(5, nbf);
  const payload = encode(claims);
  const signed = sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), issuer.privateKey);
  return encode(new Tag(18, [header, new Map(), payload, signed]));
}

for (const [name, verify, token, reference] of [
  ['JWT', verifyPqStatusToken, nbf => jwt({ nbf }), tokenRequest.reference],
  ['CWT', verifyPqStatusCwt, nbf => cwt(false, nbf), tokenRequest.reference],
  ['identifier list', verifyPqIdentifierListCwt, nbf => cwt(true, nbf), { uri, id: Buffer.from([1]) }],
]) test(`${name} reports verified token times only by selection`, () => {
  const tokenTimes = { iat: at, exp: at + 300, ttl: 300 }, optIn = { ...tokenOptions, reportTokenTimes: true };
  const request = { ...tokenRequest, reference, evidence: token(at) };
  assert.deepEqual(verify(request, tokenOptions), good);
  assert.deepEqual(verify(request, optIn), { ...good, tokenTimes: { ...tokenTimes, nbf: at } });
  assert.deepEqual(verify(request, { ...tokenOptions, reportTokenTimes: undefined }), good);
  for (const reportTokenTimes of [false, null, 1, 'true']) assert.deepEqual(verify(request, { ...tokenOptions, reportTokenTimes }), invalidToken);
  assert.deepEqual(verify({ ...request, evidence: undefined }, optIn), { status: 'MISSING', overall: 'INDETERMINATE' });
  assert.deepEqual(verify({ ...request, evidence: token(at + 1) }, optIn), invalidToken);
  assert.deepEqual(verify({ ...request, evidence: token(), knowledgeTime: at + 300 }, optIn),
    { status: 'STALE', overall: 'INDETERMINATE', tokenTimes });
  assert.deepEqual(verify({ ...request, certificate }, optIn), invalidToken);
  const result = verify(request, optIn);
  const complete = { ...options, resolveStatus: () => result };
  assert.deepEqual(decision(() => verifySignedDocument(document, signature, credential, complete)), valid);
  assert.deepEqual(decision(() => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, transcript, complete)), valid);
});
