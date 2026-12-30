import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { NOT_CHECKED, prepareDocumentSignature, prepareIssuerSigned, verifySignedDocument, verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { openid4vpSessionTranscript } from './openid4vp-session.mjs';
import { makeDocumentApprovalRequest, readDocumentApprovalRequest } from './openid4vp-transaction.mjs';

const { base } = JSON.parse(readFileSync(new URL('../vectors/pqc-check-order.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), anchor = bytes(base.trustAnchorCertificate), { at } = base;
const credential = bytes(base.credential), document = bytes(base.document), signature = bytes(base.signature);
const session = bytes(base.sessionTranscript), deviceSigned = bytes(base.deviceSigned);
const issuerKey = new X509Certificate(certificate).publicKey;
const valid = { overall: 'VALID' }, good = { ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' };
const options = { certificate, issuerKey, trustAnchorCertificate: anchor, stateTime: at, knowledgeTime: at,
  authorizeIssuer: () => valid, resolveStatus: () => good };
const pair = () => generateKeyPairSync('ml-dsa-65');
const issuer = pair(), holder = pair(), signing = pair();
const spki = key => key.export({ format: 'der', type: 'spki' });
const issuance = { certificate, holderJWK: holder.publicKey.export({ format: 'jwk' }), signed: at, validFrom: at, validUntil: at + 60 };

test('issuance does not accept an option for a separate signing namespace', () => {
  const namespace = 'org.example.alternate';
  const run = () => prepareIssuerSigned({ ...issuance, namespaces: { [namespace]: { item: 1 } }, namespace });
  assert.throws(run, error => validationFailure(error)?.reason === 'MDOC_ISSUER_OPTION');
});

function countCopies(size, operation, matches = () => true) {
  const original = Uint8Array.prototype.set;
  let copies = 0;
  const own = Object.getOwnPropertyDescriptor(Uint8Array.prototype, 'set');
  Uint8Array.prototype.set = function (source, offset) {
    if (source instanceof Uint8Array && source.byteLength === size && matches(source)) copies++;
    return original.call(this, source, offset);
  };
  try { return { value: operation(), copies }; }
  finally { if (own) Object.defineProperty(Uint8Array.prototype, 'set', own); else delete Uint8Array.prototype.set; }
}

// Only the leaf SPKI changes. Issuance without a path does not verify the certificate signature.
const leaf = Buffer.from(certificate), offset = leaf.indexOf(spki(issuerKey));
const replacement = spki(issuer.publicKey);
assert(offset >= 0 && replacement.length === spki(issuerKey).length);
replacement.copy(leaf, offset);
const preparedIssuer = prepareIssuerSigned({ ...issuance, certificate: leaf, namespaces: { example: { item: 1 } } });
const preparedDocument = prepareDocumentSignature(document, { credential, publicKey: signing.publicKey, credentialCheck: NOT_CHECKED });
const preparedHolder = prepareHolderAuthentication(session, { holderPublicKey: holder.publicKey, credentialCheck: NOT_CHECKED });
for (const [name, prepared, key] of [['issuer', preparedIssuer, issuer.privateKey], ['document', preparedDocument, signing.privateKey],
  ['holder', preparedHolder, holder.privateKey]]) test(`${name} finish avoids an encoding copy of signature bytes`, () => {
  // The bytes get their own memory, so that only a copy of the caller's bytes is counted.
  const signed = Buffer.from(new Uint8Array(sign(null, prepared.tbs, key)).buffer);
  const { value, copies } = countCopies(signed.length, () => prepared.finish(signed), source => source.buffer === signed.buffer);
  assert.ok(Buffer.isBuffer(value));
  assert.equal(copies, name === 'issuer' ? 0 : 1);
});

test('a transaction hashes or encodes native bytes without making an input copy', () => {
  const document = Buffer.alloc(4097, 7), digest = createHash('sha512').update(document).digest();
  const { value, copies } = countCopies(document.length, () => makeDocumentApprovalRequest({ credentialIds: ['id'], document }));
  assert.deepEqual(readDocumentApprovalRequest(value).documentDigest, digest);
  assert.equal(copies, 0);
});

test('a digest of another length is refused before it is copied', () => {
  for (const size of [63, 65]) {
    const { copies } = countCopies(size, () => assert.throws(() => prepareDocumentSignature(undefined, { credential,
      publicKey: signing.publicKey, documentPayload: 'HASH_ENVELOPE', documentDigest: Buffer.alloc(size, 1), credentialCheck: NOT_CHECKED }),
    error => validationFailure(error)?.reason === 'MDOC_DOCUMENT_INPUT'));
    assert.equal(copies, 0);
  }
});

test('the holder hashes approval bytes without an input copy', () => {
  const input = Buffer.alloc(4097, 1);
  const { value, copies } = countCopies(input.length, () => prepareHolderAuthentication(session,
    { holderPublicKey: holder.publicKey, approvedSignatureInput: input, credentialCheck: NOT_CHECKED }));
  assert.ok(Buffer.isBuffer(value.tbs));
  assert.equal(copies, 0);
});

test('document digest preparation saves only the retained digest before inspecting headers', () => {
  const digest = Buffer.alloc(64, 1);
  const selected = { credential, documentPayload: 'HASH_ENVELOPE', documentDigest: digest, credentialCheck: NOT_CHECKED,
    publicKey: signing.publicKey, get requiredProtectedHeaders() { digest.fill(2); return new Map(); } };
  const { value, copies } = countCopies(digest.length, () => prepareDocumentSignature(undefined, selected),
    source => source.every(octet => octet === 1));
  const control = prepareDocumentSignature(undefined, { ...selected, documentDigest: Buffer.alloc(64, 1) });
  assert.deepEqual(value.tbs, control.tbs);
  assert.equal(copies, 1);
});

test('the OpenID4VP fingerprint retains its thumbprint only once', () => {
  const encryptionKeyThumbprint = Buffer.alloc(32, 7);
  const request = { clientId: 'https://example.test', nonce: 'nonce', encryptionKeyThumbprint, responseUri: 'https://example.test/response' };
  const expected = openid4vpSessionTranscript(request);
  const { value, copies } = countCopies(32, () => openid4vpSessionTranscript({ ...request,
    get responseUri() { encryptionKeyThumbprint.fill(0); return request.responseUri; } }));
  assert.deepEqual(value, expected);
  assert.equal(copies, 1);
});

for (const [name, read, expected] of [
  ['document', verifySignedDocument, 1],
  ['presentation', (document, signature, credential, selected) =>
    verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session, selected), 2],
]) test(`${name} does not copy the retained anchor inside path validation`, () => {
  const pinned = Buffer.from(anchor);
  const { value, copies } = countCopies(anchor.length, () => read(document, signature, credential, { ...options, trustAnchorCertificate: pinned,
    get authorizeIssuer() { pinned.fill(0); return () => valid; } }));
  assert.equal(value.overall, 'VALID');
  assert.equal(copies, expected);
});

for (const [name, run] of [
  ['credential', selected => verifySigningCredential(credential, selected)],
  ['document', selected => verifySignedDocument(document, signature, credential, selected)],
  ['presentation', selected => verifyPresentedSignedDocument(document, signature, credential, deviceSigned, session, selected)],
]) test(`${name} reads a hidden throwing constraint before reporting a revocation`, () => {
  const revoked = { overall: 'INVALID', status: 'REVOKED' };
  const check = (status, expected) => assert.throws(() => run({ ...options, resolveStatus: () => status }),
    error => assert.deepEqual(validationFailure(error), expected) === undefined);
  check(revoked, { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' });
  let reads = 0;
  Object.defineProperty(revoked, 'unprocessedConstraint', { get() { reads++; throw new Error('constraint read failed'); } });
  check(revoked, { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNAVAILABLE' });
  assert.equal(reads, 1);
});
