import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, verifyDocumentSignature, verifyIssuerSigned } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, trust, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-issuer-items.json', import.meta.url)));
const bytes = hex => Buffer.from(hex, 'hex');
const certificate = bytes(base.certificate), leaf = new X509Certificate(certificate);
const root = new X509Certificate(bytes(trust.rootCertificate));
const pin = { issuerKey: leaf.publicKey, certificate }, at = base.stateTime;
const sessionTranscript = bytes(base.transcript);
function outcome(run) {
  try { run(); return { outcome: 'RETURNED' }; }
  catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
}

for (const entry of cases) test('PQ issuer items: ' + entry.id, () => {
  assert(leaf.verify(root.publicKey) && root.verify(root.publicKey));
  const credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  assert.equal(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.publicKey, auth[3]),
    entry.issuerSignatureValid);
  const document = bytes(base.document), signature = bytes(entry.signature), deviceSigned = bytes(base.deviceSigned);
  const publicKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), type: 'spki', format: 'der' });
  assert(verifyDocumentSignature(signature, document, { credential, publicKey }));

  let callbacks = 0;
  const options = { ...pin, trustAnchorCertificate: root.raw,
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: at, knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => { callbacks++; return { overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }; },
    resolveStatus: request => { callbacks++; return verifyPqStatusToken(request, { selectedURI: trust.statusURI }); } };
  for (const evaluate of [
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential, deviceSigned, sessionTranscript, options),
  ]) {
    callbacks = 0;
    const { overall, reason } = evaluate();
    assert.deepEqual({ overall, ...(reason ? { reason } : {}) }, entry.expected);
    assert.equal(callbacks, overall === 'VALID' ? 2 : 0);
  }
  for (const run of [
    () => verifyIssuerSigned(credential, { ...pin, at }),
    () => inspectIssuerSigned(credential, pin),
    () => verifyHolderAuthentication(deviceSigned, credential, { ...pin, at, sessionTranscript }),
  ]) assert.deepEqual(outcome(run), entry.standalone);
  for (const run of [
    () => verifyIssuerSigned(credential, { ...pin, at, allowPartial: true }),
    () => inspectIssuerSigned(credential, { ...pin, allowPartial: true }),
  ]) assert.deepEqual(outcome(run), entry.partial ?? entry.standalone);
});

test('unsigned credential and presentation maps keep their closed form', () => {
  const { credential } = cases.find(entry => entry.id === 'pqc-issuer-item-digest-id-largest');
  const change = (value, edit) => { const map = decode(bytes(value)); edit(map); return encode(map); };
  // No signature covers these members, so the saved signatures still verify.
  const outer = change(credential, value => value.set('other', null));
  assert.deepEqual(outcome(() => verifyIssuerSigned(outer, { ...pin, at })), { overall: 'INVALID', reason: 'MDOC_FIELDS' });
  for (const [edit, reason] of [
    [value => value.set('other', null), 'MDOC_DEVICE_SIGNED'],
    [value => value.get('deviceAuth').set('other', null), 'MDOC_HOLDER_AUTH'],
  ]) assert.deepEqual(outcome(() => verifyHolderAuthentication(change(base.deviceSigned, edit), bytes(credential),
    { ...pin, at, sessionTranscript })), { overall: 'INVALID', reason });
});
