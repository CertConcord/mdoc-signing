import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, prepareDocumentSignature, readCertifiedKeys, verifyIssuerSigned, verifySignedDocument,
  verifySigningCredential } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { openid4vpSessionTranscript } from './openid4vp-session.mjs';
import { BASE_PROFILE } from './profiles.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-closed-forms.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex'), { at } = base;
const pinned = (name = 'leaf') => ({ certificate: bytes(certificates[name]), issuerKey: new X509Certificate(bytes(certificates[name])).publicKey });
const key = der => createPublicKey({ key: bytes(der), format: 'der', type: 'spki' });
const document = bytes(base.document), sessionTranscript = bytes(base.sessionTranscript), statuses = { GOOD: 'VALID', REVOKED: 'INVALID' };
const selected = (entry, calls = []) => ({ ...pinned(entry.certificate), profileID: entry.profileID, stateTime: at, knowledgeTime: at,
  trustAnchorCertificate: bytes(certificates[entry.trustAnchor ?? 'root']), authorizeIssuer: () => { calls.push('issuer'); return { overall: 'VALID' }; },
  resolveStatus: request => { calls.push('status'); const status = entry.status ?? 'GOOD'; return { overall: statuses[status], status, algorithm: request.statusAlgorithm }; } });
const holderOptions = { ...pinned(), at, sessionTranscript };
const entries = {
  credential: entry => {
    const calls = [];
    try { return verifySigningCredential(bytes(entry.credential), selected(entry, calls)); }
    finally { if (entry.id.includes('-binding-none')) assert.deepEqual(calls, []); }
  },
  issuer: entry => verifyIssuerSigned(bytes(entry.credential), { ...pinned(entry.certificate), at }),
  holder: entry => verifyHolderAuthentication(bytes(entry.deviceSigned), bytes(base.credential), holderOptions),
  presentation: entry => verifyPresentedSignedDocument(document, bytes(entry.signature), bytes(entry.credential), bytes(entry.deviceSigned), sessionTranscript, selected(entry)),
  session: entry => {
    const transcript = openid4vpSessionTranscript(entry.request);
    assert.deepEqual(transcript, bytes(entry.sessionTranscript));
  },
};
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
for (const entry of cases) test('PQ closed form: ' + entry.id, () => assert.deepEqual(outcome(() => entries[entry.entry](entry)), entry.expected));

// Every entry that checks a complete signing credential gives the same result. The other entries accept the unbound certificate.
for (const entry of cases.filter(value => value.entry === 'presentation')) {
  const credential = bytes(entry.credential), signature = bytes(entry.signature), deviceSigned = bytes(entry.deviceSigned), options = selected(entry);
  const { overall, reason } = entry.expected, evaluated = value => assert.deepEqual({ overall: value.overall, reason: value.reason }, { overall, reason });
  const credentialCheck = { ...pinned(), profileID: BASE_PROFILE, trustAnchorCertificate: options.trustAnchorCertificate, at };
  const complete = {
    verifySigningCredential: () => verifySigningCredential(credential, options),
    verifySignedDocument: () => verifySignedDocument(document, signature, credential, options),
    readCertifiedKeys: () => readCertifiedKeys({ credential, ...credentialCheck }),
    prepareDocumentSignature: () => prepareDocumentSignature(document, { credential, publicKey: key(base.documentPublicKeyDER), credentialCheck }),
    prepareHolderAuthentication: () => prepareHolderAuthentication(sessionTranscript, { holderPublicKey: key(base.holderPublicKeyDER),
      credentialCheck: { credential, ...credentialCheck } }),
  };
  for (const [name, run] of Object.entries(complete)) test(`PQ closed form: ${entry.id} in ${name}`, () => assert.deepEqual(outcome(run), entry.expected));
  test(`PQ closed form: ${entry.id} in the evaluators`, () => {
    evaluated(evaluateSignedDocument(document, signature, credential, options));
    evaluated(evaluatePresentedSignedDocument(document, signature, credential, deviceSigned, sessionTranscript, options));
  });
  test(`PQ closed form: ${entry.id} in the entries for one part`, () => {
    for (const run of [() => verifyIssuerSigned(credential, { ...pinned(), at }), () => inspectIssuerSigned(credential, pinned()),
      () => verifyHolderAuthentication(deviceSigned, credential, holderOptions)]) assert.deepEqual(outcome(run), { overall: 'VALID' });
  });
}

// A root of the other parameter set breaks the certificate path of the bound credential. The unbound one keeps its own result.
for (const [id, reason] of [['control', 'MDOC_PQC_TRUST_PATH'], ['binding-none', 'MDOC_CERTIFICATE_BINDING_REQUIRED']])
  test(`PQ closed form: ${id} under another trust anchor`, () => {
    const entry = cases.find(value => value.id === 'pqc-closed-form-' + id);
    assert.deepEqual(outcome(() => verifySigningCredential(bytes(entry.credential), selected({ ...entry, trustAnchor: 'root-87' }))), { overall: 'INVALID', reason });
  });
