import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareDocumentSignature, verifyDocumentSignature } from './base.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';

const { base, credentials, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-refused-proofs.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = bytes(base.certificate), issuerKey = new X509Certificate(certificate).publicKey;
const document = bytes(base.document), session = bytes(base.sessionTranscript);
const publicKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), format: 'der', type: 'spki' });
const { credential, signature } = Object.fromEntries(Object.entries(credentials.plain).map(([name, value]) => [name, bytes(value)]));
const control = bytes(cases.find(entry => entry.id === 'pqc-refused-proof-holder-control').deviceSigned);
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const runs = {
  holder: entry => verifyHolderAuthentication(bytes(entry.deviceSigned), bytes(credentials[entry.credential].credential),
    { certificate, issuerKey, at: base.at, profileID: entry.profileID, allowLegacyClassical: entry.allowLegacyClassical,
      sessionTranscript: entry.sessionTranscript ? bytes(entry.sessionTranscript) : session }),
  document: entry => verifyDocumentSignature(bytes(entry.signature), document, { credential, publicKey }),
  approval: entry => verifyPresentedSignedDocument(document, bytes(credentials[entry.credential].signature),
    bytes(credentials[entry.credential].credential), bytes(entry.deviceSigned), session,
    { certificate, issuerKey, trustAnchorCertificate: bytes(base.trustAnchorCertificate), stateTime: base.at, knowledgeTime: base.at,
      holderApproval: 'DOCUMENT_SIGNATURE_INPUT', authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }) }),
};
for (const entry of cases) test('PQ refused proof: ' + entry.id, () =>
  assert.deepEqual(outcome(() => runs[entry.proof](entry)), entry.expected));

const refuses = (name, overall, reason, run) => test('PQ proof input: ' + name, () => assert.deepEqual(outcome(run), { overall, reason }));
const small = generateKeyPairSync('ml-dsa-44'), signer = generateKeyPairSync('ml-dsa-65');
const holder = (value, options = {}) => () =>
  verifyHolderAuthentication(control, value, { certificate, issuerKey, at: base.at, sessionTranscript: session, ...options });
refuses('a credential that is an object', 'INVALID', 'MDOC_HOLDER_BYTES', holder({ length: 1 }));
refuses('an unknown historical mode for the holder proof', 'UNSUPPORTED', 'MDOC_HISTORICAL_S2_MODE', holder(credential, { historicalS2: 'other' }));
const prepare = options => prepareHolderAuthentication(session, { holderPublicKey: signer.publicKey, ...options, credentialCheck: 'NOT_CHECKED' });
for (const docType of ['', null]) refuses('docType ' + JSON.stringify(docType), 'INVALID', 'MDOC_HOLDER_DOCTYPE', () => prepare({ docType }));
refuses('an ML-DSA-44 holder key', 'INVALID', 'MDOC_HOLDER_KEY', () => prepare({ holderPublicKey: small.publicKey }));
const signs = prepared => sign(null, prepared.tbs, signer.privateKey);
refuses('a holder signature that is an array', 'INVALID', 'MDOC_HOLDER_SIGNATURE', () => {
  const prepared = prepare(); prepared.finish([...signs(prepared)]); });
refuses('a document signature that is an array', 'INVALID', 'MDOC_DOCUMENT_SIGNATURE', () => {
  const prepared = prepareDocumentSignature(document, { credential, publicKey: signer.publicKey, credentialCheck: 'NOT_CHECKED' }); prepared.finish([...signs(prepared)]); });
refuses('no credential for a document signature', 'INVALID', 'MDOC_DOCUMENT_BYTES',
  () => verifyDocumentSignature(signature, document, { publicKey }));
refuses('a P-384 document key', 'UNSUPPORTED', 'MDOC_DOCUMENT_ALGORITHM', () => verifyDocumentSignature(signature, document,
  { credential, publicKey: generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey }));
