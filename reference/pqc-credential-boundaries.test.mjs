import test from 'node:test';
import assert from 'node:assert/strict';
import { createSecretKey, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareDocumentSignature, prepareIssuerSigned, verifyDocumentSignature, verifyIssuerSigned, verifyIssuerSignedForApproval,
  verifySigningCredential } from './base.mjs';
import { encode } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const { base, certificates, cases } = load('pqc-credential-boundaries');
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const pinned = name => ({ certificate: bytes(certificates[name]), issuerKey: new X509Certificate(bytes(certificates[name])).publicKey });
const { stateTime, knowledgeTime } = base, session = bytes(base.sessionTranscript);
const good = () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }), missing = () => ({ overall: 'INDETERMINATE', status: 'MISSING' });
const policy = { stateTime, knowledgeTime, trustAnchorCertificate: bytes(certificates.root),
  authorizeIssuer: () => ({ overall: 'VALID' }), resolveStatus: good };
const entries = {
  issuer: (credential, options) => verifyIssuerSigned(credential, { ...options, at: stateTime }),
  approval: (credential, options) => verifyIssuerSignedForApproval(credential, { ...options, at: stateTime }),
  credential: (credential, options) => verifySigningCredential(credential, { ...options, ...policy }),
  presentation: (credential, options, { signature, deviceSigned, docType, status }) => verifyPresentedSignedDocument(bytes(base.document),
    bytes(signature), credential, bytes(deviceSigned), session, { ...options, ...policy, docType, ...(status ? { resolveStatus: missing } : {}) }),
};
for (const entry of cases) test('PQ credential boundary: ' + entry.id, () => {
  assert.deepEqual(outcome(() => entries[entry.entry](bytes(entry.credential), pinned(entry.certificate), entry)), entry.expected);
});

// Inputs that only a JavaScript caller can supply, or that need a signature made in the test.
const refuses = (name, overall, reason, run) => test('PQ boundary: ' + name, () => assert.deepEqual(outcome(run), { overall, reason }));
const find = id => cases.find(entry => entry.id === 'pqc-credential-boundary-' + id);
refuses('holder proof for a credential without the signing namespace', 'INVALID', 'MDOC_HOLDER_PROFILE',
  () => verifyHolderAuthentication(encode({}), bytes(find('no-signing-namespace').credential), { ...pinned('leaf'), at: stateTime, sessionTranscript: session }));
refuses('credential without options', 'INVALID', 'MDOC_VALIDATION_TIME', () => verifySigningCredential(bytes(cases[0].credential)));

const document = bytes(base.document), documentKey = generateKeyPairSync('ml-dsa-65'), credential = bytes(cases[0].credential);
refuses('document verification without options', 'INVALID', 'MDOC_DOCUMENT_COSE', () => verifyDocumentSignature(encode([]), document));
refuses('document preparation without a key', 'UNSUPPORTED', 'MDOC_DOCUMENT_ALGORITHM', () => prepareDocumentSignature(document, { credential }));
for (const documentPayload of [undefined, 'HASH_ENVELOPE']) for (const label of [0, 2, 3, 4])
  test(`PQ boundary: required header label ${label}, ${documentPayload ?? 'detached'}`, () => {
    const options = { credential, publicKey: documentKey.publicKey, documentPayload, requiredProtectedHeaders: new Map([[label, 'x']]) };
    const round = () => {
      const { tbs, finish } = prepareDocumentSignature(document, { ...options, credentialCheck: 'NOT_CHECKED' });
      verifyDocumentSignature(finish(sign(null, tbs, documentKey.privateKey)), document, options);
    };
    assert.deepEqual(outcome(round), [2, 3].includes(label) ? { overall: 'INVALID', reason: 'MDOC_REQUIRED_HEADERS' } : { overall: 'VALID' });
  });

const holderKey = generateKeyPairSync('ml-dsa-65').publicKey, holderJWK = holderKey.export({ format: 'jwk' });
const holder = changes => () => prepareHolderAuthentication(session, { holderPublicKey: holderKey, ...changes, credentialCheck: 'NOT_CHECKED' });
for (const [name, key] of [['missing', undefined], ['a secret key', createSecretKey(Buffer.alloc(32))], ['text', 'x']])
  refuses('holder key is ' + name, 'INVALID', 'MDOC_HOLDER_KEY', holder({ holderPublicKey: key }));
test('PQ boundary: a holder proof with a document type of one character, and an approval input of one octet', () => {
  assert.deepEqual(outcome(holder({ docType: 'x' })), { overall: 'VALID' });
  assert.deepEqual(outcome(holder({ approvedSignatureInput: Buffer.alloc(1) })), { overall: 'VALID' });
  assert.deepEqual(outcome(holder({ docType: '' })), { overall: 'INVALID', reason: 'MDOC_HOLDER_DOCTYPE' });
  assert.deepEqual(outcome(holder({ approvedSignatureInput: Buffer.alloc(0) })), { overall: 'INVALID', reason: 'MDOC_HOLDER_APPROVAL' });
});

const prepare = changes => () => prepareIssuerSigned({ namespaces: { x: { y: 'z' } }, holderJWK, certificate: bytes(certificates.leaf),
  signed: stateTime, validFrom: stateTime, validUntil: stateTime + 60, ...changes });
test('PQ boundary: issuance with a document type, a namespace and an element of one character', () => {
  assert.deepEqual(outcome(prepare({ docType: 'x' })), { overall: 'VALID' });
});
for (const value of [undefined, null]) refuses('issuance, holderJWK is ' + value, 'INVALID', 'COSE_KEY', prepare({ holderJWK: value }));

// A length of 2^24 octets or more needs four length octets. Such a certificate is well-formed, and only the size of
// the credential refuses it. The two run one after the other, because each needs several copies of 17 MiB.
test('PQ boundary: issuance reads a certificate of 17 MiB and then refuses the size of the credential', () => {
  const saved = bytes(certificates.leaf), signedPart = saved.subarray(8, 8 + saved.readUInt16BE(6)), rest = saved.subarray(8 + signedPart.length);
  const long = (tag, ...parts) => {
    const value = Buffer.concat(parts), length = Buffer.alloc(6);
    length[0] = tag; length[1] = 0x84; length.writeUInt32BE(value.length, 2);
    return Buffer.concat([length, value]);
  };
  // The extensions come last, in a field with the tag a3 and one length octet.
  const extensions = signedPart.findIndex((octet, i) => octet === 0xa3 && signedPart[i + 2] === 0x30 && i + 2 + signedPart[i + 1] === signedPart.length);
  assert(extensions > 0);
  const list = signedPart.subarray(extensions + 4), extra = long(0x30, bytes('06022a03'), long(0x04, Buffer.alloc(17 * 1024 * 1024)));
  const certificate = long(0x30, long(0x30, signedPart.subarray(0, extensions), long(0xa3, long(0x30, list, extra))), rest);
  assert(new X509Certificate(certificate).raw.equals(certificate));
  assert.deepEqual(outcome(prepare({ certificate })), { overall: 'INVALID', reason: 'CBOR_SIZE' });
  assert.deepEqual(outcome(prepare({ statusList: { uri: 'https://status.example/1', idx: 0, certificate } })), { overall: 'INVALID', reason: 'CBOR_SIZE' });
});

// The bytes a161ff00 are a CBOR map with a text key that is not UTF-8.
test('PQ boundary: missing status is reported when the document signature or the holder proof cannot be read', () => {
  const entry = find('presentation-doc-type-other'), broken = bytes('a161ff00');
  const present = (signature, deviceSigned) => outcome(() => verifyPresentedSignedDocument(document, signature, bytes(entry.credential), deviceSigned,
    session, { ...pinned('leaf'), ...policy, docType: entry.docType, resolveStatus: missing }));
  const expected = { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' };
  assert.deepEqual(present(broken, bytes(entry.deviceSigned)), expected);
  assert.deepEqual(present(bytes(entry.signature), broken), expected);
});
