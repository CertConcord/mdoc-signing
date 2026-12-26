import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { prepareIssuerSigned, SIGNING_NAMESPACE, verifyIssuerSigned, verifyIssuerSignedForApproval, verifySignedDocument, verifySigningCredential } from './base.mjs';
import { coseJWK, coseKey, decode, encode, encodeBounded } from './cbor.mjs';
import { readDeviceResponse } from './device-response.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const { base, certificates, cases } = load('pqc-comparison-sides');
const outcome = run => {
  try { run(); return { overall: 'VALID' }; } catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
};
const pinned = (name = 'leaf') => ({ certificate: bytes(certificates[name]), issuerKey: new X509Certificate(bytes(certificates[name])).publicKey });
const admitted = (certificate, trustAnchor = 'root') => ({ ...pinned(certificate), trustAnchorCertificate: bytes(certificates[trustAnchor]),
  stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, authorizeIssuer: () => ({ overall: 'VALID' }),
  resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ML-DSA-65' }) });
const at = base.stateTime, response = bytes(base.response), holderJWK = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
const prepare = changes => prepareIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } }, holderJWK,
  certificate: bytes(certificates.leaf), signed: at, validFrom: at, validUntil: at + 60, ...changes });
const entries = {
  credential: entry => verifySigningCredential(bytes(entry.credential), admitted(entry.certificate, entry.trustAnchor)),
  issuer: entry => verifyIssuerSigned(bytes(entry.credential), { ...pinned(entry.certificate), at }),
  issuance: entry => prepare({ certificate: bytes(certificates[entry.certificate]) }),
  document: entry => verifySignedDocument(bytes(base.document), bytes(entry.signature), bytes(base.credential),
    { ...admitted(), documentPayload: 'HASH_ENVELOPE' }),
  holder: entry => verifyHolderAuthentication(bytes(entry.deviceSigned), bytes(base.credential),
    { ...pinned(), at, sessionTranscript: bytes(entry.sessionTranscript) }),
  // One more member at the end of the response map.
  response: entry => readDeviceResponse(Buffer.concat([Buffer.from([response[0] + 1]), response.subarray(1), encode('zz'), bytes(entry.member)])),
};
// The status certificate is below the shared intermediate, or below the trust point that the reference names.
function statusOf(entry) {
  const { certificate } = pinned(entry.certificate), trustAnchorCertificate = bytes(certificates.root), shared = entry.intermediate && bytes(certificates[entry.intermediate]);
  return verifyPqStatusCwt({ evidence: bytes(entry.evidence), certificate, trustAnchorCertificate, issuer: base.issuer, statusAlgorithm: 'ML-DSA-65',
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, reference: { uri: base.statusURI, idx: 0, ...(entry.trustPoint ? { certificate: bytes(certificates[entry.trustPoint]) } : {}) },
    ...(shared ? { certificateChain: [certificate, shared], documentPublicKey: bytes(base.documentPublicKey), holderPublicKey: bytes(base.holderPublicKey) } : {}) },
  { selectedURI: base.statusURI, externalStatusIssuer: { identity: base.statusIssuer, documentIssuer: base.issuer, trustAnchorCertificate, authorize: () => true,
    certificate: bytes(certificates[entry.statusCertificate]), ...(shared ? { sharedIntermediateCertificate: shared } : { trustPoint: 'reference' }) } });
}
for (const entry of cases) test('PQ comparison side: ' + entry.id, () => {
  if (entry.entry !== 'status') return assert.deepEqual(outcome(() => entries[entry.entry](entry)), entry.expected);
  const { status, overall } = statusOf(entry);
  assert.deepEqual({ status, overall }, { status: entry.status, ...entry.expected });
});

// Inputs that only a JavaScript caller can supply, or that need no signature.
const INVALID = reason => ({ overall: 'INVALID', reason }), VALID = { overall: 'VALID' };
const gives = (name, expected, run) => test('comparison side: ' + name, () => assert.deepEqual(outcome(run), expected));

test('comparison side: the decoder reads the tags 0, 18 and 24 only', () => {
  for (let tag = 0; tag <= 30; tag++)
    assert.deepEqual(outcome(() => decode(Buffer.from([...(tag < 24 ? [0xc0 + tag] : [0xd8, tag]), 1]))), [0, 18, 24].includes(tag) ? VALID : INVALID('CBOR_TAG'), String(tag));
});
{
  const p256 = coseKey({ kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY', y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' });
  const key = (kty, crv) => () => coseJWK(new Map([...p256, [1, kty], [-1, crv]]));
  gives('an EC2 key', VALID, key(2, 1));
  for (const kty of [0, 1, 3, 4, 6, '2']) gives('EC2 members with key type ' + JSON.stringify(kty), INVALID('COSE_KEY'), key(kty, 1));
  for (const crv of [0, -1, 2]) gives('an EC2 key with curve ' + crv, INVALID('COSE_KEY'), key(2, crv));
}
test('comparison side: an empty array is written', () => {
  assert.equal(encodeBounded([]).toString('hex'), '80');
  assert.equal(encodeBounded({ a: [] }).toString('hex'), 'a1616180');
});
for (const count of [-1, 0.5]) gives('an array Proxy of length ' + count, INVALID('CBOR_ARRAY_LENGTH'),
  () => encodeBounded(new Proxy([], { get: (target, key) => key === 'length' ? count : Reflect.get(target, key) })));
gives('a JWK with an inherited private member', INVALID('COSE_KEY'), () => coseKey(Object.assign(Object.create({ priv: 'x' }), holderJWK)));
gives('a JWK with a private member that is not enumerable', INVALID('COSE_KEY'),
  () => coseKey(Object.defineProperty({ ...holderJWK }, 'priv', { value: 'x' })));
gives('a JWK with a short key outside the base64url alphabet', INVALID('COSE_KEY'), () => coseKey({ ...holderJWK, pub: '!' }));

// A credential without the grant has one result, also when the document to approve is refused.
{
  const saved = load('pqc-holder-approval'), signer = { certificate: bytes(saved.trust.certificate), issuerKey: new X509Certificate(bytes(saved.trust.certificate)).publicKey };
  for (const [id, document, reason] of [['no-grant', bytes(saved.documents.first), 'MDOC_HOLDER_APPROVAL_UNAUTHORIZED'],
    ['no-grant', 'text', 'MDOC_HOLDER_APPROVAL_UNAUTHORIZED'], ['granted', 'text', 'MDOC_DOCUMENT_BYTES']])
    gives(`${id} credential, document to approve as ${typeof document === 'string' ? 'text' : 'bytes'}`, INVALID(reason), () => {
      const credential = bytes(saved.credentials[id]), { profileID } = saved.base;
      const { holderPublicKey } = verifyIssuerSignedForApproval(credential, { ...signer, at: saved.base.stateTime });
      prepareHolderAuthentication(bytes(saved.base.sessionTranscript), { holderPublicKey, profileID, approvedSignatureInput: Buffer.from('input'), approvedDocument: { document },
        credentialCheck: { credential, profileID, ...signer, trustAnchorCertificate: bytes(saved.trust.trustAnchorCertificate), at: saved.base.stateTime } });
    });
}

// 8640000000000 seconds is the last time that a Date can hold. The order of the three times is checked first, so
// validUntil is past the end as soon as validFrom reaches it. A certificate that is not valid at validFrom comes before the text form.
const END = 8640000000000, TIME = 'MDOC_TIME', CERTIFICATE = 'MDOC_CERTIFICATE_VALIDITY';
for (const [signed, validFrom, validUntil, reason] of [[at, at, END, TIME], [at, at, END + 1, TIME], [at, END - 1, END, CERTIFICATE], [at, END, END + 1, TIME],
  [at, END + 1, END + 2, TIME], [END - 1, END - 1, END, CERTIFICATE], [END, END, END + 1, TIME], [END + 1, END + 1, END + 2, TIME]])
  gives(`issuance with signed ${signed}, validFrom ${validFrom} and validUntil ${validUntil}`, INVALID(reason), () => prepare({ signed, validFrom, validUntil }));
