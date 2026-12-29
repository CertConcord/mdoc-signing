import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument, inspectIssuerSigned, issueIssuerSigned, SIGNING_NAMESPACE,
  verifyDocumentSignature, verifyIssuerSigned } from './base.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, embedded, encode, get, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { base, trust, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-mso-extensions.json', import.meta.url)));
// superseded.json has the results of the entries with a profile that a later rule changed.
const changed = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries.filter(value => value.file === 'vectors/pqc-mso-extensions.json');
const nowOf = entry => changed.find(value => value.id === entry.id)?.now ?? {};
const bytes = hex => Buffer.from(hex, 'hex');
const find = id => cases.find(entry => entry.id === 'pqc-mso-extension-' + id);
const certificate = bytes(base.certificate), leaf = new X509Certificate(certificate);
const root = new X509Certificate(bytes(trust.rootCertificate));
const extension = { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_EXTENSION_UNSUPPORTED' };
const malformed = { overall: 'INVALID', reason: 'MDOC_FIELDS' };
function outcome(run) {
  try { run(); return { outcome: 'RETURNED' }; }
  catch (error) {
    const failure = validationFailure(error);
    assert(failure, error);
    return { overall: failure.overall, reason: failure.reason };
  }
}
// Run both complete entries and require that callbacks run only for a valid credential.
function complete(entry, trustAnchorCertificate = root.raw) {
  const document = bytes(base.document), signature = bytes(entry.signature), credential = bytes(entry.credential);
  let callbacks = 0;
  const options = { certificate, issuerKey: leaf.publicKey, trustAnchorCertificate,
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: base.statusEvidence,
    authorizeIssuer: facts => { callbacks++; return { overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }; },
    resolveStatus: request => { callbacks++; return verifyPqStatusToken(request, { selectedURI: trust.statusURI }); } };
  return [
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential,
      bytes(base.deviceSigned), bytes(base.transcript), options),
  ].map(evaluate => {
    callbacks = 0;
    const { overall, reason } = evaluate();
    assert.equal(callbacks, overall === 'VALID' ? 2 : 0);
    return { overall, ...(reason ? { reason } : {}) };
  });
}

for (const entry of cases) test('PQ MSO extension members: ' + entry.id, () => {
  assert(leaf.verify(root.publicKey) && root.verify(root.publicKey));
  const credential = bytes(entry.credential), auth = get(decode(credential), 'issuerAuth');
  assert.equal(verify(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), leaf.publicKey, auth[3]),
    entry.issuerSignatureValid);
  const publicKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), type: 'spki', format: 'der' });
  assert(verifyDocumentSignature(bytes(entry.signature), bytes(base.document), { credential, publicKey }));
  for (const actual of complete(entry)) assert.deepEqual(actual, nowOf(entry).expected ?? entry.expected);

  const options = { issuerKey: leaf.publicKey, certificate, at: base.stateTime };
  assert.deepEqual(outcome(() => verifyIssuerSigned(credential, options)), entry.standalone);
  assert.deepEqual(outcome(() => verifyHolderAuthentication(bytes(base.deviceSigned), credential,
    { ...options, sessionTranscript: bytes(base.transcript) })), nowOf(entry).holder ?? entry.standalone);
  assert.deepEqual(outcome(() => inspectIssuerSigned(credential, { issuerKey: leaf.publicKey, certificate })),
    entry.inspection ?? entry.standalone);
});

test('an MSO extension precedes the certificate path check of the complete entries', () => {
  for (const actual of complete(find('none'), certificate))
    assert.deepEqual(actual, { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' });
  for (const actual of complete(find('authorized-namespaces'), certificate)) assert.deepEqual(actual, extension);
});

test('MSO member shapes separate extensions from malformed maps', () => {
  const at = base.stateTime, map = value => new Map(Object.entries(value));
  const [issuer, holder] = [0, 1].map(() => generateKeyPairSync('ml-dsa-65'));
  // The standalone entry pins the certificate without a path, so the saved leaf can carry the test key.
  const spki = key => key.export({ type: 'spki', format: 'der' }), signer = Buffer.from(certificate);
  spki(issuer.publicKey).copy(signer, signer.indexOf(spki(leaf.publicKey)));
  const issued = decode(issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: { name: 'Fixture' } },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate: signer, privateKey: issuer.privateKey,
    signed: at, validFrom: at, validUntil: at + 60 }));
  const auth = get(issued, 'issuerAuth'), payload = auth[2];
  const result = change => {
    const mso = unembed(decode(payload));
    change(mso);
    auth[2] = encode(embedded(mso));
    auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), issuer.privateKey);
    return outcome(() => verifyIssuerSigned(encode(issued), { issuerKey: issuer.publicKey, certificate: signer, at }));
  };
  const member = (name, value) => result(mso => mso.get('deviceKeyInfo').set(name, value));
  const authorizations = value => member('keyAuthorizations', map(value));
  assert.deepEqual(result(() => {}), { outcome: 'RETURNED' });
  for (const actual of [
    authorizations({ nameSpaces: ['a'], dataElements: map({ b: ['x', 'x'] }), other: 1 }),
    authorizations({ nameSpaces: [''], dataElements: map({ b: [''] }) }),
    member('keyInfo', new Map([[-(2n ** 64n), 1], [2n ** 64n - 1n, 1]])),
    result(mso => mso.set('', 1)),
  ]) assert.deepEqual(actual, extension);
  for (const actual of [
    ...[null, [], 'a'].map(value => member('keyAuthorizations', value)),
    member('keyAuthorizations', new Map([[1, 'a']])),
    ...[null, 'a', [], [1], map({ a: 1 })].map(nameSpaces => authorizations({ nameSpaces })),
    ...[null, ['a'], new Map(), new Map([[1, ['x']]]), map({ a: [] }), map({ a: [1] }), map({ a: 'x' })]
      .map(dataElements => authorizations({ dataElements })),
    ...[null, [], 1].map(value => member('keyInfo', value)),
    member('keyInfo', new Map([[-1, 1], ['a', 1]])),
    member(1, null),
    result(mso => mso.get('validityInfo').set(1, null)),
    result(mso => mso.delete('valueDigests')),
    result(mso => mso.get('deviceKeyInfo').delete('deviceKey')),
    result(mso => mso.get('validityInfo').delete('signed')),
  ]) assert.deepEqual(actual, malformed);
  // The date check still covers every known validityInfo member.
  for (const name of ['signed', 'validFrom', 'validUntil', 'expectedUpdate'])
    assert.deepEqual(result(mso => mso.get('validityInfo').set(name, 'fixture')),
      { overall: 'INVALID', reason: 'MDOC_TIME' });
});
