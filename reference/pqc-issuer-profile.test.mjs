import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { readFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareIssuerSigned, SIGNING_NAMESPACE, verifySigningCredential } from './base.mjs';
import { coseJWK, decode, get, unembed } from './cbor.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const { base, profiles, cases } = load('pqc-issuer-profile'), bytes = value => Buffer.from(value, 'hex');
const { stateTime, knowledgeTime, signed, validFrom, validUntil } = base;
const spki = key => key.export({ type: 'spki', format: 'der' });
const outcome = call => { try { call(); } catch (error) { return { overall: error.overall, reason: error.code }; } return { overall: 'VALID' }; };
const reference = value => value && { ...value, ...(value.id ? { id: bytes(value.id) } : {}),
  ...(value.certificate ? { certificate: bytes(value.certificate) } : {}) };
const msoOf = credential => unembed(decode(get(decode(credential), 'issuerAuth')[2]));
const namespacesOf = credential => new Map([...get(decode(credential), 'nameSpaces')].map(([name, items]) => [name, new Map(items.map(item => {
  const value = unembed(item);
  return [value.get('elementIdentifier'), value.get('elementValue')];
}))]));
// The inputs of issuance: the claims and the holder key as the credential has them.
function optionsOf(entry, source = profiles, time = { signed, validFrom, validUntil }) {
  const credential = bytes(entry.credential), certificate = id => bytes(source[entry.profile].certificates[id]);
  const options = { ...time, namespaces: namespacesOf(credential), certificate: certificate(entry.certificate),
    holderJWK: coseJWK(get(msoOf(credential), 'deviceKeyInfo').get('deviceKey')) };
  if (entry.certificateChain) options.certificateChain = entry.certificateChain.map(certificate);
  for (const name of ['statusList', 'identifierList']) if (entry[name]) options[name] = reference(entry[name]);
  if (entry.holderApproval) options.holderApproval = entry.holderApproval;
  return options;
}
const find = id => cases.find(entry => entry.id === 'pqc-issuer-profile-' + id);

for (const entry of cases) test('PQ issuer profile: ' + entry.id, () => {
  const options = optionsOf(entry), { profileID, certificates, issuer } = profiles[entry.profile];
  const statusReference = entry.statusList ? 'MSO' : entry.identifierList ? 'MSO_IDENTIFIER_LIST' : undefined;
  for (const time of [{ stateTime, knowledgeTime, expected: entry.expected }, ...entry.times ?? []]) assert.deepEqual(outcome(() => verifySigningCredential(bytes(entry.credential), {
    profileID, statusReference, stateTime: time.stateTime, knowledgeTime: time.knowledgeTime,
    certificate: options.certificate, issuerKey: new X509Certificate(options.certificate).publicKey, trustAnchorCertificate: bytes(certificates.root),
    authorizeIssuer: facts => ({ overall: facts.issuer === issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => ({ status: 'GOOD', overall: 'VALID', algorithm: request.statusAlgorithm }) })), time.expected);
  // Without a profile, issuance accepts the same inputs, except a chain that it refuses itself. With a profile, no bytes to sign
  // are returned for a refused input.
  assert.deepEqual(outcome(() => prepareIssuerSigned(options)), entry.plain ?? { overall: 'VALID' });
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...options, profileID })), entry.issuance ?? entry.expected);
});

test('PQ issuer profile: issueIssuerSigned refuses before it signs', () => {
  const original = crypto.sign;
  let calls = 0;
  crypto.sign = (...values) => { calls++; return original(...values); };
  syncBuiltinESMExports();
  try {
    for (const entry of cases.filter(value => value.certificate === 'leaf' && !value.id.endsWith('-document-key-issuer') &&
      !value.id.endsWith('-order-collision-status'))) {
      // Without a chain, issuance does not check the signature of the certificate, so a test key can take the place of the saved one.
      const { profileID } = profiles[entry.profile], options = optionsOf(entry), key = generateKeyPairSync(entry.profile === 'v3' ? 'ml-dsa-65' : 'ml-dsa-87');
      const old = spki(new X509Certificate(options.certificate).publicKey);
      spki(key.publicKey).copy(options.certificate, options.certificate.indexOf(old));
      const expected = entry.issuance ?? entry.expected;
      calls = 0;
      assert.deepEqual(outcome(() => issueIssuerSigned({ ...options, privateKey: key.privateKey, profileID })), expected, entry.id);
      assert.equal(calls, expected.overall === 'VALID' ? 1 : 0, entry.id);
      assert.deepEqual(outcome(() => issueIssuerSigned({ ...options, privateKey: key.privateKey })), { overall: 'VALID' }, entry.id);
      assert.equal(calls, expected.overall === 'VALID' ? 2 : 1, entry.id);
    }
  } finally { crypto.sign = original; syncBuiltinESMExports(); }
});

// These saved credentials have every option of issuance, and the complete entries accept them in the test of that file.
test('PQ issuer profile: every accepted form of issuance is accepted with its profile', () => {
  const { base: time, profiles: source, cases: saved } = load('pqc-issuer-preparation');
  const issued = saved.filter(entry => entry.credential);
  assert(issued.some(entry => entry.holderApproval && entry.statusList) && issued.some(entry => entry.identifierList?.certificate));
  for (const entry of issued) {
    const options = optionsOf(entry, source, { signed: time.signed, validFrom: time.validFrom, validUntil: time.validUntil });
    assert.deepEqual(outcome(() => prepareIssuerSigned({ ...options, profileID: source[entry.profile].profileID })), { overall: 'VALID' }, entry.id);
  }
});

test('PQ issuer profile: only the two post-quantum profiles are selected', () => {
  const options = optionsOf(find('v3-control')), refused = { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' };
  for (const profileID of ['MDOC-SIGNING-PERSON-PQ-v2', 'MDOC-SIGNING-PERSON-DEVICE-v2', 'MDOC-SIGNING-PERSON-ASSOCIATED-v2', 'other', '', null, false, 0, [BASE_PROFILE], Object(BASE_PROFILE), BASE_PROFILE.toLowerCase()]) {
    assert.deepEqual(outcome(() => prepareIssuerSigned({ ...options, profileID })), refused);
    // The profile is judged before the claims and the certificate.
    assert.deepEqual(outcome(() => prepareIssuerSigned({ namespaces: null, profileID })), refused);
  }
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...options, profileID: PQ87_PROFILE })), { overall: 'INVALID', reason: 'MDOC_PROFILE' });
  assert.deepEqual(outcome(() => prepareIssuerSigned({ ...options, profileID: undefined, namespaces: { [SIGNING_NAMESPACE]: { x: 1 } } })), { overall: 'VALID' });
});
