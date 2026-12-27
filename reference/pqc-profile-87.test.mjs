import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, evaluateSignedDocument, PQ87_PROFILE, verifySigningCredential } from './base.mjs';
import { evaluatePresentedSignedDocument, prepareHolderAuthentication, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, encode, get, Tag } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { selectParameterSet, selectPqProfile } from './profiles.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const directory = new URL('../vectors/', import.meta.url);
const { trust, base, certificates, fixtures, tokens, cases } = JSON.parse(readFileSync(new URL('pqc-profile-87.json', directory)));
const bytes = value => Buffer.from(value, 'hex');
const certificate = name => bytes(certificates[name]);
const fixtureOf = name => fixtures.find(value => value.id === name);
const find = id => cases.find(entry => entry.id === 'pqc-profile-87-' + id);
const verifiers = { jwt: verifyPqStatusToken, cwt: verifyPqStatusCwt, identifiers: verifyPqIdentifierListCwt };
const evidenceOf = name => name === undefined ? undefined : name.endsWith('-jwt') ? tokens[name] : bytes(tokens[name]);
const other = name => name === 'ML-DSA-65' ? 'ML-DSA-87' : 'ML-DSA-65';
const parameters = { [BASE_PROFILE]: 'ML-DSA-65', [PQ87_PROFILE]: 'ML-DSA-87' };

// Run both complete entries and record what each policy callback receives.
function complete(entry, { resolve, ...changes } = {}) {
  const fixture = fixtureOf(entry.fixture), signature = bytes(fixture.signature), leaf = certificate(fixture.certificate);
  if (entry.wrongDocumentSignature) signature[signature.length - 1] ^= 1;
  const seen = {};
  const statusOptions = { selectedURI: trust.listURI, ...(entry.statusCertificate ? { externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, certificate: certificate(entry.statusCertificate),
    trustAnchorCertificate: certificate(entry.trustAnchor), authorize: () => true,
    ...(entry.statusTrustPoint ? { trustPoint: 'reference' } : {}) } } : {}) };
  const selected = Object.fromEntries(['profileID', 'historicalS2', 'statusReference', 'statusTrustPoint']
    .filter(name => entry[name] !== undefined).map(name => [name, entry[name]]));
  const options = { certificate: leaf, issuerKey: new X509Certificate(leaf).publicKey,
    trustAnchorCertificate: certificate(entry.trustAnchor), documentKeyMode: entry.documentKeyMode ?? base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence: evidenceOf(entry.token), ...selected,
    authorizeIssuer: facts => { seen.facts = facts; return { overall: 'VALID' }; },
    resolveStatus: request => { seen.request = request;
      return seen.decision = resolve ? resolve(request) : verifiers[entry.format](request, statusOptions); }, ...changes };
  const signed = [bytes(base.document), signature, bytes(fixture.credential)];
  const set = new X509Certificate(leaf).publicKey.asymmetricKeyType.slice(-2);
  const deviceSigned = bytes(entry.wrongHolder ? base.wrongDevice[set] : fixture.deviceSigned);
  const short = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });
  return { document: short(evaluateSignedDocument(...signed, options)),
    presented: short(evaluatePresentedSignedDocument(...signed, deviceSigned, bytes(base.sessionTranscript),
      { ...options, ...(entry.holderApproval ? { holderApproval: entry.holderApproval } : {}) })), seen };
}

for (const entry of cases) test('PQ profile with ML-DSA-87: ' + entry.id, () => {
  const { document, presented, seen } = complete(entry);
  assert.deepEqual(document, entry.documentExpected);
  assert.deepEqual(presented, entry.expected);
  if (entry.expected.overall !== 'VALID') return;
  const name = parameters[entry.profileID];
  for (const value of [seen.facts, seen.request]) {
    assert.equal(value.profileID, entry.profileID);
    assert.equal(value.statusAlgorithm, name);
    assert.deepEqual(value.trustAnchorCertificate, certificate(entry.trustAnchor));
  }
  assert.equal(seen.facts.msoValidity.signed, base.stateTime);
  assert.equal(seen.decision.algorithm, name);
});

test('a profile is selected only by its exact identifier', () => {
  assert.equal(selectPqProfile(BASE_PROFILE).name, 'ML-DSA-65');
  assert.equal(selectPqProfile(PQ87_PROFILE).name, 'ML-DSA-87');
  for (const value of ['constructor', '__proto__', 'toString', '', undefined, null, [PQ87_PROFILE],
    PQ87_PROFILE.toLowerCase(), PQ87_PROFILE + ' ', 'MDOC-SIGNING-PERSON-PQ-v2'])
    assert.equal(selectPqProfile(value), undefined);
  for (const value of ['constructor', '__proto__', 'ml-dsa-87', -50, ['ML-DSA-87'], 'ES256', undefined])
    assert.equal(selectParameterSet(value), undefined);
});

test('an identifier option that is not the signed text is a profile mismatch', () => {
  const entry = find('87-chain-jwt');
  for (const profileID of ['constructor', '__proto__', [PQ87_PROFILE], BASE_PROFILE, null]) {
    const { document, presented } = complete(entry, { profileID });
    for (const result of [document, presented]) assert.deepEqual(result, { overall: 'INVALID', reason: 'MDOC_PROFILE' });
  }
});

test('a caller-defined GOOD status needs the parameter set of the profile', () => {
  for (const entry of [find('87-chain-jwt'), find('65-chain-jwt')]) {
    const name = parameters[entry.profileID];
    for (const [algorithm, expected] of [[name, { overall: 'VALID' }],
      ...[other(name), 'ES256', undefined].map(value => [value, { overall: 'INVALID', reason: 'MDOC_PQC_STATUS_REQUIRED' }])]) {
      const { document, presented } = complete(entry, { resolve: () => ({ status: 'GOOD', overall: 'VALID', algorithm }) });
      assert.deepEqual(document, expected); assert.deepEqual(presented, expected);
    }
  }
});

test('a classical deadline in the past does not apply to the profile', () => {
  let calls = 0;
  const { document, presented } = complete(find('87-chain-jwt'), {
    classicalDeadlines: { 'ecdsa-p256': base.stateTime - 1 }, classicalCoverage: () => { calls++; } });
  for (const result of [document, presented]) assert.deepEqual(result, { overall: 'VALID' });
  assert.equal(calls, 0);
});

test('only the request selects the parameter set of a status token', () => {
  for (const format of ['jwt', 'cwt', 'identifiers']) for (const set of [65, 87]) {
    const name = 'ML-DSA-' + set, option = other(name);
    const verify = (statusAlgorithm, evidence, options = {}) => verifiers[format]({ evidence: evidenceOf(`${evidence}-${format}`),
      reference: { uri: trust.listURI, ...(format === 'identifiers' ? { id: Buffer.from([1]) } : { idx: 1 }) }, issuer: trust.issuer,
      certificate: certificate(`issuer-${set}-under-${set}`), stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      statusAlgorithm }, { selectedURI: trust.listURI, ...options });
    assert.deepEqual(verify(name, 'issuer-' + set), { status: 'GOOD', overall: 'VALID', algorithm: name });
    for (const value of [option, 'ES256', name.toLowerCase(), 'constructor', '__proto__', [name], set === 65 ? -49 : -50, undefined])
      assert.equal(verify(value, 'issuer-' + set, { statusAlgorithm: name }).status, 'INVALID');
    assert.equal(verify(option, `issuer-${set}-named-${152 - set}`).status, 'INVALID');
    assert.equal(verify(name, `issuer-${set}-named-${152 - set}`).status, 'INVALID');
  }
});

test('holder proof preparation takes the parameter set from the profile', () => {
  const transcript = bytes(base.sessionTranscript);
  const keys = { [BASE_PROFILE]: generateKeyPairSync('ml-dsa-65'), [PQ87_PROFILE]: generateKeyPairSync('ml-dsa-87') };
  for (const profileID of [BASE_PROFILE, PQ87_PROFILE]) {
    const { publicKey, privateKey } = keys[profileID];
    const proof = prepareHolderAuthentication(transcript, { holderPublicKey: publicKey, profileID, credentialCheck: 'NOT_CHECKED' });
    const { deviceAuth } = Object.fromEntries(decode(proof.finish(sign(null, proof.tbs, privateKey))));
    assert.equal(decode(deviceAuth.get('deviceSignature')[0]).get(1), profileID === BASE_PROFILE ? -49 : -50);
    assert.throws(() => prepareHolderAuthentication(transcript, { holderPublicKey: publicKey,
      profileID: profileID === BASE_PROFILE ? PQ87_PROFILE : BASE_PROFILE }), { code: 'MDOC_HOLDER_PQC_REQUIRED', overall: 'INVALID' });
    for (const value of ['constructor', '__proto__', [profileID], 'MDOC-SIGNING-PERSON-PQ-v2'])
      assert.throws(() => prepareHolderAuthentication(transcript, { holderPublicKey: publicKey, profileID: value }),
        { code: 'MDOC_HOLDER_PROFILE_UNSUPPORTED', overall: 'UNSUPPORTED' });
  }
  // The default profile stays v3.
  assert.throws(() => prepareHolderAuthentication(transcript, { holderPublicKey: keys[PQ87_PROFILE].publicKey }),
    { code: 'MDOC_HOLDER_PQC_REQUIRED' });
});

test('the direct holder entry applies the selected profile', () => {
  const verify = (name, options) => {
    const fixture = fixtureOf(name), leaf = certificate(fixture.certificate);
    return verifyHolderAuthentication(bytes(fixture.deviceSigned), bytes(fixture.credential), { certificate: leaf,
      issuerKey: new X509Certificate(leaf).publicKey, at: base.stateTime, sessionTranscript: bytes(base.sessionTranscript), ...options });
  };
  const selected = { profileID: PQ87_PROFILE };
  assert(verify('87-chain', selected).holderProof);
  assert.throws(() => verify('87-chain'), { code: 'MDOC_HOLDER_PROFILE', overall: 'INVALID' });
  assert.throws(() => verify('87-chain', { ...selected, historicalS2: 'DEFERRED_V2' }), { code: 'MDOC_HISTORICAL_S2_MODE', overall: 'UNSUPPORTED' });
  for (const name of ['87-other-issuer', '87-other-holder', '87-identifier-on-other-chain'])
    assert.throws(() => verify(name, selected), { code: 'MDOC_HOLDER_PQC_REQUIRED', overall: 'INVALID' });
  for (const name of ['65-other-issuer', '65-other-holder', '65-identifier-on-other-chain'])
    assert.throws(() => verify(name), { code: 'MDOC_HOLDER_PQC_REQUIRED', overall: 'INVALID' });
});

// Every credential of every other corpus, with the two profiles. A caller-defined status function
// answers GOOD for the requested parameter set, so only the credential decides.
test('no credential of another profile is VALID with the ML-DSA-87 profile', () => {
  const count = { selected: 0, control: 0 };
  for (const file of readdirSync(directory).filter(name => name.startsWith('pqc-') && name !== 'pqc-profile-87.json').sort()) {
    const corpus = JSON.parse(readFileSync(new URL(file, directory))), strings = new Set();
    (function walk(value) {
      if (typeof value === 'string') { if (value.length > 4000 && /^(?:[0-9a-f]{2})+$/.test(value)) strings.add(value); }
      else if (value && typeof value === 'object') Object.values(value).forEach(walk);
    })(corpus);
    const roots = [], credentials = [];
    for (const value of strings) {
      const input = bytes(value);
      try { const parsed = new X509Certificate(input); if (parsed.ca && parsed.subject === parsed.issuer) roots.push(input); continue; }
      catch { /* Not a certificate. */ }
      try { if (decode(input).has('issuerAuth') && !input.includes(PQ87_PROFILE)) credentials.push(input); } catch { /* Not a credential. */ }
    }
    for (const credential of credentials) for (const trustAnchorCertificate of roots) {
      const auth = get(decode(credential), 'issuerAuth');
      let chain;
      try { chain = decode(auth[0]).get(33) ?? auth[1].get(33); } catch { continue; }
      const leaf = Array.isArray(chain) ? chain[0] : chain;
      let issuerKey;
      try { issuerKey = new X509Certificate(leaf).publicKey; } catch { continue; }
      const evaluate = profileID => {
        const at = corpus.base?.stateTime ?? corpus.stateTime ?? 1795710000;
        try {
          return verifySigningCredential(credential, { certificate: leaf, issuerKey, trustAnchorCertificate, profileID,
            stateTime: at, knowledgeTime: at, authorizeIssuer: () => ({ overall: 'VALID' }),
            resolveStatus: ({ statusAlgorithm }) => ({ status: 'GOOD', overall: 'VALID', algorithm: statusAlgorithm }) }).overall;
        } catch (error) { return validationFailure(error)?.overall ?? 'INVALID'; }
      };
      assert.notEqual(evaluate(PQ87_PROFILE), 'VALID', file);
      count.selected++;
      if (evaluate(BASE_PROFILE) === 'VALID') count.control++;
    }
  }
  // The control shows that the same calls do accept v3 credentials.
  assert(count.selected >= 100 && count.control >= 50, JSON.stringify(count));
});

const at = base.stateTime;
test('a status list of the maximum size fits a token with an ML-DSA-87 signature', () => {
  const key = generateKeyPairSync('ml-dsa-87');
  // The default mode pins the certificate and does not check its signature, so the saved
  // certificate can carry the key of this test.
  const signerDER = certificate('issuer-87-under-87');
  const raw = publicKey => Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url');
  const offset = signerDER.indexOf(raw(new X509Certificate(signerDER).publicKey));
  assert(offset > 0);
  raw(key.publicKey).copy(signerDER, offset);
  const verify = (format, evidence) => verifiers[format]({ evidence, reference: { uri: trust.listURI, idx: 1 }, issuer: trust.issuer,
    certificate: signerDER, stateTime: at, knowledgeTime: at, statusAlgorithm: 'ML-DSA-87' }, { selectedURI: trust.listURI }).status;
  const part = value => Buffer.from(value).toString('base64url');
  const jwt = (list, pad = 0) => {
    const claims = { iss: trust.listURI, sub: trust.listURI, iat: at, exp: at + 300, ttl: 300,
      status_list: { bits: 1, lst: part(deflateSync(list)) }, ...(pad ? { pad: 'x'.repeat(pad) } : {}) };
    const input = part(JSON.stringify({ alg: 'ML-DSA-87', typ: 'statuslist+jwt' })) + '.' + part(JSON.stringify(claims));
    return input + '.' + part(sign(null, Buffer.from(input), key.privateKey));
  };
  const cwt = (list, pad = 0) => {
    const header = encode(new Map([[1, -50], [16, 'application/statuslist+cwt']]));
    const claims = encode(new Map([[1, trust.listURI], [2, trust.listURI], [4, at + 300], [6, at], [65534, 300],
      [65533, new Map([['bits', 1], ['lst', deflateSync(list)]])], ...(pad ? [['pad', Buffer.alloc(pad)]] : [])]));
    return encode(new Tag(18, [header, new Map(), claims, sign(null, encode(['Signature1', header, Buffer.alloc(0), claims]), key.privateKey)]));
  };
  // Random bytes do not compress, so the token has its largest size for the list.
  const list = randomBytes(1024 * 1024); list[0] = 0;
  const limit = 2 * 1024 * 1024;
  for (const [format, build] of [['jwt', jwt], ['cwt', cwt]]) {
    const largest = build(list);
    assert(largest.length < limit);
    assert.equal(verify(format, largest), 'GOOD');
    assert.equal(verify(format, build(Buffer.concat([list, Buffer.from([0])]))), 'INVALID');
    // The padding claim brings the token to the exact limit; one more byte passes it.
    let pad = Math.floor((limit - largest.length) * (format === 'jwt' ? 0.75 : 1)) - 40;
    while (build(list, pad + 1).length <= limit) pad++;
    assert(limit - build(list, pad).length <= 1);
    assert.equal(verify(format, build(list, pad)), 'GOOD');
    assert.equal(verify(format, build(list, pad + 1)), 'INVALID');
  }
});
