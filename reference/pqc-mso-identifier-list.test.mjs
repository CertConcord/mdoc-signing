import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { decode, encode, get, Tag, unembed } from './cbor.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const { trust, base, tokens, fixtures, cases } = JSON.parse(readFileSync(
  new URL('../vectors/pqc-mso-identifier-list.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const rootDER = bytes(trust.trustAnchorCertificate), intermediateDER = bytes(trust.intermediateCertificate);
const find = id => cases.find(entry => entry.id === 'pqc-mso-identifier-list-' + id);
const credentialOf = entry => fixtures.find(value => value.id === entry.fixture);
const signedReference = entry => Object.fromEntries(unembed(decode(
  get(decode(bytes(credentialOf(entry).credential)), 'issuerAuth')[2])).get('status').get('identifier_list'));
const selected = { statusReference: 'MSO_IDENTIFIER_LIST', statusTrustPoint: 'MSO' };

// Run both complete entries. Each returns its result, the status, the status requests and the policy calls.
function complete(entry, selection = selected, observe = () => {}) {
  const fixture = credentialOf(entry), certificate = bytes(fixture.certificate);
  let status, requests, calls;
  const statusOptions = { selectedURI: trust.listURI, ...(entry.mode === 'default' ? {} : {
    externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer,
      trustAnchorCertificate: rootDER, certificateSource: 'x5chain', trustPoint: 'reference',
      ...(entry.mode === 'shared-intermediate' ? { sharedIntermediateCertificate: intermediateDER } : {}),
      authorize: () => { calls++; return !entry.denyStatusIssuer; } } }) };
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: entry.knowledgeTime ?? base.knowledgeTime,
    statusEvidence: bytes(tokens[entry.token]), ...selection,
    authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer ? 'VALID' : 'INVALID' }),
    resolveStatus: request => {
      requests.push({ ...request.reference });
      const result = verifyPqIdentifierListCwt(request, statusOptions);
      status = result.status;
      observe(request);
      return result;
    } };
  const signed = [bytes(base.document), bytes(fixture.signature), bytes(fixture.credential)];
  return [
    () => evaluateSignedDocument(...signed, options),
    () => evaluatePresentedSignedDocument(...signed, bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ].map(evaluate => {
    status = undefined; requests = []; calls = 0;
    const { overall, reason } = evaluate();
    return { result: { overall, ...(reason ? { reason } : {}) }, status, requests, calls };
  });
}

for (const entry of cases) test('PQ MSO identifier list: ' + entry.id, () => {
  for (const { result, status, requests, calls } of complete(entry)) {
    assert.deepEqual(result, entry.expected);
    assert.equal(status, entry.status);
    // Only a well-formed selected reference reaches the callback, and it is the signed one.
    assert.deepEqual(requests, entry.status ? [signedReference(entry)] : []);
    assert.equal(calls, entry.authorizeCalls);
  }
  for (const { result, calls } of complete(entry, { statusReference: 'MSO' })) {
    assert.deepEqual(result, entry.withStatusList);
    assert.equal(calls, 0);
  }
  for (const { requests } of complete(entry, {})) assert(requests.every(reference => !Object.hasOwn(reference, 'id')));
});

test('the identifier list needs the exact option value, and a trust point its own option', () => {
  for (const statusReference of ['mso_identifier_list', 'identifier_list', 'MSO_STATUS_LIST', ['MSO_IDENTIFIER_LIST'], ['MSO'], true])
    for (const { result, requests } of complete(find('empty'), { statusReference })) {
      assert.deepEqual(result, { overall: 'UNSUPPORTED', reason: 'MDOC_STATUS_REFERENCE_MODE' });
      assert.equal(requests.length, 0);
    }
  for (const { result, requests } of complete(find('trust-point'), { statusReference: 'MSO_IDENTIFIER_LIST' })) {
    assert.deepEqual(result, { overall: 'UNSUPPORTED', reason: 'MDOC_MSO_STATUS_UNSUPPORTED' });
    assert.equal(requests.length, 0);
  }
});

const issuerDER = bytes(credentialOf(find('empty')).certificate);
const direct = (evidence, reference, { calls = [], authorize = () => true } = {}, verify = verifyPqIdentifierListCwt) =>
  verify({ evidence, reference: { uri: trust.listURI, ...reference }, issuer: trust.issuer, certificate: issuerDER,
    trustAnchorCertificate: rootDER, stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' },
  { selectedURI: trust.listURI, externalStatusIssuer: { identity: trust.statusIssuer, documentIssuer: trust.issuer,
    trustAnchorCertificate: rootDER, certificateSource: 'x5chain',
    authorize: facts => { calls.push(facts); return authorize(facts); } } }).status;
const { id } = signedReference(find('empty'));

test('identifier list and status list entries refuse the reference and token of each other', () => {
  const list = bytes(tokens.listed), statusList = bytes(tokens['status-list-token']);
  assert.equal(direct(list, { id }), 'REVOKED');
  assert.equal(direct(statusList, { idx: 8 }, {}, verifyPqStatusCwt), 'GOOD');
  const calls = [];
  for (const [evidence, reference, verify] of [
    [list, { idx: 8 }, verifyPqStatusCwt], [list, { id }, verifyPqStatusCwt], [statusList, { id }, verifyPqStatusCwt],
    [list, { idx: 8 }], [statusList, { id }], [statusList, { idx: 8 }], [tokens.listed, { id }],
    [tokens.listed, { id }, verifyPqStatusToken]])
    assert.equal(direct(evidence, reference, { calls }, verify), 'INVALID');
  for (const value of [undefined, null, '', id.toString('hex'), Buffer.alloc(0), [...id], { ...id }])
    assert.equal(direct(list, { id: value }, { calls }), 'INVALID');
  assert.equal(calls.length, 0);
  assert.equal(direct(undefined, { id }), 'MISSING');
  assert.equal(direct(undefined, { id: Buffer.alloc(0) }), 'INVALID');
});

test('a callback that changes its identifier changes no result', () => {
  for (const name of ['listed', 'empty', 'listed'])
    for (const { result } of complete(find(name), selected, request => request.reference.id.fill(0)))
      assert.deepEqual(result, find(name).expected);
  const changed = Buffer.from(id);
  assert.equal(direct(bytes(tokens.listed), { id: changed }, { authorize: () => { changed.fill(0); return true; } }), 'REVOKED');
  assert(!changed.equals(id));
});

test('byte string keys need the decoder option and stay in the one selected map', () => {
  const inside = bytes('a16178a141ffa0'), other = bytes('a16179a141ffa0'), nested = bytes('a16178a141ffa141fea0');
  const refused = { message: /CBOR_MAP_KEY/ };
  for (const input of [inside, other, nested]) assert.throws(() => decode(input), refused);
  const option = { byteStringKeysAt: ['x'] };
  assert.deepEqual([...decode(inside, option).get('x').keys()], [bytes('ff')]);
  for (const input of [other, nested, bytes('a141ffa0'), bytes('81a16178a141ffa0')])
    assert.throws(() => decode(input, option), refused);
  assert.deepEqual([...decode(bytes('a241ffa041fea0'), { byteStringKeysAt: [] }).keys()], [bytes('ff'), bytes('fe')]);
  assert.throws(() => decode(bytes('a241ffa041ffa0'), { byteStringKeysAt: [] }), { message: /CBOR_DUPLICATE/ });
});

test('an identifier list past the item limit is INVALID', () => {
  const signer = generateKeyPairSync('ml-dsa-65'), spki = key => key.export({ type: 'spki', format: 'der' });
  // Without an external issuer the entry pins the certificate, so the saved leaf can carry the test key.
  const certificate = Buffer.from(issuerDER);
  spki(signer.publicKey).copy(certificate, certificate.indexOf(spki(new X509Certificate(certificate).publicKey)));
  const head = Buffer.from([0xb9, 0, 0]), count = 49992;
  const evaluate = (entries, wanted) => {
    head.writeUInt16BE(entries, 1);
    const identifiers = Buffer.alloc(entries * 6);
    for (let i = 0; i < entries; i++) { identifiers[i * 6] = 0x44; identifiers.writeUInt32BE(i, i * 6 + 1); identifiers[i * 6 + 5] = 0xa0; }
    const claims = encode(new Map([[1, trust.listURI], [2, trust.listURI], [4, base.stateTime + 290], [6, base.stateTime - 10], [65534, 300]]));
    // Append claim 65530 to the five encoded claims.
    const payload = Buffer.concat([Buffer.from([0xa6]), claims.subarray(1), encode(65530),
      Buffer.from([0xa1]), encode('identifiers'), head, identifiers]);
    const header = encode(new Map([[1, -49], [16, 'application/identifierlist+cwt']]));
    const evidence = encode(new Tag(18, [header, new Map(), payload,
      sign(null, encode(['Signature1', header, Buffer.alloc(0), payload]), signer.privateKey)]));
    return verifyPqIdentifierListCwt({ evidence, reference: { uri: trust.listURI, id: wanted }, issuer: trust.issuer, certificate,
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, { selectedURI: trust.listURI }).status;
  };
  // Each entry is two items. The other 15 are the claims set, its five other claims and the list around the entries.
  assert.equal(15 + 2 * count, 99999);
  assert.equal(evaluate(count, bytes('0000c347')), 'REVOKED');
  assert.equal(evaluate(count, bytes('0000c348')), 'GOOD');
  assert.equal(evaluate(count + 1, bytes('00000000')), 'INVALID');
});
