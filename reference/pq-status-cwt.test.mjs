import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verify, X509Certificate } from 'node:crypto';
import { decode, encode, Tag } from './cbor.mjs';
import { evaluateSignedDocument } from './base.mjs';
import { evaluatePresentedSignedDocument } from './holder-auth.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name + '.json', import.meta.url)));
const corpus = load('pq-status-cwt');
const { trust, base } = corpus;
const bytes = value => Buffer.from(value, 'hex');
const fixtures = new Map(corpus.fixtures.map(value => [value.id, value]));
const entry = name => corpus.cases.find(value => value.id === 'pq-status-cwt-' + name);
const good = { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' };
const invalid = { status: 'INVALID', overall: 'INVALID' };
const rootDER = bytes(trust.trustAnchorCertificate), intermediateDER = bytes(trust.intermediateCertificate);

// Read the COSE_Sign1 fields without the verifier: skip the outer tags, then rebuild the signed bytes.
function mathematics(vector, certificate) {
  let token = bytes(vector.statusEvidence);
  if (token[0] === 0xd8) token = token.subarray(2);
  if ([0xd1, 0xd2].includes(token[0])) token = token.subarray(1);
  const [header, , payload, signature] = decode(token, { allowTrailing: true }).value;
  return verify(null, encode(['Signature1', header, Buffer.alloc(0),
    vector.detachedPayload ? bytes(vector.detachedPayload) : payload]),
  new X509Certificate(certificate).publicKey, signature);
}

function statusOptions(vector, calls = []) {
  const { fixture: { certificate }, mode } = vector;
  const options = { selectedURI: trust.statusURI, selectedAudience: trust.selectedAudience };
  if (mode === 'default') return options;
  const shared = mode === 'shared-intermediate';
  return { ...options, externalStatusIssuer: {
    identity: trust.statusIssuer, documentIssuer: trust.issuer,
    certificate: bytes(vector.statusCertificate), trustAnchorCertificate: rootDER,
    ...(shared ? { sharedIntermediateCertificate: intermediateDER } : {}),
    authorize: facts => {
      calls.push(facts);
      return !vector.denyStatusIssuer && facts.statusIssuer === trust.statusIssuer &&
        facts.documentIssuer === trust.issuer && facts.statusURI === trust.statusURI &&
        facts.documentCertificate.equals(bytes(certificate)) &&
        facts.statusCertificate.equals(bytes(vector.statusCertificate)) &&
        (!shared || facts.intermediateCertificate.equals(intermediateDER));
    },
  } };
}
const select = value => ({ stateTime: corpus.stateTime, knowledgeTime: corpus.knowledgeTime,
  ...value, fixture: fixtures.get(value.fixture) });
const request = (vector, changes = {}) => ({ evidence: bytes(vector.statusEvidence),
  reference: corpus.reference, certificate: bytes(vector.fixture.certificate),
  stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
  statusAlgorithm: 'ML-DSA-65', ...changes });

for (const value of corpus.cases) test('CWT status token: ' + value.id, () => {
  const vector = select(value), { fixture } = vector;
  const certificate = bytes(fixture.certificate);
  const calls = [];
  assert.equal(mathematics(vector, vector.statusCertificate ? bytes(vector.statusCertificate) : certificate),
    value.nativeMath);
  let decision;
  const options = {
    certificate, issuerKey: new X509Certificate(certificate).publicKey,
    trustAnchorCertificate: rootDER, profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: vector.stateTime, knowledgeTime: vector.knowledgeTime,
    statusEvidence: bytes(vector.statusEvidence),
    authorizeIssuer: facts => ({ overall: facts.issuer === trust.issuer &&
      facts.purpose === 'DOCUMENT_SIGN' && facts.certificate.equals(certificate) ? 'VALID' : 'INVALID' }),
    resolveStatus: facts => (decision = verifyPqStatusCwt(facts, statusOptions(vector, calls))),
  };
  for (const evaluate of [
    () => evaluateSignedDocument(bytes(base.document), bytes(fixture.signature),
      bytes(fixture.credential), options),
    () => evaluatePresentedSignedDocument(bytes(base.document), bytes(fixture.signature),
      bytes(fixture.credential), bytes(base.deviceSigned), bytes(base.sessionTranscript), options),
  ]) {
    decision = undefined;
    const actual = evaluate();
    assert.equal(decision?.status, value.status);
    assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) },
      value.expected);
  }
  if (vector.mode === 'default')
    assert.equal(verifyPqStatusCwt(request(vector), statusOptions(vector)).status, value.status);
  // The policy sees only a token whose signature and claims already passed.
  else assert.equal(calls.length, value.status === 'GOOD' || value.denyStatusIssuer ? 2 : 0);
});

test('the caller selects the status token format and neither entry falls back', () => {
  const jwt = load('pq-status-token'), selected = select(entry('media-type'));
  const jwtRequest = { evidence: jwt.cases[0].evidence, reference: jwt.reference,
    certificate: bytes(jwt.certificate), stateTime: jwt.stateTime, knowledgeTime: jwt.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65' };
  const jwtOptions = { selectedURI: jwt.selectedURI };
  assert.deepEqual(verifyPqStatusToken(jwtRequest, jwtOptions), good);
  assert.deepEqual(verifyPqStatusCwt(request(selected), statusOptions(selected)), good);
  assert.deepEqual(verifyPqStatusToken(request(selected), statusOptions(selected)), invalid);
  for (const evidence of [jwtRequest.evidence, Buffer.from(jwtRequest.evidence)])
    assert.deepEqual(verifyPqStatusCwt({ ...jwtRequest, evidence }, jwtOptions), invalid);
});

test('absent CWT evidence is MISSING only for a valid request', () => {
  const selected = select(entry('media-type'));
  for (const evidence of [undefined, null]) {
    assert.deepEqual(verifyPqStatusCwt(request(selected, { evidence }), statusOptions(selected)),
      { status: 'MISSING', overall: 'INDETERMINATE' });
    assert.deepEqual(verifyPqStatusCwt(request(selected, { evidence,
      reference: { uri: trust.statusURI, idx: -1 } }), statusOptions(selected)), invalid);
  }
});

test('CWT evidence is a bounded native byte view', () => {
  const selected = select(entry('media-type')), token = bytes(selected.statusEvidence);
  const evaluate = evidence => verifyPqStatusCwt(request(selected, { evidence }), statusOptions(selected));
  const surrounded = new Uint8Array(token.length + 9).fill(255);
  surrounded.set(token, 4);
  assert.deepEqual(evaluate(surrounded.subarray(4, 4 + token.length)), good);
  assert.deepEqual(evaluate(surrounded), invalid);
  for (const value of [token.toString('hex'), [...token], { length: token.length }, token.buffer.slice(0)])
    assert.deepEqual(evaluate(value), invalid);
  // Unprotected headers are unsigned, so padding one reaches the size limit with a valid signature.
  const { value: [header, , payload, signature] } = decode(token);
  const padded = size => encode(new Tag(18, [header, new Map([['pad', Buffer.alloc(size)]]), payload, signature]));
  const limit = 2 * 1024 * 1024, fill = limit - padded(limit / 2).length + limit / 2;
  assert.equal(padded(fill).length, limit);
  assert.deepEqual(evaluate(padded(fill)), good);
  assert.deepEqual(evaluate(padded(fill + 1)), invalid);
});

test('the last list index is accepted and the next one is refused', () => {
  const vector = select(entry('index-past-end'));
  const evaluate = idx => verifyPqStatusCwt(request(vector,
    { reference: { uri: trust.statusURI, idx } }), statusOptions(vector));
  assert.deepEqual(evaluate(7), good);
  assert.deepEqual(evaluate(8), invalid);
});

test('the published ES256 example is decoded and refused', () => {
  // Source: draft-ietf-oauth-status-list-22, section 5.2, "Status List Token in CWT format in Hex".
  // The example is only read here; its classical signature is not verified or reproduced.
  const example = bytes('d2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b63' +
    '7774a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f73' +
    '74617475736c697374732f31061a648c5bea041a8898dfea19fffe19a8c019fffda2' +
    '646269747301636c73744a78dadbb918000217015d584093fa4d01032b18c35e2fe1' +
    '101b77fd6cc9440022caa4694450c4e4e9feab4e99d1fa6d9772ce2bf3a12e0323de' +
    'd7c982c5e101a5e67f0cbc1e2b6f57ce99c279');
  const { tag, value } = decode(example);
  assert.equal(tag, 18);
  assert.deepEqual(decode(value[0]), new Map([[1, -7], [16, 'application/statuslist+cwt']]));
  const claims = decode(value[2]);
  assert.equal(claims.get(2), 'https://example.com/statuslists/1');
  assert.deepEqual(claims.get(65533), new Map([['bits', 1], ['lst', bytes('78dadbb918000217015d')]]));
  const selected = select(entry('media-type')), now = claims.get(6) + 1;
  assert.deepEqual(verifyPqStatusCwt(request(selected, { evidence: example, stateTime: now,
    knowledgeTime: now, reference: { uri: claims.get(2), idx: 0 } }),
  { selectedURI: claims.get(2) }), invalid);
});
