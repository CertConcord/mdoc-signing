import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, inspectIssuerSigned, issueIssuerSigned, NOT_CHECKED, prepareDocumentSignature, prepareIssuerSigned,
  readCertifiedKeys, SIGNING_NAMESPACE, verifyDocumentSignature, verifyIssuerSigned, verifySignedDocument,
  verifySigningCredential } from './base.mjs';
import { decode, encode, Tag } from './cbor.mjs';
import { certificateActiveAt } from './certificate-extensions.mjs';
import { validationFailure } from './errors.mjs';
import { prepareHolderAuthentication, verifyHolderAuthentication, verifyPresentedSignedDocument } from './holder-auth.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';
import { verifyPqIdentifierListCwt } from './pq-identifier-list-cwt.mjs';
import { verifyPqStatusCwt } from './pq-status-cwt.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const read = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url)));
const { base: { at }, certificates, cases } = read('pqc-certificate-forms');
const saved = name => cases.find(entry => entry.id === `pqc-certificate-form-${name}`);
const bytes = hex => Buffer.from(hex, 'hex'), cert = name => bytes(certificates[name]);
const valid = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const path = invalid('MDOC_PQC_TRUST_PATH');
const outcome = run => {
  try {
    const { overall = 'VALID', reason } = run() ?? {};
    return reason === undefined ? { overall } : { overall, reason };
  }
  catch (error) {
    const result = validationFailure(error);
    assert.ok(result, error);
    return result;
  }
};
const pair = () => generateKeyPairSync('ml-dsa-65');
const root = pair(), issuer = pair(), authority = pair(), documentKey = pair(), holder = pair();
const spki = key => key.export({ type: 'spki', format: 'der' });
const hash = (name, value) => createHash(name).update(value).digest();
const signed = (key, input) => sign(null, input, key.privateKey);
const der = (tag, ...parts) => {
  const body = Buffer.concat(parts), n = body.length;
  return Buffer.concat([Buffer.from([tag, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255])]), body]);
};
function fields(element) {
  const header = start => element[start + 1] < 128 ? 2 : 2 + element[start + 1] - 128;
  const parts = [];
  for (let start = header(0); start < element.length;) {
    const size = header(start);
    const end = start + size + (size === 2 ? element[start + 1] : element.readUIntBE(start + 2, size - 2));
    parts.push(element.subarray(start, end));
    start = end;
  }
  return parts;
}
const time = (seconds, suffix = 'Z') => der(0x18, Buffer.from(new Date(seconds * 1000).toISOString().replace(/[-:T]|\.000Z/g, '') + suffix));
const window = (from = time(at - 60), to = time(at + 3600)) => der(0x30, from, to);
function reissue(template, key, signer, validity) {
  const [body, algorithm] = fields(template), parts = fields(body);
  parts[4] = validity;
  parts[6] = key;
  const tbs = der(0x30, ...parts);
  return der(0x30, tbs, algorithm, der(0x03, Buffer.of(0), signed(signer, tbs)));
}
const control = saved('time-control'), issuerTemplate = cert(control.certificate), rootTemplate = cert(control.trustAnchor);
const statusTemplate = cert(saved('status-control').external.certificate);
const chained = saved('time-intermediate-control');
const chainedTemplate = cert(chained.certificate);
const intermediateTemplate = decode(bytes(chained.credential)).get('issuerAuth')[1].get(33)[1];
const issueBy = (template, key, validity = window()) => reissue(template, spki(key.publicKey), root, validity);
const rootDER = issueBy(rootTemplate, root), leafDER = issueBy(issuerTemplate, issuer);
const holderPublicKey = holder.publicKey, publicKey = documentKey.publicKey, issuerKey = issuer.publicKey;
const doc = Buffer.from('Certificate time control'), sessionTranscript = encode([null, null, 'test']);
const statusURI = saved('status-control').request.reference.uri;
const signing_key = spki(publicKey);
const claims = { subject_id: Buffer.alloc(32, 1), credential_id: Buffer.alloc(32, 2),
  issuer: saved('status-control').request.issuer, profile_id: BASE_PROFILE, allowed_purposes: ['DOCUMENT_SIGN'],
  document_key_mode: 'INDEPENDENT_PQ', signing_key, signing_key_id: hash('sha512', signing_key),
  status: { status_list: { uri: statusURI, idx: 0 } } };
const issueOptions = { certificate: leafDER, holderJWK: holderPublicKey.export({ format: 'jwk' }), signed: at, validFrom: at,
  validUntil: at + 60, namespaces: { [SIGNING_NAMESPACE]: claims } };
const issued = issueIssuerSigned({ ...issueOptions, privateKey: issuer.privateKey });
function withCertificate(certificate, algorithm = -49, intermediate) {
  const credential = decode(issued), auth = credential.get('issuerAuth');
  auth[0] = encode(new Map([[1, algorithm], [34, [-16, hash('sha256', certificate)]]]));
  auth[1].set(33, intermediate ? [certificate, intermediate] : certificate);
  if (algorithm === -49) auth[3] = signed(issuer, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]));
  return encode(credential);
}
const finish = (prepared, key) => prepared.finish(signed(key, prepared.tbs));
const proof = finish(prepareHolderAuthentication(sessionTranscript, { holderPublicKey, credentialCheck: NOT_CHECKED }), holder);

test('fractional issuer and anchor times at the document entries', () => {
  const halfStart = window(time(at, '.5Z')), halfEnd = window(undefined, time(at + 3600, '.5Z'));
  for (const [certificate, trustAnchorCertificate, expected] of [
    [leafDER, rootDER, valid],
    [issueBy(issuerTemplate, issuer, halfStart), rootDER, path],
    [issueBy(issuerTemplate, issuer, halfEnd), rootDER, path],
    [leafDER, issueBy(rootTemplate, root, halfStart), valid],
    [leafDER, issueBy(rootTemplate, root, halfEnd), valid],
    [leafDER, issueBy(rootTemplate, root, window(time(at + 1))), path],
  ]) {
    const credential = withCertificate(certificate);
    const check = { certificate, issuerKey, trustAnchorCertificate, at, profileID: BASE_PROFILE };
    const options = { ...check, stateTime: at, knowledgeTime: at, authorizeIssuer: () => valid,
      resolveStatus: () => ({ ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' }) };
    const signature = finish(prepareDocumentSignature(doc, { credential, publicKey, credentialCheck: NOT_CHECKED }), documentKey);
    for (const run of [() => inspectIssuerSigned(credential, check), () => verifyIssuerSigned(credential, check),
      () => verifyHolderAuthentication(proof, credential, { ...check, sessionTranscript }),
      () => verifyDocumentSignature(signature, doc, { credential, publicKey })]) assert.deepEqual(outcome(run), valid);
    for (const run of [() => verifySigningCredential(credential, options), () => verifySignedDocument(doc, signature, credential, options),
      () => verifyPresentedSignedDocument(doc, signature, credential, proof, sessionTranscript, options),
      () => readCertifiedKeys({ credential, ...check }), () => prepareDocumentSignature(doc, { credential, publicKey, credentialCheck: check }),
      () => prepareHolderAuthentication(sessionTranscript, { holderPublicKey, credentialCheck: { credential, ...check } })])
      assert.deepEqual(outcome(run), expected);
    if (certificate !== leafDER) {
      assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issueOptions, certificate })), invalid('MDOC_CERTIFICATE_ENCODING'));
      assert.deepEqual(outcome(() => issueIssuerSigned({ ...issueOptions, certificate, privateKey: issuer.privateKey })),
        invalid('MDOC_CERTIFICATE_ENCODING'));
    }
  }
});

function unimplementedIssuerKey() {
  const key = spki(issuerKey), index = key.indexOf(bytes('0609608648016503040312'));
  assert.ok(index >= 0);
  key[index + 10] = 127;
  return key;
}

test('the untimed issuer inspection reaches the unimplemented key before validity', () => {
  const expired = window(undefined, time(at - 1));
  const readable = issueBy(issuerTemplate, issuer, expired);
  assert.deepEqual(outcome(() => inspectIssuerSigned(withCertificate(readable), { certificate: readable, issuerKey })),
    invalid('MDOC_EXPIRED'));
  const certificate = reissue(issuerTemplate, unimplementedIssuerKey(), root, expired);
  const credential = withCertificate(certificate, 'another algorithm');
  assert.deepEqual(outcome(() => inspectIssuerSigned(credential, { certificate })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_KEY_UNSUPPORTED' });
  assert.deepEqual(outcome(() => verifyIssuerSigned(credential, { certificate, at })), invalid('MDOC_CERTIFICATE_VALIDITY'));
});

const half = window(time(at, '.5Z'));
const unknownKey = { overall: 'UNSUPPORTED', reason: 'MDOC_ISSUER_KEY_UNSUPPORTED' };
function validateCredential(certificate, trustAnchorCertificate, credential) {
  return outcome(() => verifySigningCredential(credential, { certificate, issuerKey, trustAnchorCertificate,
    stateTime: at, knowledgeTime: at, authorizeIssuer: () => valid,
    resolveStatus: () => ({ ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' }) }));
}

test('issuer path and issuance check fractional times after the leaf key', () => {
  const intermediate = pair();
  const upper = issueBy(intermediateTemplate, intermediate);
  const badUpper = issueBy(intermediateTemplate, intermediate, half);
  const goodLeaf = reissue(chainedTemplate, spki(issuerKey), intermediate, window());
  for (const [chain, expected] of [[upper, valid], [badUpper, path]]) {
    assert.deepEqual(validateCredential(goodLeaf, rootDER, withCertificate(goodLeaf, -49, chain)), expected);
  }
  for (const [key, algorithm] of [[spki(issuerKey), -49], [unimplementedIssuerKey(), 'another algorithm']]) {
    const alone = reissue(issuerTemplate, key, root, half);
    const withChain = reissue(chainedTemplate, key, intermediate, half);
    assert.deepEqual(validateCredential(alone, rootDER, withCertificate(alone, algorithm)), algorithm === -49 ? path : unknownKey);
    assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issueOptions, certificate: alone })),
      algorithm === -49 ? invalid('MDOC_CERTIFICATE_ENCODING') : unknownKey);
    assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issueOptions, certificate: withChain, certificateChain: [upper] })),
      algorithm === -49 ? invalid('MDOC_CERTIFICATE_CHAIN') : unknownKey);
  }
});

test('an unimplemented anchor still has to use whole-second time fields', () => {
  for (const [name, expected] of [
    ['algorithm-anchor-unknown-control', { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' }],
    ['time-anchor-unknown-start', path],
  ]) {
    const entry = saved(name), certificate = cert(entry.certificate);
    const key = new X509Certificate(certificate).publicKey;
    assert.deepEqual(outcome(() => verifySigningCredential(bytes(entry.credential), { certificate, issuerKey: key,
      trustAnchorCertificate: cert(entry.trustAnchor), stateTime: entry.at, knowledgeTime: entry.at })), expected);
  }
});

test('issuance and CWT status check the fractional time of a selected trust point', () => {
  for (const [name, expected, issuance] of [['status-trust-point-control', 'GOOD', valid],
    ['status-trust-point-start', 'INVALID', invalid('MDOC_CERTIFICATE_ENCODING')]]) {
    const { request, external, evidence } = saved(name);
    const reference = { ...request.reference, certificate: cert(request.reference.certificate) };
    assert.deepEqual(outcome(() => prepareIssuerSigned({ ...issueOptions, namespaces: { other: { item: 1 } }, statusList: reference })), issuance);
    let calls = 0;
    const result = verifyPqStatusCwt({ ...request, certificate: cert(request.certificate),
      trustAnchorCertificate: cert(request.trustAnchorCertificate), reference, evidence: bytes(evidence), statusAlgorithm: 'ML-DSA-65' }, {
      selectedURI: reference.uri, externalStatusIssuer: { ...external, certificate: cert(external.certificate),
        trustAnchorCertificate: cert(external.trustAnchorCertificate), authorize() { calls++; return true; } },
    });
    assert.deepEqual(result, expected === 'GOOD' ? { ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' } :
      { overall: 'INVALID', status: 'INVALID' });
    assert.equal(calls, expected === 'GOOD' ? 1 : 0);
  }
});

test('status authorization follows the checks on the certificate and token', () => {
  const identity = saved('status-control').external.identity, knowledgeTime = at + 5;
  const status = new Map([['bits', 1], ['lst', deflateSync(Buffer.from([0]))]]), id = Buffer.of(1);
  const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jwt = `${b64({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' })}.${b64({ iss: identity, sub: statusURI, iat: at,
    exp: at + 120, ttl: 120, status_list: { bits: 1, lst: status.get('lst').toString('base64url') } })}`;
  const jwtSignature = signed(authority, Buffer.from(jwt)), damaged = Buffer.from(jwtSignature);
  damaged[0] ^= 1;
  const cwt = (type, label, list, { certificateChain, truncated } = {}) => {
    const headers = new Map([[1, -49], [16, type]]);
    if (certificateChain) headers.set(33, certificateChain);
    const header = encode(headers);
    const body = truncated ? bytes('8200') : encode(new Map([[1, identity], [2, statusURI], [4, at + 120], [6, at], [65534, 120], [label, list]]));
    return encode(new Tag(18, [header, new Map(), body, signed(authority, encode(['Signature1', header, Buffer.alloc(0), body]))]));
  };
  const list = new Map([['identifiers', new Map()]]);
  for (const [verify, evidence, entry, badEvidence, namedEvidence] of [
    [verifyPqStatusToken, `${jwt}.${jwtSignature.toString('base64url')}`, { idx: 0 }, `${jwt}.${damaged.toString('base64url')}`],
    [verifyPqStatusCwt, cwt(279, 65533, status), { idx: 0 }, cwt(279, 65533, status, { truncated: true }),
      certificateChain => cwt(279, 65533, status, { certificateChain })],
    [verifyPqIdentifierListCwt, cwt('application/identifierlist+cwt', 65530, list), { id },
      cwt('application/identifierlist+cwt', 65530, list, { truncated: true }),
      certificateChain => cwt('application/identifierlist+cwt', 65530, list, { certificateChain })],
  ]) {
    const good = { ...valid, status: 'GOOD', algorithm: 'ML-DSA-65' }, refused = { overall: 'INVALID', status: 'INVALID' };
    for (const [statusTime, rootTime, expected, selectedEvidence = evidence] of [[window(), window(), good],
      [window(time(at + 1)), window(), refused], [window(time(at - 1, '.5Z')), window(), refused],
      [window(), window(time(at, '.5Z')), good], [window(), window(), refused, badEvidence]]) {
      const certificate = issueBy(statusTemplate, authority, statusTime);
      const anchor = issueBy(rootTemplate, root, rootTime);
      assert.ok(certificateActiveAt(new X509Certificate(certificate), knowledgeTime));
      let calls = 0;
      const result = verify({ evidence: selectedEvidence, reference: { uri: statusURI, ...entry }, issuer: claims.issuer, certificate: leafDER,
        trustAnchorCertificate: anchor, statusAlgorithm: 'ML-DSA-65', stateTime: at, knowledgeTime }, {
        selectedURI: statusURI, externalStatusIssuer: { identity, documentIssuer: claims.issuer, certificate, trustAnchorCertificate: anchor,
          authorize() { calls++; return true; } },
      });
      assert.deepEqual(result, expected, verify.name);
      assert.equal(calls, expected === good ? 1 : 0, verify.name);
    }
    if (namedEvidence) {
      const leaf = issueBy(statusTemplate, authority, half);
      let calls = 0;
      for (const [chain, expected] of [[leaf, refused], [[leaf, rootDER], { overall: 'UNSUPPORTED', status: 'UNSUPPORTED' }]]) {
        assert.deepEqual(verify({ evidence: namedEvidence(chain), reference: { uri: statusURI, ...entry }, issuer: claims.issuer,
          certificate: leafDER, trustAnchorCertificate: rootDER, statusAlgorithm: 'ML-DSA-65', stateTime: at, knowledgeTime }, {
          selectedURI: statusURI, externalStatusIssuer: { identity, documentIssuer: claims.issuer, certificateSource: 'x5chain',
            trustAnchorCertificate: rootDER, authorize() { calls++; return true; } },
        }), expected, verify.name);
      }
      assert.equal(calls, 0, verify.name);
    }
  }
});

test('historical status compares fractional certificate times in whole seconds', () => {
  const { base } = read('historical-v2-deferred-s2');
  const evidence = base.statusEvidence;
  const { iat, sub } = JSON.parse(Buffer.from(evidence.split('.')[1], 'base64url'));
  const [body, ...signature] = fields(bytes(base.certificate));
  for (const [validity, expected] of [[window(time(iat, '.5Z'), time(iat + 60)), 'GOOD'],
    [window(time(iat - 60), time(iat, '.5Z')), 'INVALID'], [window(time(iat - 60), time(iat + 1, '.5Z')), 'GOOD']]) {
    // The status verifier pins the certificate key. The saved token signature is the only signature it checks.
    const parts = fields(body);
    parts[4] = validity;
    const certificate = der(0x30, der(0x30, ...parts), ...signature);
    const result = verifyLegacyStatusToken({ evidence, reference: { uri: sub, idx: 0 }, certificate,
      stateTime: iat + 1, knowledgeTime: iat + 2 });
    assert.equal(result.status, expected);
    assert.equal(result.overall, expected === 'GOOD' ? 'VALID' : 'INVALID');
  }
});
