import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { evaluateSignedDocument, issueIssuerSigned, prepareIssuerSigned, SIGNING_NAMESPACE, verifyDocumentSignature, verifyIssuerSigned } from './base.mjs';
import { certificateRolesHold, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';
import { evaluatePresentedSignedDocument, verifyHolderAuthentication } from './holder-auth.mjs';
import { decode, get } from './cbor.mjs';
import { verifyPqStatusToken } from './pq-status-token.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const vectors = load('pqc-certificate-extensions.json'), keyUsageVectors = load('pqc-certificate-key-usage.json'),
  formVectors = load('pqc-certificate-form.json');
const { base, trust } = vectors;
const bytes = hex => Buffer.from(hex, 'hex');
const DOCUMENT_EKU = '1.0.18013.5.1.2';
const chainOf = entry => get(decode(bytes(entry.credential)), 'issuerAuth')[1].get(33);

for (const { base, trust, cases } of [vectors, keyUsageVectors, formVectors])
for (const entry of cases) test('PQ certificate extensions: ' + entry.id, () => {
  const certificate = bytes(entry.certificate), leaf = new X509Certificate(certificate);
  const chain = chainOf(entry), root = new X509Certificate(bytes(entry.trustAnchorCertificate));
  const path = [...chain.map(der => new X509Certificate(der)), root];
  // The signatures and names of every path hold, so the extensions alone decide the result.
  assert.deepEqual(chain[0], certificate);
  path.forEach((item, index) => {
    const parent = path[index + 1] ?? root;
    assert(item.verify(parent.publicKey) && item.issuer === parent.subject);
  });
  const document = bytes(base.document), signature = bytes(entry.signature), credential = bytes(entry.credential);
  const documentKey = createPublicKey({ key: bytes(base.documentPublicKeyDER), type: 'spki', format: 'der' });
  assert(verifyDocumentSignature(signature, document, { credential, publicKey: documentKey }));
  // The standalone entries pin one certificate and establish no path.
  const pinned = { issuerKey: leaf.publicKey, certificate, at: base.stateTime };
  verifyIssuerSigned(credential, pinned);
  assert(verifyHolderAuthentication(bytes(base.deviceSigned), credential,
    { ...pinned, sessionTranscript: bytes(base.transcript) }).holderProof);

  const calls = { issuer: 0, status: 0 };
  const external = entry.statusCertificate && {
    identity: trust.statusIssuer, documentIssuer: trust.issuer, certificate: bytes(entry.statusCertificate),
    trustAnchorCertificate: root.raw, sharedIntermediateCertificate: chain.at(-1),
    authorize: () => { calls.status++; return true; } };
  const statusEvidence = external ? base.externalStatusEvidence : base.statusEvidence;
  const [header, payload, tokenSignature] = statusEvidence.split('.');
  const signer = external ? new X509Certificate(external.certificate) : leaf;
  assert(verify(null, Buffer.from(header + '.' + payload), signer.publicKey, Buffer.from(tokenSignature, 'base64url')));
  const selected = { selectedURI: trust.statusURI, ...(external ? { externalStatusIssuer: external } : {}) };
  const options = { certificate, issuerKey: leaf.publicKey, trustAnchorCertificate: root.raw,
    profileID: base.profileID, documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusEvidence,
    authorizeIssuer: facts => {
      calls.issuer++;
      // The component leaves the document leaf extendedKeyUsage to this policy.
      const admitted = new X509Certificate(facts.certificate).keyUsage?.includes(DOCUMENT_EKU);
      return { overall: facts.issuer === trust.issuer && admitted ? 'VALID' : 'INVALID' };
    }, resolveStatus: request => verifyPqStatusToken(request, selected) };
  for (const evaluate of [
    () => evaluateSignedDocument(document, signature, credential, options),
    () => evaluatePresentedSignedDocument(document, signature, credential,
      bytes(base.deviceSigned), bytes(base.transcript), options),
  ]) {
    calls.issuer = calls.status = 0;
    const actual = evaluate();
    assert.deepEqual({ overall: actual.overall, ...(actual.reason ? { reason: actual.reason } : {}) }, entry.expected);
    assert.deepEqual(calls, { issuer: entry.issuerAuthorizations,
      status: external && entry.expected.overall === 'VALID' ? 1 : 0 });
  }
  if (external) {
    calls.status = 0;
    const direct = verifyPqStatusToken({ evidence: statusEvidence, reference: { uri: trust.statusURI, idx: 1 },
      issuer: trust.issuer, certificate, certificateChain: chain, trustAnchorCertificate: root.raw,
      documentPublicKey: bytes(base.documentPublicKeyDER), holderPublicKey: bytes(base.holderPublicKeyDER),
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' }, selected);
    assert.equal(direct.status, entry.statusResult);
    assert.equal(calls.status, entry.statusResult === 'GOOD' ? 1 : 0);
  }
});

test('the default status mode checks the document leaf that signs the token', () => {
  const run = id => {
    const entry = vectors.cases.find(value => value.id === id);
    return verifyPqStatusToken({ evidence: base.statusEvidence, reference: { uri: trust.statusURI, idx: 1 },
      certificate: bytes(entry.certificate), stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      statusAlgorithm: 'ML-DSA-65' }, { selectedURI: trust.statusURI });
  };
  assert.deepEqual(run('pqc-extensions-control'), { status: 'GOOD', overall: 'VALID', algorithm: 'ML-DSA-65' });
  assert.deepEqual(run('pqc-extensions-leaf-unrecognized-critical'), { status: 'UNSUPPORTED', overall: 'UNSUPPORTED' });
  assert.deepEqual(run('pqc-extensions-leaf-without-digital-signature'), { status: 'INVALID', overall: 'INVALID' });
  assert.deepEqual(run('pqc-extensions-invalid-role-before-unsupported'), { status: 'INVALID', overall: 'INVALID' });
});

test('the default status mode refuses a document leaf that is not DER', () => {
  const { base, trust, cases } = formVectors;
  for (const [id, status] of [['control', 'GOOD'], ['leaf-crl-sign', 'INVALID'], ['leaf-unrecognized-critical', 'UNSUPPORTED'],
    ...['leaf-long-form-tag', 'leaf-crl-sign-long-form-tag', 'leaf-unrecognized-critical-long-form-tag',
      'leaf-key-usage-trailing-zero-bits', 'leaf-key-usage-trailing-zero-octet'].map(value => [value, 'INVALID'])]) {
    const { certificate } = cases.find(value => value.id === 'pqc-certificate-form-' + id);
    assert.equal(verifyPqStatusToken({ evidence: base.statusEvidence, reference: { uri: trust.statusURI, idx: 1 },
      certificate: bytes(certificate), stateTime: base.stateTime, knowledgeTime: base.knowledgeTime,
      statusAlgorithm: 'ML-DSA-65' }, { selectedURI: trust.statusURI }).status, status, id);
  }
});

test('a direct external status call checks the document leaf before list authorization', () => {
  const find = id => vectors.cases.find(value => value.id === id);
  const statusCertificate = bytes(find('pqc-extensions-external-status-control').statusCertificate);
  for (const [id, status] of [
    ['pqc-extensions-external-status-control', 'GOOD'],
    ['pqc-extensions-leaf-unrecognized-critical', 'UNSUPPORTED'],
    ['pqc-extensions-leaf-without-digital-signature', 'INVALID'],
  ]) {
    const entry = find(id), certificateChain = chainOf(entry), root = bytes(entry.trustAnchorCertificate);
    let authorizations = 0;
    const actual = verifyPqStatusToken({ evidence: base.externalStatusEvidence,
      reference: { uri: trust.statusURI, idx: 1 }, issuer: trust.issuer,
      certificate: bytes(entry.certificate), certificateChain, trustAnchorCertificate: root,
      documentPublicKey: bytes(base.documentPublicKeyDER), holderPublicKey: bytes(base.holderPublicKeyDER),
      stateTime: base.stateTime, knowledgeTime: base.knowledgeTime, statusAlgorithm: 'ML-DSA-65' },
    { selectedURI: trust.statusURI, externalStatusIssuer: { identity: trust.statusIssuer,
      documentIssuer: trust.issuer, certificate: statusCertificate, trustAnchorCertificate: root,
      sharedIntermediateCertificate: certificateChain[1], authorize: () => { authorizations++; return true; } } });
    assert.equal(actual.status, status);
    assert.equal(authorizations, status === 'INVALID' ? 0 : 1);
  }
});

// Unsigned certificates exercise the extension reader alone.
const tlv = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  const size = value.length < 128 ? [value.length] : value.length < 256 ? [0x81, value.length] :
    [0x82, value.length >> 8, value.length & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), value]);
};
const publicKey = generateKeyPairSync('ml-dsa-65').publicKey.export({ type: 'spki', format: 'der' });
const algorithm = tlv(0x30, tlv(0x06, bytes('608648016503040312')));
const name = value => tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, [0x55, 4, 3]), tlv(0x0c, Buffer.from(value)))));
const time = value => tlv(0x17, Buffer.from(value));
const extension = (id, value, critical = [1, 1, 0xff]) => tlv(0x30, tlv(0x06, bytes(id)), critical, tlv(4, value));
const certificate = (extensions, subject = 'subject', issuer = 'issuer', key = publicKey) => tlv(0x30,
  tlv(0x30, tlv(0xa0, [2, 1, 2]), [2, 1, 1], algorithm, name(issuer),
    tlv(0x30, time('260101000000Z'), time('270101000000Z')), name(subject), key,
    ...(extensions ? [tlv(0xa3, tlv(0x30, ...extensions))] : [])), algorithm, tlv(3, [0, 0]));
const constraints = (...fields) => extension('551d13', tlv(0x30, ...fields));
const usage = (...bits) => extension('551d0f', tlv(3, bits));
const TRUE = [1, 1, 0xff], length = value => [2, 1, value];
const ee = constraints(), ca = constraints(TRUE), signing = usage(7, 0x80), certSign = usage(2, 4);
const leafPath = (...extensions) => [certificate(extensions)];
const caPath = (...extensions) => [certificate([ee, signing]), certificate(extensions)];

test('leaf roles use the encoded basicConstraints and keyUsage bits', () => {
  for (const path of [[certificate()], leafPath(ee), leafPath(signing), leafPath(ee, signing), leafPath(ee, usage(6, 0xc0))]) assert.equal(certificateRolesHold(path), true);
  for (const path of [leafPath(ca, signing), leafPath(ee, certSign), leafPath(constraints(length(0)), signing),
    leafPath(ee, ee), leafPath(ee, ca), leafPath(extension('551d13', [5, 0])), leafPath(constraints([1, 1, 1])),
    leafPath(constraints([1, 1, 0])),
    leafPath(constraints(TRUE, [2, 1, 0x80])), leafPath(usage(0)), leafPath(usage(7, 0x81)), leafPath(usage(8, 0x80)),
    leafPath(extension('883701', [5, 0]), extension('883701', [5, 0], [])),
    leafPath(extension('551d13', [0x30, 0x81, 0])), leafPath(extension('551d13', [0x30, 1]))])
    assert.equal(certificateRolesHold(path), false);
});

test('CA roles require cA and, when present, keyCertSign', () => {
  assert.equal(certificateRolesHold(caPath(ca, certSign)), true);
  assert.equal(certificateRolesHold(caPath(ca)), true);
  for (const extensions of [[certSign], [ee, certSign], [ca, signing], [ca, usage(1, 2)]])
    assert.equal(certificateRolesHold(caPath(...extensions)), false);
});

test('a written BOOLEAN is TRUE with the one octet ff', () => {
  assert.equal(certificateRolesHold(caPath(constraints(TRUE), certSign)), true);
  assert.equal(hasUnsupportedCriticalExtension(leafPath(extension('883701', [5, 0], TRUE))), true);
  for (const value of [[1, 1, 0], [1, 1, 1], [1, 1, 0xfe], [1, 0], [1, 2, 0xff, 0xff]]) {
    assert.equal(certificateRolesHold(caPath(constraints(value), certSign)), false);
    assert.throws(() => hasUnsupportedCriticalExtension(leafPath(extension('883701', [5, 0], value))));
  }
});

test('ML-DSA keyUsage excludes encipherment and agreement bits, and keyCertSign without cA', () => {
  // keyEncipherment, dataEncipherment, keyAgreement and encipherOnly, then decipherOnly in the second octet.
  const forbidden = [[0x20], [0x10], [0x08], [0x01], [0, 0x80]];
  const withBit = (required, [first, second]) => second === undefined ?
    usage(Math.min(...[required, first].map(value => 31 - Math.clz32(value))), required | first) : usage(7, required, second);
  for (const bit of forbidden) {
    assert.equal(certificateRolesHold(leafPath(ee, withBit(0x80, bit))), false);
    assert.equal(certificateRolesHold(caPath(ca, withBit(0x04, bit))), false);
  }
  assert.equal(certificateRolesHold(leafPath(ee, usage(2, 0x84))), false);
  assert.equal(certificateRolesHold(leafPath(usage(2, 0x84))), false);
  for (const path of [leafPath(ee, usage(6, 0xc0)), leafPath(ee, usage(1, 0x82)), caPath(ca, usage(1, 0x06)),
    caPath(ca, usage(2, 0x84))]) assert.equal(certificateRolesHold(path), true);
  // RFC 9881 covers ML-DSA subject keys only. RFC 5280 forbids keyCertSign without cA for every key.
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' });
  for (const [bits, holds] of [[[3, 0x88], true], [[2, 0x84], false]])
    assert.equal(certificateRolesHold([certificate([ee, usage(...bits)], 'subject', 'issuer', ec)]), holds);
});

test('pathLenConstraint counts only intermediates that are not self-issued', () => {
  const leaf = certificate([ee, signing]);
  const plain = certificate([ca, certSign], 'lower', 'upper');
  const selfIssued = certificate([ca, certSign], 'upper', 'upper');
  const limited = value => certificate([constraints(TRUE, length(value)), certSign], 'upper', 'root');
  assert.equal(certificateRolesHold([leaf, limited(0)]), true);
  assert.equal(certificateRolesHold([leaf, plain, limited(1)]), true);
  assert.equal(certificateRolesHold([leaf, plain, limited(0)]), false);
  assert.equal(certificateRolesHold([leaf, selfIssued, limited(0)]), true);
  assert.equal(certificateRolesHold([leaf, plain, selfIssued, limited(0)]), false);
  assert.equal(certificateRolesHold([leaf, plain, selfIssued, limited(1)]), true);
});

test('only processed critical extensions are supported for each role', () => {
  const eku = extension('551d25', tlv(0x30, tlv(6, [0x28, 0x81, 0x8c, 0x5d, 5, 1, 2])));
  assert.equal(hasUnsupportedCriticalExtension(leafPath(ee, signing, eku)), false);
  assert.equal(hasUnsupportedCriticalExtension(caPath(ca, certSign, eku)), true);
  // nameConstraints, policyConstraints, inhibitAnyPolicy, certificatePolicies, subjectAltName, cRLDistributionPoints.
  for (const id of ['551d1e', '551d24', '551d36', '551d20', '551d11', '551d1f']) {
    for (const path of [leafPath, caPath]) {
      assert.equal(hasUnsupportedCriticalExtension(path(ca, extension(id, [5, 0]))), true);
      assert.equal(hasUnsupportedCriticalExtension(path(ca, extension(id, [5, 0], []))), false);
      assert.throws(() => hasUnsupportedCriticalExtension(path(ca, extension(id, [5, 0], [1, 1, 0]))));
    }
  }
});

test('keyUsage ends with the last bit that is set and its unused bits are zero', () => {
  for (const bits of [[7, 0x80], [6, 0xc0]]) assert.equal(certificateRolesHold(leafPath(ee, usage(...bits))), true);
  for (const bits of [[6, 0x80], [0, 0x80], [5, 0xc0], [7, 0x80, 0], [0, 0x80, 0], [7, 0xc0]])
    assert.equal(certificateRolesHold(leafPath(ee, usage(...bits))), false);
});

test('the extensions are read only from their place in the certificate', () => {
  const list = tlv(0x30, ee), field = tlv(0xa3, list), unique = [tlv(0x81, [0, 1]), tlv(0x82, [0, 1])];
  const version = tlv(0xa0, [2, 1, 2]), validity = tlv(0x30, time('260101000000Z'), time('270101000000Z'));
  const start = [version, [2, 1, 1], algorithm, name('issuer'), validity, name('subject')];
  const holds = (...fields) => certificateRolesHold([tlv(0x30, tlv(0x30, ...fields), algorithm, tlv(3, [0, 0]))]);
  for (const tail of [[], [field], [...unique, field], [unique[0], field], [unique[1], field], unique])
    assert.equal(holds(...start, publicKey, ...tail), true);
  // Only a certificate without extensions can omit its version.
  assert.equal(holds(...start.slice(1), publicKey), true);
  assert.equal(holds(...start.slice(1), publicKey, field), false);
  for (const tail of [
    [field, field], [field, unique[0]], [unique[1], unique[0], field], [unique[0], unique[0], field],
    [tlv(0xa1, tlv(3, [0, 1])), field], [field, tlv(0xa4, list)], [tlv(0xa4, list)], [tlv(0x83, list)], [tlv(5)],
    // The same tag in the long form of X.690 section 8.1.2.4, also with an extra octet.
    ...[[0xbf, 0x03], [0xbf, 0x80, 0x03]].map(tag => [Buffer.concat([Buffer.from(tag), field.subarray(1)])]),
  ]) assert.equal(holds(...start, publicKey, ...tail), false);
  assert.equal(holds(...start, field, publicKey), false);
  assert.equal(holds(field, ...start, publicKey), false);
  assert.equal(holds(...start, field), false);
});

test('no field of a certificate has a tag in the long form', () => {
  const longForm = (tag, element) => Buffer.concat([Buffer.from([tag | 0x1f, tag & 0x1f]), element.subarray(1)]);
  const nested = value => certificateRolesHold([certificate([value])]);
  assert.equal(nested(ee), true);
  assert.equal(nested(longForm(0x30, ee)), false);
  assert.equal(nested(extension('551d13', longForm(0x30, tlv(0x30)))), false);
  // Fields beside the TBSCertificate are read too: the reader steps over them.
  const outer = (...more) => certificateRolesHold([tlv(0x30, certificate([ee]).subarray(4), ...more)]);
  assert.equal(outer(), true);
  assert.equal(outer([0x1f, 1, 0]), false);
  assert.throws(() => hasUnsupportedCriticalExtension([longForm(0x30, certificate([ee]))]), /Malformed/);
});

test('issuance refuses a certificate with malformed extensions, with and without a chain', () => {
  const [upper, leaf, holder] = Array.from({ length: 3 }, () => generateKeyPairSync('ml-dsa-65'));
  const signed = (extensions, tag, subject, issuer, key, signer) => {
    const field = tlv(0xa3, tlv(0x30, ...extensions)).subarray(1);
    const tbs = tlv(0x30, tlv(0xa0, [2, 1, 2]), [2, 1, 1], algorithm, name(issuer),
      tlv(0x30, time('260101000000Z'), time('270101000000Z')), name(subject),
      key.publicKey.export({ type: 'spki', format: 'der' }), Buffer.concat([Buffer.from(tag), field]));
    return tlv(0x30, tbs, algorithm, tlv(3, [0], sign(null, tbs, signer.privateKey)));
  };
  const DER = [0xa3], LONG_FORM = [0xbf, 0x03], at = 1795740000, critical = extension('883701', [5, 0]);
  const leafWith = (extensions, tag = DER) => signed(extensions, tag, 'leaf', 'upper', leaf, upper);
  const upperWith = (extensions, tag = DER) => signed(extensions, tag, 'upper', 'root', upper, upper);
  const goodUpper = upperWith([ca, certSign]), goodLeaf = leafWith([ee, signing]);
  const issue = (certificate, chainCertificate) => {
    const options = { namespaces: { [SIGNING_NAMESPACE]: { element: 1 } }, certificate, signed: at, validFrom: at,
      validUntil: at + 60, holderJWK: holder.publicKey.export({ format: 'jwk' }),
      ...(chainCertificate ? { certificateChain: [chainCertificate] } : {}) };
    const [prepared, issued] = [() => prepareIssuerSigned(options).tbs,
      () => issueIssuerSigned({ ...options, privateKey: leaf.privateKey })].map(run => {
      try { return run().length > 0 && 'ISSUED'; } catch (error) { return error.overall + '/' + error.code; }
    });
    assert.equal(prepared, issued);
    return issued;
  };
  const malformedChain = 'INVALID/MDOC_CERTIFICATE_CHAIN';
  assert.equal(issue(goodLeaf), 'ISSUED');
  assert.equal(issue(goodLeaf, goodUpper), 'ISSUED');
  for (const certificate of [leafWith([ee, signing], LONG_FORM), leafWith([ee, usage(1, 2)], LONG_FORM),
    leafWith([ee, signing, critical], LONG_FORM), leafWith([ee, usage(0, 0x80)]), leafWith([ee, ee]),
    leafWith([extension('551d13', [5, 0])])]) {
    assert.equal(issue(certificate), 'INVALID/MDOC_CERTIFICATE_ENCODING');
    assert.equal(issue(certificate, goodUpper), malformedChain);
  }
  for (const certificate of [upperWith([ca, certSign], LONG_FORM), upperWith([ca, usage(0, 4)])])
    assert.equal(issue(goodLeaf, certificate), malformedChain);
  // Without a chain, issuance leaves the use that the extensions permit to the verifier.
  assert.equal(issue(leafWith([ee, usage(1, 2)])), 'ISSUED');
  assert.equal(issue(leafWith([ee, signing, critical])), 'ISSUED');
});

test('issuance reports a reused key in the chain before an unprocessed critical extension', () => {
  const [issuer, upper, holder] = Array.from({ length: 3 }, () => generateKeyPairSync('ml-dsa-65')), at = 1795740000, critical = extension('883701', [5, 0]);
  const signed = (extensions, subject, parent, key, signer) => {
    const whole = certificate(extensions, subject, parent, key.publicKey.export({ type: 'spki', format: 'der' }));
    const body = whole.subarray(4, 8 + whole.readUInt16BE(6));
    return tlv(0x30, body, algorithm, tlv(3, [0], sign(null, body, signer.privateKey)));
  };
  // The chain certificate has a key of its own, or the key of the issuer certificate below it.
  const issue = (key, extensions) => {
    const options = { namespaces: { [SIGNING_NAMESPACE]: { element: 1 } }, certificate: signed([ee, signing], 'leaf', 'upper', issuer, key),
      certificateChain: [signed([ca, certSign, ...extensions], 'upper', 'root', key, key)], signed: at, validFrom: at, validUntil: at + 60,
      holderJWK: holder.publicKey.export({ format: 'jwk' }) };
    return [() => prepareIssuerSigned(options), () => issueIssuerSigned({ ...options, privateKey: issuer.privateKey })].map(run => {
      try { return run() && 'ISSUED'; } catch (error) { return error.overall + '/' + error.code; }
    });
  };
  const both = value => [value, value];
  assert.deepEqual(issue(upper, []), both('ISSUED'));
  assert.deepEqual(issue(upper, [critical]), both('UNSUPPORTED/MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED'));
  assert.deepEqual(issue(issuer, []), both('INVALID/MDOC_KEY_ROLE_COLLISION'));
  assert.deepEqual(issue(issuer, [critical]), both('INVALID/MDOC_KEY_ROLE_COLLISION'));
});

test('one octet after the signature of a certificate is refused by the reader and by the entries before it', () => {
  const entry = vectors.cases.find(({ expected }) => expected.overall === 'VALID'), der = bytes(entry.certificate);
  assert.equal(der[1], 0x82);
  assert.equal(certificateRolesHold([der]), true);
  const longer = Buffer.concat([der, Buffer.from([5])]);
  longer.writeUInt16BE(der.readUInt16BE(2) + 1, 2);
  assert.equal(certificateRolesHold([longer]), false);
  assert.throws(() => verifyIssuerSigned(bytes(entry.credential), { certificate: longer, issuerKey: new X509Certificate(der).publicKey, at: base.stateTime }),
    { overall: 'INVALID', code: /^MDOC_CERTIFICATE/ });
});
