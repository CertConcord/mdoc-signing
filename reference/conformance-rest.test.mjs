import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectIssuerSigned, issueIssuerSigned, verifySignedDocument, verifySigningCredential } from './base.mjs';
import { decode, encode, Tag, unembed } from './cbor.mjs';
import { validationFailure } from './errors.mjs';
import { verifyPresentedSignedDocument } from './holder-auth.mjs';

const { base, certificates, cases } = JSON.parse(readFileSync(new URL('../vectors/pqc-certificate-keys.json', import.meta.url)));
const anchorCase = cases.find(entry => entry.id === 'pqc-certificate-key-anchor-unknown');
const bytes = hex => Buffer.from(hex, 'hex');
const anchor = bytes(certificates[anchorCase.trustAnchor]);

function elements(content) {
  const fields = [];
  for (let start = 0; start < content.length;) {
    const first = content[start + 1], width = first < 128 ? 0 : first - 128;
    const from = start + 2 + width, length = width ? content.readUIntBE(start + 2, width) : first;
    fields.push({ raw: content.subarray(start, from + length), value: content.subarray(from, from + length) });
    start = from + length;
  }
  return fields;
}
function sequence(...fields) {
  const content = Buffer.concat(fields), length = content.length;
  const header = length < 128 ? [0x30, length] : length < 256 ? [0x30, 0x81, length] : [0x30, 0x82, length >> 8, length & 255];
  return Buffer.concat([Buffer.from(header), content]);
}
function withAnchorFields(change) {
  const [tbs, ...other] = elements(elements(anchor)[0].value);
  const fields = elements(tbs.value);
  change(fields);
  return sequence(sequence(...fields.map(field => field.raw)), ...other.map(field => field.raw));
}
function checkAnchor(trustAnchorCertificate, expected) {
  const certificate = bytes(certificates[anchorCase.certificate]);
  const calls = [];
  const options = { certificate, issuerKey: new X509Certificate(certificate).publicKey, trustAnchorCertificate,
    stateTime: base.at, knowledgeTime: base.at,
    authorizeIssuer() { calls.push('issuer'); return { overall: 'INVALID' }; },
    resolveStatus() { calls.push('status'); return { overall: 'INVALID', status: 'INVALID' }; } };
  const credential = bytes(anchorCase.credential), later = Buffer.alloc(0);
  const entries = [
    () => verifySigningCredential(credential, options),
    () => verifySignedDocument(later, later, credential, options),
    () => verifyPresentedSignedDocument(later, later, credential, later, later, options),
  ];
  for (const run of entries) {
    assert.throws(run, error => {
      assert.deepEqual(validationFailure(error), expected);
      return true;
    });
    assert.deepEqual(calls, []);
  }
}

test('item digests use the original embedded bytes', () => {
  const certificate = bytes(certificates[anchorCase.certificate]);
  const oldKey = new X509Certificate(certificate).publicKey.export({ type: 'spki', format: 'der' });
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const newKey = publicKey.export({ type: 'spki', format: 'der' }), offset = certificate.indexOf(oldKey);
  assert.ok(offset >= 0 && newKey.length === oldKey.length);
  newKey.copy(certificate, offset);
  const holderJWK = generateKeyPairSync('ml-dsa-65').publicKey.export({ format: 'jwk' });
  const namespace = 'org.example.items', at = base.at;
  const issued = decode(issueIssuerSigned({ certificate, privateKey, holderJWK, signed: at, validFrom: at, validUntil: at + 60,
    namespaces: new Map([[namespace, { sample: 1 }]]) }));
  const items = issued.get('nameSpaces').get(namespace), item = unembed(items[0]);
  const reversed = [...item].reverse().flatMap(([key, value]) => [encode(key), encode(value)]);
  const reordered = Buffer.concat([Buffer.from([0xa0 + item.size]), ...reversed]);
  assert.notDeepEqual(reordered, encode(item));
  items[0] = new Tag(24, reordered);
  const auth = issued.get('issuerAuth'), mso = unembed(decode(auth[2]));
  mso.get('valueDigests').get(namespace).set(item.get('digestID'), createHash('sha256').update(encode(items[0])).digest());
  auth[2] = encode(new Tag(24, encode(mso)));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), privateKey);
  assert.deepEqual(inspectIssuerSigned(encode(issued), { certificate, issuerKey: publicKey, at }).claims,
    new Map([[namespace, new Map([['sample', 1]])]]));
  // A digest over a new encoding of the same contents does not match the embedded bytes.
  mso.get('valueDigests').get(namespace).set(item.get('digestID'),
    createHash('sha256').update(encode(new Tag(24, encode(item)))).digest());
  auth[2] = encode(new Tag(24, encode(mso)));
  auth[3] = sign(null, encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]), privateKey);
  assert.throws(() => inspectIssuerSigned(encode(issued), { certificate, issuerKey: publicKey, at }),
    error => validationFailure(error)?.reason === 'MDOC_DIGEST');
});

test('the pure ML-DSA path refuses a composite anchor key', () => {
  const compositeAnchor = withAnchorFields(fields => {
    const [, key] = elements(fields[6].value);
    // RFC 10073 section 6 assigns 1.3.6.1.5.5.7.6.37 to id-MLDSA44-RSA2048-PSS-SHA256.
    const oid = bytes('06082b06010505070625');
    fields[6].raw = sequence(sequence(oid), key.raw);
  });
  checkAnchor(compositeAnchor, { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_KEY_UNSUPPORTED' });
});

test('an unimplemented anchor must use DER for its inner signature OID length', () => {
  checkAnchor(anchor, anchorCase.expected);
  const malformedAnchor = withAnchorFields(fields => {
    const [oid, ...parameters] = elements(fields[2].value);
    assert.equal(oid.raw[0], 6);
    assert.equal(oid.raw[1], oid.value.length);
    const longOID = Buffer.concat([Buffer.from([6, 0x81, oid.value.length]), oid.value]);
    fields[2].raw = sequence(longOID, ...parameters.map(field => field.raw));
  });
  checkAnchor(malformedAnchor, { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' });
});
