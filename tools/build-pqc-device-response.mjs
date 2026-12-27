import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_DOCTYPE, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// The responses are put together here from bytes, not by the component. `read` is the result of readDeviceResponse, `credential` and
// `deviceSigned` are the parts that it returns, and `expected` is the result of the presentation entry for these parts. A case without
// `profile` has two short items in the place of the parts and stops after the read.
const at = 1795750000, now = at + 5, OTHER = 'org.iso.18013.5.1.mDL', document = Buffer.from('Synthetic document of a device response');
const sessionTranscript = encode([null, null, ['device-response-fixture', Buffer.alloc(16, 171)]]);
const hex = value => Buffer.from(value).toString('hex'), raw = (...parts) => Buffer.concat(parts.map(part => typeof part === 'string' ? Buffer.from(part, 'hex') : part));
const spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const profiles = {}, cases = [];

// Definite maps and arrays of fewer than 24 entries, in the given order.
const map = (...pairs) => raw(Buffer.from([0xa0 + pairs.length]), ...pairs.map(([key, value]) => raw(typeof key === 'string' ? encode(key) : key, value)));
const array = (...items) => raw(Buffer.from([0x80 + items.length]), ...items);
const documentOf = (docType, credential, deviceSigned, ...more) => map(['docType', encode(docType)], ['issuerSigned', credential], ['deviceSigned', deviceSigned], ...more);
const responseOf = (documents, ...more) => map(['version', encode('1.0')], ['documents', array(...documents)], ['status', encode(0)], ...more);

// Values that the profile of the signing credential never uses, for every major type. The documents below have them outside
// embedded byte strings, where the structure of the working text does not put data elements.
const foreign = {
  'integers-not-shortest': '1800' + '190001' + '1a00000001' + '1b0000000000000001' + '3800' + '3bffffffffffffffff',
  'strings': '43010203' + '580101' + '7801' + '61' + '61ff',
  'strings-indefinite': '5f' + '4101' + '580102' + 'ff' + '7f' + '6161' + '6162' + 'ff' + '5fff' + '7fff',
  'arrays': '9f' + '01' + '8102' + '9fff' + 'ff' + '9801' + '03' + '80',
  'maps': 'bf' + '01' + '02' + '4101' + '03' + 'ff' + 'a2' + '6161' + '01' + '6161' + '02' + 'bfff' + 'b801' + 'f4' + 'f5',
  'tags': 'd903ec' + '6a323032362d31322d3234' + 'c0' + '74323032362d31322d32345430303a30303a30305a' + 'c1' + 'fb41d9f00000000000' + 'd8184100',
  'simple-and-floats': 'f4f5f6f7' + 'e0' + 'f820' + 'f8ff' + 'f93e00' + 'fa3fc00000' + 'fb3ff8000000000000' + 'f97e00',
};
const itemCounts = { 'integers-not-shortest': 6, strings: 4, 'strings-indefinite': 4, arrays: 3, maps: 4, tags: 4, 'simple-and-floats': 11 };
const foreignDocument = names => documentOf(OTHER, map(['nameSpaces', map(...names.map(name => ['org.example.' + name, raw(Buffer.from([0x80 + itemCounts[name]]), foreign[name])]))]), encode(null));
const everything = foreignDocument(Object.keys(foreign));

function add(id, response, read, more = {}) {
  cases.push({ id: 'pqc-device-response-' + id, response: hex(response), read, ...more, expected: more.expected ?? read });
}

function suite(name, profileID, algorithm) {
  const pair = () => generateKeyPairSync(algorithm), root = pair(), issuer = pair(), holder = pair(), documentKey = pair();
  const label = value => `Synthetic device response ${name} ${value}`, issuerURI = `https://issuer.example/pq/response/${name}/`;
  const certify = (key, signer, subject, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey, subject: label(subject), issuer: label('root CA'), serial, at, ca });
  const anchor = certify(root, root, 'root CA', 1201, true), certificate = certify(issuer, root, 'document issuer', 1202, false);
  const issue = options => issueIssuerSigned({ signed: at, validFrom: at, validUntil: at + 3600, privateKey: issuer.privateKey, certificate, holderJWK: holder.publicKey.export({ format: 'jwk' }),
    namespaces: { [SIGNING_NAMESPACE]: { subject_id: Buffer.alloc(32, 172), credential_id: Buffer.alloc(32, 173), issuer: issuerURI, profile_id: profileID, allowed_purposes: ['DOCUMENT_SIGN'],
      document_key_mode: 'INDEPENDENT_PQ', signing_key: spki(documentKey), signing_key_id: createHash('sha512').update(spki(documentKey)).digest(),
      status: { status_list: { uri: issuerURI + '1', idx: 5 } } } }, ...options });
  const credential = issue();
  function present(id, response, { parts = credential, docType, expected = VALID } = {}) {
    const prepared = prepareDocumentSignature(document, { credential: parts, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
    const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, profileID, docType, credentialCheck: 'NOT_CHECKED' });
    const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
    add(`${name}-${id}`, response(parts, deviceSigned), VALID, { profile: name, ...(docType ? { docType } : {}), credential: hex(parts), deviceSigned: hex(deviceSigned),
      signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))), expected });
  }
  const one = (...parts) => documentOf(SIGNING_DOCTYPE, ...parts);
  present('control', (...parts) => responseOf([one(...parts)]));
  if (name === 'v3') {
    present('other-document-before', (...parts) => responseOf([everything, one(...parts)]));
    present('other-document-after', (...parts) => responseOf([one(...parts), everything]));
    present('unknown-members', (...parts) => map(['x', raw('f93e00')], ['status', encode(0)], ['zkDocuments', array(map(['proof', raw('5f4101ff')]))], ['documentErrors', array(map([OTHER, encode(0)]))],
      ['documents', array(map(['errors', map(['org.example', map(['a', encode(0)])])], ['deviceSigned', parts[1]], ['x', raw('f7')], ['docType', encode(SIGNING_DOCTYPE)], ['issuerSigned', parts[0]]))], ['version', encode('1.1')]));
    // Both orders of the members are admitted, and the document signature binds the received one.
    const value = decode(credential), keys = [...value.keys()], ordered = names => map(...names.map(key => [key, encode(value.get(key))]));
    const other = [ordered(keys), ordered([...keys].reverse())].find(bytes => !bytes.equals(credential));
    present('member-order', (...parts) => responseOf([one(...parts)]), { parts: other });
    // The outer document type is not signed. Only the one in the MSO counts.
    const doctype = invalid('MDOC_DOCTYPE');
    present('outer-type-signing-credential-other', (...parts) => responseOf([one(...parts)]), { parts: issue({ docType: OTHER }), expected: doctype });
    present('outer-type-other-credential-signing', (...parts) => responseOf([documentOf(OTHER, ...parts)]), { docType: OTHER, expected: doctype });
  }
  profiles[name] = { profileID, issuer: issuerURI, certificate: hex(certificate), trustAnchor: hex(anchor) };
}
suite('v3', BASE_PROFILE, 'ml-dsa-65');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87');

// The outer layers, with short items in the place of the two parts.
const c = map(['c', encode(0)]), d = map(['d', encode(0)]), parts = { credential: hex(c), deviceSigned: hex(d) };
const one = documentOf(SIGNING_DOCTYPE, c, d), good = responseOf([one]), version = ['version', encode('1.0')], status = ['status', encode(0)], documents = ['documents', array(one)];
const form = invalid('MDOC_DEVICE_RESPONSE'), none = invalid('MDOC_DEVICE_RESPONSE_DOCUMENT'), duplicate = invalid('CBOR_DUPLICATE');
const unsupported = { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_RESPONSE_VERSION' }, refusedStatus = invalid('MDOC_DEVICE_RESPONSE_STATUS');
const indefinite = invalid('CBOR_INDEFINITE'), truncated = invalid('CBOR_TRUNCATED'), nonminimal = invalid('CBOR_NONMINIMAL');
add('short-control', good, VALID, parts);
for (const name of Object.keys(foreign)) add('foreign-' + name, responseOf([foreignDocument([name]), one]), VALID, parts);
add('version-10', map(['version', encode('1.10')], documents, status), VALID, parts);
for (const [id, value] of Object.entries({ 'major-2': '2.0', 'no-minor': '1', 'empty-minor': '1.', 'letter-minor': '1.x', 'three-parts': '1.0.0', 'space': ' 1.0', 'line-end': '1.0\n' }))
  add('version-' + id, map(['version', encode(value)], documents, status), unsupported);
add('version-number', map(['version', encode(1)], documents, status), form);
add('version-missing', map(documents, status), form);
add('version-comes-first', map(['version', encode('2.0')], ['documents', encode('a new form')], ['status', encode(10)]), unsupported);
add('status-10', map(version, ['status', encode(10)]), refusedStatus);
add('status-10-with-documents', map(version, documents, ['status', encode(10)]), refusedStatus);
add('status-negative', map(version, documents, ['status', encode(-1)]), form);
add('status-text', map(version, documents, ['status', encode('0')]), form);
add('status-missing', map(version, documents), form);
add('status-comes-first', map(version, ['documents', array()], ['status', encode(10)]), refusedStatus);
add('documents-missing', map(version, status), none);
add('documents-missing-with-errors', map(version, ['documentErrors', array(map([SIGNING_DOCTYPE, encode(0)]))], status), none);
add('documents-empty', responseOf([]), form);
add('documents-map', map(version, ['documents', one], status), form);
add('document-array', responseOf([array(one)]), form);
add('document-other-only', responseOf([everything]), none);
add('document-two', responseOf([one, one]), none);
add('document-two-apart', responseOf([one, everything, one]), none);
add('document-no-type', responseOf([one, map(['issuerSigned', c], ['deviceSigned', d])]), form);
add('document-type-bytes', responseOf([map(['docType', encode(Buffer.from(SIGNING_DOCTYPE))], ['issuerSigned', c], ['deviceSigned', d])]), form);
add('document-no-credential', responseOf([map(['docType', encode(SIGNING_DOCTYPE)], ['deviceSigned', d])]), form);
add('document-no-proof', responseOf([map(['docType', encode(SIGNING_DOCTYPE)], ['issuerSigned', c])]), form);
add('response-array', array(good), form);
add('response-key-number', map(version, documents, status, [encode(1), encode(0)]), form);
add('document-key-number', responseOf([documentOf(SIGNING_DOCTYPE, c, d, [encode(1), encode(0)])]), form);
add('response-key-not-text', map(version, documents, status, [raw('61ff'), encode(0)]), invalid('CBOR_TEXT'));
add('duplicate-in-response', map(version, documents, status, documents), duplicate);
add('duplicate-unknown-in-response', map(version, documents, status, ['x', encode(0)], ['x', encode(1)]), duplicate);
add('duplicate-in-document', responseOf([documentOf(SIGNING_DOCTYPE, c, d, ['issuerSigned', c])]), duplicate);
add('duplicate-in-other-document', responseOf([one, documentOf(OTHER, c, d, ['docType', encode(SIGNING_DOCTYPE)])]), duplicate);
add('order-array-truncated', array(good).subarray(0, -1), truncated);
add('order-key-trailing', raw(map([encode(1), encode(0)]), '00'), invalid('CBOR_TRAILING'));
add('order-version-duplicate', map(['version', encode('2.0')], ['documents', array(documentOf(SIGNING_DOCTYPE, c, d, ['issuerSigned', c]))], status), unsupported);
add('order-status-duplicate', map(version, ['documents', array(documentOf(SIGNING_DOCTYPE, c, d, ['issuerSigned', c]))], ['status', encode(10)]), refusedStatus);
add('trailing-byte', raw(good, '00'), invalid('CBOR_TRAILING'));
add('empty', raw(), truncated);
add('response-indefinite', raw('bf', good.subarray(1), 'ff'), indefinite);
add('documents-indefinite', map(version, ['documents', raw('9f', one, 'ff')], status), indefinite);
add('document-indefinite', responseOf([raw('bf', one.subarray(1), 'ff')]), indefinite);
add('version-indefinite', map(['version', raw('7f', encode('1.0'), 'ff')], documents, status), indefinite);
add('response-not-shortest', raw('b803', good.subarray(1)), nonminimal);
add('documents-not-shortest', map(version, ['documents', raw('9801', one)], status), nonminimal);
add('version-not-shortest', map(['version', raw('7803', Buffer.from('1.0'))], documents, status), nonminimal);
add('status-not-shortest', map(version, documents, ['status', raw('1800')]), nonminimal);
add('key-not-shortest', raw('a4', good.subarray(1), '780178', '00'), nonminimal);
// Items that are not well-formed, in a member that is not interpreted.
for (const [id, value, expected] of [
  ['reserved-integer', '1c', indefinite], ['reserved-text', '7d', indefinite], ['reserved-simple', 'fe', indefinite], ['integer-indefinite', '1f', indefinite], ['negative-indefinite', '3f', indefinite], ['tag-indefinite', 'df00', indefinite],
  ['break-alone', 'ff', indefinite], ['break-as-map-value', 'bf00ff', indefinite], ['break-in-definite-array', '81ff', indefinite], ['break-after-tag', 'c0ff', indefinite],
  ['string-part-of-other-type', '5f6161ff', indefinite], ['string-part-integer', '7f00ff', indefinite], ['string-part-indefinite', '5f5f4101ffff', indefinite],
  ['simple-below-32', 'f81f', invalid('CBOR_SIMPLE')], ['string-past-end', '5bffffffffffffffff', truncated], ['array-past-end', '9bffffffffffffffff', truncated], ['map-past-end', 'bbffffffffffffffff', truncated],
]) add('malformed-' + id, map(version, documents, status, ['x', raw(value)]), expected);

// A document of another type in the structure of the working text: each data element is inside an embedded byte string.
const embed = value => raw('d818', encode(value)), element = (digestID, identifier, value) => embed(map(['digestID', encode(digestID)], ['random', encode(Buffer.alloc(16, 174))],
  ['elementIdentifier', encode(identifier)], ['elementValue', value]));
const signature = array(encode(raw('a10126')), raw('a0'), encode(null), encode(Buffer.alloc(64, 175)));
const structured = documentOf(OTHER, map(['nameSpaces', map(['org.example.structured', array(element(0, 'date', raw('d903ec', encode('2026-12-24'))), element(1, 'number', raw('fb3ff8000000000000')),
  element(2, 'list', raw('9f01ff')))])], ['issuerAuth', signature]), map(['nameSpaces', embed(raw('a0'))], ['deviceAuth', map(['deviceSignature', signature])]));
add('other-document-embedded', responseOf([structured, one]), VALID, parts);

writeFileSync(new URL('../vectors/pqc-device-response.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-device-response',
  scope: 'Synthetic device responses, the parts that the component takes out of them without a change, and the result of the presentation entry for these parts with ML-DSA credentials and holder proofs',
  at: now, document: hex(document), sessionTranscript: hex(sessionTranscript), profiles, cases,
}, null, 2) + '\n');
