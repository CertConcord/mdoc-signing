import { writeFileSync } from 'node:fs';
import { SIGNING_DOCTYPE } from '../reference/base.mjs';
import { encode } from '../reference/cbor.mjs';

// Short responses, put together here from bytes and not by the component. Each case has the result of readDeviceResponse.
// The two parts of the document are short items, so no response has a signature.
const hex = value => Buffer.from(value).toString('hex'), raw = (...parts) => Buffer.concat(parts.map(part => typeof part === 'string' ? Buffer.from(part, 'hex') : part));
const map = (...pairs) => raw(Buffer.from([0xa0 + pairs.length]), ...pairs.flatMap(([key, value]) => [typeof key === 'string' ? encode(key) : key, value]));
const array = (...items) => raw(Buffer.from([0x80 + items.length]), ...items);
const c = map(['c', encode(0)]), d = map(['d', encode(0)]), parts = { credential: hex(c), deviceSigned: hex(d) };
const documentOf = (docType, ...more) => map(['docType', docType], ['issuerSigned', c], ['deviceSigned', d], ...more);
const one = documentOf(encode(SIGNING_DOCTYPE)), other = 'org.example.other';
const version = value => ['version', encode(value)], status = value => ['status', raw(value)], documents = (...items) => ['documents', array(...items)];
const responseOf = (items, ...more) => map(version('1.0'), documents(...items), status('00'), ...more);
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const form = invalid('MDOC_DEVICE_RESPONSE'), unsupported = { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_RESPONSE_VERSION' };
const none = invalid('MDOC_DEVICE_RESPONSE_DOCUMENT'), text = invalid('CBOR_TEXT'), nonminimal = invalid('CBOR_NONMINIMAL'), limit = invalid('CBOR_LIMIT');
const cases = [];
const add = (id, response, expected, docType) => cases.push({ id: 'pqc-device-response-rule-' + id, response: hex(response), ...(docType ? { docType } : {}),
  ...(expected === VALID ? parts : {}), expected });

add('control', responseOf([one]), VALID);

// The form of the status is judged when the status is read, after the version.
add('status-not-shortest', map(version('1.0'), documents(one), status('1800')), nonminimal);
add('status-not-shortest-other-version', map(version('2.0'), documents(one), status('1800')), unsupported);
add('status-not-shortest-no-version', map(documents(one), status('1800')), form);
// The map of the response and its keys are judged before the version.
const later = map(version('2.0'), documents(one), status('00'));
add('response-indefinite-other-version', raw('bf', later.subarray(1), 'ff'), invalid('CBOR_INDEFINITE'));
add('key-not-shortest-other-version', raw('a4', later.subarray(1), '780178', '00'), nonminimal);
add('duplicate-other-version', map(version('2.0'), documents(one), status('00'), ['x', encode(0)], ['x', encode(0)]), invalid('CBOR_DUPLICATE'));

// Text strings that are not UTF-8: a lone continuation byte. Only the text that this layer reads is judged.
const bad = raw('6180');
add('response-key-not-utf-8', responseOf([one], [bad, encode(0)]), text);
add('version-not-utf-8', map(['version', bad], documents(one), status('00')), text);
add('document-key-not-utf-8', responseOf([documentOf(encode(SIGNING_DOCTYPE), [bad, encode(0)])]), text);
add('doc-type-not-utf-8', responseOf([documentOf(bad)]), text);
add('other-doc-type-not-utf-8', responseOf([one, documentOf(bad)]), text);
add('unread-value-not-utf-8', responseOf([one], ['x', bad]), VALID);

// The smallest value of each longer head, and the largest value that a shorter head can hold.
for (const [id, value, expected] of [['one-octet-23', '1817', nonminimal], ['one-octet-24', '1818'], ['two-octets-255', '1900ff', nonminimal], ['two-octets-256', '190100'],
  ['four-octets-65535', '1a0000ffff', nonminimal], ['four-octets-65536', '1a00010000'], ['eight-octets-4294967295', '1b00000000ffffffff', nonminimal], ['eight-octets-4294967296', '1b0000000100000000']])
  add('status-head-' + id, map(version('1.0'), documents(one), status(value)), expected ?? invalid('MDOC_DEVICE_RESPONSE_STATUS'));

// A byte order mark is a character of the text.
const marked = '\ufeff' + SIGNING_DOCTYPE;
add('doc-type-mark-in-response', responseOf([documentOf(encode(marked))]), none);
add('doc-type-mark-in-option', responseOf([one]), none, marked);
add('doc-type-mark-in-both', responseOf([documentOf(encode(marked))]), VALID, marked);

// The response has depth 0, the value of its member 1 and the value of a member of a document 3. The innermost item is at the depth of the id.
const nests = { array: (n, inner) => raw(Buffer.alloc(n, 0x81), inner), 'map-value': (n, inner) => raw(...Array(n).fill('a100'), inner),
  'map-key': (n, inner) => raw(Buffer.alloc(n, 0xa1), inner, Buffer.alloc(n)), tag: (n, inner) => raw(Buffer.alloc(n, 0xc1), inner) };
for (const [name, nest] of Object.entries(nests)) for (const [content, inner] of [['empty-array', '80'], ['simple-value', 'f6']]) for (const depth of [31, 32])
  add(`depth-${name}-${content}-${depth}`, responseOf([one], ['x', nest(depth - 1, inner)]), depth === 31 ? VALID : limit);
for (const depth of [31, 32]) add('depth-in-document-' + depth, responseOf([documentOf(encode(SIGNING_DOCTYPE), ['x', nests.array(depth - 3, '00')]), documentOf(encode(other))]), depth === 31 ? VALID : limit);

writeFileSync(new URL('../vectors/pqc-device-response-rules.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-device-response-rules',
  scope: 'Unsigned device responses: which rule of the outer layers is judged first, text that is not UTF-8, the shortest heads and the nesting limit',
  cases,
}, null, 2) + '\n');
