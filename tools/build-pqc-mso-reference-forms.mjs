import { writeFileSync } from 'node:fs';
import { at, claims, credential, hex, LIST_URI, map, plain, set } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// The cases vary the URI, the index and the order of the checks of a status reference in the signed MSO.
const invalid = reason => ({ overall: 'INVALID', reason });
const valid = { overall: 'VALID' }, fields = invalid('MDOC_FIELDS'), reference = invalid('MDOC_STATUS_REFERENCE');
const LIST = 'MSO', IDENTIFIERS = 'MSO_IDENTIFIER_LIST', id = Buffer.alloc(16, 0xb5);
const cases = [];
function add(name, statusReference, status, expected, before) {
  cases.push({ id: 'pqc-mso-reference-' + name, statusReference, expected, ...(before ? { before } : {}),
    credential: hex(credential({ data: claims({ status: undefined }), mso: set('status', map(status)) })) });
}
const list = (changes = {}) => ({ status_list: { uri: LIST_URI, idx: 1, ...changes } });
const identifiers = (changes = {}) => ({ identifier_list: { id, uri: LIST_URI, ...changes } });

add('list-control', LIST, list(), valid);
add('identifier-control', IDENTIFIERS, identifiers(), valid);
const refused = {
  'scheme-upper-case': 'HTTPS://status.example/refusals/1',
  'host-upper-case': 'https://Status.example/refusals/1',
  'host-not-ascii': 'https://st\u00e4tus.example/refusals/1',
  'host-ipv4-one-number': 'https://3221225985/refusals/1',
  'host-ipv4-hexadecimal': 'https://0xc0.0.2.1/refusals/1',
  'host-ipv4-octal': 'https://0300.0.2.1/refusals/1',
  'host-ipv4-three-parts': 'https://192.0.513/refusals/1',
  'default-port': 'https://status.example:443/refusals/1',
  'empty-port': 'https://status.example:/refusals/1',
  'no-slash-after-host': 'https://status.example',
  'dot-segment': 'https://status.example/./refusals/1',
  'two-dot-segment': 'https://status.example/other/../refusals/1',
  'escaped-dot-segment': 'https://status.example/%2e/refusals/1',
  'escaped-two-dot-segment': 'https://status.example/other/%2E%2e/refusals/1',
  backslash: 'https://status.example\\refusals\\1',
  'no-two-slashes': 'https:status.example/refusals/1',
  'leading-space': ' https://status.example/refusals/1',
  'trailing-space': 'https://status.example/refusals/1 ',
  'trailing-newline': 'https://status.example/refusals/1\n',
  'space-not-escaped': 'https://status.example/refusals/list 1',
  'letter-not-escaped': 'https://status.example/refusals/\u00e4',
  'quotation-mark-not-escaped': 'https://status.example/refusals/1?list="1"',
  'empty-user': 'https://@status.example/refusals/1',
  password: 'https://:secret@status.example/refusals/1',
  fragment: 'https://status.example/refusals/1#list',
  relative: '/refusals/1',
  empty: '',
};
for (const [name, uri] of Object.entries(refused)) add('uri-' + name, LIST, list({ uri }), reference);
for (const name of ['host-upper-case', 'password', 'fragment', 'empty'])
  add('identifier-uri-' + name, IDENTIFIERS, identifiers({ uri: refused[name] }), reference);
for (const [name, uri] of Object.entries({
  'escape-lower-case': 'https://status.example/refusals/%c3%a4',
  'escape-upper-case': 'https://status.example/refusals/%C3%A4',
  'escaped-letter': 'https://status.example/refus%61ls/1',
  'trailing-question-mark': 'https://status.example/refusals/1?',
  'host-trailing-dot': 'https://status.example./refusals/1',
  'other-port': 'https://status.example:8443/refusals/1',
})) add('uri-accepted-' + name, LIST, list({ uri }), valid);

for (const [name, value] of Object.entries({ null: null, array: [LIST_URI], bytes: Buffer.from(LIST_URI) })) {
  add('uri-type-' + name, LIST, list({ uri: value }), reference);
  add('identifier-uri-type-' + name, IDENTIFIERS, identifiers({ uri: value }), reference, fields);
}
for (const [name, value] of Object.entries({ null: null, true: true, bytes: Buffer.alloc(1), negative: -1 }))
  add('index-' + name, LIST, list({ idx: value }), reference);

// A malformed second reference comes before a value of the selected one, in both forms.
const http = 'http://status.example/refusals/1';
add('order-uri-http-other-not-a-map', LIST, { ...list({ uri: http }), identifier_list: [] }, fields);
add('order-index-negative-other-not-a-map', LIST, { ...list({ idx: -1 }), identifier_list: [] }, fields);
add('order-uri-type-other-uri-type', LIST, { ...list({ uri: null }), ...identifiers({ uri: null }) }, fields);
add('order-identifier-uri-http-other-not-a-map', IDENTIFIERS,
  { ...identifiers({ uri: http }), status_list: [] }, fields, reference);
add('order-identifier-empty-other-not-a-map', IDENTIFIERS,
  { ...identifiers({ id: Buffer.alloc(0) }), status_list: [] }, fields, reference);
add('order-identifier-uri-type-other-uri-type', IDENTIFIERS, { ...identifiers({ uri: null }), ...list({ uri: null }) }, fields);
add('other-uri-type', LIST, { ...list(), ...identifiers({ uri: [LIST_URI] }) }, fields);
add('identifier-other-uri-type', IDENTIFIERS, { ...identifiers(), ...list({ uri: 4 }) }, fields);
// A value of the selected reference comes before a second reference that is well-formed.
add('order-uri-http-other', LIST, { ...list({ uri: http }), ...identifiers() }, reference);
add('order-identifier-uri-http-other', IDENTIFIERS, { ...identifiers({ uri: http }), ...list() }, reference);

writeFileSync(new URL('../vectors/pqc-mso-reference-forms.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-mso-reference-forms',
  scope: 'Synthetic ML-DSA-65 credentials that vary the URI, the index and the order of the checks of the status reference in the MSO; expected is the result of the credential entry when issuer and status policy accept, and before is the earlier result where it had another reason',
  base: { trustAnchorCertificate: hex(plain.root), certificate: hex(plain.leaf), stateTime: at, knowledgeTime: at, listURI: LIST_URI },
  cases,
}, null, 2) + '\n');
