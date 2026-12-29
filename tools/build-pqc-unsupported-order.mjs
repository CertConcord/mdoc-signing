import { createHmac, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, NOT_CHECKED, prepareDocumentSignature, SIGNING_DOCTYPE } from '../reference/base.mjs';
import { decode, embedded, encode } from '../reference/cbor.mjs';
import { algorithmIdentifier, certificateExtension, subjectPublicKeyInfo } from './pqc-certificate.mjs';
import { at, chainedLeafOf, credential, hex, keys, leafOf, LIST_URI, plain, set, signed, upperOf } from './pqc-refusal-fixtures.mjs';

// Synthetic keys are made for one run. All signatures that have an implemented suite use ML-DSA-65.
const document = Buffer.from('Unsupported result order fixture.\n');
const session = [null, null, ['unsupported-order-challenge']], transcript = encode(session);
const valid = { overall: 'VALID' }, revoked = { overall: 'INVALID', reason: 'MDOC_STATUS_REVOKED' };
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const otherAlgorithm = -70001;
const unknownKey = subjectPublicKeyInfo(algorithmIdentifier('2.999.2'), Buffer.alloc(32, 7));
const msoStatus = new Map([['status_list', new Map([['uri', LIST_URI], ['idx', 0]])]]);

function deviceProof(namespaces = new Map(), method = 'deviceSignature') {
  const nameSpaces = embedded(namespaces);
  const payload = encode(embedded(['DeviceAuthentication', session, SIGNING_DOCTYPE, nameSpaces]));
  const isMac = method === 'deviceMac', header = encode(new Map([[1, isMac ? 5 : -49]]));
  const tag = isMac ? createHmac('sha256', Buffer.alloc(32, 7)).update(encode(['MAC0', header, Buffer.alloc(0), payload])).digest() :
    signed(keys.holder, header, payload);
  return hex(encode({ nameSpaces, deviceAuth: new Map([[method, [header, new Map(), null, tag]]]) }));
}

function documentProof(issued, algorithm) {
  const prepared = prepareDocumentSignature(document, { credential: issued, publicKey: keys.document.publicKey, credentialCheck: NOT_CHECKED });
  if (algorithm === undefined) return hex(prepared.finish(sign(null, prepared.tbs, keys.document.privateKey)));
  const [, header] = decode(prepared.tbs);
  const selected = encode(set(1, algorithm)(decode(header)));
  return hex(encode([selected, new Map(), null, signed(keys.document, selected, document)]));
}

const cases = [];
function add(id, expected, revokedResult, { parts, documentAlgorithm, ...more } = {}) {
  const issued = credential(parts);
  cases.push({ id: 'pqc-unsupported-order-' + id, ...more, credential: hex(issued), signature: documentProof(issued, documentAlgorithm),
    expected, revoked: revokedResult });
}
function beforeStatus(id, reason, options) {
  const expected = unsupported(reason);
  add(id, expected, expected, options);
}

add('control', valid, revoked);
beforeStatus('issuer-algorithm', 'COSE_ALGORITHM_UNSUPPORTED', { parts: { protectedHeader: set(1, otherAlgorithm) } });
beforeStatus('issuer-critical', 'COSE_CRITICAL_UNSUPPORTED', {
  parts: { protectedHeader: headers => new Map([...headers, [2, ['example']], ['example', true]]) },
});
beforeStatus('certificate-thumbprint', 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED', {
  parts: { protectedHeader: set(34, [-43, Buffer.alloc(48, 7)]) },
});
beforeStatus('mso-version', 'MDOC_VERSION_UNSUPPORTED', { parts: { mso: set('version', '1.1') } });
beforeStatus('mso-digest', 'MDOC_DIGEST_UNSUPPORTED', { parts: { mso: set('digestAlgorithm', 'SHA-384') } });
beforeStatus('mso-extension', 'MDOC_MSO_EXTENSION_UNSUPPORTED', { parts: { mso: set('example', true) } });
beforeStatus('issuer-item-extension', 'MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED', {
  parts: { item: (value, i) => i === 0 ? set('example', true)(value) : value },
});

const unknownLeaf = leafOf({ subjectKeyInfo: unknownKey });
beforeStatus('issuer-key', 'MDOC_ISSUER_KEY_UNSUPPORTED', { certificate: hex(unknownLeaf), parts: {
  certificate: unknownLeaf, protectedHeader: set(1, otherAlgorithm),
  auth: ([header, unprotected, payload]) => [header, unprotected, payload, Buffer.alloc(64, 7)],
} });

const unknownUpper = upperOf({ subjectKeyInfo: unknownKey });
const otherSignature = algorithmIdentifier('2.999.3');
const chained = chainedLeafOf({ signedAlgorithm: otherSignature, outerAlgorithm: otherSignature });
beforeStatus('certificate-key', 'MDOC_CERTIFICATE_KEY_UNSUPPORTED', {
  certificate: hex(chained), parts: { certificate: chained, chain: [unknownUpper] },
});
const criticalLeaf = leafOf({ others: [certificateExtension.example(true)] });
beforeStatus('certificate-critical', 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED', {
  certificate: hex(criticalLeaf), parts: { certificate: criticalLeaf },
});
beforeStatus('mso-status', 'MDOC_MSO_STATUS_UNSUPPORTED', { parts: { mso: set('status', msoStatus) } });
beforeStatus('status-reference-duplicate', 'MDOC_STATUS_REFERENCE_DUPLICATE', {
  statusReference: 'MSO', parts: { mso: set('status', msoStatus) },
});

add('document-algorithm', unsupported('MDOC_DOCUMENT_ALGORITHM'), revoked, { documentAlgorithm: otherAlgorithm });
add('device-namespaces', unsupported('MDOC_DEVICE_NAMESPACES_UNSUPPORTED'), revoked, {
  deviceSigned: deviceProof(new Map([['example', new Map([['element', 1]])]])), documentExpected: valid, documentRevoked: revoked,
});
add('holder-mac', unsupported('MDOC_HOLDER_MAC_UNSUPPORTED'), revoked, {
  deviceSigned: deviceProof(new Map(), 'deviceMac'), documentExpected: valid, documentRevoked: revoked,
});

writeFileSync(new URL('../vectors/pqc-unsupported-order.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-unsupported-order',
  scope: 'Complete v3 entries with the same evidence and a GOOD or REVOKED status decision. Expected and revoked are presentation results. Document results are stated when they differ for GOOD.',
  base: { certificate: hex(plain.leaf), trustAnchor: hex(plain.root), document: hex(document), transcript: hex(transcript),
    deviceSigned: deviceProof(), at, profileID: BASE_PROFILE },
  cases,
}, null, 2) + '\n');
