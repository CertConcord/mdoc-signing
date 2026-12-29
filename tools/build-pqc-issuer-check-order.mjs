import { writeFileSync } from 'node:fs';
import { SIGNING_NAMESPACE } from '../reference/base.mjs';
import { at, claims, credential, drop, hex, keys, leafOf, pair, plain, set, spki } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// The issuer signs each credential after the change, so its signature holds.
const other = pair('ml-dsa-87'), other87 = leafOf({ key: other });
const signer87 = { certificate: other87, signer: other };
const cases = [], add = (id, expected, changes, more = {}) =>
  cases.push({ id: 'pqc-issuer-check-order-' + id, ...more, credential: hex(credential(changes)), expected });
const invalid = reason => ({ overall: 'INVALID', reason });
const all = (...edits) => value => edits.reduce((old, edit) => edit(old), value);
const MISMATCH = invalid('MDOC_ISSUER_ALGORITHM_MISMATCH'), HEADERS = invalid('COSE_HEADERS');

add('control', { overall: 'VALID' });
add('control-ml-dsa-87', { overall: 'VALID' }, { ...signer87, protectedHeader: set(1, -50) }, { entry: 'issuer', certificate: 'leaf-87' });
// An algorithm of the table that is not the one of the certificate key.
for (const algorithm of [-8, -35, -36, -50]) add(`ml-dsa-65-algorithm${algorithm}`, MISMATCH, { protectedHeader: set(1, algorithm) });
for (const algorithm of [-8, -35, -36, -49]) add(`ml-dsa-87-algorithm${algorithm}`, MISMATCH,
  { ...signer87, protectedHeader: set(1, algorithm) }, { certificate: 'leaf-87' });
add('device-key-curve-text', { overall: 'UNSUPPORTED', reason: 'MDOC_DEVICE_KEY_UNSUPPORTED' },
  { mso: set('deviceKeyInfo', new Map([['deviceKey', new Map([[1, 2], [-1, 'P-384']])]])) });
// Two faults and the result of the first check, then each fault alone.
const chain = set(33, plain.leaf), label = set(99, 1), unprotected = set(1, -49);
add('algorithm-missing-unprotected', invalid('COSE_ALGORITHM_STRUCTURE'), { protectedHeader: drop(1), unprotectedHeader: unprotected });
add('algorithm-missing-only', invalid('COSE_ALGORITHM_STRUCTURE'), { protectedHeader: drop(1) });
add('algorithm-unprotected-only', HEADERS, { unprotectedHeader: unprotected });
add('label-and-two-chains', HEADERS, { protectedHeader: all(chain, label) });
add('label-only', HEADERS, { protectedHeader: label });
add('two-chains-only', invalid('MDOC_CERTIFICATE_LOCATION'), { protectedHeader: chain });

writeFileSync(new URL('../vectors/pqc-issuer-check-order.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-issuer-check-order',
  scope: 'Synthetic ML-DSA-65 and ML-DSA-87 credentials for the algorithm table of the issuer signature, a device key with a text curve, and the order of the header checks; the signatures are made after the change',
  base: { at, docType: SIGNING_NAMESPACE, documentPublicKeyDER: hex(spki(keys.document.publicKey)), statusListURI: claims().status.status_list.uri },
  certificates: { leaf: hex(plain.leaf), 'leaf-87': hex(other87), root: hex(plain.root) },
  cases,
}, null, 2) + '\n');
