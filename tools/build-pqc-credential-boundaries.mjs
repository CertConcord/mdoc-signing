import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { prepareDocumentSignature } from '../reference/base.mjs';
import { embedded, encode } from '../reference/cbor.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';
import { at, credential, hex, holderCose, keys, map, names, plain, set, stamp } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Credentials and presentations with one value at a limit or just past it.
const certificates = { root: hex(plain.root), leaf: hex(plain.leaf) }, cases = [];
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason }), unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const add = (id, expected, entry) => cases.push({ id: 'pqc-credential-boundary-' + id, ...entry, expected });
const issuer = (id, expected, change, options = {}) =>
  add(id, expected, { entry: 'issuer', certificate: 'leaf', credential: hex(credential(change)), ...options });

issuer('expected-update-at-signed', VALID, { validity: set('expectedUpdate', stamp(at)) });
issuer('expected-update-at-valid-until', VALID, { validity: set('expectedUpdate', stamp(at + 3600)) });
issuer('expected-update-after-valid-until', invalid('MDOC_UPDATE_TIME'), { validity: set('expectedUpdate', stamp(at + 3601)) });

// The labels 1 and 2 of the unprotected header are judged before the content of crit, and other labels after it.
for (const [label, reason] of [[0, 'COSE_CRITICAL_STRUCTURE'], [1, 'COSE_HEADERS'], [2, 'COSE_HEADERS'], [3, 'COSE_CRITICAL_STRUCTURE']])
  issuer(`unprotected-label-${label}-with-empty-crit`, invalid(reason), { unprotectedHeader: set(label, 1), protectedHeader: set(2, []) });

const other = 'org.example.other', move = source => new Map([[other, [...source.values()][0]]]);
issuer('no-signing-namespace', VALID, { tables: move, nameSpaces: move });
issuer('approval-grant-other-namespace', unsupported('MDOC_MSO_EXTENSION_UNSUPPORTED'), { mso: set('deviceKeyInfo',
  map({ deviceKey: holderCose, keyAuthorizations: map({ dataElements: map({ [other]: ['document_approval'] }) }) })) }, { entry: 'approval' });

// Certificates: a length of 127 octets in the long form, and a keyUsage bit that has no name.
const element = (tag, ...parts) => {
  const value = Buffer.concat(parts.map(part => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag, value.length]), value]);
};
const extension = (id, value) => element(0x30, element(0x06, [0x55, 0x1d, id]), [0x01, 0x01, 0xff], element(0x04, value));
let serial = 16000;
function signer(id, expected, { usage = [0x03, 2, 7, 0x80], others = [] }) {
  const name = 'signer-' + id, certificate = syntheticPqcCertificate({ subjectKey: keys.leaf.publicKey, signerKey: keys.root.privateKey,
    subject: names.leaf, issuer: names.root, serial: ++serial, at, extensions: [extension(0x13, element(0x30)), extension(0x0f, usage), ...others] });
  certificates[name] = hex(certificate);
  add(name, expected, { entry: 'credential', certificate: name, credential: hex(credential({ certificate })) });
}
const long = size => {
  const id = element(0x06, [0x2a, 3]), value = element(0x04, Buffer.alloc(size - id.length - 2));
  return Buffer.concat([Buffer.from([0x30, 0x81, size]), id, value]);
};
signer('long-form-127', invalid('MDOC_PQC_TRUST_PATH'), { others: [long(127)] });
signer('long-form-128', VALID, { others: [long(128)] });
signer('usage-bit-without-name', VALID, { usage: [0x03, 3, 0, 0x80, 1] });

// Complete presentations with a document type other than the default.
const document = Buffer.from('Boundary document'), sessionTranscript = encode([null, null, ['boundary']]);
function presentation(id, docType, { wrongHolder = false } = {}) {
  const value = credential({ mso: set('docType', docType) });
  const signed = prepareDocumentSignature(document, { credential: value, publicKey: keys.document.publicKey, credentialCheck: 'NOT_CHECKED' });
  const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: keys.holder.publicKey, docType, credentialCheck: 'NOT_CHECKED' });
  const signature = sign(null, proof.tbs, (wrongHolder ? keys.other : keys.holder).privateKey);
  const deviceSigned = encode({ nameSpaces: embedded(new Map()), deviceAuth: { deviceSignature: [encode(new Map([[1, -49]])), new Map(), null, signature] } });
  add('presentation-' + id, wrongHolder ? invalid('MDOC_HOLDER_SIGNATURE') : VALID, { entry: 'presentation', certificate: 'leaf', docType,
    ...(wrongHolder ? { status: 'MISSING' } : {}), credential: hex(value), deviceSigned: hex(deviceSigned),
    signature: hex(signed.finish(sign(null, signed.tbs, keys.document.privateKey))) });
}
presentation('doc-type-one-character', 'x');
presentation('doc-type-other', other);
presentation('doc-type-other-missing-status-wrong-holder', other, { wrongHolder: true });

writeFileSync(new URL('../vectors/pqc-credential-boundaries.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-credential-boundaries',
  scope: 'Synthetic ML-DSA-65 credentials and presentations with one value at a limit or just past it; every issuer and document signature is mathematically valid',
  base: { stateTime: at + 5, knowledgeTime: at + 10, document: hex(document), sessionTranscript: hex(sessionTranscript) }, certificates, cases,
}, null, 2) + '\n');
