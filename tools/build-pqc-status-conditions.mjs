import { sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { certificateExtension as ext } from './pqc-certificate.mjs';
import { at, hex, ISSUER, keys, LIST_URI, names, plain, spki, STATUS_EKU, STATUS_ISSUER, statusOf } from './pqc-refusal-fixtures.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
// Status JWTs of an external status issuer. Each refused case breaks one part of a condition that has several parts,
// and authorizationCalls shows whether the rule is checked before the authorization of the list or after it.
const AUDIENCE = 'https://verifier.example/', b64 = value => Buffer.from(value).toString('base64url');
const lst = b64(deflateSync(Buffer.alloc(4)));
const certificates = { root: hex(plain.root), intermediate: hex(plain.upper), 'document-leaf': hex(plain.leaf),
  'chained-document-leaf': hex(plain.chainedLeaf), 'status-leaf': hex(statusOf()) };
const publicKeys = { document: hex(spki(keys.document.publicKey)), holder: hex(spki(keys.holder.publicKey)), status: hex(spki(keys.status.publicKey)) };
const tokens = {}, cases = [];
function jwt(claims, key) {
  const input = b64('{"alg":"ML-DSA-65","typ":"statuslist+jwt"}') + '.' + b64(JSON.stringify({ iss: STATUS_ISSUER, sub: LIST_URI,
    iat: at, exp: at + 300, ttl: 300, ...claims, status_list: { bits: 1, lst } }));
  return input + '.' + b64(sign(null, Buffer.from(input), key.privateKey));
}
const OVERALL = { GOOD: 'VALID', INVALID: 'INVALID', STALE: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE' };
function add(id, status, authorizationCalls, { claims, key = keys.status, certificate, shared = false, index = 0, ...request } = {}) {
  const evidence = claims || key !== keys.status ? id : 'plain', statusCertificate = certificate ? id : 'status-leaf';
  tokens[evidence] ??= jwt(claims, key);
  if (certificate) certificates[id] = hex(certificate);
  cases.push({ id: 'pqc-status-condition-' + id, mode: shared ? 'shared-intermediate' : 'root-direct', evidence, statusCertificate, index,
    ...request, status, authorizationCalls, expected: { overall: OVERALL[status] } });
}
add('control', 'GOOD', 1);
add('audience-list', 'GOOD', 1, { claims: { aud: ['https://other.example/', AUDIENCE] } });
add('audience-list-without-selected', 'INVALID', 0, { claims: { aud: ['https://other.example/'] } });
add('audience-list-with-number', 'INVALID', 0, { claims: { aud: [AUDIENCE, 1] } });

// The document key and the holder key are optional in the direct mode. Each is compared alone.
add('document-key-alone', 'GOOD', 1, { documentPublicKey: 'document' });
add('document-key-alone-is-status-key', 'INVALID', 0, { documentPublicKey: 'status' });
add('holder-key-alone', 'GOOD', 1, { holderPublicKey: 'holder' });
add('holder-key-alone-is-status-key', 'INVALID', 0, { holderPublicKey: 'status' });

const underIntermediate = { signer: keys.upper, issuer: names.upper }, shared = { shared: true, documentPublicKey: 'document', holderPublicKey: 'holder' };
add('shared-control', 'GOOD', 1, { ...shared, certificate: statusOf(underIntermediate) });
add('shared-status-key-is-root-key', 'INVALID', 0, { ...shared, key: keys.root, certificate: statusOf({ ...underIntermediate, key: keys.root }) });
add('direct-status-leaf-path-length', 'INVALID', 0, { certificate: statusOf({ constraints: [ext.basicConstraints(false, 0)] }) });
add('direct-status-leaf-cert-sign', 'INVALID', 0, { certificate: statusOf({ ca: true, constraints: [], usages: [STATUS_EKU] }) });

// These rules follow the authorization of the list.
add('index-past-end', 'INVALID', 1, { index: 32 });
add('issued-after-state-time', 'UNKNOWN', 1, { claims: { iat: at + 6 } });
add('at-expiration', 'STALE', 1, { claims: { exp: at + 10 } });

writeFileSync(new URL('../vectors/pqc-status-conditions.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-status-conditions',
  scope: 'Synthetic ML-DSA-65 status JWTs of an external status issuer that break one part of a rule, with controls and the number of authorization calls; every signature is mathematically valid',
  base: { stateTime: at + 5, knowledgeTime: at + 10, issuer: ISSUER, statusIssuer: STATUS_ISSUER, selectedURI: LIST_URI, selectedAudience: AUDIENCE },
  certificates, publicKeys, tokens, cases,
}, null, 2) + '\n');
