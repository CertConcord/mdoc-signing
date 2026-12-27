import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { encode } from '../reference/cbor.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA-65 fixtures. Private keys are not stored in the vector corpus.
const at = 1795750000;
const hex = value => Buffer.from(value).toString('hex');
const [root, issuer, statusSigner, holder, documentKey] =
  Array.from({ length: 5 }, () => generateKeyPairSync('ml-dsa-65'));
const rootName = 'PQ namespace and status order root';
const certify = (subjectKey, subject, serial, options) => syntheticPqcCertificate({ subjectKey: subjectKey.publicKey,
  signerKey: root.privateKey, subject, issuer: rootName, serial, at, ca: false, ...options });
const rootCertificate = certify(root, rootName, 9300, { ca: true });
const certificate = certify(issuer, 'PQ namespace and status order issuer', 9301);
const statusCertificate = certify(statusSigner, 'PQ namespace and status order status issuer', 9302,
  { extendedKeyUsage: '1.3.6.1.5.5.7.3.45' });
const issuerURI = 'https://issuer.example/pq/namespace-status-order/';
const statusIssuerURI = 'https://status-authority.example/pq/namespace-status-order/';
const statusURI = 'https://issuer.example/pq/status/namespace-status-order';
const auxiliaryNamespace = 'org.example.auxiliary.1';
const VALID_INDEX = 1, REVOKED_INDEX = 2;
const document = Buffer.from('PQ namespace selection and status order fixture.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 0xb3)]);
const proof = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, credentialCheck: 'NOT_CHECKED' });
const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
const spki = documentKey.publicKey.export({ type: 'spki', format: 'der' });
const status = idx => ({ status_list: { uri: statusURI, idx } });

function fixture(id, signing, auxiliary) {
  const claims = { subject_id: Buffer.alloc(32, 0xb1), credential_id: Buffer.alloc(32, 0xb2),
    issuer: issuerURI, signing_key: spki, signing_key_id: createHash('sha512').update(spki).digest(),
    document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
    profile_id: BASE_PROFILE, status: status(VALID_INDEX), ...signing };
  if (claims.status === undefined) delete claims.status;
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: claims, [auxiliaryNamespace]: auxiliary },
    holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey,
    signed: at, validFrom: at, validUntil: at + 3600 });
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  return { id, credential: hex(credential),
    signature: hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey))) };
}
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const list = Buffer.alloc(16);
list[0] = 1 << REVOKED_INDEX;
function token({ iat = at, exp = iat + 300, ttl = 300, iss = statusURI, signer = issuer } = {}) {
  const input = part({ alg: 'ML-DSA-65', typ: 'statuslist+jwt' }) + '.' + part({ iss, sub: statusURI, iat, exp, ttl,
    status_list: { bits: 1, lst: deflateSync(list).toString('base64url') } });
  return input + '.' + sign(null, Buffer.from(input), signer.privateKey).toString('base64url');
}
const freshToken = token();
const result = (overall, reason) => ({ overall, ...(reason ? { reason } : {}) });
const selection = (id, fixtureID, expected, callbacks, options = {}) => ({ id, fixture: fixtureID,
  statusEvidence: freshToken, stateTime: at, knowledgeTime: at, callbacks, ...options, expected });
// The same signed inputs are also evaluated one second before the cutoff.
const cutoff = (id, fixtureID, beforeCutoff, { iat = at, stateTime = iat, exp, ttl, external = false }) => ({
  id, fixture: fixtureID, stateTime, knowledgeTime: Math.min(exp, iat + ttl), callbacks: 1, external,
  statusEvidence: token({ iat, exp, ttl, ...(external ? { iss: statusIssuerURI, signer: statusSigner } : {}) }),
  beforeCutoff, expected: result('INDETERMINATE', 'MDOC_STATUS_STALE') });
const revoked = result('INVALID', 'MDOC_STATUS_REVOKED'), unknown = result('INDETERMINATE', 'MDOC_STATUS_UNKNOWN');

writeFileSync(new URL('../vectors/pqc-namespace-status-order.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-04-pqc-namespace-status-order',
  scope: 'Signed credentials with a signing and an auxiliary namespace, and status tokens at their freshness cutoffs; every signature is mathematically valid',
  trust: { issuer: issuerURI, statusIssuer: statusIssuerURI, statusURI, auxiliaryNamespace,
    validIndex: VALID_INDEX, revokedIndex: REVOKED_INDEX },
  base: { trustAnchorCertificate: hex(rootCertificate), certificate: hex(certificate),
    statusCertificate: hex(statusCertificate), document: hex(document), sessionTranscript: hex(sessionTranscript),
    deviceSigned: hex(deviceSigned), documentPublicKey: hex(spki), profileID: BASE_PROFILE,
    documentKeyMode: 'INDEPENDENT_PQ' },
  fixtures: [
    fixture('auxiliary-other-purpose', {}, { allowed_purposes: ['OTHER_SIGN'] }),
    fixture('auxiliary-document-purpose', { allowed_purposes: ['OTHER_SIGN'] }, { allowed_purposes: ['DOCUMENT_SIGN'] }),
    fixture('signing-revoked-auxiliary-valid', { status: status(REVOKED_INDEX) }, { status: status(VALID_INDEX) }),
    fixture('signing-valid-auxiliary-revoked', {}, { status: status(REVOKED_INDEX) }),
    fixture('auxiliary-status-only', { status: undefined }, { status: status(VALID_INDEX) }),
  ],
  cases: [
    selection('pqc-namespace-auxiliary-purpose-ignored', 'auxiliary-other-purpose', result('VALID'), 1),
    selection('pqc-namespace-auxiliary-purpose-not-borrowed', 'auxiliary-document-purpose',
      result('INVALID', 'MDOC_PURPOSE'), 0),
    selection('pqc-namespace-signing-status-revoked', 'signing-revoked-auxiliary-valid', revoked, 1),
    selection('pqc-namespace-auxiliary-status-ignored', 'signing-valid-auxiliary-revoked', result('VALID'), 1),
    selection('pqc-namespace-auxiliary-status-not-borrowed', 'auxiliary-status-only',
      result('INVALID', 'MDOC_FIELDS'), 0),
    selection('pqc-namespace-absent-selection', 'auxiliary-other-purpose',
      result('INVALID', 'MDOC_SIGNING_NAMESPACE'), 0, { namespace: 'org.example.absent.1' }),
    cutoff('pqc-status-revoked-at-exp', 'signing-revoked-auxiliary-valid', revoked, { exp: at + 60, ttl: 300 }),
    cutoff('pqc-status-revoked-at-ttl', 'signing-revoked-auxiliary-valid', revoked, { exp: at + 300, ttl: 60 }),
    cutoff('pqc-status-before-issue-at-exp', 'signing-valid-auxiliary-revoked', unknown,
      { iat: at + 100, stateTime: at + 50, exp: at + 160, ttl: 300 }),
    cutoff('pqc-status-before-issue-at-ttl', 'signing-valid-auxiliary-revoked', unknown,
      { iat: at + 100, stateTime: at + 50, exp: at + 400, ttl: 60 }),
    cutoff('pqc-external-status-revoked-at-exp', 'signing-revoked-auxiliary-valid', revoked,
      { exp: at + 60, ttl: 300, external: true }),
  ],
}, null, 2) + '\n');
