import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { makeDeviceResponse } from '../reference/device-response.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { openid4vpSessionTranscript } from '../reference/openid4vp-session.mjs';
import { makeDocumentApprovalRequest } from '../reference/openid4vp-transaction.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures of complete OpenID4VP presentations. Private keys are not stored in the vector corpus.
// Each flow has the strings and bytes that pass between the relying party, the holder software and the document signer.
// One process holds all the private keys here.
const at = 1795750000, now = at + 60, index = 3, document = Buffer.from('Synthetic contract for a complete flow');
const request = { clientId: 'x509_san_dns:relying-party.example', nonce: 'n-0S6_WzA2Mj', encryptionKeyThumbprint: null, responseUri: 'https://relying-party.example/response' };
const hex = value => Buffer.from(value).toString('hex'), b64 = value => Buffer.from(value).toString('base64url');
const sha512 = value => createHash('sha512').update(value).digest(), spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const profiles = {}, flows = {}, cases = [];

function suite(name, profileID, algorithm, jwtAlgorithm) {
  const pair = () => generateKeyPairSync(algorithm), root = pair(), intermediate = pair(), issuer = pair(), documentKey = pair(), holder = pair();
  const label = value => `Synthetic flow ${name} ${value}`;
  const certify = (subject, key, issuerName, signer, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: signer.privateKey, subject: label(subject), issuer: label(issuerName), serial, at, ca });
  const certificates = { root: certify('root CA', root, 'root CA', root, 1300, true), intermediate: certify('intermediate CA', intermediate, 'root CA', root, 1301, true),
    leaf: certify('document issuer', issuer, 'root CA', root, 1302, false), 'leaf-below-intermediate': certify('document issuer', issuer, 'intermediate CA', intermediate, 1303, false) };
  const issuerURI = `https://issuer.example/pq/flow/${name}/`, uri = issuerURI + '1', status = { status_list: { uri, idx: index } };
  const claims = { subject_id: Buffer.alloc(32, 193), credential_id: Buffer.alloc(32, 194), issuer: issuerURI, profile_id: profileID, allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ',
    signing_key: spki(documentKey), signing_key_id: sha512(spki(documentKey)) };
  const issue = (namespaceStatus, options) => issueIssuerSigned({ profileID, signed: at, validFrom: at, validUntil: at + 3600, privateKey: issuer.privateKey, holderJWK: holder.publicKey.export({ format: 'jwk' }),
    certificate: certificates.leaf, namespaces: { [SIGNING_NAMESPACE]: { ...claims, ...(namespaceStatus ? { status } : {}) } }, ...options });
  const holderApproval = 'DOCUMENT_SIGNATURE_INPUT';
  const credentials = { namespace: issue(true, { holderApproval }), mso: issue(false, { holderApproval, statusList: { uri, idx: index } }),
    chain: issue(true, { holderApproval, certificate: certificates['leaf-below-intermediate'], certificateChain: [certificates.intermediate] }), plain: issue(true, {}) };
  // The issuer certificate also signs the status list. The entry of the credential is bit 3.
  const token = bits => {
    const signed = b64(JSON.stringify({ alg: jwtAlgorithm, typ: 'statuslist+jwt' })) + '.' +
      b64(JSON.stringify({ iss: uri, sub: uri, iat: at, exp: at + 300, ttl: 300, status_list: { bits: 1, lst: b64(deflateSync(Buffer.from([bits]))) } }));
    return signed + '.' + b64(sign(null, Buffer.from(signed), issuer.privateKey));
  };
  const all = (values, convert) => Object.fromEntries(Object.entries(values).map(([id, value]) => [id, convert(value)]));
  profiles[name] = { profileID, issuer: issuerURI, statusURI: uri, certificates: all(certificates, hex), documentKey: hex(spki(documentKey)), holderKey: hex(spki(holder)),
    credentials: all(credentials, hex), statusTokens: { good: token(0), revoked: token(1 << index) } };

  function flow(id, credential, { documentPayload, certificate = 'leaf', statusReference, granted = true } = {}) {
    const approvalRequest = makeDocumentApprovalRequest({ credentialIds: ['signer'], document, documentPayload });
    const input = prepareDocumentSignature(document, { credential: credentials[credential], publicKey: documentKey.publicKey, documentPayload, credentialCheck: 'NOT_CHECKED' });
    const proof = prepareHolderAuthentication(openid4vpSessionTranscript(request), { holderPublicKey: holder.publicKey, profileID, approvedSignatureInput: input.tbs, credentialCheck: 'NOT_CHECKED' });
    flows[`${name}-${id}`] = { profile: name, credential, certificate, granted, ...(statusReference ? { statusReference } : {}), ...(documentPayload ? { documentPayload } : {}), approvalRequest,
      documentSignature: hex(input.finish(sign(null, input.tbs, documentKey.privateKey))),
      deviceResponse: hex(makeDeviceResponse({ credential: credentials[credential], deviceSigned: proof.finish(sign(null, proof.tbs, holder.privateKey)) })) };
    const add = (suffix, expected, changes = {}) => cases.push({ id: `pqc-openid4vp-flow-${name}-${id}${suffix}`, flow: `${name}-${id}`, statusToken: 'good', ...changes, expected });
    if (!granted) return add('', invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED'));
    add('', VALID);
    add('-revoked', invalid('MDOC_STATUS_REVOKED'), { statusToken: 'revoked' });
    add('-status-missing', { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_MISSING' }, { statusToken: null });
    add('-other-nonce', invalid('MDOC_HOLDER_SIGNATURE'), { nonce: 'n-0S6_WzA2Mk' });
  }
  const envelope = { documentPayload: 'HASH_ENVELOPE' }, mso = { statusReference: 'MSO' };
  flow('document', 'namespace');
  flow('hash-envelope', 'namespace', envelope);
  flow('mso-document', 'mso', mso);
  flow('mso-hash-envelope', 'mso', { ...mso, ...envelope });
  flow('chain-document', 'chain', { certificate: 'leaf-below-intermediate' });
  // The holder software must refuse this request before it signs. This proof shows what the relying party finds if it does not.
  flow('without-grant', 'plain', { granted: false });
}
suite('v3', BASE_PROFILE, 'ml-dsa-65', 'ML-DSA-65');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87', 'ML-DSA-87');

writeFileSync(new URL('../vectors/pqc-openid4vp-flow.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-openid4vp-flow',
  scope: 'Synthetic complete OpenID4VP presentations of a document signature with the holder approval: the request, the device response, the document signature and a signed status list token',
  base: { now, document: hex(document), request }, profiles, flows, cases,
}, null, 2) + '\n');
