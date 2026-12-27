import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { openid4vpSessionTranscript } from '../reference/openid4vp-session.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// The holder signs one record; the verifier builds its own record from the listed request values.
const at = 1795710000;
const document = Buffer.from('Document presented in an OpenID4VP session.\n');
const hex = value => Buffer.from(value).toString('hex');
const bytesOf = request => ({ ...request, ...(typeof request.encryptionKeyThumbprint === 'string' ?
  { encryptionKeyThumbprint: Buffer.from(request.encryptionKeyThumbprint, 'hex') } : {}) });

// The request values and the complete SessionTranscript of both examples in OpenID4VP 1.0 appendix B.2.6.
const nonce = 'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA';
const encryptionKeyThumbprint = '4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047';
const redirect = { clientId: 'x509_san_dns:example.com', nonce, encryptionKeyThumbprint, responseUri: 'https://example.com/response' };
const dcApi = { origin: 'https://example.com', nonce, encryptionKeyThumbprint };
const derived = request => ({ source: 'DERIVED', request, sessionTranscript: hex(openid4vpSessionTranscript(bytesOf(request))) });
const records = {
  redirect: { source: 'OpenID4VP 1.0 appendix B.2.6.1', request: redirect, sessionTranscript:
    '83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac' },
  'dc-api': { source: 'OpenID4VP 1.0 appendix B.2.6.2', request: dcApi, sessionTranscript:
    '83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a' },
  'redirect-not-encrypted': derived({ ...redirect, encryptionKeyThumbprint: null }),
  'dc-api-not-encrypted': derived({ ...dcApi, encryptionKeyThumbprint: null }),
  'redirect-non-ascii': derived({ ...redirect, clientId: 'redirect_uri:https://b\u00fccher.example/r\u00e9ponse' }),
};
for (const { request, sessionTranscript } of Object.values(records))
  assert.equal(hex(openid4vpSessionTranscript(bytesOf(request))), sessionTranscript);

const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const profiles = {}, cases = [];
const add = (id, value) => cases.push({ id: 'pqc-openid4vp-session-' + id, ...value });
function suite(name, profileID, algorithm) {
  const pair = () => generateKeyPairSync(algorithm);
  const root = pair(), issuer = pair(), holder = pair(), documentKey = pair();
  const label = value => `Synthetic OpenID4VP session ${name} ${value}`;
  const certify = (subject, key, serial, ca) => syntheticPqcCertificate({ subjectKey: key.publicKey, signerKey: root.privateKey,
    subject: label(subject), issuer: label('CA'), serial, at, ca });
  const rootCertificate = certify('CA', root, 800, true), certificate = certify('document issuer', issuer, 801, false);
  const spki = documentKey.publicKey.export({ type: 'spki', format: 'der' });
  const issuerURI = `https://issuer.example/pq/openid4vp/${name}/`;
  const credential = issueIssuerSigned({ namespaces: { [SIGNING_NAMESPACE]: {
    subject_id: Buffer.alloc(32, 130), credential_id: Buffer.alloc(32, 131), issuer: issuerURI, signing_key: spki,
    signing_key_id: createHash('sha512').update(spki).digest(), document_key_mode: 'INDEPENDENT_PQ',
    allowed_purposes: ['DOCUMENT_SIGN'], profile_id: profileID, status: { status_list: { uri: issuerURI + '1', idx: 8 } },
  } }, holderJWK: holder.publicKey.export({ format: 'jwk' }), certificate, privateKey: issuer.privateKey,
  signed: at, validFrom: at, validUntil: at + 3600 });
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)), deviceSigned = {};
  profiles[name] = { profileID, issuer: issuerURI, rootCertificate: hex(rootCertificate), certificate: hex(certificate),
    credential: hex(credential), signature: hex(signature), deviceSigned };
  function verify(id, record, request, expected, presentation) {
    if (!deviceSigned[record]) {
      const proof = prepareHolderAuthentication(Buffer.from(records[record].sessionTranscript, 'hex'),
        { holderPublicKey: holder.publicKey, profileID, credentialCheck: 'NOT_CHECKED' });
      deviceSigned[record] = hex(proof.finish(sign(null, proof.tbs, holder.privateKey)));
    }
    add(`${name}-${id}`, { profile: name, ...(presentation ? { presentation } : {}), record, request, expected });
  }
  for (const record of name === 'v3' ? Object.keys(records) : ['redirect', 'dc-api'])
    verify(record, record, records[record].request, VALID);
  const wrong = (id, record, request) => verify(id, record, request, invalid('MDOC_HOLDER_SIGNATURE'));
  const otherThumbprint = '43' + encryptionKeyThumbprint.slice(2), otherNonce = nonce.slice(0, -1) + 'B';
  wrong('redirect-other-nonce', 'redirect', { ...redirect, nonce: otherNonce });
  wrong('dc-api-other-nonce', 'dc-api', { ...dcApi, nonce: otherNonce });
  for (const [record, request] of Object.entries({ redirect, 'dc-api': dcApi })) {
    verify('presented-' + record, record, request, VALID, true);
    verify(`presented-${record}-other-nonce`, record, { ...request, nonce: otherNonce }, invalid('MDOC_HOLDER_SIGNATURE'), true);
  }
  if (name !== 'v3') return;
  wrong('redirect-other-client', 'redirect', { ...redirect, clientId: 'x509_san_dns:example.org' });
  wrong('redirect-other-response-uri', 'redirect', { ...redirect, responseUri: 'https://example.com/response/' });
  wrong('redirect-other-thumbprint', 'redirect', { ...redirect, encryptionKeyThumbprint: otherThumbprint });
  wrong('redirect-expects-no-encryption', 'redirect', { ...redirect, encryptionKeyThumbprint: null });
  wrong('redirect-expects-encryption', 'redirect-not-encrypted', redirect);
  wrong('redirect-for-dc-api', 'dc-api', { ...redirect, clientId: dcApi.origin });
  wrong('dc-api-other-origin', 'dc-api', { ...dcApi, origin: 'https://example.com:8443' });
  wrong('dc-api-other-thumbprint', 'dc-api', { ...dcApi, encryptionKeyThumbprint: otherThumbprint });
  wrong('dc-api-expects-no-encryption', 'dc-api', { ...dcApi, encryptionKeyThumbprint: null });
  wrong('dc-api-expects-encryption', 'dc-api-not-encrypted', dcApi);
  wrong('dc-api-for-redirect', 'redirect', dcApi);
}
suite('v3', BASE_PROFILE, 'ml-dsa-65');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87');

const without = (request, name) => Object.fromEntries(Object.entries(request).filter(([key]) => key !== name));
for (const [id, request] of Object.entries({
  'nonce-empty': { ...redirect, nonce: '' },
  'nonce-plus': { ...redirect, nonce: 'n+0S6WzA2Mj' },
  'nonce-equals': { ...dcApi, nonce: 'bjAtMFM2V3pBMk1qMg==' },
  'nonce-space': { ...dcApi, nonce: 'n 0S6WzA2Mj' },
  'origin-prefix': { ...dcApi, origin: 'origin:https://example.com' },
  'client-origin-prefix': { ...redirect, clientId: 'origin:https://example.com' },
  'client-empty': { ...redirect, clientId: '' },
  'client-lone-surrogate': { ...redirect, clientId: 'x509_san_dns:\ud800' },
  'response-uri-empty': { ...redirect, responseUri: '' },
  'response-uri-lone-surrogate': { ...redirect, responseUri: 'https://example.com/\udc00' },
  'origin-empty': { ...dcApi, origin: '' },
  'origin-lone-surrogate': { ...dcApi, origin: 'https://example.com\ud800' },
  'both-forms': { ...redirect, origin: dcApi.origin },
  'client-missing': without(redirect, 'clientId'),
  'response-uri-missing': without(redirect, 'responseUri'),
  'origin-missing': without(dcApi, 'origin'),
  'nonce-missing': without(dcApi, 'nonce'),
  'redirect-thumbprint-missing': without(redirect, 'encryptionKeyThumbprint'),
  'dc-api-thumbprint-missing': without(dcApi, 'encryptionKeyThumbprint'),
  'thumbprint-31-bytes': { ...redirect, encryptionKeyThumbprint: encryptionKeyThumbprint.slice(2) },
  'thumbprint-33-bytes': { ...dcApi, encryptionKeyThumbprint: encryptionKeyThumbprint + '00' },
})) add('refused-' + id, { request, expected: invalid('MDOC_OPENID4VP_SESSION') });

writeFileSync(new URL('../vectors/pqc-openid4vp-session.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-openid4vp-session', base: { at, document: hex(document) }, records, profiles, cases,
}, null, 2) + '\n');
