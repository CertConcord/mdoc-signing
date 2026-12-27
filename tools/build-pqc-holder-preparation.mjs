import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature, SIGNING_NAMESPACE } from '../reference/base.mjs';
import { decode, encode, get } from '../reference/cbor.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic ML-DSA fixtures. Private keys are not stored in the vector corpus.
// prepareHolderAuthentication signs every proof here without `credentialCheck`. `expected` is the result of the presentation
// entry for that proof. Preparation with `credentialCheck` and, for an approval, `approvedDocument` gives the same result,
// except where `preparation` says otherwise. `shown` is the document that the holder software has.
const at = 1795750000, validUntil = at + 3600, now = at + 5, mode = 'DOCUMENT_SIGNATURE_INPUT', envelope = { documentPayload: 'HASH_ENVELOPE' };
const documents = { shown: Buffer.from('Synthetic document that the holder sees'), other: Buffer.from('Synthetic document that the holder does not see') };
const sessionTranscript = encode([null, null, ['holder-preparation-fixture', Buffer.alloc(16, 161)]]);
const hex = value => Buffer.from(value).toString('hex');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const spki = key => key.publicKey.export({ type: 'spki', format: 'der' });
const VALID = { overall: 'VALID' }, invalid = reason => ({ overall: 'INVALID', reason });
const unsupported = reason => ({ overall: 'UNSUPPORTED', reason });
const profiles = {}, cases = [];

function suite(name, profileID, algorithm) {
  const pair = () => generateKeyPairSync(algorithm);
  const root = pair(), otherRoot = pair(), issuer = pair(), documentKey = pair(), keys = { holder: pair(), other: pair() };
  const label = value => `Synthetic holder preparation ${name} ${value}`, certificates = {}, credentials = {};
  let serial = 1100;
  const certify = (id, subject, key, issuerName, signer, ca = false) => certificates[id] = syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject: label(subject), issuer: label(issuerName), serial: serial++, at, ca });
  certify('root', 'root CA', root, 'root CA', root, true);
  certify('other-root', 'root CA', otherRoot, 'root CA', otherRoot, true);
  certify('leaf', 'document issuer', issuer, 'root CA', root);
  const issuerURI = `https://issuer.example/pq/holder/${name}/`, uri = issuerURI + '1';
  const claims = { subject_id: Buffer.alloc(32, 162), credential_id: Buffer.alloc(32, 163), issuer: issuerURI, profile_id: profileID,
    allowed_purposes: ['DOCUMENT_SIGN'], document_key_mode: 'INDEPENDENT_PQ', signing_key: spki(documentKey),
    signing_key_id: digest('sha512', spki(documentKey)), status: { status_list: { uri, idx: 3 } } };
  const issue = (id, changes = {}, options = {}) => credentials[id] = issueIssuerSigned({ signed: at, validFrom: at, validUntil,
    privateKey: issuer.privateKey, holderJWK: keys.holder.publicKey.export({ format: 'jwk' }), certificate: certificates.leaf,
    namespaces: { [SIGNING_NAMESPACE]: Object.fromEntries(Object.entries({ ...claims, ...changes }).filter(([, value]) => value !== undefined)) }, ...options });
  issue('plain');
  issue('granted', {}, { holderApproval: mode });
  // The signature input of one document. `headers` holds application headers with text labels and values.
  const documentInput = (credential, { document = 'shown', documentPayload, headers = {} } = {}) => prepareDocumentSignature(documents[document],
    { credential: credentials[credential], publicKey: documentKey.publicKey, documentPayload, requiredProtectedHeaders: new Map(Object.entries(headers)), credentialCheck: 'NOT_CHECKED' });
  // `at` is the time of the check and, without `stateTime`, both times of the presentation entry.
  function add(id, expected, { credential = 'granted', key = 'holder', approve, shown = {}, presented = shown, holderApproval = approve !== undefined,
    docType, ...rest } = {}) {
    const document = documentInput(credential, presented), signature = document.finish(sign(null, document.tbs, documentKey.privateKey));
    const holder = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: keys[key].publicKey, profileID, docType, approvedSignatureInput: approve, credentialCheck: 'NOT_CHECKED' });
    cases.push({ id: `pqc-holder-preparation-${name}-${id}`, profile: name, credential, key, trustAnchor: 'root', at: now, ...(docType ? { docType } : {}),
      ...(approve ? { approvedSignatureInput: hex(approve), shown: { document: 'shown', ...shown } } : {}),
      presented: { document: 'shown', ...presented }, holderApproval, ...rest, signature: hex(signature),
      deviceSigned: hex(holder.finish(sign(null, holder.tbs, keys[key].privateKey))), expected });
  }
  const input = (credential, form) => documentInput(credential, form).tbs, headers = { 'org.example.context': 'one' };
  const approval = invalid('MDOC_HOLDER_APPROVAL'), signature = invalid('MDOC_HOLDER_SIGNATURE'), unauthorized = invalid('MDOC_HOLDER_APPROVAL_UNAUTHORIZED');
  const other = { document: 'other' }, right = input('granted');
  add('control', VALID, { credential: 'plain' });
  add('control-approval', VALID, { approve: right });
  add('control-approval-hash-envelope', VALID, { approve: input('granted', envelope), shown: envelope });
  add('control-approval-digest', VALID, { approve: input('granted', envelope), shown: { ...envelope, documentInput: 'DIGEST' } });
  add('control-approval-headers', VALID, { approve: input('granted', { headers }), shown: { headers } });
  add('other-key', signature, { credential: 'plain', key: 'other' });
  add('approval-other-document', approval, { approve: input('granted', other) });
  // The document that the holder did not see is accepted with this approval. Only the holder software can find this.
  add('approval-other-document-presented', VALID, { approve: input('granted', other), presented: other, preparation: approval });

  if (name === 'v3') {
    issue('second', { credential_id: Buffer.alloc(32, 164) }, { holderApproval: mode });
    issue('purpose', { allowed_purposes: ['OTHER'] }, { holderApproval: mode });
    issue('status-list', { status: undefined }, { statusList: { uri, idx: 4 } });
    const value = decode(credentials.plain);
    get(value, 'issuerAuth')[3][0] ^= 1;
    credentials['issuer-signature'] = encode(value);
    const doctype = invalid('MDOC_DOCTYPE'), expired = invalid('MDOC_EXPIRED');
    add('doctype-other', doctype, { credential: 'plain', docType: 'org.example.other' });
    add('doctype-other-not-selected', signature, { credential: 'plain', docType: 'org.example.other', verifierDocType: 'DEFAULT', preparation: doctype });
    add('approval-without-grant', unauthorized, { credential: 'plain', approve: input('plain') });
    add('grant-without-approval', approval, { holderApproval: true });

    // The approved input, changed in one part.
    const change = edit => {
      const parts = decode(right), protectedHeaders = decode(parts[1]);
      edit(protectedHeaders);
      return encode([parts[0], encode(protectedHeaders), parts[2], parts[3]]);
    };
    add('approval-text', approval, { approve: Buffer.from('anything') });
    add('approval-other-credential', approval, { approve: input('second') });
    add('approval-holder-input', approval, { approve: prepareHolderAuthentication(sessionTranscript, { holderPublicKey: keys.holder.publicKey, credentialCheck: 'NOT_CHECKED' }).tbs });
    add('approval-algorithm', approval, { approve: change(value => value.set(1, -50)) });
    add('approval-content-type', approval, { approve: change(value => value.set(3, 'text/plain')) });
    add('approval-header-added', approval, { approve: input('granted', { headers }) });
    add('approval-header-missing', approval, { approve: right, shown: { headers } });
    add('approval-header-value', approval, { approve: input('granted', { headers: { 'org.example.context': 'two' } }), shown: { headers } });
    add('approval-hash-envelope-not-shown', approval, { approve: input('granted', envelope) });
    add('approval-hash-envelope-expected', approval, { approve: right, shown: envelope });
    add('approval-hash-envelope-other-document', approval, { approve: input('granted', { ...envelope, ...other }), shown: { ...envelope, documentInput: 'DIGEST' } });

    // The credential.
    const issuerSignature = invalid('COSE_SIGNATURE'), purpose = invalid('MDOC_PURPOSE'), path = invalid('MDOC_PQC_TRUST_PATH');
    add('credential-expired', expired, { credential: 'plain', at: validUntil });
    add('credential-purpose', purpose, { credential: 'purpose', approve: input('purpose') });
    add('credential-issuer-signature', issuerSignature, { credential: 'issuer-signature' });
    add('credential-status-reference-not-selected', unsupported('MDOC_MSO_STATUS_UNSUPPORTED'), { credential: 'status-list' });
    add('control-status-list', VALID, { credential: 'status-list', statusReference: 'MSO' });
    add('trust-anchor-other', path, { credential: 'plain', trustAnchor: 'other-root' });

    // Two broken rules each. The first of them gives the result.
    add('order-time-key', expired, { credential: 'plain', key: 'other', at: validUntil });
    add('order-purpose-approval', purpose, { credential: 'purpose', approve: right });
    add('order-key-approval', signature, { key: 'other', approve: input('granted', other) });
    add('order-key-grant', signature, { credential: 'plain', key: 'other', approve: input('plain') });
    add('order-grant-approval', unauthorized, { credential: 'plain', approve: input('plain', other) });

    // Preparation cannot know these.
    add('issuer-not-authorized', invalid('MDOC_ISSUER_AUTHORIZATION'), { credential: 'plain', authorized: false, preparation: VALID });
    add('status-revoked', invalid('MDOC_STATUS_REVOKED'), { credential: 'plain', status: 'REVOKED', preparation: VALID });
    add('expired-after-check', expired, { credential: 'plain', stateTime: validUntil, preparation: VALID });
  }
  const all = (values, convert) => Object.fromEntries(Object.entries(values).map(([id, value]) => [id, hex(convert(value))]));
  profiles[name] = { profileID, issuer: issuerURI, certificates: all(certificates, value => value), keys: all(keys, spki),
    credentials: all(credentials, value => value) };
}
suite('v3', BASE_PROFILE, 'ml-dsa-65');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87');

writeFileSync(new URL('../vectors/pqc-holder-preparation.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-pqc-holder-preparation',
  scope: 'Synthetic ML-DSA holder proofs that preparation signs without a check, with the result of the presentation entry; preparation with the check of the credential and of the approved document gives the same result before it returns the bytes to sign',
  documents: Object.fromEntries(Object.entries(documents).map(([id, value]) => [id, hex(value)])), sessionTranscript: hex(sessionTranscript), profiles, cases,
}, null, 2) + '\n');
