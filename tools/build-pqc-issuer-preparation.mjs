import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { BASE_PROFILE, issueIssuerSigned, PQ87_PROFILE, prepareDocumentSignature,
  SIGNING_NAMESPACE } from '../reference/base.mjs';
import { prepareHolderAuthentication } from '../reference/holder-auth.mjs';
import { decode, encode } from '../reference/cbor.mjs';
import { certificateExtension, syntheticPqcCertificate } from './pqc-certificate.mjs';

// One-time synthetic fixtures. Private keys are not stored in the vector corpus.
// issueIssuerSigned makes the credentials here; the test makes the same bytes with prepareIssuerSigned
// from the public inputs, the saved salts and the saved signature.
const at = 1795710000, times = { signed: at, validFrom: at, validUntil: at + 3600 };
const hex = value => Buffer.from(value).toString('hex');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const document = Buffer.from('Document for a credential with a prepared issuer signature.\n');
const sessionTranscript = encode([null, null, Buffer.alloc(32, 121)]);
const profiles = {}, cases = [], VALID = { overall: 'VALID' };
const invalid = reason => ({ overall: 'INVALID', reason });
const badChain = invalid('MDOC_CERTIFICATE_CHAIN'), badPath = invalid('MDOC_PQC_TRUST_PATH');
const collision = invalid('MDOC_KEY_ROLE_COLLISION');
const critical = { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' };

function suite(name, profileID, algorithm, otherAlgorithm) {
  const pair = (selected = algorithm) => generateKeyPairSync(selected);
  const root = pair(), issuer = pair(), holder = pair(), documentKey = pair(), statusRoot = pair(), first = pair();
  const label = value => `Synthetic issuer preparation ${name} ${value}`;
  let serial = 700;
  const certify = (subject, key, issuerName, signer, options = {}) => syntheticPqcCertificate({ subjectKey: key.publicKey,
    signerKey: signer.privateKey, subject: label(subject), issuer: label(issuerName), serial: serial++, at, ca: true, ...options });
  const certificates = {};
  const leaf = (id, issuerName, signer, options) =>
    certificates[id] = certify('document issuer', issuer, issuerName, signer, { ca: false, ...options });
  const authority = (id, options, { subject = 'first CA', key = first } = {}) =>
    certificates[id] = certify(subject, key, 'root CA', root, options);
  certificates.root = certify('root CA', root, 'root CA', root);
  certificates['status-root'] = certify('status CA', statusRoot, 'status CA', statusRoot);
  leaf('leaf', 'first CA', first);
  authority('first');

  const issuerURI = `https://issuer.example/pq/preparation/${name}/`, listURI = issuerURI + '1', spki =
    documentKey.publicKey.export({ type: 'spki', format: 'der' });
  // The digest IDs follow the order of the claims, so use the order that the test reads back.
  const claims = decode(encode({ subject_id: Buffer.alloc(32, 122), credential_id: Buffer.alloc(32, 123), issuer: issuerURI,
    signing_key: spki, signing_key_id: digest('sha512', spki), document_key_mode: 'INDEPENDENT_PQ',
    allowed_purposes: ['DOCUMENT_SIGN'], profile_id: profileID }));
  const holderJWK = holder.publicKey.export({ format: 'jwk' });
  const namespaceStatus = { status_list: { uri: listURI, idx: 8 } };
  const issue = (certificate, { namespaceStatus: status, certificateChain, statusList, identifierList, holderApproval }) => issueIssuerSigned({
    namespaces: { [SIGNING_NAMESPACE]: new Map([...claims, ...(status ? [['status', status]] : [])]) }, holderJWK, ...times,
    certificate: certificates[certificate], privateKey: issuer.privateKey, holderApproval,
    certificateChain: certificateChain?.map(id => certificates[id]), statusList, identifierList });
  const add = (id, value) => cases.push({ id: `pqc-issuer-preparation-${name}-${id}`, profile: name, ...value });
  const saved = reference => reference && { ...reference, ...(reference.id ? { id: hex(reference.id) } : {}),
    ...(reference.certificate ? { certificate: hex(reference.certificate) } : {}) };
  function issued(id, options, selected = 'leaf') {
    const credential = issue(selected, options);
    const proof = {};
    if (options.holderApproval) {
      const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey, credentialCheck: 'NOT_CHECKED' });
      const approval = prepareHolderAuthentication(sessionTranscript, { holderPublicKey: holder.publicKey, profileID,
        approvedSignatureInput: prepared.tbs, credentialCheck: 'NOT_CHECKED' });
      proof.signature = hex(prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)));
      proof.deviceSigned = hex(approval.finish(sign(null, approval.tbs, holder.privateKey)));
    }
    const { statusList, identifierList, ...rest } = options;
    add(id, { certificate: selected, ...rest, ...(statusList ? { statusList: saved(statusList) } : {}),
      ...(identifierList ? { identifierList: saved(identifierList) } : {}), credential: hex(credential), ...proof, expected: VALID });
  }
  const certificateChain = ['first'], holderApproval = 'DOCUMENT_SIGNATURE_INPUT', certificate = certificates['status-root'];
  const statusList = { uri: listURI, idx: 9 }, identifierList = { uri: listURI, id: Buffer.alloc(16, 124) };
  const forms = {
    chain: { namespaceStatus, certificateChain },
    approval: { namespaceStatus, certificateChain, holderApproval },
    'status-list': { certificateChain, statusList },
    'status-list-trust-point': { certificateChain, statusList: { ...statusList, certificate } },
    'identifier-list': { certificateChain, identifierList },
    'identifier-list-trust-point': { certificateChain, identifierList: { ...identifierList, certificate } },
    'approval-status-list': { certificateChain, holderApproval, statusList: { ...statusList, certificate } },
    'approval-identifier-list': { certificateChain, holderApproval, identifierList: { ...identifierList, certificate } },
  };
  for (const id of name === 'v3' ? Object.keys(forms) : ['chain', 'approval-status-list', 'approval-identifier-list'])
    issued(id, forms[id]);

  // A chain is unprotected, so the test can put each one into the credential of its leaf and compare the verifier.
  const credentials = {};
  function chain(id, chainNames, expected, verifier, selected = 'leaf') {
    credentials[selected] ??= hex(issue(selected, { namespaceStatus }));
    add('chain-' + id, { certificate: selected, certificateChain: chainNames, expected, verifier });
  }
  const other = pair(otherAlgorithm);
  authority('other-parameter-set', {}, { subject: 'other parameter set CA', key: other });
  leaf('leaf-other-parameter-set', 'other parameter set CA', other);
  chain('other-parameter-set', ['other-parameter-set'], badChain, badPath, 'leaf-other-parameter-set');
  profiles[name] = { profileID, issuer: issuerURI, listURI, claims: hex(encode(claims)), holderJWK, certificates: undefined, credentials };
  if (name === 'v3') {
    const signerUsage = [certificateExtension.basicConstraints(true), certificateExtension.keyCertSign];
    chain('one', ['first'], VALID, VALID);
    authority('starts-at-valid-from', { at: at + 60 });
    chain('starts-at-valid-from', ['starts-at-valid-from'], VALID, VALID);
    authority('starts-later', { at: at + 61 });
    chain('starts-later', ['starts-later'], badChain, badPath);
    authority('ends-later', { at: at - 86400 + 1 });
    chain('ends-before-valid-until', ['ends-later'], VALID, VALID);
    authority('ends-at-valid-from', { at: at - 86400 });
    chain('ends-at-valid-from', ['ends-at-valid-from'], badChain, badPath);
    chain('self-issued-last', ['first', 'root'], badChain, badPath);
    chain('leaf-first', ['leaf', 'first'], badChain, badPath);
    authority('other-key', {}, { key: pair() });
    chain('other-key', ['other-key'], badChain, badPath);
    authority('other-name', {}, { subject: 'renamed CA' });
    chain('other-name', ['other-name'], badChain, badPath);
    authority('not-ca', { ca: false });
    chain('not-ca', ['not-ca'], badChain, badPath);
    authority('no-certificate-signing', { extensions: [certificateExtension.basicConstraints(true), certificateExtension.digitalSignature] });
    chain('no-certificate-signing', ['no-certificate-signing'], badChain, badPath);
    authority('critical-extension', { extensions: [...signerUsage, certificateExtension.example(true)] });
    chain('critical-extension', ['critical-extension'], critical, critical);
    leaf('leaf-ca', 'first CA', first, { ca: true });
    chain('leaf-ca', ['first'], badChain, badPath, 'leaf-ca');
    authority('issuer-key', {}, { subject: 'issuer key CA', key: issuer });
    leaf('leaf-issuer-key', 'issuer key CA', issuer);
    chain('issuer-key', ['issuer-key'], collision, collision, 'leaf-issuer-key');
    authority('holder-key', {}, { subject: 'holder key CA', key: holder });
    leaf('leaf-holder-key', 'holder key CA', holder);
    chain('holder-key', ['holder-key'], collision, collision, 'leaf-holder-key');

    const deep = Array.from({ length: 8 }, () => pair()), names = deep.map((_, i) => 'deep-' + (i + 1));
    const link = (i, upper, options) => certify(names[i], deep[i], upper ? names[i + 1] : 'root CA', upper ? deep[i + 1] : root, options);
    for (let i = 0; i < 6; i++) certificates[names[i]] = link(i, true);
    certificates['deep-7'] = link(6, false);
    certificates['deep-7-below-8'] = link(6, true);
    certificates['deep-8'] = link(7, false);
    certificates['deep-2-no-ca-below'] = link(1, true, { extensions: [certificateExtension.basicConstraints(true, 0), certificateExtension.keyCertSign] });
    leaf('leaf-deep', 'deep-1', deep[0]);
    const seven = names.slice(0, 7);
    issued('chain-of-eight', { namespaceStatus, certificateChain: seven }, 'leaf-deep');
    chain('eight', seven, VALID, VALID, 'leaf-deep');
    chain('nine', [...names.slice(0, 6), 'deep-7-below-8', 'deep-8'], badChain, badChain, 'leaf-deep');
    chain('wrong-order', ['deep-2', 'deep-1', ...names.slice(2, 7)], badChain, badPath, 'leaf-deep');
    chain('gap', ['deep-1', ...names.slice(2, 7)], badChain, badPath, 'leaf-deep');
    chain('path-length', ['deep-1', 'deep-2-no-ca-below', ...names.slice(2, 7)], badChain, badPath, 'leaf-deep');
  }
  profiles[name].certificates = Object.fromEntries(Object.entries(certificates).map(([id, value]) => [id, hex(value)]));
}
suite('v3', BASE_PROFILE, 'ml-dsa-65', 'ml-dsa-87');
suite('pq87', PQ87_PROFILE, 'ml-dsa-87', 'ml-dsa-65');

writeFileSync(new URL('../vectors/pqc-issuer-preparation.json', import.meta.url), JSON.stringify({
  schemaVersion: 1, profile: 'mdoc-signing-draft-01-pqc-issuer-preparation',
  base: { ...times, sessionTranscript: hex(sessionTranscript), document: hex(document) }, profiles, cases,
}, null, 2) + '\n');
