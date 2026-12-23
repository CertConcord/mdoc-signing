import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { certificateRolesHold, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';

// Rules shared by the selected status token formats. An entry module owns its encoding.
const MAX_LIST_BYTES = 1024 * 1024;
const ML_DSA_65_SIGNATURE_BYTES = 3309;
const decision = (status, algorithm) => ({
  status,
  overall: { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
    STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE',
    UNSUPPORTED: 'UNSUPPORTED' }[status],
  ...(algorithm ? { algorithm } : {}),
});
export const insist = condition => { if (!condition) throw new Error('Invalid selected status token'); };
const safeTime = value => Number.isSafeInteger(value) && value >= 0;
export const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const STATUS_SIGNING_EKU = '1.3.6.1.5.5.7.3.45';
const DOCUMENT_SIGNING_EKU = '1.0.18013.5.1.2';
const MAX_CERTIFICATE_BYTES = 8 * 1024 * 1024;
const MAX_PUBLIC_KEY_BYTES = 4096;
const activeAt = (certificate, time) =>
  certificate.validFromDate.getTime() / 1000 <= time &&
  time < certificate.validToDate.getTime() / 1000;
function selectedCertificate(value) {
  insist(isNativeBuffer(value));
  const view = intrinsicUint8View(value);
  insist(view.byteLength <= MAX_CERTIFICATE_BYTES);
  const bytes = nativeUint8Copy(view);
  const certificate = new X509Certificate(bytes);
  insist(certificate.raw.equals(bytes));
  return { bytes, certificate };
}
function selectedPublicKey(value) {
  insist(isNativeBuffer(value));
  const view = intrinsicUint8View(value);
  insist(view.byteLength <= MAX_PUBLIC_KEY_BYTES);
  const bytes = nativeUint8Copy(view);
  const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  insist(['ml-dsa-65', 'ml-dsa-87'].includes(key.asymmetricKeyType) &&
    key.export({ type: 'spki', format: 'der' }).equals(bytes));
  return bytes;
}

// This synchronous single-token evaluation selects mathematics and historical
// coverage. A separate status signer requires an explicit external policy.
// The caller's entry module supplies the token format:
//   admit(evidence)          bounds the evidence and returns the value to retain
//   open(evidence, verified) checks the headers, passes the signed bytes and the
//                            signature to verified, then returns the claims under
//                            their JWT names
//   compressedList(value)    returns the zlib bytes of a selected one-bit list
export function evaluateStatusToken(format, request, options) {
  try {
    const selectedURI = options.selectedURI;
    const { evidence: suppliedEvidence, reference, stateTime, knowledgeTime, statusAlgorithm } = request;
    const missing = suppliedEvidence === undefined || suppliedEvidence === null;
    const evidence = missing ? undefined : format.admit(suppliedEvidence);
    insist(object(reference));
    const referenceURI = reference.uri, index = reference.idx;
    insist(typeof referenceURI === 'string' && referenceURI === selectedURI &&
      Number.isSafeInteger(index) && index >= 0);
    const uri = new URL(selectedURI);
    insist(uri.protocol === 'https:' && !uri.username && !uri.password &&
      !uri.hash && !selectedURI.includes('#') && uri.href === selectedURI);
    insist(safeTime(stateTime) && safeTime(knowledgeTime) && stateTime <= knowledgeTime &&
      statusAlgorithm === 'ML-DSA-65');
    if (missing) return decision('MISSING');
    const { externalStatusIssuer } = options;
    const { certificate } = request;
    const documentLeaf = selectedCertificate(certificate);
    const selectedRoot = externalStatusIssuer !== undefined ?
      selectedCertificate(request.trustAnchorCertificate) : undefined;
    let statusLeaf = documentLeaf;
    let selectedIssuer = selectedURI;
    let external;
    if (externalStatusIssuer !== undefined) {
      insist(object(externalStatusIssuer));
      const { identity, documentIssuer, certificate: statusCertificate,
        trustAnchorCertificate, sharedIntermediateCertificate, authorize } = externalStatusIssuer;
      insist(typeof identity === 'string' && identity !== selectedURI &&
        identity !== documentIssuer && typeof documentIssuer === 'string' &&
        request.issuer === documentIssuer && typeof authorize === 'function');
      const issuerURI = new URL(identity);
      insist(issuerURI.protocol === 'https:' && !issuerURI.username &&
        !issuerURI.password && !issuerURI.hash && !identity.includes('#') &&
        issuerURI.href === identity);
      const root = selectedCertificate(trustAnchorCertificate);
      insist(root.bytes.equals(selectedRoot.bytes));
      statusLeaf = selectedCertificate(statusCertificate);
      const intermediate = sharedIntermediateCertificate === undefined ? undefined :
        selectedCertificate(sharedIntermediateCertificate);
      const { documentPublicKey, holderPublicKey } = request;
      const selectedDocumentKey = documentPublicKey === undefined ? undefined :
        selectedPublicKey(documentPublicKey);
      const selectedHolderKey = holderPublicKey === undefined ? undefined :
        selectedPublicKey(holderPublicKey);
      const rootCert = root.certificate;
      const documentCert = documentLeaf.certificate;
      const statusCert = statusLeaf.certificate;
      const issuerCert = intermediate?.certificate ?? rootCert;
      const rootKey = rootCert.publicKey.export({ type: 'spki', format: 'der' });
      const documentKey = documentCert.publicKey.export({ type: 'spki', format: 'der' });
      const statusKey = statusCert.publicKey.export({ type: 'spki', format: 'der' });
      insist(!rootKey.equals(documentKey) && !rootKey.equals(statusKey));
      if (intermediate) {
        insist(selectedDocumentKey && selectedHolderKey);
        const { certificateChain } = request;
        insist(Array.isArray(certificateChain) && certificateChain.length === 2);
        const selectedChain = [selectedCertificate(certificateChain[0]),
          selectedCertificate(certificateChain[1])];
        insist(selectedChain[0].bytes.equals(documentLeaf.bytes) &&
          selectedChain[1].bytes.equals(intermediate.bytes));
        insist(issuerCert.publicKey.asymmetricKeyType === 'ml-dsa-65' &&
          issuerCert.ca && issuerCert.issuer === rootCert.subject &&
          issuerCert.verify(rootCert.publicKey) && activeAt(issuerCert, stateTime));
        const intermediateKey = issuerCert.publicKey.export({ type: 'spki', format: 'der' });
        insist(!rootKey.equals(intermediateKey) && !intermediateKey.equals(documentKey) &&
          !intermediateKey.equals(statusKey));
      }
      insist(rootCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && rootCert.ca &&
        rootCert.subject === rootCert.issuer && rootCert.verify(rootCert.publicKey) &&
        documentCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && !documentCert.ca &&
        documentCert.issuer === issuerCert.subject && documentCert.verify(issuerCert.publicKey) &&
        activeAt(rootCert, stateTime) && activeAt(documentCert, stateTime) &&
        documentCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !documentCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        statusCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && !statusCert.ca &&
        statusCert.issuer === issuerCert.subject && statusCert.verify(issuerCert.publicKey) &&
        statusCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        !statusCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !statusKey.equals(documentKey));
      if (selectedDocumentKey || selectedHolderKey) {
        insist((!selectedDocumentKey || !statusKey.equals(selectedDocumentKey)) &&
          (!selectedHolderKey || !statusKey.equals(selectedHolderKey)));
      }
      selectedIssuer = identity;
      external = { authorize, receiver: externalStatusIssuer,
        documentIssuer, statusIssuer: identity,
        statusURI: selectedURI, root, intermediate, documentLeaf, statusLeaf };
    }
    // The document leaf and the status leaf each head a path; a shared intermediate is on both.
    const paths = [documentLeaf, ...(external ? [statusLeaf] : [])].map(leaf =>
      [leaf, ...(external?.intermediate ? [external.intermediate] : [])].map(value => value.bytes));
    insist(paths.every(certificateRolesHold));
    const claims = format.open(evidence, (signed, signature) => {
      insist(signature.length === ML_DSA_65_SIGNATURE_BYTES);
      const key = statusLeaf.certificate.publicKey;
      insist(key.asymmetricKeyType === 'ml-dsa-65' && verify(null, signed, key, signature));
    });
    insist(object(claims) && claims.iss === selectedIssuer && claims.sub === selectedURI &&
      safeTime(claims.iat) && safeTime(claims.exp) && claims.exp > claims.iat &&
      claims.exp - claims.iat <= 300 && claims.iat <= knowledgeTime &&
      safeTime(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300);
    if (Object.hasOwn(claims, 'aud')) {
      const audience = claims.aud;
      const selectedAudience = options.selectedAudience;
      insist(typeof selectedAudience === 'string' && selectedAudience.length > 0 &&
        (typeof audience === 'string' ? audience === selectedAudience :
          Array.isArray(audience) && audience.length > 0 &&
          audience.every(value => typeof value === 'string') &&
          audience.includes(selectedAudience)));
    }
    if (Object.hasOwn(claims, 'nbf'))
      insist(safeTime(claims.nbf) && claims.nbf < claims.exp &&
        claims.nbf <= knowledgeTime);
    if (!external) insist(activeAt(statusLeaf.certificate, claims.iat));
    if (external) {
      insist(activeAt(external.root.certificate, claims.iat) &&
        activeAt(external.root.certificate, knowledgeTime) &&
        (!external.intermediate || (activeAt(external.intermediate.certificate, claims.iat) &&
          activeAt(external.intermediate.certificate, knowledgeTime))) &&
        activeAt(external.statusLeaf.certificate, claims.iat) &&
        activeAt(external.statusLeaf.certificate, knowledgeTime));
    }
    if (paths.some(hasUnsupportedCriticalExtension)) return decision('UNSUPPORTED');
    if (external) {
      insist(external.authorize.call(external.receiver, {
        documentIssuer: external.documentIssuer, statusIssuer: external.statusIssuer,
        statusURI: external.statusURI, stateTime, knowledgeTime,
        iat: claims.iat, exp: claims.exp, ttl: claims.ttl,
        ...(Object.hasOwn(claims, 'nbf') ? { nbf: claims.nbf } : {}),
        documentCertificate: nativeUint8Copy(intrinsicUint8View(external.documentLeaf.bytes)),
        statusCertificate: nativeUint8Copy(intrinsicUint8View(external.statusLeaf.bytes)),
        trustAnchorCertificate: nativeUint8Copy(intrinsicUint8View(external.root.bytes)),
        ...(external.intermediate ? {
          intermediateCertificate: nativeUint8Copy(intrinsicUint8View(external.intermediate.bytes)),
          documentCertificateChain: [external.documentLeaf.bytes,
            external.intermediate.bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
          statusCertificateChain: [external.statusLeaf.bytes,
            external.intermediate.bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
        } : {}),
      }) === true);
    }
    const compressed = format.compressedList(claims.status_list);
    const inflated = inflateSync(compressed,
      { maxOutputLength: MAX_LIST_BYTES, info: true });
    insist(inflated.engine.bytesWritten === compressed.length);
    const list = inflated.buffer;
    insist(index < list.length * 8);
    if (knowledgeTime >= claims.exp || knowledgeTime - claims.iat >= claims.ttl)
      return decision('STALE');
    if (stateTime < claims.iat || stateTime >= claims.exp) return decision('UNKNOWN');
    return decision(list[index >> 3] & (1 << (index & 7)) ?
      'REVOKED' : 'GOOD', 'ML-DSA-65');
  } catch { return decision('INVALID'); }
}
