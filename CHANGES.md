# Changes

Each section describes one public snapshot, newest first, and lists what a consumer sees.

## Draft 01 snapshot: status reference checks and refused inputs

- Before, `issueIssuerSigned` and `prepareIssuerSigned` accepted a `certificate` in `statusList` or `identifierList` with malformed extensions; now they refuse it with `INVALID` (`MDOC_CERTIFICATE_ENCODING`). Verification already refused such a trust point.
- Before, a status JWT whose header or claims start with a byte order mark (U+FEFF) was read without the mark; now it is `INVALID`. This also applies to the historical ES256 status token.
- Before, with `statusReference: 'MSO_IDENTIFIER_LIST'`, a selected `uri` that is not text gave `MDOC_FIELDS`; now it gives `MDOC_STATUS_REFERENCE`. The result stays `INVALID`.
- Before, in the same mode, a bad `uri` or an empty `id` next to a malformed `status_list` gave `MDOC_STATUS_REFERENCE`; now it gives `MDOC_FIELDS`, the order that `statusReference: 'MSO'` has. The result stays `INVALID`.
- Before, `prepareIssuerSigned` returned bytes to sign for a credential that exceeds 8 MiB only with its signature, and `finish` then refused it. Now `prepareIssuerSigned` refuses it (`CBOR_SIZE`).
- Before, `prepareDocumentSignature` accepted required headers with which the signature exceeds the CBOR limits, and `verifyDocumentSignature` then refused the signature. Now `prepareDocumentSignature` refuses them (`CBOR_SIZE`, `CBOR_LIMIT` or `CBOR_ITEM_BUDGET`).
- `issueIssuerSigned` and `prepareIssuerSigned` have a new option, `profileID`. With it, they check the claims, keys and certificates by the selected post-quantum profile before they sign, with the rules and the results of the complete entries. Before, a call with this name was refused as an unknown option (`MDOC_ISSUER_OPTION`); now its claims are checked. Calls without the option behave as before. `pqc-issuer-profile.json` holds the cases.
- `prepareDocumentSignature` has a new option, `credentialCheck`. With it, the function checks the credential by the selected post-quantum profile and compares the document key before it returns the bytes to sign, with the rules and the results of the complete entries. Before, it returned bytes to sign for a credential that is expired or malformed, or for a key that the credential does not certify. Calls without the option behave as before. `pqc-document-preparation.json` holds the cases.
- `prepareHolderAuthentication` has two new options, `credentialCheck` and `approvedDocument`. With them, the function checks the credential and the holder key, and compares `approvedSignatureInput` with the document that the caller has, before it returns the bytes to sign. Before, it wrote an approval for any bytes, so a holder could approve a document that its software did not show. Calls without the options behave as before. `pqc-holder-preparation.json` holds the cases.
- The new module `device-response.mjs` has two functions. `readDeviceResponse` takes the credential and the holder proof out of the `DeviceResponse` of an OpenID4VP presentation without a change to their bytes, also when the response has documents of other types. `makeDeviceResponse` makes a response with one document. `pqc-device-response.json` holds the cases. A consumer that copies the modules must add this one.
- The new module `openid4vp-transaction.mjs` has two functions. `makeDocumentApprovalRequest` makes a string for `transaction_data` of an OpenID4VP request that asks the holder to approve the signature of one document, and `readDocumentApprovalRequest` reads it. The draft defines the transaction data type; it is not registered. `pqc-openid4vp-transaction.json` holds the cases. A consumer that copies the modules must add this one.
- The new function `readCertifiedKeys` checks a credential as `credentialCheck` does and returns its document key, its holder key and whether it has the holder approval grant. Before, no function gave the document key of a credential with the grant to the holder software. The result does not admit the credential: the function sees neither the issuer authorization nor the status. `pqc-openid4vp-flow.json` holds complete OpenID4VP presentations with signed status list tokens.
- The draft no longer says that a certificate must be exactly DER. It says what is checked: the supplied bytes are the bytes that the parser keeps, and the content inside the signed part is not checked for DER.
- The draft now states that `notAfter` is outside the validity of every certificate, what a canonical status URI is, three rules for the historical ES256 status token, and the order of the holder approval results, with an empty or malformed approval namespace. These results do not change.
- The draft now states three more rules for a status JWT: `ttl` is at most 300 seconds, and neither `iat` nor `stateTime` is later than `knowledgeTime`. It no longer says that a `stateTime` at or after `exp` gives `UNKNOWN`: such a token is `STALE`. It names the document-signing EKU, and says that an external status mode processes the extendedKeyUsage of the status leaf. These results do not change.
- Four vector files hold signed inputs that break one rule each, with controls at the limits: `pqc-mso-reference-forms.json`, `pqc-refused-credentials.json`, `pqc-refused-proofs.json` and `pqc-refused-status.json`.
- `pqc-credential-forms.json` holds certificates with lengths, fields and tags inside an extension that are not in the required form. `pqc-status-limits.json` holds status JWTs at the limits of the time and size rules and just past them.
- The draft now states that the trust anchor must be self-issued, which reason a certificate outside its validity gives when a v3 credential is verified, and that an external status policy is not called for a token with an `iat` later than `knowledgeTime`. It also states which vectors fix the order of the MSO reference results, and that with `statusReference: 'MSO_IDENTIFIER_LIST'` a selected `uri` that is not text gives `MDOC_STATUS_REFERENCE`. These results do not change.
- `pqc-credential-conditions.json` and `pqc-status-conditions.json` hold signed inputs that break one part of a rule that has several parts: the digests of withheld items, the integer of `pathLenConstraint`, the order of the MSO reference results, the `aud` list, and the keys and roles of an external status issuer.
- The draft now states that the `exp` of a status JWT is later than its `iat`, that `ttl` is an integer, and that a token is stale from `iat + ttl` on. It no longer says that 300 seconds is also a maximum age: an older token is `STALE` because of its `ttl` and `exp`, not `INVALID`. These results do not change.
- `cbor-boundaries.json`, `pqc-credential-boundaries.json` and `pqc-status-boundaries.json` hold inputs at the limits of the CBOR decoder, of credentials and presentations, and of status tokens, and inputs just past them.

## Draft 01 snapshot: stricter certificate encoding and session transcripts for OpenID4VP

- A certificate whose extensions field has its tag in the long form was accepted as a certificate without extensions, so its keyUsage and critical extensions were not checked. It is now refused: `INVALID` with `MDOC_PQC_TRUST_PATH` in the certificate path of a post-quantum profile, and `INVALID` status evidence for a status certificate.
- A keyUsage with trailing zero bits was accepted and is now refused in the same places. Reissue such a certificate with the DER form of keyUsage.
- `issueIssuerSigned` and `prepareIssuerSigned` signed or prepared credentials under such an issuer certificate. They now refuse an issuer certificate with malformed extensions: `INVALID` with `MDOC_CERTIFICATE_ENCODING`, or with `MDOC_CERTIFICATE_CHAIN` when `certificateChain` is present. A chain certificate with such a keyUsage is refused in the same way.
- `openid4vpSessionTranscript` makes the `SessionTranscript` of OpenID4VP 1.0 appendix B.2.6 from the values of a request, for redirects and for the Digital Credentials API. `prepareHolderAuthentication`, `verifyHolderAuthentication` and `verifyPresentedSignedDocument` accept its result; the function does not change their results.
- `encryptionKeyThumbprint` must be stated: 32 bytes, or `null` when the response is not encrypted. Missing, unknown or unsuitable options are `INVALID` (`MDOC_OPENID4VP_SESSION`).
- `reference/openid4vp-session.mjs` is a new module in `runtime.json`; copy it with the other modules.
- The draft now states by which measure it compares SHA-512 with each parameter set in the hash envelope form. Results do not change.

## Draft 01 snapshot: issuance with an external issuer key

- `prepareIssuerSigned` returns the bytes to sign and `finish(signature)`, for an issuer key in a hardware module or a remote service. The signer uses pure ML-DSA with an empty context.
- It and `issueIssuerSigned` accept `certificateChain`, `holderApproval` and `identifierList`, and `certificate` in `statusList`. They write the forms that the verifier already accepts. Verifier results do not change.
- Both functions refuse an unknown option name with `INVALID` (`MDOC_ISSUER_OPTION`). `issueIssuerSigned` ignored such names before; remove them from existing calls.
- `issueIssuerSigned` refuses `statusList` together with a `status` element in the signing namespace (`MDOC_STATUS_REFERENCE_DUPLICATE`). The complete entries never accepted such a credential.
- The draft now states what a holder approval binds in each document signature form: the document bytes in the default form, their SHA-512 digest in the hash envelope form. Results do not change.

## Draft 01 snapshot: signatures over a document digest

- `documentPayload: 'HASH_ENVELOPE'` selects a second form of the document signature, a COSE Hash Envelope (RFC 9995) over the SHA-512 of the document. The document signature primitives and the complete entries accept it for the post-quantum profiles; results without the option do not change.
- `prepareDocumentSignature` and `verifyDocumentSignature` accept `documentDigest` in place of the document with this option, and name the input in `documentInput`. A signer that receives only a digest has not seen the document.
- The complete entries always need the document. A document with another digest is `INVALID` (`MDOC_DOCUMENT_DIGEST`), and a `VALID` result has `documentPayload`.
- Signer and verifier must select the same form. A signature of the other form is `INVALID` (`MDOC_DOCUMENT_COSE`).

## Draft 01 snapshot: a profile with ML-DSA-87 for every role

- `profileID: 'MDOC-SIGNING-PERSON-PQ87-v1'` (exported as `PQ87_PROFILE`) selects a second post-quantum profile. The certificate path, `issuerAuth`, the holder key, the status token and the document key all use ML-DSA-87.
- The default stays `MDOC-SIGNING-PERSON-PQ-v3`, and its results do not change. A credential of one profile is `INVALID` (`MDOC_PROFILE`) under the other.
- The status request has `statusAlgorithm: 'ML-DSA-87'` for the new profile. The status entries accept `ML-DSA-65` or `ML-DSA-87` there and refuse a token, certificate or trust point of the other parameter set. A `resolveStatus` callback must return the requested algorithm with `GOOD`.
- `prepareHolderAuthentication` makes ML-DSA-87 proofs with the new `profileID`.
- `reference/profiles.mjs` is a new module in `runtime.json`; copy it with the other modules.

## Draft 01 snapshot: status types and device key algorithm

- `verifyPqStatusToken` and `verifyPqStatusCwt` accept `statusTypes: 'REGISTERED'`, which admits lists with 2, 4 or 8 bits per entry; results without the option do not change.
- `SUSPENDED` is a new status with the overall result `INDETERMINATE` and the reason `MDOC_STATUS_SUSPENDED`; a `resolveStatus` callback may also return it. Do not discard the signature because of it, and do not accept it.
- With the option, application-specific and reserved values are `UNSUPPORTED`.
- With `statusReference: 'MSO'`, the status request also has `statusReference: 'MSO'`, and the status entries then accept only one bit per entry; a callback with its own list check must apply the same rule.
- `verifyPqIdentifierListCwt` returns `INVALID` when it receives `statusTypes`.
- An MSO `deviceKey` whose `alg` is the text string, byte string or array form of -49 or -50 is now `INVALID` (`COSE_KEY`); before, it was read as ML-DSA-65 or ML-DSA-87. An issuer that writes the CBOR integer is not affected.
- `documentKeyRelation` now gives the reason `DOCUMENT_KEY_MODE` for every mode that is not one of the three exact strings; before, a mode such as `constructor` gave a reason that was not a string.

## Draft 01 snapshot: holder approval of the document signature input

- The complete v3 presentation entries accept `holderApproval: 'DOCUMENT_SIGNATURE_INPUT'`, which requires the holder key to sign the SHA-512 of the document signature input in `DeviceSigned`; results without the option do not change.
- With the option, the MSO must grant exactly that element in `keyAuthorizations`; a credential with this grant is `UNSUPPORTED` in every entry without the option, so issue it only for relying parties that select it.
- `prepareHolderAuthentication` accepts `approvedSignatureInput`; pass the `tbs` that `prepareDocumentSignature` returns.
- `verifySignedDocument`, `evaluateSignedDocument`, `verifySigningCredential` and `verifyHolderAuthentication` refuse `holderApproval` with `MDOC_HOLDER_APPROVAL_MODE`, because they do not see both signatures.
- An approval shows a signature of the holder key, not that a person saw the document.

## Draft 01 snapshot: identifier list from the MSO

- The complete v3 entries accept `statusReference: 'MSO_IDENTIFIER_LIST'`, which reads `identifier_list` from the MSO `status` and gives `resolveStatus` a `reference` with `uri` and `id` instead of `idx`; results with the other values do not change.
- `verifyPqIdentifierListCwt` in `reference/pq-identifier-list-cwt.mjs` is a new entry for ML-DSA-65 identifier list tokens; call it from `resolveStatus` with that option. It has the options of `verifyPqStatusCwt`, and `statusTrustPoint: 'MSO'` applies to both mechanisms.
- An identifier list past 2 MiB or 100,000 CBOR data items is `INVALID` for every credential that names it, so an issuer must divide the list before that.
- `decode` accepts `byteStringKeysAt`, the path of the one map that may have byte string keys; without it, such keys stay refused.

## Draft 01 snapshot: status certificate from x5chain and trust point from the MSO

- `externalStatusIssuer` accepts `certificateSource: 'x5chain'` for `verifyPqStatusCwt`, which takes the status certificate from the protected `x5chain` header instead of `certificate`; results without the option do not change.
- With `certificateSource`, `authorize` must decide from the received `statusCertificate`, because this component does not check its revocation; the request then also has `certificateSource`.
- With `certificateSource`, a token that names two or more certificates is `UNSUPPORTED`; name only the status leaf, as a byte string.
- `verifyPqStatusToken` returns `INVALID` when `externalStatusIssuer` has `certificateSource`.
- The complete v3 entries accept `statusTrustPoint: 'MSO'` next to `statusReference: 'MSO'`, and `externalStatusIssuer` accepts `trustPoint: 'reference'` for `verifyPqStatusCwt`; with both, `certificate` in the MSO `status_list` is the issuer of the status certificate, and results without the options do not change.
- With both trust point options, `authorize` must decide from `statusTrustPointCertificate` whether the document issuer may delegate to that CA, because the document signer alone names it and this component does not check its revocation.
- With `statusTrustPoint`, a `resolveStatus` callback that does not use `verifyPqStatusCwt` must use `reference.certificate` as the trust point or refuse the request.
- `verifyPqStatusCwt` without `trustPoint`, and `verifyPqStatusToken` always, return `INVALID` for a reference with `certificate`.

## Draft 01 snapshot: status reference in the MSO

- The complete v3 entries accept `statusReference: 'MSO'`, which reads the status list reference from the MSO `status` instead of the signing namespace; results without the option do not change.
- With the option, a credential that also has a `status` item in the signing namespace is `UNSUPPORTED` with `MDOC_STATUS_REFERENCE_DUPLICATE`; put the reference in one place only.
- With the option, `identifier_list`, `certificate` and unknown members in the MSO `status` are `UNSUPPORTED` with `MDOC_MSO_STATUS_UNSUPPORTED`.
- `issueIssuerSigned` accepts `statusList` with `uri` and `idx` and writes that reference into the MSO.

## Draft 01 snapshot: CWT status list tokens

- The edition is draft 01, and the reviewed Token Status List text is still draft 22.
- `verifyPqStatusCwt` in `reference/pq-status-cwt.mjs` is a new entry for ML-DSA-65 status list tokens in CWT form; to accept them, call it from `resolveStatus` instead of `verifyPqStatusToken`.
- `verifyPqStatusCwt` accepts only the CBOR forms listed in section 5 of the draft, so a token with a floating-point or otherwise tagged claim is `INVALID`.
- `verifyPqStatusToken` keeps its interface and results; a consumer that copies the modules must now also copy `reference/pq-status-list.mjs`.

## Draft 00 snapshot: certificate path policy cases

- No result or interface changed; an issuer policy must itself refuse a document leaf whose extendedKeyUsage is absent or unsuitable, because the component leaves that decision to `authorizeIssuer`.

## Draft 00 snapshot

These changes are relative to the first revision of draft 04, the last earlier edition.

- The edition label restarts at draft 00, and the package version is 0.0.0-draft.1.
- The default classical deadline for Ed25519 and ECDSA P-256 is now 2026-12-02T00:00:00Z; P-384, P-521 and RSA keep 2027-03-15T00:00:00Z.
- `verifyIssuerSigned` accepts `classicalException: 'ISO-18013-IDENTITY'` for live identity use, and ES256 results name their `tier` or `classicalTier`.
- The complete v2 entries compare classical deadlines with `knowledgeTime` instead of `stateTime`.
- An unprocessed critical extension in a v3 certificate path is `UNSUPPORTED` with `MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED`.
- A v3 certificate whose basicConstraints or keyUsage does not fit its role, including a keyUsage that RFC 9881 forbids for ML-DSA, is `INVALID` with `MDOC_PQC_TRUST_PATH`.
- The complete v3 entries refuse an `x5chain` array that holds one certificate with `MDOC_CERTIFICATE_CHAIN`; encode a single certificate as a byte string.
- An `x5t` with a hash algorithm other than SHA-256 is `UNSUPPORTED` with `MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED` instead of `INVALID`.
- Well-formed MSO extension members, including `keyAuthorizations` and `keyInfo`, are `UNSUPPORTED` with `MDOC_MSO_EXTENSION_UNSUPPORTED` instead of `INVALID`.
- A `digestID` of 2^31 or more is `INVALID` with `MDOC_DIGEST_TABLE`.
- An unknown text member in an issuer-signed item is `UNSUPPORTED` with `MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED` instead of `INVALID`.
