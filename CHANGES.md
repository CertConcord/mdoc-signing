# Changes

The sections are in order, newest first, and list what a consumer sees. The heading names the draft. One public snapshot can bring several sections.

## Draft 01 snapshot: grant selection in signed document checks

- The signing credential, document, holder and presentation verification entries accept `grantedElement` and report `elementGranted` for the issuer's MSO grant. Document and presentation verification keep their existing status and proof checks, including in the missing-status branch.
- `credentialCheck` in both preparations and `readCertifiedKeys` accept the same selection. `readCertifiedKeys` returns `elementGranted` when an element is selected.

## Draft 01 snapshot: selected data element grant

- `prepareIssuerSigned` and `issueIssuerSigned` can write one exact MSO data element grant with `grantedElement`. Issuance refuses selecting it together with `holderApproval`.
- `inspectIssuerSigned`, `verifyIssuerSigned`, and `verifyIssuerSignedDeferred` report `elementGranted` for that selection. The component does not judge device-signed elements here. The caller refuses the element when `elementGranted` is false. An issuer grants an element only for relying parties that select it.
- At these five entries a selection of another form or in the holder approval namespace is `INVALID/MDOC_GRANT_SELECTION`, and so is one beside a valid `holderApproval` at issuance. The other entries that read a credential refuse the option instead of ignoring it, with `UNSUPPORTED/MDOC_GRANT_SELECTION_MODE` or, for a closed option list, as an unknown name. Those that verify a credential refuse one with such a grant as before.

## Draft 01 snapshot: second-reader reason checks

- The comparison distinguishes an unreadable issuer leaf certificate from a parsed leaf with different DER. Certificate encoding remains outside the comparison.
- For an implemented issuer key, the reader distinguishes an unselected algorithm, a key and algorithm mismatch, and a matching key and algorithm outside the selected profile, including P-256. It checks ML-DSA issuer signatures when the header matches the leaf key.
- Pin and SHA-256 thumbprint comparisons use the leaf received in a single `x5chain` location.
- Document-signature comparisons check whether the selected form admits both the header algorithm and the key before checking whether they match. The comparison treats results at an ES256 signature and results after an ES256 issuer signature as outside its scope unless the reader finds the fault itself.

## Draft 01 snapshot: issuance status and exact wording

- Issuance still checks for a duplicate status reference in `SIGNING_NAMESPACE`. There is no issuance option for another signing namespace.
- CBOR encoding, the finish functions, and the hashes of a document for OpenID4VP and of holder approval bytes make no temporary copy of their byte input. Complete document validation reuses its retained certificate, anchor and credential. Private snapshots still protect bytes read later.
- The draft separates certificate time form checks from validity comparisons and states what the second reader compares. No saved result changes.

## Draft 01 snapshot: limits and inputs

- Certificate path checks and issuance refuse an empty Extensions field and an AccessDescription with a malformed method or GeneralName tag beside noRevAvail. A document or status leaf with `keyCertSign` is refused regardless of its key algorithm.
- Issuer signature preparation refuses a signature of the wrong byte length with `COSE_SIGNATURE` before assembly.
- Document preparation, checked holder preparation and the certified key reader refuse an oversized credential before copying it. Document preparation with `NOT_CHECKED` also refuses an oversized credential that previously gave bytes to sign.
- Issuer readers refuse a non-Boolean `allowPartial` instead of treating it as a disclosure choice.
- Policy callbacks can use `this` to read their original options.
- Issuance reads the holder key type once, so a getter cannot give a classical holder key.
- Holder approval and identifier list evaluation refuse empty inputs even if their `length` property claims otherwise.
- Both checked preparations and the certified key reader accept an optional `namespace` to select the signing claims.

## Draft 01 snapshot: selected namespace, status constraints and token numbers

- Both holder checks read the profile from the selected signing namespace. The standalone holder entry takes the same `namespace` option as the document entry.
- A status callback's `unprocessedConstraint` is kept and read once, even when the property is non-enumerable or inherited. A throwing getter now gives `INDETERMINATE/MDOC_STATUS_UNAVAILABLE`, even when the callback result says `REVOKED`.
- The post-quantum status JWT reader now refuses a number that is fractional but parses as an integer. The historical ES256 reader is unchanged. Exact integer spellings and numbers that do not round to integers keep their results.
- The PQ status entries can report verified `iat`, `exp`, `ttl` and optional `nbf` with `reportTokenTimes: true`. Omission or `undefined` leaves reporting off. Other values give `INVALID`.

## Draft 01 snapshot: what an unsupported result does not say

- The draft now says for every `UNSUPPORTED` result that it is no statement that the credential is valid or not revoked. Do not accept the credential or replace a known `REVOKED` or `INVALID` with it.
- The draft lists which results come before the issuer and status callbacks and which yield to a status other than `GOOD`, and says what an unsupported status leaves unchecked. `pqc-unsupported-order.json` is new and records the order in both complete v3 entries.
- `readDeviceResponse` counts items as it reads them. The draft states when it reports `CBOR_LIMIT` or `CBOR_TRUNCATED`.
- No result changes.

## Draft 01 snapshot: classical holder keys and a post-quantum profile

- An OKP or RSA holder key, or an EC2 key on another curve than P-256, is now `INVALID` (`MDOC_PQC_AUTHENTICATION_REQUIRED`) in every entry that reads a credential and selects a post-quantum profile. Before, it was `UNSUPPORTED` (`MDOC_DEVICE_KEY_UNSUPPORTED`), also when the credential was revoked, the trust anchor or the document signature was wrong, or the issuer was not authorized. `verifyHolderAuthentication` gives `MDOC_HOLDER_PQC_REQUIRED`, the reason code that it has for a P-256 key. Issuance does not change. Neither result accepts the credential.
- `verifyIssuerSigned`, `inspectIssuerSigned` and the historical profiles still give `UNSUPPORTED`.
- Neither result says whether the credential is revoked, because the status is not read. Do not replace a known `REVOKED` with either of them.
- The place of the check does not change. A wrong issuer signature, an expired credential and a wrong item digest are still reported first.
- `superseded.json` has two more entries: `pqc-issuer-check-order-device-key-curve-text` and `pqc-mso-extension-after-device-key-type`. Both were `UNSUPPORTED` in the entries with a profile.
- `pqc-holder-key-types.json` is new, and the second reader also reads it. The second reader now has two rules for a holder key that is well-formed but not permitted, one for the entries without a profile and one for those with a profile.

## Draft 01 snapshot: written forms of certificate times and algorithms

- Where the written time form is checked, a `notBefore` or `notAfter` with fractional seconds, an offset such as `+0000` in place of `Z`, or missing seconds in an otherwise readable time is now malformed. RFC 5280 section 4.1.2.5 does not permit these forms. So is one with a time in the constructed form, or with a length in the validity field that is not DER. Validity comparisons still use whole seconds from the X.509 library and can drop a fraction where the input form is not checked. The form check accepts GeneralizedTime before 2050 and does not check calendar dates. Certificates that were accepted, or `UNSUPPORTED` for a key that is not implemented, are now `INVALID`: in the issuer path (`MDOC_PQC_TRUST_PATH`), in the status paths, and as issuer certificate, chain certificate or trust point at issuance (`MDOC_CERTIFICATE_ENCODING` or `MDOC_CERTIFICATE_CHAIN`).
- The entries that pin one certificate, the entries for v2 evidence and a trust anchor with an implemented key do not have this rule.
- A time with too many digits, which cannot be read, has the same result. At issuance the reason changes from `MDOC_CERTIFICATE_VALIDITY` to `MDOC_CERTIFICATE_ENCODING`, and a trust point with such a time is now refused.
- When the document certificate or a certificate of the status path has such a time, a status that was `REVOKED` is now `INVALID`. `overall` stays `INVALID`. Do not replace a known `REVOKED` with it.
- An OID in a signature algorithm field of a certificate must have a DER length, whatever the algorithm. A certificate of another algorithm with a longer length was accepted, for example as trust point, and is now `INVALID`. An ML-DSA OID with a longer length was not recognized, so a path with a trust anchor whose key is not implemented was `UNSUPPORTED` where the draft requires `INVALID`.
- The draft now names the reason codes for a `signing_key` and a holder key of another algorithm. Their results do not change.
- `pqc-certificate-forms.json` is new. No saved vector changes.

## Draft 01 snapshot: certificate times that cannot be read

- A `notBefore` or `notAfter` that cannot be read now fails each check of that time on every supported version of Node.js. With Node.js 24.15.0 the date of such a time is an arbitrary number, so the certificate could be accepted, and the result could differ between two calls. This holds for the issuer certificate, the intermediates, the trust anchor, the status certificates, the trust point and the certificate of a historical status token. Issuance still does not compare the validity times of a trust point that it writes into a credential. It checks their written form. The results on Node.js 24.22.3 do not change.
- `pqc-certificate-times.json` is new.

## Draft 01 snapshot: certificate keys of another algorithm

- A certificate key of an algorithm that this component does not implement is now `UNSUPPORTED`, at each place where it was `INVALID` only for that reason, except in `verifyLegacyStatusToken` for historical v2 evidence, which keeps `INVALID`. This component implements ML-DSA-65, ML-DSA-87 and, for historical v2 evidence, P-256. It reads the algorithm from the certificate when Node.js cannot read the key.
- In the document issuer certificate, ML-DSA-44, SLH-DSA, ML-KEM, an unknown algorithm, an unknown curve and an RSA key that cannot be read change from `INVALID` (`MDOC_ISSUER_KEY` or `MDOC_CERTIFICATE`) to `UNSUPPORTED` (`MDOC_ISSUER_KEY_UNSUPPORTED`). An intermediate or a trust anchor with such a key, or with an RSA key or another curve, changes from `INVALID` to `UNSUPPORTED` with the new code `MDOC_CERTIFICATE_KEY_UNSUPPORTED`. The PQ status entries change from `INVALID` to `UNSUPPORTED`. The historical status reader still requires P-256 and returns `INVALID` for other keys. When only the path of the document certificate has the key, they now return a proved `REVOKED`, and other faults of the status evidence stay `INVALID`.
- What proves the input wrong stays `INVALID`: a malformed key of an implemented algorithm, and a signature that is named ML-DSA-65 or ML-DSA-87 under a key of another algorithm. For issuerAuth this is new for RSA, Ed25519 and other curves: with `alg` `-49` or `-50` the result changes from `UNSUPPORTED` to `INVALID` (`MDOC_ISSUER_ALGORITHM_MISMATCH`). For the keys that the item above names, the result stays `INVALID` and the reason is now `MDOC_ISSUER_ALGORITHM_MISMATCH` too.
- The validity of the issuer certificate, the form of issuerAuth and the pinned certificate are now checked before the unsupported key. A credential that does not carry the pinned certificate is `INVALID` (`MDOC_ISSUER_PIN`) also when that certificate has an RSA key; it was `UNSUPPORTED`.
- `issueIssuerSigned` and `prepareIssuerSigned` with an issuer certificate that has such a key change from `INVALID` (`MDOC_ISSUER_KEY` or `MDOC_CERTIFICATE`) to `UNSUPPORTED` (`MDOC_ISSUER_KEY_UNSUPPORTED`).
- `issueIssuerSigned` and `prepareIssuerSigned` now refuse a trust point with a key that is not implemented, such as RSA, as `certificate` in `statusList` or `identifierList`: calls that were accepted are now refused. The status entries never accepted such a trust point.
- `UNSUPPORTED` does not say that the credential is not revoked. A caller must not accept it, and must not replace a known `REVOKED` with it.
- `pqc-certificate-keys.json` holds the cases. `superseded.json` has five more entries, for `pqc-refused-credentials.json` and `pqc-value-forms.json`.
- In the second reader, a missing or wrongly labelled member, a certificate that the issuer signature does not cover and some other faults now have a rule of their own. It judges a detached signature with the document key of the vector file, and does not read the credential for it. An issuer item that it cannot read no longer hides the later items, or the document signature when `signing_key` can be read.
- `pqc-issuer-check-order.json` is new. It holds credentials whose issuer algorithm is not that of the certificate key, a device key with a text curve, and faults in the headers of `issuerAuth`. No result of the reference changes. The second reader also reads this file.
- The draft now says that the extension rules do not apply to a v2 credential, and that `authorizeIssuer` has to check the critical extensions of its certificates. The behavior is not new.

## Draft 01 snapshot: elliptic curve keys without a public point

- An elliptic curve key whose point is the point at infinity is now `INVALID`, on any curve. In a certificate the reason is `MDOC_CERTIFICATE`, also for the trust anchor and for each certificate in `x5chain` of a complete v3 entry. In the claim `signing_key` the reason is `MDOC_DOCUMENT_KEY`.
- `verifyDocumentSignature` and the historical v2 status verifier accepted such a key before. A caller that takes `publicKey` from another party, and not from a verified credential, should update.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse such a certificate as `certificate` in `statusList` or `identifierList`: calls that were accepted are now refused.
- ML-DSA keys are not affected. No vector changes.

## Draft 01 snapshot: values of another type and times out of order

- No result changes. Only cases with ES256 held some rules that also apply to ML-DSA credentials. `pqc-value-forms.json` now holds them with ML-DSA signatures: a critical list, an MSO version, a digest algorithm, a document signature `alg` or a `signing_key` of another CBOR type, a date or an hour that does not exist, `signed` after `validFrom`, and an empty validity period. An issuer certificate with an RSA, P-384 or Ed25519 key is `UNSUPPORTED`.
- Tests hold that the evaluation time is an integer that is not negative, and that issuance refuses a P-256 issuer certificate and a P-256 holder key.
- The second reader now also reads this file. It does not judge the dates and times.

## Draft 01 snapshot: closed forms and an issuer certificate that is not bound

- No result changes. The draft now names `MDOC_CERTIFICATE_BINDING_REQUIRED`, the reason for a credential whose issuer signature covers its certificate neither with `x5t` nor with a protected `x5chain`. It also states which checks come before this result. The status comes after it, so the result does not say whether the credential is revoked.
- `pqc-closed-forms.json` holds such credentials for both ML-DSA profiles, alone and beside another fault. Other cases have one member, label or octet more or less than a form has, or a pinned certificate or a key identifier that does not match. They also show that `.` and `~` are allowed in an OpenID4VP nonce, and that `/` and `}` are not.
- The second reader now also reads this file and `pqc-check-order.json`. For a case with two faults it judges only whether the saved reason is one of them, not which one comes first.

## Draft 01 snapshot: a stated choice about the check before signing

- This change is not compatible: `prepareDocumentSignature` and `prepareHolderAuthentication` now need the option `credentialCheck`. To keep the earlier behavior, add `credentialCheck: 'NOT_CHECKED'` to each call. Every result and every byte is then as before. To check the credential before a key signs, give the object that sections 6 and 7 of the draft describe.
- A call without the option, or with `undefined`, is `INVALID` with the new reason `MDOC_CREDENTIAL_CHECK_REQUIRED`. Before, it returned bytes to sign and nothing said that the credential was not checked. An input that was refused before keeps its earlier reason. Every other value that is not a check stays `MDOC_CREDENTIAL_CHECK_OPTION`.
- `approvedDocument` still needs the check: with `NOT_CHECKED` it is `MDOC_APPROVED_DOCUMENT_OPTION`.
- The time to read the critical labels of issuerAuth, and the namespaces of `keyAuthorizations`, now grows with their number and not with its square. A credential with very many critical labels could take many seconds to refuse, before its signature was verified. No result changes. A caller should still limit the size of its input.
- `superseded.json` lists every expectation in the saved vectors that a later change replaced, with the array and the identifier of the case, the earlier result, the result now and the section of this file. It has four entries, all for `pqc-issuer-certificate-headers.json`. The vectors keep their bytes: a program that replays them should take the result from this list.

## Draft 01 snapshot: the form of certificate extensions

- Some certificates that were accepted are now `INVALID`. The values of subjectKeyIdentifier, authorityKeyIdentifier, subjectAltName, nameConstraints, cRLDistributionPoints and extendedKeyUsage must have the outer form that RFC 5280 gives them, critical or not. A malformed value was ignored in the document issuer certificate and the status certificate when it was not critical. In an intermediate or a trust point the X.509 library refused some of these values and accepted others: octets after the value, lengths that are not DER, and empty lists. The rule also covers the trust point that the MSO names.
- Of 10472 public CA certificates that were examined, 5 have an empty list that is now refused, 4 in subjectAltName and 1 in nameConstraints. All 5 have RSA keys, which the ML-DSA profiles do not accept.
- A cRLDistributionPoints entry without distributionPoint and cRLIssuer is refused, and so is an authorityKeyIdentifier with only one of authorityCertIssuer and authorityCertSerialNumber.
- When such an extension is critical, or the certificate also has another critical extension that is not processed, the result changes from `UNSUPPORTED` to `INVALID`.
- The certificate is checked before the status. When a status token proves a revocation and one of these certificates is on its path, a direct call of a status entry returns `INVALID` in place of `REVOKED`. The complete entries stay `INVALID`, but the reason changes from `MDOC_STATUS_REVOKED` to `MDOC_PQC_TRUST_PATH` or `MDOC_STATUS_INVALID`. Such a result does not say whether the credential is revoked: a caller must not treat it as not revoked, and must not replace a known `REVOKED` with it.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse these certificates, also without `certificateChain` and `profileID`, and also as `certificate` in `statusList` or `identifierList`: calls that were accepted are now refused. For example, issuance signed a credential for an issuer certificate with an empty cRLDistributionPoints. `credentialCheck` and `readCertifiedKeys` refuse them too.
- An intermediate, a trust point or a trust anchor with a malformed proxyCertInfo, nsCertType or RFC 3779 extension is `INVALID`, as before, because the X.509 library does not call it a CA. The draft now states this, and which extensions of the trust anchor can have this effect.
- The entries that pin one certificate do not apply the rule. The draft now states that a caller of these entries applies the noRevAvail rule itself.
- `pqc-extension-forms.json` holds the cases.

## Draft 01 snapshot: path constraints that are not critical

- A credential under an intermediate CA with nameConstraints, policyConstraints or inhibitAnyPolicy that is not critical is no longer `VALID`. The result is `UNSUPPORTED` with the new code `MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED`. This component does not process these extensions, and before it ignored them when they were not critical. RFC 5280 applies them whenever they are present. The same holds for policyConstraints in the document issuer certificate.
- The same extensions in the trust point that the MSO names, and policyConstraints in the status certificate, give `UNSUPPORTED` with `MDOC_STATUS_UNSUPPORTED`.
- What the extension permits or excludes is not evaluated, so a nameConstraints that permits every name below it has this result too. It does not mean that the certificate is wrong.
- The constraint is reported last. A result that was `INVALID`, a proved revocation included, or `UNSUPPORTED` stays. An `INDETERMINATE` result becomes `UNSUPPORTED` when a path with the constraint was read.
- The status entries return the new member `unprocessedConstraint` with such an `UNSUPPORTED`. Its value is the status without the constraint. It is not a result: a caller must not accept a credential because it is `GOOD`, and cannot conclude from it that the credential is not revoked. An adapter for `resolveStatus` passes the whole result on. Without the member, the complete entries stop at `UNSUPPORTED` and do not report a later fault, such as a wrong document signature.
- `issueIssuerSigned` and `prepareIssuerSigned` with `certificateChain` or `profileID`, `credentialCheck` and `readCertifiedKeys` refuse these certificates: calls that were accepted are now refused. Without `certificateChain` and without `profileID`, issuance does not check this, and it does not check the trust point that it writes.
- nameConstraints and inhibitAnyPolicy that are not critical stay accepted in a leaf, and so do certificatePolicies and policyMappings in any certificate. A path constraint in the trust anchor has no effect, and the entries that pin one certificate do not apply the rule.
- `pqc-path-constraints.json` holds the cases.

## Draft 01 snapshot: empty names in certificates

- Some certificates that were accepted are now `INVALID`. RFC 5280 requires an issuer name, and a subject name of a CA, that is not empty. An empty name in a CA certificate and in the issuer field below it was accepted, because the two were equal. A leaf with an empty subject is now refused too, unless it has a critical subjectAltName. The rule covers the document issuer certificate, the intermediates, the status certificate and the trust point that the MSO names.
- A name that has a part without an attribute is refused in the same way. Two names that differed only in such a part were taken as equal. The form of a name is still not checked.
- When such a certificate also has a critical extension that is not processed, the result changes from `UNSUPPORTED` to `INVALID`. A leaf with an empty subject and a critical subjectAltName stays `UNSUPPORTED`.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse these certificates, also without `certificateChain` and `profileID`: calls that were accepted are now refused.
- The rule does not depend on the algorithm. Issuance accepted an ES256 certificate with an empty name as `certificate` in `statusList` or `identifierList`; it now gives `INVALID` with `MDOC_CERTIFICATE_ENCODING`. The status entries refuse every ES256 trust point, as before.
- When a status token proves a revocation and one of these certificates is on its path, a direct call of a status entry returns `INVALID` in place of `REVOKED`. The complete entries stay `INVALID`, with the reason of the certificate. Such a result does not say whether the credential is revoked: a caller must not treat it as not revoked, and must not replace a known `REVOKED` with it.
- The entries that pin one certificate do not apply the rule.
- `pqc-empty-names.json` holds the cases.

## Draft 01 snapshot: algorithm identifiers of ML-DSA certificates

- Some certificates that were accepted are now `INVALID`. RFC 9881 permits no parameters in the signature algorithm of an ML-DSA certificate. A certificate with NULL or another value in both fields that name this algorithm was accepted. The rule covers the document issuer certificate, the intermediates, the status certificate and the trust point that the MSO names. The two fields must also be equal. The complete entries already refused a certificate with different fields, except for a trust point. Issuance, and a direct call of a status entry for a list that the document issuer signs, accepted some of them and now refuse them.
- When such a certificate also has a critical extension that is not processed, the result changes from `UNSUPPORTED` to `INVALID`.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse these certificates, also without `certificateChain` and `profileID`: calls that were accepted are now refused.
- When a status token proves a revocation and one of these certificates is on its path, a direct call of a status entry returns `INVALID` in place of `REVOKED`. The complete entries stay `INVALID`, with the reason of the certificate. Such a result does not say whether the credential is revoked: a caller must not treat it as not revoked, and must not replace a known `REVOKED` with it.
- A certificate whose public key algorithm has parameters was refused before, but some entries threw an error without a reason code. They now give `INVALID` with `MDOC_CERTIFICATE`. The complete entries give this reason in place of `MDOC_MALFORMED`.
- The two signature algorithm fields of the trust anchor are not read, and the entries that pin one certificate do not apply the rule. Certificates with an ES256 signature are not affected.
- `pqc-algorithm-parameters.json` holds the cases.

## Draft 01 snapshot: certificates with noRevAvail

- Some certificates that were accepted are now `INVALID`. RFC 9608 does not permit noRevAvail in a CA certificate, or together with CRL Distribution Points, Freshest CRL or an OCSP location in Authority Information Access. Before, the complete entries and the status entries ignored a noRevAvail that is not critical. The rule covers the document issuer certificate, the intermediates, the status certificate and the trust point that the MSO names. A noRevAvail value that is not NULL, and an Authority Information Access beside noRevAvail that cannot be read or has no entry, are refused too.
- When such a certificate also has a critical extension that is not processed, or its noRevAvail is critical, the result changes from `UNSUPPORTED` to `INVALID`.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse these certificates with `INVALID`, also without `certificateChain` and `profileID`: calls that were accepted are now refused. The complete entries would refuse the credential.
- When a status token proves a revocation and one of these certificates is on its path, a direct call of a status entry returns `INVALID` in place of `REVOKED`. The complete entries stay `INVALID`, with the reason of the certificate. Such a result does not say whether the credential is revoked: a caller must not treat it as not revoked, and must not replace a known `REVOKED` with it.
- The reason codes are the existing ones. The trust anchor and the entries that pin one certificate are not affected. A leaf with noRevAvail alone stays accepted.
- `pqc-no-revocation-available.json` holds the cases.

## Draft 01 snapshot: the order of checks

- One sentence of the draft is corrected. It said that `MDOC_HOLDER_APPROVAL_MODE` precedes the checks of the credential. The byte type and the size limit of the inputs come first, and the mode precedes every other check of the credential. An input above 8 MiB with an unsupported mode is therefore `INVALID` (`CBOR_SIZE`) and not `UNSUPPORTED`. The code does not change, and both results refuse the input.
- The draft now states orders that it left open; no result changes. An unknown MSO version is reported before a missing member, and an unknown digest before a wrong `docType`. At issuance, a reused key in the chain is reported before an unprocessed critical extension. `verifyHolderAuthentication` reports a profile ID that differs from the signed claim before an unknown one. Device claims that are not selected are reported before `deviceAuth` is checked, and a wrong holder signature before a further label in its protected header, also with a `MISSING` status.
- The draft also says that every entry fixes the classical deadlines before it calls a callback.
- `pqc-check-order.json` holds the cases with signed inputs.

## Draft 01 snapshot: compressed status lists with distances beyond the declared window

- More status lists are accepted. A zlib header declares a window size, and a match can have a longer distance. Before, `verifyPqStatusToken`, `verifyPqStatusCwt` and the historical ES256 reader `verifyLegacyStatusToken` accepted or refused such a list depending on the place of the match in the decompressed list. Now the declared window does not limit the distance. A correctly signed list that was `INVALID` for this reason is now read, and the result is that of its entry, such as `GOOD` or `REVOKED`.
- These lists are still `INVALID`: a distance past the first decompressed byte, a declared window above 32,768 bytes, a preset dictionary, bytes after the stream, and more than 1 MiB of output.
- The draft now states three readings that do not change: 31 or 32 distance code lengths are refused, length code 284 with the extra bits 31 is the length 258, and a literal and length code that has only the end-of-block symbol is accepted.
- `pqc-status-list-streams.json` holds the cases.

## Draft 01 snapshot: revoked credentials of a certificate with an unprocessed critical extension

- Before, `verifyPqStatusToken`, `verifyPqStatusCwt` and `verifyPqIdentifierListCwt` with `externalStatusIssuer` gave `UNSUPPORTED` when the document leaf or an intermediate had an unprocessed critical extension, also when the token showed that the credential is revoked. Now they give `REVOKED` if the extension is not on the path of the status signer, `authorize` returns `true`, the entry is revoked, and the token is current and covers `stateTime`. Every other input of this kind still gives `UNSUPPORTED`.
- For these certificates `authorize` is now called once; before, it was not called. Its `true` confirms the status issuer only and does not accept the credential. The test for `pqc-extensions-leaf-unrecognized-critical` now expects one call; its result does not change.
- The default mode, an extension on the path of the status signer, and the complete entries do not change. The draft now says that the `UNSUPPORTED` of a complete entry does not mean that the credential is not revoked.
- `pqc-status-critical-extension.json` holds the cases.

## Draft 01 snapshot: stricter certificates and x5chain, and text that is not UTF-8

- Before, a certificate with a written FALSE in `cA` or `critical` was read as if the field were absent, and the version of a certificate was not checked. Now these forms are refused in the document leaf, an intermediate and the external status leaf: a written FALSE, a certificate with extensions whose version is not written as v3, a version written as v1, and a version that is none of v1, v2 and v3. The complete entries give `INVALID` (`MDOC_PQC_TRUST_PATH`, or `MDOC_STATUS_INVALID` for a status certificate), and a status entry gives `INVALID`. Such a certificate must be issued again.
- For such a certificate and a revoked credential, a status entry gives `INVALID` where it gave `REVOKED`, and a complete entry gives `MDOC_PQC_TRUST_PATH` or `MDOC_STATUS_INVALID` where it gave `MDOC_STATUS_REVOKED`. The overall result stays `INVALID`. A status result of `INVALID` does not mean that the credential is not revoked.
- `issueIssuerSigned` and `prepareIssuerSigned` refuse the same certificates: `MDOC_CERTIFICATE_CHAIN` with `certificateChain`, and `MDOC_CERTIFICATE_ENCODING` without it or for the `certificate` in `statusList` and `identifierList`. Before, they accepted them.
- Before, the v2 entries and `verifyIssuerSigned`, `inspectIssuerSigned`, `verifyIssuerSignedDeferred`, `verifyIssuerSignedForApproval` and `verifyHolderAuthentication` accepted an `x5chain` array of one certificate. Now every entry refuses it with `INVALID` (`MDOC_CERTIFICATE_CHAIN`). The issuing functions never wrote this form.
- Before, a CBOR text string that is not UTF-8 made `decode` and entries such as `verifyIssuerSigned` throw a `TypeError` with the code `ERR_ENCODING_INVALID_ENCODED_DATA`. Now it is `INVALID` (`CBOR_TEXT`). `evaluateSignedDocument` and `evaluatePresentedSignedDocument` gave `INVALID` with `MDOC_MALFORMED` for it and now give `CBOR_TEXT`.
- `pqc-certificate-encoding.json` holds the cases. `pqc-issuer-certificate-headers.json` does not change. The `standalone` result of its four `single-array` cases no longer holds: the member `superseded` of the new file gives the earlier and the new result of each, `INVALID` (`MDOC_CERTIFICATE_CHAIN`).
- The draft now states rules that it left open; no result changes. It says how depth and items are counted in CBOR, that the limit of 32 levels also applies to the JSON of a status token and of a document approval request, and which rules of a device response come before its version. It also says that a status trust point with a `keyUsage` bit that RFC 9881 forbids is `INVALID`, also when issuance wrote it.
- `pqc-device-response-rules.json`, `pqc-json-depth.json` and `pqc-status-trust-point-usage.json` hold the cases.
- `classical-deadline.mjs` no longer exports `CLASSICAL_DEADLINES_OPTION`, `CLASSICAL_COVERAGE_OPTION` and `CLASSICAL_LIVE_EXCEPTION_OPTION`. No code read them, and the option names stay the same.

## Draft 01 snapshot: late issuance times and labels in the unprotected header

- Before, `issueIssuerSigned` and `prepareIssuerSigned` threw a `RangeError` without a result code for a `signed`, `validFrom` or `validUntil` after 8640000000000, the last second of a JavaScript `Date`. Now a call that threw it is `INVALID` (`MDOC_TIME`).
- The draft now states that the unprotected header of `issuerAuth` has no label other than `x5chain`, and that another label is `INVALID` (`COSE_HEADERS`). This result does not change.
- `pqc-comparison-sides.json` holds inputs above and below a value that a rule requires exactly: labels in the unprotected header, CBOR tags, key types and curves, tags in `basicConstraints`, the length of a session transcript, and simple values and nested arrays in a device response. It also holds CA certificates in which another extension cannot be read.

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
