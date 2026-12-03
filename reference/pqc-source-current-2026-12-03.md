# PQ mdoc source-state check — 2026-12-03

This check compares current first-party publication metadata with the pinned originals in [`sources.json`](../sources.json). It does not assess the licensed ISO/IEC 18013-5:2021 text or the unpublished DIS text.

| Source | Verified state and profile boundary |
| --- | --- |
| [ISO/IEC 18013-5:2021 catalog](https://www.iso.org/standard/69084.html) | ISO still lists edition 1, published September 2021, and a DIS successor under development. The catalog establishes publication status, not the algorithm clauses of either full text. |
| [WG10 public repository](https://github.com/ISOWG10/ISO-18013/tree/b250e7a64f99e22ceed10d2a5799bed38ee89f85) and [pinned v4 PDF](https://github.com/ISOWG10/ISO-18013/blob/b250e7a64f99e22ceed10d2a5799bed38ee89f85/Working%20Documents/Working%20Draft%20ISO_IEC_18013-5_second-edition_CD_ballot_resolution_v4.pdf) | The public repository still has only `main`, at `b250e7a64f99e22ceed10d2a5799bed38ee89f85`. The 198-page PDF is dated 2025-09-14 and has SHA-256 `86a1e8356096923bb9293b1582e69193eff724d8fabf7cfe94ef97bf104b3426`, matching the pinned original. Its §12.3 (PDF p. 58) selects ES256/ES384/ES512/EdDSA for MSO issuer authentication; §12.4.6 (PDF p. 64) selects those classical signature families for device authentication. Neither clause selects ML-DSA. This is a public working text before the DIS, not a verified DIS or the published edition. |
| [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) | These are published Standards Track specifications for pure ML-DSA in X.509/PKIX and JOSE/COSE, respectively. The [IANA COSE registry](https://www.iana.org/assignments/cose/cose.xhtml) still lists ML-DSA-44/65/87 as `-48/-49/-50` and AKP as key type `7`; its displayed last-update date is 2026-11-13. These identifiers define encodings and signatures, not an ISO mdoc issuer or device suite or document-signing CA admission. |
| [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html#section-3.3) | Published Standards Track in November 2026 for composite ML-DSA plus traditional signatures in X.509/PKIX. Its verifier requires both component signatures. Its composite algorithm identifiers and verification differ from the pure ML-DSA certificate path selected by this v3 profile. Its PKIX scope supplies no COSE `issuerAuth`, DeviceAuth, or document-signing CA authorization. |
| [Token Status List draft 21](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/) | As of this check, revision `-21` remains an active Internet-Draft in the RFC Editor queue, blocked pending final approval since 2026-12-02. It is not a published RFC. The status JWT's selected issuer/URI rules and certificate-at-`iat` gate remain this component's experimental policy. |

The text originals were fetched again and matched `sources.json` exactly:

| Original | Bytes | SHA-256 |
| --- | ---: | --- |
| RFC 9881 | 229857 | `20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2` |
| RFC 9964 | 180564 | `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf` |
| RFC 10073 | 661708 | `f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0` |
| Token Status List draft 21 | 159913 | `21e4867a01f73cee2ebc1408d150c87f77898c3d1549ebc25c80fa352221f846` |
| IANA COSE TXT | 59140 | `faab79aa11b3cf4ece8f136b37fa50e678fe0a7c2a73e18799f3da04deb93179` |

The conclusion that this profile remains experimental is an inference from the available WG10 working text and the narrower scopes of the published cryptographic RFCs; it is not a claim about the unreviewed ISO DIS. No source pin or algorithm selection changed in this check.
