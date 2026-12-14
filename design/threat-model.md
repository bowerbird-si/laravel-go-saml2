# Threat model: `laravel-go-saml2`

`laravel-go-saml2` signs users in to a Laravel for Go application through a SAML 2.0 Identity
Provider (IdP). It builds `AuthnRequest`s, verifies the IdP's `Response` and `Assertion` with
strict single-pass XML parsing, Exclusive XML Canonicalization (`xml-exc-c14n#`), and XML-DSig
verification, handles Single Logout (SLO), parses IdP metadata, generates SP metadata, and exposes
a hardened `github.com/crewjam/saml` ServiceProvider bridge (`StrictSignatureVerifier` and
`Client.CrewjamServiceProvider`). A flaw here lets someone sign in as another user, so the package
is `security_sensitive = true`.

This document lists what we protect, where untrusted data enters, the concrete attacks we
considered, the code that stops each one, and what remains the application's job.

## Assets

| Asset | Why it matters |
| --- | --- |
| The authenticated identity (`Assertion.NameID`, `Attributes`, `Issuer`) | Applications create sessions, link accounts, and grant roles from it. Forging it is account takeover. |
| The pinned IdP X.509 certificates (`IDPConfig.Certificates`) | Whoever controls the trusted key set can mint identities. |
| The SP private key (`SPConfig.PrivateKey`, `laravelsaml2.Config.SPPrivateKey`) | Signs `AuthnRequest`s, SLO messages, and metadata; leaks let an attacker impersonate the SP to the IdP. |
| Request correlation (`AuthnRequestResult.ID`, `InResponseTo`) | Binds a response to the browser session that started the login. |
| `RelayState` | Becomes a redirect target after login or logout. |
| Process availability | ACS and SLS handlers parse attacker-supplied XML before any signature check; they must not panic or be driven into unbounded CPU, memory, or stack use. |

## Trust boundaries and inputs

| Boundary | Untrusted input | Entry point |
| --- | --- | --- |
| Browser → ACS (HTTP-POST) | `SAMLResponse` (Base64 XML), `RelayState` | `Client.ProcessResponse`, `ProcessResponseAt`, `ProcessResponseXMLAt`, `laravelsaml2.Auth.ACS` |
| Browser → SLS (HTTP-Redirect) | Raw query string: `SAMLRequest`/`SAMLResponse` (DEFLATE+Base64), `RelayState`, `SigAlg`, `Signature` | `ParseAndVerifyRedirectQuery`, `Client.ProcessLogoutRequestRedirect`, `Client.ProcessLogoutResponseRedirect` |
| Browser → post-login redirect | `RelayState` | `ValidateRelayState`, `laravelsaml2.IntendedURL` |
| IdP metadata (operator fetches it) | Metadata XML: entity IDs, endpoint URLs, certificates | `ParseIDPMetadata`, `ParseIDPMetadataWithOptions` |
| Operator configuration | Entity IDs, endpoint URLs, certificates, private key, security flags, `SAML2_*` env | `ClientConfig.Validate`, `laravelsaml2/config.go` |
| Application → library | Values interpolated into generated XML (`RequestID`, NameID hints, SLO options, metadata organization/contact) | `saml.go` builders, `BuildSPMetadataAt` |
| `crewjam/saml` interop boundary | Signed XML elements passed to `StrictSignatureVerifier.VerifySignedElement` | `crewjam.go` (`StrictSignatureVerifier`, `Client.CrewjamServiceProvider`) |

Only the configured IdP key set is trusted to assert identities. Everything else that arrives in a
message, including certificates embedded in `<ds:KeyInfo>`, is attacker-controlled until the
signature over it verifies against that key set. The operator's configuration is trusted but
validated so mistakes fail closed.

## Threats and mitigations

### T1: XML Signature Wrapping (XSW 1–8), duplicate IDs, extra or nested assertions

- **Attack:** move the genuinely signed `<saml:Assertion>` (or `<samlp:Response>`) somewhere the
  verifier still finds it (`<samlp:Extensions>`, `<saml:Advice>`, `<ds:Object>`, a sibling) while the
  application reads a forged, unsigned assertion; or give two elements the same `ID` so the
  verifier and the claim extractor dereference different nodes.
- **Mitigation:**
  - `xml.go::ParseStrictXML` rejects any repeated value across `ID`, `Id`, `id`, and `xml:id`
    anywhere in the document (`ErrDuplicateID`).
  - `saml.go::ProcessResponseXMLAt` requires exactly one `<saml:Assertion>` in the whole document,
    and it must be a direct child of the root `<samlp:Response>` (`ErrMultipleAssertions` /
    `ErrMissingAssertion`). Nested assertions inside `<Advice>`, `<Extensions>`, or `<ds:Object>`
    are counted and rejected.
  - Signatures are verified on that exact node: `xmldsig.go::verifyEnvelopedSignature` takes the
    target element, accepts only its direct-child `<ds:Signature>`, and requires
    `Reference/@URI == "#" + target/@ID`. There is no global ID lookup that could resolve elsewhere.
  - Every claim is read from the same `assertion` node that was verified (or that is the sole
    direct child inside the verified `<Response>`), never from a document-wide search.
  - Signatures present on the Response or the Assertion are always verified, even when only one is
    required; a present-but-invalid signature fails the response.
- **Tests:** `security_test.go::TestXSW1Through8Corpus` (all 8 XSW variants on both RSA-2048 PHP
  fixtures and synthetic ECDSA-P256 responses, plus duplicate IDs and unsigned siblings);
  `security_test.go::TestXMLParserHardening`; `fuzz_test.go::FuzzProcessResponseXML`.

### T2: Encrypted assertions and identifiers

- **Attack:** send `<saml:EncryptedAssertion>` or `<saml:EncryptedID>` hoping the SP falls back to
  a plaintext sibling or skips signature checks.
- **Mitigation:** XML Encryption is not implemented in `v0.1.0`. Any `<saml:EncryptedAssertion>`
  anywhere fails closed with `ErrEncryptedAssertionUnsupported`; `<saml:EncryptedID>` in the
  Subject or a LogoutRequest fails closed with `ErrEncryptedNameIDUnsupported`. There is no fallback
  path.
- **Tests:** `security_test.go::TestXSW1Through8Corpus/EncryptedAssertion_fails_closed`.

### T3: Comment and node splitting of identity values

- **Attack:** `<NameID>admin@corp.example<!---->.evil.example</NameID>`. Exclusive C14N drops
  comments, so the signature still verifies, while a naive text reader sees only the first text
  node (the classic 2018 SAML comment-truncation bugs). The same applies to `<Issuer>`,
  `<Audience>`, `<AttributeValue>`, `<DigestValue>`, and `<SignatureValue>`.
- **Mitigation:** `xml.go::StrictElementText` reads every security-relevant text value and rejects
  any comment, processing instruction, or child element inside it (`ErrCommentSplitting`). It is
  used for `NameID`, `Issuer` (Response, Assertion, LogoutRequest, LogoutResponse), `Audience`,
  `AttributeValue`, `SessionIndex`, `StatusMessage`, `DigestValue`, `SignatureValue`, metadata
  `X509Certificate`, and `NameIDFormat`. CDATA sections and predefined entity / character
  references are concatenated with surrounding text, matching C14N.
- **Tests:** `security_test.go::TestCommentSplittingRejected`.

### T4: DTD, XXE, entity expansion, and processing instructions

- **Attack:** `<!DOCTYPE>` with external entities (file or network reads, SSRF), billion laughs,
  or `<?xml-stylesheet?>`-style processing instructions that other tooling acts on.
- **Mitigation:** `ParseStrictXML` rejects `<!DOCTYPE` and `<!ENTITY` in any letter case before
  parsing (`ErrDTDForbidden`), uses `encoding/xml.NewDecoder` with `Strict: true` and an empty
  `Entity` map via `RawToken()`, rejects `xml.Directive` tokens, and rejects every processing
  instruction other than the leading `<?xml ...?>` declaration
  (`ErrProcessingInstructionForbidden`). Go's `encoding/xml` expands only the five predefined XML
  entities and character references and performs no I/O.
- **Tests:** `security_test.go::TestXMLParserHardening`; `fuzz_test.go::FuzzStrictXMLAndC14N`.

### T5: Parser resource exhaustion (depth, namespaces, nodes, size)

- **Attack:** 10,000 nested elements to overflow the stack in recursive code; thousands of
  namespace declarations creating quadratic memory copies; huge payloads.
- **Mitigation:** `ParseStrictXML` enforces `maxBytes` (default 256 KiB raw, 512 KiB inflated),
  then a lexical pre-scan (`xml.go::prescanStructure`) rejects nesting deeper than `MaxXMLDepth`
  (64) and cumulative namespace inheritance work above `MaxXMLNamespaceCopies` (262,144 bindings)
  before any tree is built (`ErrXMLLimitExceeded`). In-scope namespace resolution uses per-element
  `nsFrame` hash maps chained across at most `MaxXMLDepth` (64) frames, and adjacent `CharData` /
  CDATA chunks merge through a `strings.Builder` in linear O(N) time. The tree is capped at
  `DefaultMaxXMLNodes` (50,000), and the C14N renderer checks depth and output budget on every
  namespace and attribute write.
- **Tests:** `security_test.go::TestXMLParserHardening`; `fuzz_test.go::FuzzStrictXMLAndC14N`.

### T6: Namespace confusion and parser differentials

- **Attack:** documents that different XML stacks read differently (such as Go's `encoding/xml`
  `Token()` vs `RawToken()`, or XML 1.1 `xmlns:p=""`), causing the verifier and claim extractor to
  disagree about which element is which.
- **Mitigation:** `Client` parses every incoming XML document once through `ParseStrictXML`
  (`encoding/xml.Decoder.RawToken()`), resolving prefixes against its own explicit namespace stack.
  Duplicate attribute names (both raw and expanded `(nsURI, local)`), duplicate namespace prefixes
  on the same element, undeclared prefixes, and empty prefix bindings (`xmlns:p=""`) are rejected.
  Element matching always compares `(Namespace, Local)`, never prefixes. In the `crewjam/saml`
  interop bridge (`crewjam.go`), `StrictSignatureVerifier` re-serializes the target `etree.Element`
  and verifies it through the exact same `ParseStrictXML` + `verifyEnvelopedSignature` pipeline
  before returning a fresh `etree.Element` built from the canonical verified document.
- **Tests:** `security_test.go::TestXMLParserHardening`,
  `security_test.go::TestCrewjamServiceProviderHardening`.

### T7: Exclusive C14N correctness and namespace smuggling

- **Attack:** a canonicalizer that differs from the IdP's in namespace inheritance, `xmlns=""`,
  `PrefixList`, attribute order, or escaping either breaks valid logins or lets two different
  documents canonicalize to the same bytes.
- **Mitigation:** `ParseStrictXML` applies XML 1.0 §2.11 end-of-line normalization (`\r\n` /
  `\r` -> `\n` across the document including comments) and §3.3.3 lexical attribute-value
  normalization (literal `\t`/`\n` inside start-tag attribute values -> `0x20`, preserving
  character references `&#x9;`/`&#xA;`/`&#xD;`), then `c14n.go` implements W3C Exclusive XML
  Canonicalization 1.0 (`xml-exc-c14n#` and `xml-exc-c14n#WithComments`): only visibly utilized namespaces are rendered relative to the
  nearest output ancestor; `xml:*` attributes are never inherited; `xmlns=""` is emitted only when
  the nearest output ancestor rendered a non-empty default; `InclusiveNamespaces/@PrefixList`
  prefixes (including `#default`) follow inclusive rules while unbound prefixes, duplicates, `xml`,
  and `xmlns` are ignored; namespaces sort by prefix with the default first; attributes sort by
  `(namespace URI, local name)` with unprefixed attributes first; text and attribute escaping
  follows C14N 1.0 §2.3 (`&#xD;`, `&#x9;`, `&#xA;`). The enveloped-signature transform excludes only
  the `<ds:Signature>` node being verified, keeping nested signatures inside a signed Response in
  the digest. Relative namespace URIs anywhere in scope fail canonicalization (C14N 1.0 §2.1). A
  bare `#ID` reference is digested without comments even if its transform is `...#WithComments`
  (XML-DSig §4.4.3.3), while `<ds:SignedInfo>` follows its declared `CanonicalizationMethod`.
- **Tests:** 18 PHP 8.4 conformance fixtures in `conformance_test.go::TestConformanceC14N`,
  `security_test.go::TestC14NAndXMLDSigHardening`, and `fuzz_test.go::FuzzStrictXMLAndC14N`
  (fixed-point idempotency and well-formedness oracle).

### T8: C14N amplification

- **Attack:** an unused ancestor namespace declaration with a very long URI re-rendered on every
  descendant, or a huge `PrefixList` multiplying per-element work, reachable before signature
  verification when canonicalizing `<ds:SignedInfo>`.
- **Mitigation:** canonical output is capped at `max(4 MiB, 4 * len(source))`
  (`ErrXMLLimitExceeded`); `PrefixList` is capped at 64 entries; rendered namespaces use a linear
  borrowed scope chain (`c14nScope`) so wide declarations are not cloned per child; `<ds:SignedInfo>`
  may only contain its three schema children (T9).
- **Tests:** `security_test.go::TestC14NAndXMLDSigHardening`.

### T9: XML-DSig structure confusion

- **Attack:** extra or duplicated `<ds:Reference>`, `<ds:SignedInfo>`, `<ds:SignatureMethod>`, or
  `<ds:DigestValue>` elements; `<ds:Object>` payloads; `URI=""` or external URIs; transform chains
  with XPath, XSLT, Base64, or inclusive C14N.
- **Mitigation:** `xmldsig.go::verifyEnvelopedSignature` enforces exact schema shape by position
  and namespace: `Signature = SignedInfo, SignatureValue, KeyInfo?` (no `Object`, no foreign
  elements); `SignedInfo = CanonicalizationMethod, SignatureMethod, Reference`;
  `Reference = Transforms, DigestMethod, DigestValue`; `Transforms` = exactly `enveloped-signature`
  followed by one Exclusive C14N transform; method elements accept no children except one optional
  `<ec:InclusiveNamespaces>`; `Reference/@URI` must equal `#<target ID>`. Anything else returns
  `ErrSignatureStructure` or `ErrUnsupportedTransform`.
- **Tests:** `security_test.go::TestC14NAndXMLDSigHardening`,
  `security_test.go::TestXSW1Through8Corpus`.

### T10: Algorithm downgrade, key confusion, and weak keys

- **Attack:** `rsa-sha1`, `sha1` digests, `hmac-sha1` (using a public certificate as an HMAC key),
  `HMACOutputLength` truncation, an attacker-chosen certificate in `<ds:KeyInfo>`, short or
  malformed RSA keys, ASN.1 DER ECDSA signatures, or curve confusion.
- **Mitigation:**
  - `crypto.go::SignatureAlgorithm` and `DigestAlgorithm` support only `RSA-SHA256`, `RSA-SHA384`,
    `RSA-SHA512`, `ECDSA-P256-SHA256`, `ECDSA-P384-SHA384`, and `SHA-256`/`SHA-384`/`SHA-512`.
    There is no SHA-1, HMAC, or DSA code path. `SecurityConfig.AllowedSignatureAlgorithms` further
    pins the accepted set for both XML `SignatureMethod` and HTTP-Redirect `SigAlg`.
  - `<ds:KeyInfo>` is checked for shape only and never trusted; verification iterates the pinned
    `IDPConfig.Certificates` list (rollover). `X509Certificate.Verify` binds algorithm to key type
    (RSA keys only verify `RSA-*`, P-256 only `ECDSA-SHA256`, P-384 only `ECDSA-SHA384`).
  - `ParseX509CertificateDER` validates the ASN.1 outer Certificate, TBS, and SPKI with no trailing
    bytes: `rsaEncryption` keys must have NULL or absent parameters, 2048–8192 significant bits
    (`N.BitLen()`), and an odd exponent in `3..2^33`; EC keys must be P-256 or P-384 uncompressed
    points verified on-curve via `ecdsa.PublicKey.ECDH()`.
  - ECDSA verification and signing use XML-DSig 1.1 fixed `r || s` encoding (`64` bytes for P-256,
    `96` bytes for P-384); ASN.1 DER-encoded ECDSA signatures are rejected.
  - Certificate validity dates and chains are not checked: IdP certificates are pinned
    configuration, as in `onelogin/php-saml`.
- **Tests:** `security_test.go::TestKeyBoundsAndDERECDSARejection`,
  `security_test.go::TestC14NAndXMLDSigHardening`,
  `security_test.go::TestCrewjamServiceProviderHardening`.

### T11: Timing side channels

- **Attack:** learn the expected digest byte by byte from response timing.
- **Mitigation:** the reference digest is compared with `crypto/subtle.ConstantTimeCompare` after a
  length check (digest lengths are public). The asymmetric signature over `<ds:SignedInfo>` is
  verified with Go's standard `crypto/rsa` / `crypto/ecdsa` before the digest comparison runs, so
  forged signatures never reach digest verification.

### T12: HTTP-Redirect binding: zip bombs and query smuggling

- **Attack:** small DEFLATE payloads that inflate to gigabytes; duplicate query parameters;
  percent-encoded parameter names (`SAML%52equest`) or `+` in names; both `SAMLRequest` and
  `SAMLResponse` in one query; lone `SigAlg` or `Signature`; cross-endpoint SLO replay.
- **Mitigation:** `DecodeRedirectPayload` caps Base64 length and inflates via `compress/flate`
  wrapped in `io.LimitReader(r, limit+1)` (`ErrDecompressionLimitExceeded`).
  `ParseAndVerifyRedirectQuery` operates on the raw wire query string, rebuilding signed octets per
  SAML Bindings §3.4.4.1 from raw wire values (preserving IdP percent-encoding case), rejecting
  duplicates, dual message parameters, percent-encoded or `+` binding keys, and lone
  `SigAlg`/`Signature`. Present signatures are always verified. Before any Base64 decoding or
  signature work, the raw query (`MaxRedirectQueryBytes`) and every binding parameter are
  size-checked. Signed HTTP-Redirect `LogoutRequest` and `LogoutResponse` require a configured
  `SPConfig.SLSURL` and a matching `Destination` (SAML Bindings §3.4.5.2).
- **Tests:** `security_test.go::TestSLOBindingsZipBombAndRelayState`,
  `fuzz_test.go::FuzzParseAndVerifyRedirectQuery`.

### T13: Replay, correlation, and validity windows

- **Attack:** replay a captured response; inject an assertion issued for another login (login
  CSRF); replay a solicited assertion as IdP-initiated after stripping the unsigned Response-level
  `InResponseTo`; use an assertion meant for another SP, endpoint, or time window.
- **Mitigation:** `ProcessResponseXMLAt` verifies from the verified assertion: `Issuer` matches
  `IDPConfig.EntityID`; at least one bearer `SubjectConfirmation` has `Recipient == ACSURL`, a
  `NotOnOrAfter` in the future (with skew), and matching `InResponseTo` when expected; `Conditions`
  is present with `NotBefore`/`NotOnOrAfter` honored, every `AudienceRestriction` containing
  `SPConfig.EntityID`, at most one `OneTimeUse` and `ProxyRestriction` with strict XML 1.0 §2.3
  whitespace rules (rejecting `U+00A0`), and any unknown condition, attribute, or stray text
  rejected (`ErrUnsupportedCondition`, SAML Core §2.5.1.1); exactly one direct `AuthnStatement`
  whose `SessionNotOnOrAfter` (with skew) has not passed; `Version="2.0"`.
  `Assertion.ReplayCacheUntil` reports the skew-inclusive cutoff across the latest eligible bearer
  confirmation (bounded by `Conditions` and `SessionNotOnOrAfter`), and `ClientConfig.ReplayCache`
  provides an atomic `Consume(assertionID string, until time.Time) error` hook (`MemoryReplayCache` ships for
  single-node and test use). The Response must have top-level `StatusCode == Success` with no
  nested non-Success `StatusCode`, a `Destination` matching `ACSURL` when present (required when
  signed, SAML Bindings §3.5.5.2), and matching `InResponseTo`. Unsolicited responses are disabled
  by default; even when enabled, `InResponseTo` on Response or `SubjectConfirmationData` is
  rejected while `RejectUnsolicitedResponsesWithInResponseTo` is `true` (default). Clock skew
  defaults to 180 s and is capped at 600 s. Repeated `Attribute/@Name` or `FriendlyName` fails
  with `ErrDuplicateAttributeName` unless `AllowRepeatAttributeName` is enabled.
- **Tests:** `security_test.go::TestProtocolConditionsAuthnStatementAndReplayCache`,
  `security_test.go::TestXSW1Through8Corpus`.

### T14: Signature requirements switched off

- **Attack:** a configuration or environment variable that accepts unsigned assertions.
- **Mitigation:** `WantAssertionsSigned` defaults to `true`; `SecurityConfig.Validate` rejects
  configurations where both `WantAssertionsSigned` and `WantMessagesSigned` are `false`, and
  `ProcessResponseXMLAt` independently refuses any response where neither the Response nor the
  Assertion carried a verified signature. `laravelsaml2.Package.Register` fails closed even before
  endpoints are configured if both flags are `false`.
- **Tests:** `laravelsaml2/adapter_test.go::TestEnvironmentFlagsCannotDisableFailClosedValidation`,
  `fuzz_test.go::FuzzProcessResponseXML`.

### T15: Open redirects and header injection through `RelayState`

- **Attack:** `RelayState=//evil.example`, `\/evil.example`, `javascript:`, `data:`,
  `https://app.example.com@evil.example`, CRLF header injection, `https:evil.example`.
- **Mitigation:** `ValidateRelayState` rejects empty values, inputs over `MaxRelayStateBytes`
  (2,048 bytes, or `MaxBindingRelayStateBytes` = 80 bytes when `SecurityConfig.StrictRelayStateLimit`
  / `SAML2_STRICT_RELAY_STATE_LIMIT=true` or `ValidateRelayStateWithLimit` is used), control
  characters (CR, LF, NUL…), leading or trailing whitespace, and backslashes. A single leading `/`
  is a same-site relative path. Anything else must parse as an absolute `http(s)` URL without
  userinfo whose origin is in the caller's explicit allowlist, returning the normalized URL.
- **Tests:** `security_test.go::TestSLOBindingsZipBombAndRelayState`,
  `fuzz_test.go::FuzzValidateRelayState`.

### T16: Hostile or intercepted IdP metadata and endpoint URLs

- **Attack:** plain-HTTP metadata modified in transit; endpoint `Location="javascript:..."`;
  `https:/host` forms repaired inconsistently across URL parsers; typoed `<md:KeyDescriptor use>`
  becoming a signing key.
- **Mitigation:** the library never fetches remote metadata; obtaining it over an authenticated
  channel is the operator's job. `ParseIDPMetadata` rejects any `Location`/`ResponseLocation` that
  is not an absolute `scheme://host` `http(s)` URL, naming only the field and rule without echoing
  the URL. `<md:KeyDescriptor>` `use` must be `signing`, `encryption`, or absent (both); any other
  value fails closed. `ClientConfig.Validate` requires `https://` for every SP and IdP endpoint
  (plain `http` only for loopback hosts or with `AllowInsecureHTTPEndpoints` /
  `SAML2_ALLOW_INSECURE_HTTP=true`), without userinfo, fragments, backslashes, or whitespace.
- **Tests:** `security_test.go::TestSLOBindingsZipBombAndRelayState`,
  `fuzz_test.go::FuzzParseIDPMetadata`.

### T17: XML injection into generated messages and metadata

- **Attack:** an entity ID, URL, NameID hint, or organization name containing `"><md:Evil/>` or
  illegal XML control characters.
- **Mitigation:** every value written into `AuthnRequest`, `LogoutRequest`, `LogoutResponse`, SP
  metadata, and `<ds:Reference URI>` is checked against the XML 1.0 `Char` production and escaped
  with `escapeXMLAttr` / `escapeXMLText`. `SignEnvelopedXML` locates the root start-tag end with a
  quote-aware scan (skipping `>` inside attributes) and expands self-closing roots before inserting
  `<ds:Signature>`.
- **Tests:** `security_test.go::TestSLOBindingsZipBombAndRelayState`,
  `security_test.go::TestC14NAndXMLDSigHardening`.

### T18: Secret exposure and log injection

- **Attack:** SP private key in logs, `fmt` output, JSON, or error messages; attacker-controlled
  values with CR/LF forging log lines when errors are logged.
- **Mitigation:** `Secret`, `SigningKey`, `X509Certificate`, `ClientConfig`, `SPConfig`,
  `laravelsaml2.Config`, `Assertion`, `laravelsaml2.User`, `laravelsaml2.UserDetails`,
  `ParsedLogoutRequest`, `ParsedLogoutResponse`, `RedirectBindingParams`, `HTTPPostBinding`, and
  request options/results implement `fmt.Stringer`, `fmt.GoStringer`, `fmt.Formatter`,
  `slog.LogValuer`, and `json.Marshaler` with redaction (metadata/IDs/counts/timestamps only —
  never private key material, `NameID`, attribute values, `SessionIndex`, decoded XML, or
  `RelayState`). `Error.Error()` escapes control characters, masks URL userinfo (`***`, preserving
  RFC 3986 `'` in sub-delims), and truncates untrusted values to 256 runes. Key-parsing errors
  never echo input. Note: Go's garbage collector does not guarantee zeroization of copied memory
  buffers or `crypto/rsa`/`crypto/ecdsa` internal key structures.
- **Tests:** `security_test.go::TestRedactionAndSanitization`,
  `laravelsaml2/adapter_test.go::TestConfigLoadsLaravelAndBookStackEnvAndRedactsPrivateKey`.

### T19: Memory safety and dependencies

- **Mitigation:** Pure Go (`CGO_ENABLED=0` compatible) with zero `unsafe`, no OpenSSL, no
  `libxml2`, and no `xmlsec1`. Core protocol, XML parsing, Exclusive C14N, and XML-DSig use the Go
  standard library (`encoding/xml`, `crypto/rsa`, `crypto/ecdsa`, `crypto/x509`, `crypto/subtle`,
  `compress/flate`). Permissive third-party interop dependencies are `github.com/crewjam/saml`
  (BSD-2-Clause), `github.com/beevik/etree` (BSD-2-Clause), and `github.com/russellhaering/goxmldsig`
  (Apache-2.0), wired strictly through `StrictSignatureVerifier` and `Client.CrewjamServiceProvider`
  with `RejectSHA1Signatures: true` and `RejectUnknownConditions: true`. `govulncheck` and
  `staticcheck` run in CI on every commit.

## Application responsibilities (out of scope)

1. **Shared assertion replay cache.** Configure `ClientConfig.ReplayCache` with a shared atomic
   store (for example Redis `SET key 1 NX EXAT <expiresAtUnix>` or a unique-key SQL `INSERT`) in
   multi-instance deployments, or record `Assertion.AssertionID` until `Assertion.ReplayCacheUntil`
   yourself. `MemoryReplayCache` is process-local and intended for single-instance or test use.
2. **Request correlation.** Store `AuthnRequestResult.ID` in a server-side session bound to the
   browser, pass it to `ProcessResponse`, and delete it after one use. Do the same for
   `LogoutRequestResult.ID`.
3. **Raw query strings.** Pass `r.URL.RawQuery` unmodified to the SLS handlers; re-encoded queries
   will not verify.
4. **`RelayState` allowlist.** Pass only origins you control to `ValidateRelayState` /
   `laravelsaml2.IntendedURL`.
5. **Session management and account linking.** Rotate the session ID at login, map users by a
   stable identifier (persistent `NameID` or immutable attribute), and treat assertion attributes
   as IdP-asserted data.
6. **Metadata trust.** Fetch IdP metadata over HTTPS from the IdP you intend to trust, review
   certificate changes, and keep pinned certificates current.
7. **Unsigned SLO.** `WantLogoutRequestsSigned` and `WantLogoutResponsesSigned` default to `true`;
   turning them off allows unauthenticated logout requests.
8. **Key storage.** Keep the SP private key out of logs, crash reports, and version control.

## Residual risks

- XML Encryption is unsupported in `v0.1.0`; IdPs that encrypt assertions fail closed.
- Only Exclusive C14N is accepted for references and `SignedInfo`; IdPs signing with inclusive C14N
  or enveloped-only transforms are rejected fail-closed.
- `Client.CrewjamServiceProvider()` returns `ErrConfiguration` if `WantMessagesSigned` is `true`,
  installs an inert expired sentinel `IDPCertificate` (and omits `KeyDescriptors` on synthetic
  `IDPMetadata`) so `crewjam/saml`'s own detached verifiers (`HTTP-POST-SimpleSign` and
  `HTTP-Redirect`) can never verify and bypass `StrictSignatureVerifier`, and enforces
  `WantAssertionsSigned`, `MetadataValidUntil`, `ReplayCache`, and the single direct-`<Assertion>`
  XSW invariant. `Client.ParseCrewjamHTTPResponse*` / `ParseCrewjamXMLResponse*` additionally
  enforce `MaxPayloadBytes` before form/XML parsing, full-document strict XML validation, and
  opt-in SimpleSign verification strictly against pinned IdP certificates and allowed algorithms.
  Remaining `crewjam/saml` protocol checks use global `saml.MaxClockSkew`; callers who need
  `WantMessagesSigned`, per-client clock skew, strict `Conditions`, and exact `ReplayCacheUntil`
  should use `saml2.Client` / `laravelsaml2.Auth` directly.
- Certificate expiry and revocation are not checked (pinned IdP keys, matching `php-saml`).
- Go's garbage collector may retain copies of private key material in heap memory until reclaimed.

## Fuzzing

Five native Go fuzz targets live in `fuzz_test.go`:
- `FuzzStrictXMLAndC14N` (XML parser + Exclusive C14N fixed-point and limit oracle)
- `FuzzProcessResponseXML` (response verification oracle: unsigned/tampered XML never passes)
- `FuzzParseIDPMetadata` (metadata parser safety and URL scheme invariant)
- `FuzzParseAndVerifyRedirectQuery` (HTTP-Redirect query smuggling, DEFLATE zip-bomb cap, signature oracle)
- `FuzzValidateRelayState` (open-redirect and control-character oracle)
