# Security

Review XML parser hardening, XSW 1–8 defenses, XML-DSig algorithm pinning, `crewjam/saml` hardening, sanitized logging, and caller obligations in `laravel-go-saml2`.

## XML parser hardening

- **No DTD or external entities:** `<!DOCTYPE` and `<!ENTITY` declarations are rejected in any letter
  case (`saml2.ErrDTDForbidden`).
- **No processing instructions:** any processing instruction other than the leading XML declaration
  is rejected (`saml2.ErrProcessingInstructionForbidden`).
- **Unique `ID` attributes:** duplicate values across `ID`, `Id`, `id`, or `xml:id` anywhere in the
  document are rejected (`saml2.ErrDuplicateID`).
- **Namespace well-formedness:** single-pass `encoding/xml.Decoder.RawToken()` rejects duplicate
  attributes, duplicate namespace declarations, undeclared prefixes, and empty prefix bindings
  (`xmlns:p=""`, XML 1.1 only).
- **Comment-splitting defense:** XML comments, processing instructions, or child elements inside
  `<saml:NameID>`, `<saml:AttributeValue>`, `<saml:Issuer>`, `<saml:Audience>`, `<ds:DigestValue>`,
  `<ds:SignatureValue>`, and other identity-bearing text elements are rejected
  (`saml2.ErrCommentSplitting`).
- **Bounded resources:** payloads default to a 256 KiB cap; nesting is limited to 64 levels and
  namespace inheritance to 262,144 bindings before any tree is built; trees are capped at 50,000
  nodes; HTTP-Redirect DEFLATE inflation streams through `io.LimitReader` with a 512 KiB cap
  (`saml2.ErrDecompressionLimitExceeded`); canonical output is capped
  (`saml2.ErrXMLLimitExceeded`).

## XML-DSig and XSW defenses

- **Pinned asymmetric algorithms:** only `RSA-SHA256`, `RSA-SHA384`, `RSA-SHA512`,
  `ECDSA-P256-SHA256`, and `ECDSA-P384-SHA384` with `SHA-256`, `SHA-384`, or `SHA-512` digests are
  accepted. `rsa-sha1`, `sha1`, `hmac-*`, and unknown URIs are rejected.
- **Exact signature shape:** `<ds:Signature>` is accepted only as a direct child of
  `<samlp:Response>` or the single direct-child `<saml:Assertion>`, and must contain exactly
  `<ds:SignedInfo>`, `<ds:SignatureValue>`, and an optional `<ds:KeyInfo>` (no `<ds:Object>`).
  `<ds:SignedInfo>` holds exactly one canonicalization method, signature method, and
  `<ds:Reference>`, whose `URI` must equal `#<target ID>`. The transforms must be exactly
  `enveloped-signature` followed by Exclusive C14N (`xml-exc-c14n#`); XPath, XSLT, and inclusive
  C14N are rejected.
- **XSW 1–8 structural invariant:** a SAML Response must contain exactly one `<saml:Assertion>` in
  the entire document and it must be a direct child of `<samlp:Response>`. Every claim is read from
  that verified `<saml:Assertion>`.
- **Pinned IdP certificates:** `<ds:KeyInfo>` embedded in an incoming signature is ignored.
  Verification always uses the configured `IDPConfig.Certificates` list. RSA keys must be
  2048–8192 significant bits with an odd exponent in `3..2^33` and NULL/absent `rsaEncryption`
  parameters; EC keys must be on-curve P-256 or P-384 uncompressed points, and ECDSA signatures
  must use IEEE P1363 fixed `r || s` encoding (ASN.1 DER signatures are rejected).
- **Constant-time digest comparison** with `crypto/subtle.ConstantTimeCompare`.

## `crewjam/saml` interop hardening

When interoperating with existing [`github.com/crewjam/saml`](https://github.com/crewjam/saml)
callers, `Client.CrewjamServiceProvider()` configures `*crewjamsaml.ServiceProvider` with:

- `RejectSHA1Signatures: true`, `RejectUnknownConditions: true`, and `RejectExpiredIDPMetadata: true`.
- An inert expired sentinel `IDPCertificate` (with omitted signing `KeyDescriptors` in synthetic
  `IDPMetadata`) so `crewjam/saml`'s own detached verifiers (`HTTP-POST-SimpleSign` and
  `HTTP-Redirect`) can never verify any message and bypass `StrictSignatureVerifier`.
- `ReplayCache` wired through an adapter to `ClientConfig.ReplayCache` when configured.
- `StrictSignatureVerifier` wired as `ServiceProvider.SignedElementVerifier`, routing signature
  verification exclusively through `laravel-go-saml2`'s single-pass strict XML parser, Exclusive
  C14N, pinned algorithm/key checks, IdP `MetadataValidUntil` expiry enforcement, XSW
  single-direct-`<Assertion>` invariant, and assertion-signature enforcement (`WantAssertionsSigned`).
- `Client.ParseCrewjamHTTPResponse` / `ParseCrewjamHTTPResponseWithOptions` /
  `ParseCrewjamXMLResponse` enforce `MaxPayloadBytes` before form or XML parsing, run strict
  full-document XML and XSW checks before `etree` allocation, and reject `HTTP-POST-SimpleSign`
  by default unless explicitly enabled via `CrewjamResponseOptions.AllowSimpleSign` (verified
  solely against pinned certificates and `AllowedSignatureAlgorithms`).
- Fail-closed policy check: `CrewjamServiceProvider()` returns `saml2.ErrConfiguration` if
  `WantMessagesSigned` is `true`, because `crewjam/saml` accepts assertion-only signatures when
  the outer Response is unsigned.

For `WantMessagesSigned`, per-client clock skew, strict XML 1.0 §2.3 whitespace validation on
`<saml:Conditions>`, and exact `Assertion.ReplayCacheUntil` computation, use `saml2.Client` or
`laravelsaml2.Auth` directly.

## Protocol checks

- `Issuer`, `Audience` (every `AudienceRestriction`), bearer `SubjectConfirmation` `Recipient`,
  `NotBefore`/`NotOnOrAfter`, `InResponseTo`, `Destination` (required when the Response is signed),
  and `StatusCode` (no non-Success second-level code) are all checked.
- **Authentication evidence:** the verified assertion must carry exactly one direct
  `<saml:AuthnStatement>`, and its `SessionNotOnOrAfter` (when present) must not have passed,
  allowing for the clock skew (`ErrInvalidAuthnStatementCount`, `ErrSessionExpired`).
- **Conditions fail closed:** every child and attribute of `<saml:Conditions>` is inspected.
  `AudienceRestriction`, `OneTimeUse` (validated structurally; actual replay prevention is enforced
  by `ClientConfig.ReplayCache` or the caller), and `ProxyRestriction` are evaluated with strict
  XML 1.0 §2.3 whitespace checks; any unknown condition (including `<saml:Condition xsi:type="...">`),
  unknown attribute, or stray text rejects the assertion (`ErrUnsupportedCondition`, SAML Core
  §2.5.1.1).
- **Clock skew cap:** `SecurityConfig.ClockSkew` defaults to 180 seconds and is capped at 600.
- **Unsolicited responses** are off by default; when enabled, an assertion carrying an
  `InResponseTo` (minted for an SP-initiated login) is still rejected while
  `RejectUnsolicitedResponsesWithInResponseTo` is `true` (default).
- **Repeated attribute names** are rejected (`ErrDuplicateAttributeName`) unless
  `SecurityConfig.AllowRepeatAttributeName` is set, matching `php-saml`.
- **HTTP-Redirect:** signatures are verified over the raw wire query string. Duplicate or
  percent-encoded binding parameter names, `+` in parameter names, lone `SigAlg`/`Signature`, and a
  query carrying both `SAMLRequest` and `SAMLResponse` are rejected. Raw query and per-parameter
  sizes are checked before Base64 decoding or signature verification.
- **Signed logout messages are bound to the SLS endpoint, fresh, and correlated:** a signed
  HTTP-Redirect `LogoutRequest` or `LogoutResponse` requires a configured `SPConfig.SLSURL` and a
  matching `Destination` (SAML Bindings §3.4.5.2), `IssueInstant` must fall within
  `DefaultMaxLogoutAge` (15 minutes) plus clock skew, `ProcessLogoutRequestRedirect*` computes
  `ReplayCacheUntil` and enforces `ClientConfig.ReplayCache` when configured, and
  `ProcessLogoutResponseRedirect*` requires a non-empty `expectedInResponseTo`.
- **IdP metadata keys:** `<md:KeyDescriptor>` `use` must be `signing`, `encryption`, or absent
  (both); any other value rejects the metadata fail-closed.
- **HTTPS endpoints:** every SP and IdP endpoint URL, including those from IdP metadata, must be an
  absolute `https://` URL (plain `http` only for loopback hosts, or with
  `SecurityConfig.AllowInsecureHTTPEndpoints` / `SAML2_ALLOW_INSECURE_HTTP=true`).

## Secrets and logging

- `saml2.Secret`, `SigningKey`, `X509Certificate`, `SPConfig`, `ClientConfig`, and
  `laravelsaml2.Config` redact private key material across `fmt.Stringer`, `fmt.GoStringer`,
  `fmt.Formatter`, `slog.LogValuer`, and `json.Marshaler`; key-parsing errors never echo input.
- `saml2.Error.Error()` escapes control characters, masks URL userinfo (`https://***@host`), and
  truncates untrusted values to 256 runes, preventing log injection. Metadata URL errors name the
  field and rule without echoing the rejected URL.
- `Assertion`, `laravelsaml2.User`, `UserDetails`, `ParsedLogoutRequest`, `ParsedLogoutResponse`,
  `RedirectBindingParams`, `HTTPPostBinding`, and request options/results redact `NameID`,
  attribute values, `SessionIndex`, decoded XML, and `RelayState` from formatted, structured, and
  JSON output.

## Assurance

- 34 fixtures generated by `onelogin/php-saml` 4.6.0 on PHP 8.4 (shared from `laravel-rust-saml2`).
- An XSW 1–8 corpus against both PHP-signed RSA-2048 and Go-signed ECDSA-P256 responses.
- Explicit security tests covering `Client.CrewjamServiceProvider()` and `StrictSignatureVerifier`.
- Five native Go fuzz targets (`fuzz_test.go`) exercising XML/C14N, SAML response verification,
  IdP metadata parsing, HTTP-Redirect query/DEFLATE handling, and `RelayState` validation.

## Caller responsibilities

1. **Assertion replay cache:** configure `ClientConfig.ReplayCache` with a shared atomic store (for
   example Redis `SET key 1 NX EXAT <t>` or a unique-key SQL `INSERT`) in multi-instance
   deployments, or call `Consume(assertion.AssertionID, time.Unix(assertion.ReplayCacheUntil, 0).UTC())`
   yourself. Always use `Assertion.ReplayCacheUntil` directly rather than computing a deadline from
   `NotOnOrAfter`: it covers the latest eligible bearer confirmation (bounded by `Conditions` and
   `SessionNotOnOrAfter`) plus configured clock skew.
2. **Request correlation (`InResponseTo`):** store `AuthnRequestResult.ID` in a server-side session
   bound to the browser, pass it to `ProcessResponse` / `Auth.ACS`, and delete it after one use.
3. **Raw query strings for SLO:** pass `r.URL.RawQuery` unmodified to
   `ProcessLogoutRequestRedirect` / `Auth.SLSRequest` and `ProcessLogoutResponseRedirect` /
   `Auth.SLSResponse`.
4. **RelayState allowlist:** pass your application's trusted origins to `ValidateRelayState` or
   `laravelsaml2.IntendedURL`, and redirect to the returned normalized URL.
5. **Sessions and accounts:** rotate the session ID at login and map users by a stable identifier
   (a persistent `NameID` or immutable attribute) rather than a display name.
6. **Metadata trust:** fetch IdP metadata over HTTPS from the IdP you intend to trust; the library
   does not verify metadata signatures.
7. **Private key hygiene:** never log raw PEM values or commit production private keys.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md) for private disclosure instructions and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy atomic replay-cache, rollover, SLO, signing, and `crewjam/saml` recipes from the [Cookbook](cookbook.md).
- Diagnose `saml2.Error` sentinels and IdP setup issues in [Troubleshooting](troubleshooting.md).
