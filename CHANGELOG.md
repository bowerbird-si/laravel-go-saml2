# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- Pure-Go SAML 2.0 Service Provider core (`github.com/bowerbird-si/laravel-go-saml2`, package `saml2`) porting `scaler-tech/laravel-saml2` v2.7.2 and `onelogin/php-saml` v4.6.0, verified against 34 shared PHP 8.4 fixtures, an XSW 1–8 corpus, and 5 native Go fuzz targets.
- Strict single-pass `encoding/xml.Decoder.RawToken()` parser (`ParseStrictXML`) with payload, depth (64), node (50,000), and namespace-copy budgets, O(depth) namespace frame lookups, O(N) text merging, DTD/entity/PI rejection, document-wide duplicate `ID`/`Id`/`id`/`xml:id` detection, empty-prefix-binding rejection, and comment-splitting defense (`StrictElementText`).
- W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#` and `#WithComments`) with `#default` `PrefixList`, relative namespace URI rejection, output budget, and linear borrowed scope chain.
- Strict enveloped XML-DSig verification and signing pinned to `RSA-SHA256/384/512` (2048–8192 significant bits, odd exponent `3..2^33`, NULL/absent `rsaEncryption` parameters) and `ECDSA-P256-SHA256`/`P384-SHA384` (on-curve uncompressed points, IEEE P1363 raw `r || s`), constant-time digest comparison, and per-IdP certificate rollover ignoring `<ds:KeyInfo>`.
- Hardened SAML 2.0 protocol handling: `BuildAuthnRequest` (HTTP-Redirect and HTTP-POST), `ProcessResponse*` with fail-closed `<saml:Conditions>`, `ReplayCache` / `MemoryReplayCache` and `Assertion.ReplayCacheUntil`, `BuildLogoutRequest`, `BuildLogoutResponse*`, `ProcessLogoutRequestRedirect*` (with `IssueInstant` freshness and replay cache support), `ProcessLogoutResponseRedirect*` (requiring `expectedInResponseTo` correlation and freshness), `ParseIDPMetadata*` (HTTPS-by-default), `BuildSPMetadata*`, `ValidateRelayState`, and `ValidateEndpointURL`.
- Hardened `github.com/crewjam/saml` interop via `StrictSignatureVerifier` and `Client.CrewjamServiceProvider()` preserving pinned certificates, signature algorithms, replay cache, and fail-closed policy validation.
- Laravel for Go `v0.3.0` adapter (`github.com/bowerbird-si/laravel-go-saml2/laravelsaml2`) providing `Package` (`laravel.Package`), `Config` (`SAML2_*` Laravel and BookStack env aliases with fail-closed partial-config rejection), `Auth`, `User` (including `RawSAMLAssertion`), `Service`, and `UserDetails`.
- Redacted formatting, structured logging (`slog.LogValuer`), and JSON marshaling across keys, configs, options, assertions, bindings, and adapter types, plus control-char/userinfo-sanitized `*saml2.Error`.
- Complete guide (`docs/`), design spec (`design/SPEC.md`), and threat model (`design/threat-model.md`).

### Migration notes (from PHP `scaler-tech/laravel-saml2` / BookStack)

- `WantAssertionsSigned` defaults to `true` and disabling both `WantAssertionsSigned` and `WantMessagesSigned` fails closed; SHA-1, HMAC, inclusive C14N, and `certFingerprint`-only trust are unconditionally rejected.
- `SAML2_SP_x509` and `SAML2_SP_x509_KEY` are alias names only and do not implicitly enable request signing — set `SAML2_AUTHN_REQUESTS_SIGNED=true` / `SAML2_LOGOUT_REQUESTS_SIGNED=true` explicitly when migrating from BookStack.
- `SAML2_AUTOLOAD_METADATA=true` and partial `SAML2_*` configurations fail closed at boot; fetch IdP metadata over HTTPS explicitly and import with `saml2.ParseIDPMetadata`.
- Applications bind their own HTTP routes, handle sign-in/sign-out events, and persist `InResponseTo` / replay cache state explicitly rather than relying on PHP superglobals or Eloquent tenant migrations.
