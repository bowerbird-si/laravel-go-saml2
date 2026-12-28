# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-saml2 v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-saml2@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-saml2 v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-saml2 v0.1.1
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-saml2@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-saml2 v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.1] - 2026-12-15

### Security

- Hardened the `github.com/crewjam/saml` interop path (`crewjam.go`): `CrewjamServiceProvider()` now installs an inert expired sentinel `IDPCertificate` (omitting `KeyDescriptors` from synthetic `IDPMetadata`) so `crewjam/saml`'s own detached verifiers (`HTTP-POST-SimpleSign` and `HTTP-Redirect`) can never verify a message and skip `StrictSignatureVerifier`, wires `LimitRelayStateLength`, and enforces `IDPConfig.MetadataValidUntil` inside `StrictSignatureVerifier` while preserving XML 1.0 character references across `etree` serialization. Added `Client.ParseCrewjamHTTPResponse`, `Client.ParseCrewjamHTTPResponseWithOptions`, `Client.ParseCrewjamXMLResponse`, and `Client.ParseCrewjamXMLResponseWithOptions` to bound `RawQuery` and scan POST forms against `MaxPayloadBytes` before decoding/XML parsing, run full-document strict XML and XSW checks before `etree` allocation, and reject `HTTP-POST-SimpleSign` unless explicitly enabled via `CrewjamResponseOptions.AllowSimpleSign` (verified solely against pinned IdP certificates, `MetadataValidUntil`, and `AllowedSignatureAlgorithms`).
- Added XML 1.0 §2.11 end-of-line normalization (`\r\n` / `\r` -> `\n` across the document including comments) and §3.3.3 lexical attribute-value whitespace normalization (literal `\t`/`\n` -> `0x20` while preserving `&#x9;`/`&#xA;`/`&#xD;`) in `ParseStrictXML` while preserving `XMLDocument.RawInput` and original byte offsets, verified against a PHP / libxml2 C14N differential test suite (`TestXML10LexicalNormalizationDifferential`).
- Added opt-in SAML 2.0 Bindings §§3.4.3 / 3.5.3 80-byte `RelayState` enforcement (`MaxBindingRelayStateBytes`, `ValidateRelayStateWithLimit`, `Client.ValidateRelayState`, `SecurityConfig.StrictRelayStateLimit`, `laravelsaml2.Auth.IntendedURL`, and `SAML2_STRICT_RELAY_STATE_LIMIT`) while preserving `v0.1.0` non-strict behavior by default.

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
