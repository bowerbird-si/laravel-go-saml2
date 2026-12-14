# laravel-go-saml2 Design Specification

## Scope

`laravel-go-saml2` is a pure-Go SAML 2.0 Service Provider (SP) library and Laravel for Go `v0.3.0`
adapter porting [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2)
`v2.7.2` and [`onelogin/php-saml`](https://github.com/SAML-Toolkits/php-saml) `v4.6.0`.

Core XML parsing, Exclusive XML Canonicalization (`xml-exc-c14n#`), XML-DSig verification and
signing, bindings, metadata, and protocol checks are implemented in pure Go (`CGO_ENABLED=0`
compatible, zero `unsafe`, zero OpenSSL/`libxml2`/`xmlsec1` C libraries). Permissive interop
integration with [`github.com/crewjam/saml`](https://github.com/crewjam/saml) (BSD-2-Clause),
[`github.com/beevik/etree`](https://github.com/beevik/etree) (BSD-2-Clause), and
[`github.com/russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) (Apache-2.0)
is provided through `StrictSignatureVerifier` and `Client.CrewjamServiceProvider()`.

## Package Layout

1. Root module (`github.com/bowerbird-si/laravel-go-saml2`, package `saml2`):
   - Framework-free SAML 2.0 SP engine.
   - Strict XML parser (`xml.go`): single-pass `encoding/xml.Decoder.RawToken()` with size caps,
     lexical pre-scan bounding depth (64) and namespace copies (262,144), DTD/ENTITY rejection,
     processing instruction rejection, document-wide duplicate `ID` detection across
     `ID`/`Id`/`id`/`xml:id`, empty-prefix-binding rejection, and comment-splitting defense via
     `StrictElementText`.
   - Exclusive C14N (`c14n.go`): W3C Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#` and
     `xml-exc-c14n#WithComments`) with `InclusiveNamespaces/@PrefixList` (including `#default`),
     relative namespace URI rejection, depth/output/PrefixList bounds, and linear borrowed scope
     chain.
   - Cryptography (`crypto.go`): Go `crypto/rsa`, `crypto/ecdsa`, `crypto/x509`, `crypto/subtle`,
     and strict ASN.1 DER X.509/SPKI parsing for RSA-SHA256/384/512 (2048–8192 significant bits,
     odd exponent `3..2^33`, NULL/absent params) and ECDSA-P256-SHA256 / ECDSA-P384-SHA384 (IEEE
     P1363 fixed `r || s`, uncompressed on-curve points).
   - XML-DSig (`xmldsig.go`): exact direct-child enveloped signature verification and generation
     (`SignedInfo`, `SignatureValue`, optional `KeyInfo`; one `<ds:Reference URI="#<targetID>">`;
     transforms `[enveloped-signature, exc-c14n]`), pinned IdP certificate rollover ignoring
     `<ds:KeyInfo>`, constant-time digest checks, and quote-aware XML signature insertion.
   - Bindings (`binding.go`): HTTP-Redirect raw DEFLATE (`compress/flate` with bounded
     `io.LimitReader`), Base64, RFC 3986 encoding, raw wire query signature verification per SAML
     2.0 Bindings §3.4.4.1, HTTP-POST payloads, `ValidateRelayState`, and `ValidateEndpointURL`.
   - Metadata (`metadata.go`): SP metadata XML builder with optional signing `KeyDescriptor` and
     enveloped signature, and IdP metadata parser with entity selection, strict `KeyDescriptor`
     `use` checking, and rollover certificates.
   - Protocol (`saml.go`): `Client`, `ReplayCache` / `MemoryReplayCache`, `BuildAuthnRequest`,
     `ProcessResponse*`, `BuildLogoutRequest`, `BuildLogoutResponse*`, and
     `ProcessLogout*Redirect*`.
   - `crewjam/saml` bridge (`crewjam.go`): `StrictSignatureVerifier` implementing
     `crewjam/saml.SignedElementVerifier` and `Client.CrewjamServiceProvider()` wired with
     `RejectSHA1Signatures: true`, `RejectUnknownConditions: true`, and pinned IdP certificates.

2. Laravel for Go adapter (`github.com/bowerbird-si/laravel-go-saml2/laravelsaml2`, package
   `laravelsaml2`):
   - Built on `go.laravel.com v0.3.0`.
   - `Config` and `ConfigFromEnv` with redacted `saml2.Secret` private key, supporting both
     `scaler-tech/laravel-saml2` and BookStack `SAML2_*` environment variables.
   - `Package` (`framework.Package`), `Auth`, `User`, `Service`, `UserDetails`, and context
     accessors (`ConfigFrom`, `ClientFrom`, `AuthFrom`, `ServiceFrom`).

## Non-Goals for v0.1.0

- XML Encryption decryption (`<saml:EncryptedAssertion>`, `<saml:EncryptedID>`): rejected fail
  closed with typed errors rather than falling back to unsigned content.
- Multi-tenant database migrations and built-in HTTP routes/CLI commands: applications bind their
  own routes and construct per-tenant `saml2.Client` instances from their own store.
- SHA-1 algorithms (`rsa-sha1`, `sha1`), symmetric `hmac-*`, and `certFingerprint`-only trust:
  excluded by design.

## Security Design

The threat model, with every mitigation and its tests, is [`threat-model.md`](threat-model.md).
Native Go fuzz targets live in `fuzz_test.go`.
