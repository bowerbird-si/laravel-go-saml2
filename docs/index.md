# laravel-go-saml2

Go port of `scaler-tech/laravel-saml2` v2.7.2 and `onelogin/php-saml` v4.6.0: pure-Go SAML 2.0 Service Provider, Exclusive C14N, strict XML-DSig verification, and Laravel for Go integration.

The root `saml2` package implements single-pass strict XML parsing, Exclusive Canonicalization (`xml-exc-c14n#`), pinned XML-DSig verification (`RSA-SHA256/384/512` and `ECDSA-P256/P384`), HTTP-Redirect and HTTP-POST bindings, IdP/SP metadata, Single Logout, and a hardened `github.com/crewjam/saml` ServiceProvider bridge with zero C dependencies. The `laravelsaml2` subpackage adds `Config`, `Package`, `Auth`, `User`, and `Service` for Laravel for Go `v0.3.0`, verified against 34 PHP 8.4 fixtures, an XSW 1–8 attack corpus, and 5 native Go fuzz targets.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the module, configure `SAML2_*` variables, and wire your first login and ACS flow | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow tested recipes for ACS replay caches, attributes, cert rollover, SLO, signing, and `crewjam/saml` | [Cookbook](cookbook.md) |
| Review XML hardening, XSW 1–8 defenses, XML-DSig pinning, `crewjam/saml` configuration, and caller obligations | [Security](security.md) |
| Diagnose `saml2.Error` sentinels, SHA-1/C14N rejections, raw SLO queries, and clock skew | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `scaler-tech/laravel-saml2`, `onelogin/php-saml`, and BookStack SAML calls to Go | [Migrating from PHP](migrating-from-php.md) |

## Packages and design documents

- `github.com/bowerbird-si/laravel-go-saml2` (`saml2`) provides `Client`, `ClientConfig`, `SPConfig`, `IDPConfig`, `SecurityConfig`, `ReplayCache`, `MemoryReplayCache`, `X509Certificate`, `SigningKey`, `ParseIDPMetadata`, `ValidateRelayState`, Exclusive C14N, and `StrictSignatureVerifier` / `Client.CrewjamServiceProvider()`.
- `github.com/bowerbird-si/laravel-go-saml2/laravelsaml2` (`laravelsaml2`) provides `Config`, `Package` (`laravel.Package`), `Auth`, `User`, `Service`, `UserDetails`, and context helpers (`ConfigFrom`, `ClientFrom`, `AuthFrom`, `ServiceFrom`).
- Detailed specification, threat model, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
