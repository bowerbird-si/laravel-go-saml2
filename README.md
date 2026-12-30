# laravel-go-saml2

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-saml2/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-saml2/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-saml2) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-saml2/) [![PHP parity: core](https://img.shields.io/badge/parity-core%20%C2%B7%2034%20fixtures-green?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT AND Apache-2.0 AND BSD-2-Clause](https://img.shields.io/badge/licence-MIT%20AND%20Apache--2.0%20AND%20BSD--2--Clause-blue?style=flat)](#status-and-licence) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2): SAML 2.0 Service Provider, Exclusive C14N, strict XML-DSig verification, and Laravel integration. Community package, not affiliated with Laravel.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-saml2
```

```go
package saml2_test

import (
	"fmt"
	"strings"

	"github.com/bowerbird-si/laravel-go-saml2"
)

func Example() {
	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	// Load your pinned IdP X.509 certificate (PEM or Base64 DER; see example_test.go for a synthetic test cert).
	idpCert, err := saml2.ParseX509Certificate(idpCertPEM)
	if err != nil {
		fmt.Println(err)
		return
	}
	idp := saml2.NewIDPConfig(
		"https://idp.example.com/metadata",
		"https://idp.example.com/sso",
		[]*saml2.X509Certificate{idpCert},
	)

	client, err := saml2.NewClient(saml2.NewClientConfig(sp, idp))
	if err != nil {
		fmt.Println(err)
		return
	}

	metadata, err := client.BuildSPMetadata()
	if err != nil {
		fmt.Println(err)
		return
	}

	relayState, err := saml2.ValidateRelayState("/dashboard", []string{"https://sp.example.com"})
	if err != nil {
		fmt.Println(err)
		return
	}
	opts := saml2.DefaultAuthnRequestOptions()
	opts.RelayState = relayState
	opts.RequestID = "_req_example_1"
	login, err := client.BuildAuthnRequest(opts)
	if err != nil {
		fmt.Println(err)
		return
	}

	target, _, _ := strings.Cut(login.RedirectURL, "?")
	fmt.Printf("metadata=%t id=%s target=%s\n", strings.Contains(metadata, "SPSSODescriptor"), login.ID, target)
	// Output: metadata=true id=_req_example_1 target=https://idp.example.com/sso
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [scaler-tech/laravel-saml2](https://github.com/scaler-tech/laravel-saml2) 2.7.2 (commit `765b4bb0c56c`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| core | 15 | 5 | 10 | 0 | 34 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-saml2/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **Algorithm pinning and key bounds:** unconditionally rejects SHA-1 (`rsa-sha1`, `sha1`), symmetric `hmac-*`, unknown algorithms, XPath/XSLT/inclusive-C14N transforms, `<ds:Signature>` schema deviations (`<ds:Object>`, extra or reordered children), RSA keys outside 2048–8192 significant bits, ASN.1 DER ECDSA signatures, and `certFingerprint`-only validation; fails closed when both `WantAssertionsSigned` and `WantMessagesSigned` are disabled.
- **XSW and XML parser hardening:** rejects DTD/entity declarations, non-XML-decl processing instructions, duplicate IDs across `ID`/`Id`/`id`/`xml:id`, empty prefix bindings (`xmlns:p=""`), nesting deeper than 64 levels, quadratic namespace fanout, XML comments inside identity-bearing text elements, and any `<saml:Assertion>` outside the single direct child of `<samlp:Response>`.
- **Response claims and stateless API:** `User.ParseAttributes` returns a map omitting missing attributes instead of mutating properties on the user object, and stateless `Client`/`Auth` omit mutable `getLastMessageId` (callers read returned request/assertion IDs directly).
- **Fail-closed `<saml:Conditions>`:** inspects every child and attribute of `<saml:Conditions>`, evaluates `AudienceRestriction`, `OneTimeUse` (structural check; replay prevention is enforced by `ReplayCache` or the caller), and `ProxyRestriction` with strict XML 1.0 §2.3 whitespace rules, and rejects any unknown condition (including `<saml:Condition xsi:type=...>`) per SAML 2.0 Core §2.5.1.1.
- **Unsolicited responses and `InResponseTo`:** unsolicited (IdP-initiated) responses are disabled by default; even when enabled, an assertion carrying `InResponseTo` is rejected while `RejectUnsolicitedResponsesWithInResponseTo` is `true` (default).
- **Encrypted assertions:** XML Encryption decryption (`<saml:EncryptedAssertion>`, `<saml:EncryptedID>`) is not implemented in `v0.1.0` and fails closed with `ErrEncryptedAssertionUnsupported` / `ErrEncryptedNameIDUnsupported`.
- **HTTPS endpoint validation:** SP and IdP endpoint URLs (including metadata `Location` / `ResponseLocation` parsed by `ParseIDPMetadata`) must be absolute `https://` URLs without userinfo, fragments, or backslashes (plain `http://` is accepted only for loopback hosts or with `AllowInsecureHTTPEndpoints` / `SAML2_ALLOW_INSECURE_HTTP=true`).
- **Signed Single Logout binding:** a signed HTTP-Redirect `LogoutRequest` or `LogoutResponse` requires a configured `SPConfig.SLSURL` and a matching `Destination` (SAML Bindings §3.4.5.2), raw query and per-parameter size checks run before decoding or signature verification, `IssueInstant` freshness and replay-cache cutoffs are enforced, `LogoutResponse` requires a non-empty `expectedInResponseTo`, and non-Redirect SLO bindings fail with `ErrInvalidBinding`.
- **Safe `RelayState` validation:** `ValidateRelayState` rejects empty values, control characters, surrounding whitespace, backslashes, protocol-relative URLs (`//`), non-HTTP(S) schemes, userinfo, and origins outside an explicit allowlist, returning the normalized URL; `laravelsaml2.IntendedURL` treats empty or whitespace-only input as an absent optional redirect (`""`, `nil`) and delegates all non-empty values to `ValidateRelayState`.
- **Laravel for Go adapter:** `./laravelsaml2` integrates with `go.laravel.com v0.7.0` via `laravelsaml2.New()` (`laravel.Package`), registering `Config` (with redacted `Secret` private key and fail-closed partial-config / `SAML2_AUTOLOAD_METADATA` checks), `*saml2.Client`, `*Auth`, and `*Service`. Applications bind their own HTTP routes, dispatch sign-in/sign-out events, and store `InResponseTo` and replay state in their session/cache store rather than shipping Eloquent tenant migrations, Artisan commands, or reading PHP superglobals.

## Installation and configuration

See the [guide](docs/index.md), including [Getting started](docs/getting-started.md), the [Cookbook](docs/cookbook.md), [Security](docs/security.md), [Troubleshooting](docs/troubleshooting.md), and [Migrating from PHP](docs/migrating-from-php.md).

Security design and threat analysis live in [design/threat-model.md](design/threat-model.md) and [SECURITY.md](SECURITY.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-saml2` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
27 tests · 34 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-saml2`](https://github.com/bowerbird-si/laravel-rust-saml2): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [scaler-tech/laravel-saml2](https://github.com/scaler-tech/laravel-saml2) (MIT) and [onelogin/php-saml](https://github.com/SAML-Toolkits/php-saml) (MIT). Interop bridge built with [crewjam/saml](https://github.com/crewjam/saml) (BSD-2-Clause), [beevik/etree](https://github.com/beevik/etree) (BSD-2-Clause), and [russellhaering/goxmldsig](https://github.com/russellhaering/goxmldsig) (Apache-2.0). Upstream licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: `MIT AND Apache-2.0 AND BSD-2-Clause`. See the [MIT licence](LICENSE). See [NOTICE](NOTICE) and [LICENSES/](LICENSES/) for third-party licences.
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
