# laravel-go-saml2

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-saml2/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-saml2/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://github.com/bowerbird-si/laravel-go-saml2/blob/main/docs/index.md) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2034%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

Go port of [`scaler-tech/laravel-saml2`](https://github.com/scaler-tech/laravel-saml2): SAML 2.0 Service Provider, Exclusive C14N, strict XML-DSig verification, and Laravel integration. Community package, not affiliated with Laravel.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status:** in development, not released yet.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-saml2
```

```go
package saml2_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-saml2"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(saml2.Version != "")
	// Output: true
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [scaler-tech/laravel-saml2](https://github.com/scaler-tech/laravel-saml2) 2.7.2 (commit `765b4bb0c56c`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 15 | 6 | 9 | 0 | 34 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-saml2/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

None yet. Every deliberate difference is listed here, with its reason.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-saml2/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-saml2` | `go.laravel.com` v0.3.0 | v0.3.0 | v0.3.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
20 tests · 34 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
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

Based on [scaler-tech/laravel-saml2](https://github.com/scaler-tech/laravel-saml2). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
