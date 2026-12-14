# Getting started

Install `laravel-go-saml2`, configure `SAML2_*` environment variables, register `laravelsaml2.New()` in Laravel for Go, and run your first SAML 2.0 login flow.

## Choose a package

| Package | Framework dependency | Use when |
| --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-saml2/laravelsaml2` | `go.laravel.com` v0.3.0 | Adding SAML 2.0 SSO, SLO, and BookStack-style attribute mapping to a Laravel for Go app. |
| `github.com/bowerbird-si/laravel-go-saml2` (`saml2`) | none | Embedding pure-Go SAML 2.0, Exclusive C14N, XML-DSig verification, or hardened `crewjam/saml` interop in any Go service. |

Both packages are pure Go (`CGO_ENABLED=0` compatible) with zero OpenSSL, `libxml2`, or `xmlsec1` C libraries.

## Installation

```sh
go get github.com/bowerbird-si/laravel-go-saml2
```

Import the root package for framework-free usage (`import saml2 "github.com/bowerbird-si/laravel-go-saml2"`) or the Laravel for Go adapter (`import "github.com/bowerbird-si/laravel-go-saml2/laravelsaml2"`).

## Laravel for Go setup

Register `laravelsaml2.New()` in `laravel.Options.Packages` during application bootstrap:

```go
package main

import (
	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-saml2/laravelsaml2"
)

func options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laravelsaml2.New(),
		},
	}
}
```

Configure `SAML2_*` environment variables in `.env`:

```dotenv
SAML2_SP_ENTITYID=https://sp.example.com/saml2/metadata
SAML2_SP_ACS_URL=https://sp.example.com/saml2/acs
SAML2_SP_SLS_URL=https://sp.example.com/saml2/sls
SAML2_IDP_ENTITYID=https://idp.example.com/metadata
SAML2_IDP_SSO=https://idp.example.com/sso
SAML2_IDP_SLO=https://idp.example.com/slo
SAML2_IDP_x509="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
```

| Environment variable | Alias | Default | Purpose |
| --- | --- | --- | --- |
| `SAML2_SP_ENTITYID` | `SAML2_SP_ENTITY_ID` | `""` | Service Provider Entity ID URI. |
| `SAML2_SP_ACS_URL` | — | `""` | SP Assertion Consumer Service HTTPS URL. |
| `SAML2_SP_SLS_URL` | — | unset | Optional SP Single Logout Service HTTPS URL. |
| `SAML2_SP_NAMEID_FORMAT` | — | `persistent` URI | Requested `NameIDFormat` URI. |
| `SAML2_SP_CERT_x509` | `SAML2_SP_x509` | unset | Optional SP signing certificate (PEM or Base64). |
| `SAML2_SP_CERT_PRIVATEKEY` | `SAML2_SP_x509_KEY` | `""` | Optional SP signing private key PEM (redacted `saml2.Secret`). |
| `SAML2_IDP_ENTITYID` | `SAML2_IDP_ENTITY_ID` | `""` | Identity Provider Entity ID URI. |
| `SAML2_IDP_SSO` | `SAML2_IDP_SSO_URL` | `""` | IdP Single Sign-On HTTPS URL. |
| `SAML2_IDP_SLO` | `SAML2_IDP_SLO_URL` | unset | Optional IdP Single Logout HTTPS URL. |
| `SAML2_IDP_SLO_RESPONSE_URL` | — | unset | Optional IdP SLO response HTTPS URL. |
| `SAML2_IDP_CERTS` | `SAML2_IDP_x509` | `[]` | One or more IdP signing X.509 certs (concatenated PEM blocks or comma-separated Base64). |
| `SAML2_WANT_ASSERTIONS_SIGNED` | — | `true` | Require `<saml:Assertion>` XML-DSig signature. |
| `SAML2_WANT_MESSAGES_SIGNED` | — | `false` | Require `<samlp:Response>` XML-DSig signature (at least one signature check must stay `true`). |
| `SAML2_AUTHN_REQUESTS_SIGNED` | — | `false` | Sign outgoing `AuthnRequest` messages (requires SP private key). |
| `SAML2_LOGOUT_REQUESTS_SIGNED` | — | `false` | Sign outgoing `LogoutRequest` messages. |
| `SAML2_LOGOUT_RESPONSES_SIGNED` | — | `false` | Sign outgoing `LogoutResponse` messages. |
| `SAML2_SIGN_METADATA` | — | `false` | Sign generated SP metadata XML. |
| `SAML2_ALLOW_UNSOLICITED_RESPONSES` | — | `false` | Allow IdP-initiated responses without an `InResponseTo` match. |
| `SAML2_ALLOW_INSECURE_HTTP` | — | `false` | Dev-only opt-in for non-loopback `http://` endpoints. |
| `SAML2_STRICT_RELAY_STATE_LIMIT` | — | `false` | Enforce the SAML 2.0 Bindings 80-byte `RelayState` cap (default 2,048 bytes). |
| `SAML2_CLOCK_SKEW_SECONDS` | — | `180` | Allowed clock skew in seconds (hard ceiling `600`). |
| `SAML2_EMAIL_ATTRIBUTE` | — | `"email"` | Assertion attribute carrying the user's email. |
| `SAML2_DISPLAY_NAME_ATTRIBUTES` | — | `"username"` | `\|`-separated attributes joined into display name (e.g. `givenName\|sn`). |
| `SAML2_EXTERNAL_ID_ATTRIBUTE` | — | unset | Optional attribute used as `ExternalID` instead of `NameID`. |
| `SAML2_GROUP_ATTRIBUTE` | — | `"group"` | Assertion attribute carrying group memberships. |
| `SAML2_USER_TO_GROUPS` | — | `false` | Extract groups into `UserDetails.Groups`. |
| `SAML2_REMOVE_FROM_GROUPS` | — | `false` | Application flag for removing groups absent from assertion. |
| `SAML2_IDP_AUTHNCONTEXT` | — | `"true"` | `"true"` (default context), `"false"` (omit), or space-separated URIs. |

When SP and IdP fields are populated, `Package.Register` validates `Config.ToClientConfig()` eagerly and registers `Config`, `*saml2.Client`, `*laravelsaml2.Auth`, and `*laravelsaml2.Service` for lookup via `laravelsaml2.ConfigFrom(ctx)`, `ClientFrom(ctx)`, `AuthFrom(ctx)`, and `ServiceFrom(ctx)`. Partial `SAML2_*` configurations and `SAML2_AUTOLOAD_METADATA=true` fail closed at boot with `saml2.ErrConfiguration`. Note that BookStack aliases `SAML2_SP_x509` and `SAML2_SP_x509_KEY` are alias names only and do not implicitly enable request signing — set `SAML2_AUTHN_REQUESTS_SIGNED=true` and `SAML2_LOGOUT_REQUESTS_SIGNED=true` explicitly when signing outgoing requests.

## Login and ACS flow

1. Generate an `AuthnRequest` with `auth.Login(saml2.DefaultAuthnRequestOptions())`.
2. Persist `login.ID` in the user's server-side session, then redirect the browser to `login.RedirectURL` (or submit `login.PostBinding` via an HTML POST form when `login.Binding == saml2.BindingHTTPPost`).
3. In your `POST /saml2/acs` handler, retrieve and delete the stored request ID, then call `auth.ACS(samlResponseB64, storedRequestID)`.
4. Record `user.Assertion().AssertionID` in a shared atomic replay cache kept at least until `time.Unix(user.Assertion().ReplayCacheUntil, 0).UTC()` (or attach a `saml2.ReplayCache` to `ClientConfig.ReplayCache`), and reject the login if it already exists.
5. Validate `RelayState` with `laravelsaml2.IntendedURL(relayState, []string{"https://sp.example.com"})` before redirecting.

Run the offline quickstart example test (builds SP metadata and an `AuthnRequest` redirect with zero network calls):

```sh
go test -run Example ./...
```

## IdP metadata import

To bootstrap `saml2.IDPConfig` from an Identity Provider metadata XML document:

```go
func loadIDP(xml string) (saml2.IDPConfig, error) {
	meta, err := saml2.ParseIDPMetadata(xml)
	if err != nil {
		return saml2.IDPConfig{}, err
	}
	return saml2.IDPConfigFromMetadata(meta)
}
```

## Single Logout (SLO)

- **SP-initiated logout:** call `auth.Logout(saml2.LogoutRequestOptions{NameID: nameID, SessionIndex: sessionIndex})`, store `result.ID`, and redirect to `result.RedirectURL`. Verify the returning IdP raw query string with `auth.SLSResponse(r.URL.RawQuery, storedLogoutID)`.
- **IdP-initiated logout:** pass `r.URL.RawQuery` unmodified to `auth.SLSRequest(r.URL.RawQuery)`. When `ClientConfig.ReplayCache` is configured, `SLSRequest` atomically records `"LogoutRequest:" + req.ID` until `req.ReplayCacheUntil`; otherwise record it in your shared atomic replay store before terminating the local session, then redirect to `auth.LogoutResponse(req.ID, req.RelayState, "")`'s `RedirectURL`.

## Next steps

- Copy tested ACS replay cache, attribute extraction, cert rollover, SLO, signing, and `crewjam/saml` recipes from the [Cookbook](cookbook.md).
- Review XML parser hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Diagnose `saml2.Error` sentinels and IdP compatibility issues in [Troubleshooting](troubleshooting.md).
- Map `scaler-tech/laravel-saml2` and `onelogin/php-saml` calls in [Migrating from PHP](migrating-from-php.md).
