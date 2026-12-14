# Migrating from PHP

Map `scaler-tech/laravel-saml2` v2.7.2, `onelogin/php-saml` v4.6.0, and BookStack's `Saml2Service` calls to `laravel-go-saml2`.

## API mapping

| PHP (`scaler-tech/laravel-saml2` / `onelogin/php-saml`) | Go (`saml2` / `laravelsaml2`) |
| --- | --- |
| `Slides\Saml2\ServiceProvider` | `laravelsaml2.Package` (`laravelsaml2.New()`) |
| `config/saml2.php` | `laravelsaml2.Config` (`ConfigFromEnv`, `ConfigFrom(ctx)`) |
| `Slides\Saml2\Auth::getMetadata()` | `(*laravelsaml2.Auth).Metadata()` / `(*saml2.Client).BuildSPMetadata()` |
| `OneLogin\Saml2\IdPMetadataParser::parseXML()` | `saml2.ParseIDPMetadata()` / `saml2.ParseIDPMetadataWithOptions()` |
| `Slides\Saml2\Auth::login()` | `(*laravelsaml2.Auth).Login(opts)` |
| `Slides\Saml2\Auth::acs()` | `(*laravelsaml2.Auth).ACS(b64, expectedInResponseTo)` |
| `Slides\Saml2\Saml2User::getUserId()` | `(*laravelsaml2.User).UserID()` |
| `Slides\Saml2\Saml2User::getNameId()` | `(*laravelsaml2.User).NameID()` |
| `Slides\Saml2\Saml2User::getSessionIndex()` | `(*laravelsaml2.User).SessionIndex()` |
| `Slides\Saml2\Saml2User::getRawSamlAssertion()` | `(*laravelsaml2.User).RawSAMLAssertion()` |
| `Slides\Saml2\Saml2User::getAttributes()` | `(*laravelsaml2.User).Attributes()` |
| `Slides\Saml2\Saml2User::getAttribute($name)` | `(*laravelsaml2.User).Attribute(name)` |
| `Slides\Saml2\Saml2User::getAttributesWithFriendlyName()` | `(*laravelsaml2.User).AttributesWithFriendlyName()` |
| `Slides\Saml2\Saml2User::parseAttributes($map)` | `(*laravelsaml2.User).ParseAttributes(mapping)` |
| `Slides\Saml2\Saml2User::getIntendedUrl()` | `laravelsaml2.IntendedURL(relayState, allowedOrigins)` |
| `Slides\Saml2\Auth::logout()` | `(*laravelsaml2.Auth).Logout(opts)` |
| `Slides\Saml2\Auth::sls()` | `(*laravelsaml2.Auth).SLSRequest(rawQuery)` / `SLSResponse(rawQuery, id)` |
| `BookStack\Access\Saml2Service::getUserDetails()` | `(*laravelsaml2.Service).ExtractUserDetails(assertion)` |

## Key differences from PHP

1. **No global PHP superglobals:** Go never reads `$_POST`, `$_GET`, or `$_SERVER`. Pass the
   Base64 `SAMLResponse` string to `ACS` and `r.URL.RawQuery` unmodified to `SLSRequest` /
   `SLSResponse`.
2. **Fail-closed signature defaults:** `WantAssertionsSigned` defaults to `true`, and disabling
   both `WantAssertionsSigned` and `WantMessagesSigned` returns `saml2.ErrConfiguration`.
3. **No SHA-1 or fingerprint-only trust:** `rsa-sha1`, `sha1`, `hmac-*`, and `certFingerprint`
   validation are rejected unconditionally. Configure full X.509 IdP certificates instead.
4. **Strict `InResponseTo` by default:** `AllowUnsolicitedResponses` defaults to `false`. Set it
   to `true` only if you intentionally support IdP-initiated SSO.
5. **No XML Encryption in v0.1.0:** `<saml:EncryptedAssertion>` and `<saml:EncryptedID>` return
   typed errors (`ErrEncryptedAssertionUnsupported`, `ErrEncryptedNameIDUnsupported`).
6. **Validated `RelayState`:** `ValidateRelayState` rejects empty values, protocol-relative URLs,
   non-HTTP(S) schemes, backslashes, control characters, and untrusted hosts.
   `laravelsaml2.IntendedURL` treats empty or whitespace-only input as an absent optional redirect
   (`""`, `nil`) and validates all non-empty values through `ValidateRelayState`.
7. **HTTPS endpoints:** `SAML2_SP_ACS_URL`, `SAML2_SP_SLS_URL`, `SAML2_IDP_SSO`, `SAML2_IDP_SLO`,
   and endpoints parsed by `ParseIDPMetadata` must be absolute `https://` URLs. Plain `http`
   works for loopback hosts; elsewhere set `SAML2_ALLOW_INSECURE_HTTP=true` (or
   `SecurityConfig.AllowInsecureHTTPEndpoints` / `IDPMetadataParseOptions.AllowInsecureHTTPEndpoints`)
   for development only.
8. **Exclusive C14N signatures only:** the IdP must sign with the `enveloped-signature` and
   `xml-exc-c14n#` transforms, which every mainstream IdP does. Inclusive C14N, XPath, and XSLT
   transforms are rejected.
9. **Unsolicited responses carrying `InResponseTo`:** with `AllowUnsolicitedResponses` enabled, PHP
   accepts an assertion issued for another login; Go rejects it while
   `RejectUnsolicitedResponsesWithInResponseTo` is `true` (default).
10. **Fail-closed `<saml:Conditions>`:** unknown conditions (including `<saml:Condition xsi:type=...>`)
    and non-XML-1.0 whitespace are rejected per SAML Core §2.5.1.1.
11. **Repeated attribute names** fail like PHP's default (`AllowRepeatAttributeName = false`); set
    `SecurityConfig.AllowRepeatAttributeName = true` to merge them.
12. **BookStack alias and partial-config behavior:** `SAML2_SP_x509` and `SAML2_SP_x509_KEY` are
    alias names only and do not implicitly enable `SAML2_AUTHN_REQUESTS_SIGNED` or
    `SAML2_LOGOUT_REQUESTS_SIGNED` — set signing flags explicitly. `SAML2_AUTOLOAD_METADATA=true`
    and partial `SAML2_*` configurations fail closed at boot with `ErrConfiguration` instead of
    leaving authentication silently disabled.
13. **Application-owned routes, events, and tenants:** `laravelsaml2` does not install Eloquent
    tenant migrations, Artisan commands, `SignedIn`/`SignedOut` events, mutable `getLastMessageId`,
    or built-in routes. Construct per-tenant `saml2.Client` / `laravelsaml2.Auth` instances from
    your own store, or inject a fixed config with `laravelsaml2.WithClientConfig()`.

## Next steps

- Copy ACS replay cache, attribute extraction, certificate rollover, SLO, and `crewjam/saml` patterns from the [Cookbook](cookbook.md).
- Review XML hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Diagnose `saml2.Error` sentinels and IdP setup issues in [Troubleshooting](troubleshooting.md).
