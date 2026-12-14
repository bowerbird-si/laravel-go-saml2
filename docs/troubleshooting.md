# Troubleshooting

Diagnose `saml2.Error` sentinels (`errors.Is`), XML-DSig algorithm and C14N rejections, raw SLO query signatures, certificate rollover, and clock skew.

## `saml2.Error` sentinel reference

Every error returned by `saml2` and `laravelsaml2` wraps one of these sentinels via `*saml2.Error` so callers can match categories with `errors.Is(err, saml2.Err...)`.

| Category | Sentinels | Typical fix |
| --- | --- | --- |
| Configuration | `ErrConfiguration`, `ErrInvalidKey`, `ErrInvalidMetadata`, `ErrSingleLogoutNotSupported` | Check HTTPS URLs, IdP X.509 cert PEM/Base64, non-empty signing policy, `SAML2_IDP_SLO`, and `ClockSkew <= 600s`. |
| XML & limits | `ErrInvalidXML`, `ErrDTDForbidden`, `ErrProcessingInstructionForbidden`, `ErrDuplicateID`, `ErrCommentSplitting`, `ErrXMLLimitExceeded`, `ErrPayloadTooLarge`, `ErrDecompressionLimitExceeded` | Reject malformed/hostile XML; inspect unexpected DTDs, comments in `<NameID>`, or oversized payloads (> 256 KiB / 512 KiB inflated). |
| XML-DSig | `ErrUnsupportedAlgorithm`, `ErrUnsupportedTransform`, `ErrSignatureMissing`, `ErrSignatureStructure`, `ErrDigestMismatch`, `ErrInvalidSignature` | Switch IdP to RSA-SHA256+ or ECDSA-P256/P384 with Exclusive C14N (`xml-exc-c14n#`), and verify `SAML2_IDP_CERTS` includes the active signing cert. |
| Encryption | `ErrEncryptedAssertionUnsupported`, `ErrEncryptedNameIDUnsupported` | Disable XML encryption on the IdP for `v0.1.0` (keep HTTPS + XML-DSig signing enabled). |
| Claims & timing | `ErrStatusNotSuccess`, `ErrInvalidIssuer`, `ErrInvalidDestination`, `ErrInvalidInResponseTo`, `ErrInvalidSubjectConfirmation`, `ErrInvalidAudience`, `ErrAssertionNotYetValid`, `ErrAssertionExpired`, `ErrSessionExpired`, `ErrInvalidAuthnStatementCount`, `ErrUnsupportedCondition`, `ErrMissingAssertion`, `ErrMultipleAssertions`, `ErrDuplicateAttributeName`, `ErrMissingNameID`, `ErrAssertionReplayed` | Align SP/IdP Entity IDs and ACS/SLS URLs, check NTP clock sync, store/pass `InResponseTo`, ensure assertions are not replayed, or inspect `AllowRepeatAttributeName`. |
| Bindings & redirects | `ErrBase64Decode`, `ErrDecompression`, `ErrInvalidBinding`, `ErrInvalidRelayState`, `ErrSigningFailed` | Pass `r.URL.RawQuery` unmodified to SLO helpers and allowlist trusted origins in `ValidateRelayState`. |

## Common symptoms and fixes

### `ErrUnsupportedAlgorithm` (`rsa-sha1` / `sha1`) or `ErrUnsupportedTransform`

- **Cause:** `laravel-go-saml2` rejects deprecated SHA-1 signatures/digests, symmetric `hmac-*`, XPath/XSLT transforms, and inclusive C14N. Only `RSA-SHA256/384/512` and `ECDSA-P256-SHA256`/`P384-SHA384` with `enveloped-signature` + Exclusive C14N (`xml-exc-c14n#`) are accepted.
- **Fix:** Update your Identity Provider's SP configuration to sign assertions (or responses) with `RSA-SHA256` and Exclusive C14N.

### `ErrInvalidSignature` or `ErrDigestMismatch` after an IdP certificate rollover

- **Cause:** Incoming `<ds:KeyInfo>` is intentionally ignored; verification checks only the pinned certificates in `IDPConfig.Certificates` (`SAML2_IDP_CERTS` / `SAML2_IDP_x509`).
- **Fix:** List both the outgoing and incoming IdP certificates in `SAML2_IDP_CERTS` (concatenated PEM blocks or comma-separated Base64) during the rotation window, then remove the retired certificate once rollover finishes.

### `ErrInvalidSignature` on HTTP-Redirect Single Logout (`SLSRequest` or `SLSResponse`)

- **Cause:** Two common reasons:
  1. The HTTP handler decoded `r.URL.Query()` and re-encoded it before calling `SLSRequest` / `SLSResponse`, changing percent-encoding case or parameter order and breaking the raw query signature.
  2. `SAML2_SP_SLS_URL` is unset or does not match the signed message's `Destination` attribute exactly.
- **Fix:** Pass `r.URL.RawQuery` unmodified straight to `auth.SLSRequest(r.URL.RawQuery)` / `auth.SLSResponse(r.URL.RawQuery, logoutID)`, and ensure `SAML2_SP_SLS_URL` matches the exact public HTTPS SLS URL registered at the IdP.

### `ErrConfiguration` when setting `SAML2_WANT_ASSERTIONS_SIGNED=false`

- **Cause:** Disabling both `WantAssertionsSigned` and `WantMessagesSigned` is rejected fail-closed at configuration time so assertions are never accepted unsigned.
- **Fix:** If your IdP signs only the outer `<samlp:Response>` instead of the inner `<saml:Assertion>`, enable message signing before disabling assertion signing:

```dotenv
SAML2_WANT_ASSERTIONS_SIGNED=false
SAML2_WANT_MESSAGES_SIGNED=true
```

### `ErrInvalidInResponseTo` on IdP-initiated SSO

- **Cause:** `AllowUnsolicitedResponses` defaults to `false`. Even when enabled (`SAML2_ALLOW_UNSOLICITED_RESPONSES=true`), an assertion carrying a non-empty `InResponseTo` (minted for an SP-initiated flow) is still rejected by default (`RejectUnsolicitedResponsesWithInResponseTo = true`).
- **Fix:** Prefer SP-initiated SSO with a stored request ID. If you must support true IdP-initiated SSO, set `SAML2_ALLOW_UNSOLICITED_RESPONSES=true` and verify the IdP omits `InResponseTo` on unsolicited assertions.

### `ErrInvalidAudience` or `ErrInvalidDestination` behind a reverse proxy

- **Cause:** The IdP's `<Audience>` or `Destination` uses the public `https://` URL, while `SAML2_SP_ENTITYID` or `SAML2_SP_ACS_URL` was configured with an internal hostname or mismatched trailing slash.
- **Fix:** Set `SAML2_SP_ENTITYID`, `SAML2_SP_ACS_URL`, and `SAML2_SP_SLS_URL` to the exact external HTTPS URIs registered in the IdP, and regenerate SP metadata if needed.

### `ErrDuplicateAttributeName` on login

- **Cause:** The IdP emitted two separate `<saml:Attribute>` elements with the same `Name` (or `FriendlyName`), which fails closed by default (`AllowRepeatAttributeName = false`).
- **Fix:** Merge repeated attributes on `SecurityConfig`:

```go
clientCfg.Security.AllowRepeatAttributeName = true
```

### `ErrConfiguration` for `http://` URLs during local development

- **Cause:** All SP and IdP endpoints must use `https://` by default (plain `http://` is automatically accepted only on loopback hosts such as `localhost` / `127.0.0.1` / `[::1]`).
- **Fix:** Use `http://localhost:...` for local tests, or set `SAML2_ALLOW_INSECURE_HTTP=true` exclusively in isolated non-production environments.

### `ErrAssertionExpired`, `ErrAssertionNotYetValid`, or `ErrSessionExpired`

- **Cause:** Server clocks drifted apart beyond `ClockSkew` (default 180 seconds, hard max 600 seconds), or the IdP issued a very short `SessionNotOnOrAfter`.
- **Fix:** Sync server time via NTP, or adjust `SAML2_CLOCK_SKEW_SECONDS` within `0..600`.

## Next steps

- Copy complete ACS replay cache, rollover, SLO, signing, and `crewjam/saml` recipes from the [Cookbook](cookbook.md).
- Review XML hardening, XSW 1–8 defenses, and caller obligations in [Security](security.md).
- Map `scaler-tech/laravel-saml2` and `onelogin/php-saml` differences in [Migrating from PHP](migrating-from-php.md).
