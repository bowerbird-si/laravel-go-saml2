# Cookbook

Tested recipes for ACS replay caches, BookStack attribute mapping, IdP certificate rollover, Single Logout, SP signing, multi-tenant SAML, and hardened `crewjam/saml` interop. Every snippet below is compiled and verified in [`laravelsaml2/cookbook_test.go`](../laravelsaml2/cookbook_test.go).

## 1. Complete SP-initiated login and ACS handler with atomic replay cache

**Goal:** Correlate `InResponseTo` through the user's browser session, verify the SAML Response, block assertion replay with an atomic cache using `ReplayCacheUntil`, and validate `RelayState` against an explicit origin allowlist.

```go
func beginSSO(
	auth *laravelsaml2.Auth,
	requestedReturnPath string,
	saveRequestID func(string),
) (saml2.AuthnRequestResult, error) {
	safeRelay, err := saml2.ValidateRelayState(requestedReturnPath, []string{"https://sp.example.com"})
	if err != nil {
		return saml2.AuthnRequestResult{}, err
	}
	opts := saml2.DefaultAuthnRequestOptions()
	opts.RelayState = safeRelay

	login, err := auth.Login(opts)
	if err != nil {
		return saml2.AuthnRequestResult{}, err
	}
	saveRequestID(login.ID)
	// When login.Binding == saml2.BindingHTTPPost, render an auto-submitting POST form using
	// login.PostBinding (ActionURL, FieldName, SAMLMessage, RelayState); otherwise redirect to login.RedirectURL.
	return login, nil
}

func completeACS(
	auth *laravelsaml2.Auth,
	samlResponseB64 string,
	relayState string,
	takeRequestID func() string,
	replayCache saml2.ReplayCache,
) (*laravelsaml2.User, string, error) {
	// Consume the saved AuthnRequest ID before verifying so it can never be reused.
	expectedID := takeRequestID()
	if expectedID == "" {
		return nil, "", &saml2.Error{Kind: saml2.ErrInvalidInResponseTo, Detail: "missing stored AuthnRequest ID"}
	}

	user, err := auth.ACS(samlResponseB64, expectedID)
	if err != nil {
		return nil, "", err
	}
	assertion := user.Assertion()

	// Always expire the replay key at or after assertion.ReplayCacheUntil
	// (for example Redis SET saml:jti:<id> 1 NX EXAT <ReplayCacheUntil>).
	until := time.Unix(assertion.ReplayCacheUntil, 0).UTC()
	if err := replayCache.Consume(assertion.AssertionID, until); err != nil {
		return nil, "", err
	}

	redirectTo, err := laravelsaml2.IntendedURL(relayState, []string{"https://sp.example.com"})
	if err != nil {
		return nil, "", err
	}
	if redirectTo == "" {
		redirectTo = "/"
	}
	return user, redirectTo, nil
}
```

You can also attach your `saml2.ReplayCache` implementation directly to `ClientConfig.ReplayCache` so `ProcessResponse*` and `Auth.ACS*` enforce replay protection automatically.

**Pitfalls:**
- Always use `assertion.ReplayCacheUntil` verbatim rather than computing your own cutoff from `NotOnOrAfter`, because `ReplayCacheUntil` accounts for multiple eligible bearer confirmations, `Conditions`, `SessionNotOnOrAfter`, and configured clock skew.
- Rotate the local application session ID after sign-in completes to prevent session fixation.

## 2. Extract mapped user details and groups with `laravelsaml2.Service`

**Goal:** Map OID or friendly SAML attributes into `ExternalID`, composite `Name`, `Email`, and `Groups` using `laravelsaml2.Service` (BookStack style) or `User.ParseAttributes`.

```go
func mapUser(service *laravelsaml2.Service, user *laravelsaml2.User) laravelsaml2.UserDetails {
	// Uses SAML2_EMAIL_ATTRIBUTE, SAML2_DISPLAY_NAME_ATTRIBUTES (e.g. "givenName|sn"),
	// SAML2_EXTERNAL_ID_ATTRIBUTE, and SAML2_GROUP_ATTRIBUTE when SAML2_USER_TO_GROUPS=true.
	details := service.ExtractUserDetails(user.Assertion())

	// Or pull explicit SAML attributes into a property map directly:
	_ = user.ParseAttributes([][2]string{
		{"email", "urn:oid:0.9.2342.19200300.100.1.3"},
		{"department", "department"},
	})

	return details
}
```

**How it works:**
- `User`, `UserDetails`, and `saml2.Assertion` implement redacted `String`, `GoString`, `Format`, `LogValue`, and `MarshalJSON` methods (printing metadata, counts, and timestamps only — never `NameID`, email, or attribute values).

## 3. Zero-downtime IdP certificate rollover and metadata import

**Goal:** Trust both the active and upcoming IdP signing certificates during a scheduled key rotation, either via `SAML2_IDP_CERTS` or by refreshing `IDPConfig` from HTTPS IdP metadata XML.

```dotenv
# Concatenate multiple PEM blocks (or pass comma-separated Base64 certs):
SAML2_IDP_CERTS="-----BEGIN CERTIFICATE-----
...current-cert...
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
...next-cert...
-----END CERTIFICATE-----"
```

Or bootstrap directly from IdP metadata XML fetched over HTTPS from your configured metadata URL:

```go
func authFromIDPMetadata(idpMetadataXML string) (*laravelsaml2.Auth, error) {
	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	parsed, err := saml2.ParseIDPMetadata(idpMetadataXML)
	if err != nil {
		return nil, err
	}
	idp, err := saml2.IDPConfigFromMetadata(parsed)
	if err != nil {
		return nil, err
	}
	return laravelsaml2.NewAuthFromConfig(saml2.NewClientConfig(sp, idp))
}
```

**Pitfalls:**
- `ParseIDPMetadata` does not fetch remote URLs or verify XML-DSig metadata signatures; fetch metadata exclusively over HTTPS from the trusted IdP URL.
- Any `<md:KeyDescriptor use="...">` with a value other than `signing` or `encryption` rejects the metadata fail-closed.

## 4. SP-initiated and IdP-initiated Single Logout (SLO)

**Goal:** Handle both directions of HTTP-Redirect Single Logout while verifying signatures over the unmodified raw HTTP query string (`r.URL.RawQuery`).

```go
func startSPLogout(
	auth *laravelsaml2.Auth,
	nameID string,
	sessionIndex string,
	saveLogoutID func(string),
) (string, error) {
	result, err := auth.Logout(saml2.LogoutRequestOptions{
		NameID:       nameID,
		SessionIndex: sessionIndex,
		RelayState:   "/signed-out",
	})
	if err != nil {
		return "", err
	}
	saveLogoutID(result.ID)
	return result.RedirectURL, nil
}

func finishSPLogout(auth *laravelsaml2.Auth, rawHTTPQuery, expectedLogoutID string) error {
	// Pass r.URL.RawQuery unmodified (never re-serialized url.Values) and the stored LogoutRequestResult.ID.
	_, err := auth.SLSResponse(rawHTTPQuery, expectedLogoutID)
	return err
}

func handleIDPLogout(auth *laravelsaml2.Auth, rawHTTPQuery string, replayCache saml2.ReplayCache) (string, error) {
	req, err := auth.SLSRequest(rawHTTPQuery)
	if err != nil {
		return "", err
	}
	// If ClientConfig.ReplayCache is already configured on auth.Client(), SLSRequest has already
	// atomically consumed "LogoutRequest:" + req.ID. Only call replayCache.Consume here when using
	// a stateless client (ClientConfig.ReplayCache == nil) to avoid double-consuming the same cache.
	if auth.Client().Config().ReplayCache == nil && replayCache != nil {
		if err := replayCache.Consume("LogoutRequest:"+req.ID, time.Unix(req.ReplayCacheUntil, 0).UTC()); err != nil {
			return "", err
		}
	}
	resp, err := auth.LogoutResponse(req.ID, req.RelayState, "")
	if err != nil {
		return "", err
	}
	return resp.RedirectURL, nil
}
```

**Pitfalls:**
- Signed HTTP-Redirect SLO requires `SPConfig.SLSURL` (`SAML2_SP_SLS_URL`) to be configured and to match the incoming message's `Destination` attribute exactly.
- `SLSResponse` requires a non-empty `expectedLogoutID`, and both `SLSRequest` and `SLSResponse` enforce `IssueInstant` freshness (`DefaultMaxLogoutAge` + clock skew).
- Only HTTP-Redirect SLO is supported in `v0.1.0`; configuring a POST-only IdP SLO binding returns `saml2.ErrInvalidBinding`.

## 5. Sign outgoing `AuthnRequest`, SLO, and SP metadata with an SP key

**Goal:** Attach an SP X.509 certificate and RSA/ECDSA private key so outgoing requests and published SP metadata are signed.

```go
func buildSignedSP(spCertPEM, spKeyPEM, idpCertPEM string) (*laravelsaml2.Auth, error) {
	spCert, err := saml2.ParseX509Certificate(spCertPEM)
	if err != nil {
		return nil, err
	}
	key, err := saml2.ParseSigningKeyPEM(spKeyPEM)
	if err != nil {
		return nil, err
	}
	idpCert, err := saml2.ParseX509Certificate(idpCertPEM)
	if err != nil {
		return nil, err
	}

	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	sp.SLSURL = "https://sp.example.com/saml2/sls"
	sp.Certificate = spCert
	sp.PrivateKey = key

	idp := saml2.NewIDPConfig(
		"https://idp.example.com/metadata",
		"https://idp.example.com/sso",
		[]*saml2.X509Certificate{idpCert},
	)

	cfg := saml2.NewClientConfig(sp, idp)
	cfg.Security.SignatureAlgorithm = key.DefaultAlgorithm()
	cfg.Security.AuthnRequestsSigned = true
	cfg.Security.LogoutRequestsSigned = true
	cfg.Security.LogoutResponsesSigned = true
	cfg.Security.SignMetadata = true

	return laravelsaml2.NewAuthFromConfig(cfg)
}
```

## 6. Multi-tenant SAML, deterministic clock tests, and `crewjam/saml` interop

**Goal:** Build isolated `laravelsaml2.Auth` instances per tenant, verify assertions deterministically in tests with `ACSAt`, or bridge to a hardened `*crewjam/saml.ServiceProvider`.

```go
func verifyTenantResponseAt(
	tenantConfig saml2.ClientConfig,
	samlResponseB64 string,
	expectedRequestID string,
	fixedUnixSecs int64,
) (*laravelsaml2.User, error) {
	auth, err := laravelsaml2.NewAuthFromConfig(tenantConfig)
	if err != nil {
		return nil, err
	}
	return auth.ACSAt(samlResponseB64, expectedRequestID, fixedUnixSecs)
}

func hardenedCrewjamSP(client *saml2.Client) (*crewjamsaml.ServiceProvider, error) {
	// Pre-wired with StrictSignatureVerifier, pinned IdP certs,
	// RejectSHA1Signatures: true, and RejectUnknownConditions: true.
	return client.CrewjamServiceProvider()
}
```

In Laravel for Go tests, inject a prebuilt client configuration with `laravelsaml2.WithClientConfig(clientCfg)` without mutating environment variables.
