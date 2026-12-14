package laravelsaml2_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-saml2"
	"github.com/bowerbird-si/laravel-go-saml2/laravelsaml2"
)

func bootApp(t *testing.T, vars map[string]string, pkg laravel.Package) (*laravel.App, error) {
	t.Helper()
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"APP_URL":          "https://sp.example.com",
			"SESSION_DRIVER":   "memory",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
		}).With(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: []laravel.Package{pkg},
	})
	if app != nil {
		t.Cleanup(func() {
			if err := app.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	return app, err
}

func appContext(t *testing.T, vars map[string]string, pkg laravel.Package) context.Context {
	t.Helper()
	app, err := bootApp(t, vars, pkg)
	if err != nil {
		t.Fatalf("bootApp failed: %v", err)
	}
	return app.Context(t.Context())
}

type phpResponseFixture struct {
	Cases []struct {
		ID    string `json:"id"`
		Input struct {
			InResponseTo string `json:"in_response_to"`
		} `json:"input"`
		Expected struct {
			SPEntityID         string `json:"sp_entity_id"`
			SPACSURL           string `json:"sp_acs_url"`
			IDPEntityID        string `json:"idp_entity_id"`
			IDPCertPEM         string `json:"idp_cert_pem"`
			NowUnixSecs        int64  `json:"now_unix_secs"`
			SAMLResponseBase64 string `json:"saml_response_base64"`
			NameID             string `json:"name_id"`
		} `json:"expected"`
	} `json:"cases"`
}

func loadFirstResponseFixture(t *testing.T) phpResponseFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", "fixtures", "response.json"))
	if err != nil {
		t.Fatalf("read response fixture: %v", err)
	}
	var f phpResponseFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal response fixture: %v", err)
	}
	return f
}

func TestConfigLoadsLaravelAndBookStackEnvAndRedactsPrivateKey(t *testing.T) {
	f := loadFirstResponseFixture(t)
	c := f.Cases[0]

	ctx := appContext(t, map[string]string{
		"SAML2_SP_ENTITYID":             c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":              c.Expected.SPACSURL,
		"SAML2_SP_SLS_URL":              "https://sp.example.com/saml2/sls",
		"SAML2_SP_CERT_PRIVATEKEY":      "synthetic-unparsed-secret-marker",
		"SAML2_IDP_ENTITYID":            c.Expected.IDPEntityID,
		"SAML2_IDP_SSO":                 "https://idp.example.com/sso",
		"SAML2_IDP_x509":                c.Expected.IDPCertPEM,
		"SAML2_DISPLAY_NAME_ATTRIBUTES": "givenName|sn",
		"SAML2_USER_TO_GROUPS":          "true",
		"SAML2_GROUP_ATTRIBUTE":         "group",
		"SAML2_CLOCK_SKEW_SECONDS":      "120",
	}, laravelsaml2.New(func(cfg *laravelsaml2.Config) {
		// Clear unparsed marker before validation while still testing Config redaction on a copy.
		if strings.Contains(cfg.String(), "synthetic-unparsed-secret-marker") ||
			strings.Contains(fmt.Sprintf("%#v", cfg), "synthetic-unparsed-secret-marker") ||
			strings.Contains(cfg.LogValue().String(), "synthetic-unparsed-secret-marker") {
			t.Errorf("Config leaked SPPrivateKey in formatting")
		}
		if jb, _ := json.Marshal(cfg); strings.Contains(string(jb), "synthetic-unparsed-secret-marker") {
			t.Errorf("Config leaked SPPrivateKey in JSON: %s", string(jb))
		}
		cfg.SPPrivateKey = saml2.Secret{}
	}))

	cfg := laravelsaml2.ConfigFrom(ctx)
	if !cfg.IsConfigured() {
		t.Fatalf("expected IsConfigured=true")
	}
	if !slices.Equal(cfg.DisplayNameAttributes, []string{"givenName", "sn"}) {
		t.Errorf("DisplayNameAttributes = %v", cfg.DisplayNameAttributes)
	}
	if !cfg.UserToGroups || cfg.ClockSkew.Seconds() != 120 {
		t.Errorf("unexpected cfg: UserToGroups=%t ClockSkew=%s", cfg.UserToGroups, cfg.ClockSkew)
	}
}

func TestServiceProviderRegistersAuthClientAndServiceOnPHPFixture(t *testing.T) {
	f := loadFirstResponseFixture(t)
	// Case 5 (index 5) is resp-multivalued-attributes-and-friendly-names (frank@example.com with groups).
	c := f.Cases[5]

	ctx := appContext(t, map[string]string{
		"SAML2_SP_ENTITY_ID":            c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":              c.Expected.SPACSURL,
		"SAML2_IDP_ENTITY_ID":           c.Expected.IDPEntityID,
		"SAML2_IDP_SSO_URL":             "https://idp.example.com/sso",
		"SAML2_IDP_CERTS":               c.Expected.IDPCertPEM,
		"SAML2_EMAIL_ATTRIBUTE":         "urn:oid:0.9.2342.19200300.100.1.3",
		"SAML2_DISPLAY_NAME_ATTRIBUTES": "givenName|sn",
		"SAML2_GROUP_ATTRIBUTE":         "group",
		"SAML2_USER_TO_GROUPS":          "true",
	}, laravelsaml2.New())

	auth, err := laravelsaml2.AuthFrom(ctx)
	if err != nil {
		t.Fatalf("AuthFrom: %v", err)
	}
	if _, err := laravelsaml2.ClientFrom(ctx); err != nil {
		t.Fatalf("ClientFrom: %v", err)
	}
	meta, err := auth.Metadata()
	if err != nil || !strings.Contains(meta, "SPSSODescriptor") {
		t.Fatalf("Metadata failed: err=%v", err)
	}

	user, err := auth.ACSAt(c.Expected.SAMLResponseBase64, c.Input.InResponseTo, c.Expected.NowUnixSecs)
	if err != nil {
		t.Fatalf("ACSAt failed: %v", err)
	}
	if user.UserID() != "frank@example.com" || user.NameID() != "frank@example.com" {
		t.Errorf("unexpected NameID: %q", user.UserID())
	}
	if !strings.Contains(user.RawSAMLAssertion(), "Assertion") {
		t.Errorf("expected RawSAMLAssertion to contain Assertion XML")
	}
	if !slices.Equal(user.Attribute("group"), []string{"admins", "editors", "readers"}) {
		t.Errorf("unexpected groups: %v", user.Attribute("group"))
	}
	if friendly := user.AttributesWithFriendlyName(); !slices.Equal(friendly["groups"], []string{"admins", "editors", "readers"}) {
		t.Errorf("unexpected friendly attributes: %v", friendly)
	}
	mapped := user.ParseAttributes([][2]string{
		{"mail", "urn:oid:0.9.2342.19200300.100.1.3"},
		{"absent", "urn:oid:0.0.0.0"},
	})
	if !slices.Equal(mapped["mail"], []string{"frank@example.com"}) {
		t.Errorf("unexpected ParseAttributes: %v", mapped)
	}
	if _, exists := mapped["absent"]; exists {
		t.Errorf("expected missing attribute to be omitted from ParseAttributes result")
	}

	svc := laravelsaml2.ServiceFrom(ctx)
	details := svc.ExtractUserDetails(user.Assertion())
	if details.ExternalID != "frank@example.com" || details.Name != "Frank Example" || details.Email != "frank@example.com" {
		t.Errorf("unexpected UserDetails: %+v", details)
	}
	if !slices.Equal(details.Groups, []string{"admins", "editors", "readers"}) {
		t.Errorf("unexpected UserDetails.Groups: %v", details.Groups)
	}

	// Verify User (value & pointer), UserDetails, Auth, and Service redact PII & secrets across fmt, slog, and JSON.
	userVal := *user
	userValJSON, _ := json.Marshal(userVal)
	userPtrJSON, _ := json.Marshal(user)
	authJSON, _ := json.Marshal(auth)
	svcJSON, _ := json.Marshal(svc)
	for _, rendered := range []string{
		user.String(), fmt.Sprintf("%+v", user), fmt.Sprintf("%#v", userVal), userVal.String(), userVal.LogValue().String(),
		string(userValJSON), string(userPtrJSON),
		details.String(), fmt.Sprintf("%+v", details), details.LogValue().String(),
		auth.String(), fmt.Sprintf("%#v", auth), auth.LogValue().String(), string(authJSON),
		svc.String(), fmt.Sprintf("%#v", svc), svc.LogValue().String(), string(svcJSON),
	} {
		if strings.Contains(rendered, "frank@example.com") || strings.Contains(rendered, "Frank Example") || strings.Contains(rendered, "admins") || strings.Contains(rendered, "BEGIN CERTIFICATE") {
			t.Errorf("PII or raw material leaked into %q", rendered)
		}
	}
	if jb, _ := json.Marshal(details); strings.Contains(string(jb), "frank@example.com") {
		t.Errorf("UserDetails leaked PII in JSON: %s", string(jb))
	}

	// Verify dereferenced Service and Auth values redact SPPrivateKey across fmt, slog, and JSON.
	secretCfg := laravelsaml2.DefaultConfig()
	secretCfg.SPPrivateKey = saml2.NewSecret("raw-service-value-private-key-material")
	secretSvcVal := *laravelsaml2.NewService(secretCfg)
	secretSvcJSON, _ := json.Marshal(secretSvcVal)
	for _, rendered := range []string{
		secretSvcVal.String(), fmt.Sprintf("%v", secretSvcVal), fmt.Sprintf("%+v", secretSvcVal),
		fmt.Sprintf("%#v", secretSvcVal), secretSvcVal.LogValue().String(), string(secretSvcJSON),
	} {
		if strings.Contains(rendered, "raw-service-value-private-key-material") {
			t.Errorf("dereferenced Service leaked SPPrivateKey into %q", rendered)
		}
	}

	// Verify ConfigFrom and Service.Config deep-copy ClientConfigOverride slices/pointers.
	cert, _ := saml2.ParseX509Certificate(c.Expected.IDPCertPEM)
	overrideCfg := saml2.NewClientConfig(
		saml2.NewSPConfig(c.Expected.SPEntityID, c.Expected.SPACSURL),
		saml2.NewIDPConfig(c.Expected.IDPEntityID, "https://idp.example.com/sso", []*saml2.X509Certificate{cert}),
	)
	overrideCtx := appContext(t, nil, laravelsaml2.WithClientConfig(overrideCfg))
	cfgCopy := laravelsaml2.ConfigFrom(overrideCtx)
	cfgCopy.ClientConfigOverride.IDP.Certificates[0] = nil
	if laravelsaml2.ConfigFrom(overrideCtx).ClientConfigOverride.IDP.Certificates[0] == nil {
		t.Errorf("ConfigFrom did not deep-copy ClientConfigOverride slices")
	}

	// Safe RelayState validation via IntendedURL.
	safe, err := laravelsaml2.IntendedURL("/books", []string{"https://sp.example.com"})
	if err != nil || safe != "/books" {
		t.Errorf("IntendedURL safe path failed: got=%q err=%v", safe, err)
	}
	if _, err := laravelsaml2.IntendedURL("https://evil.example/phish", []string{"https://sp.example.com"}); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("IntendedURL accepted open redirect: %v", err)
	}
}

func TestEnvironmentFlagsCannotDisableFailClosedValidation(t *testing.T) {
	f := loadFirstResponseFixture(t)
	c := f.Cases[0]

	// 1. Disabling both WantAssertionsSigned and WantMessagesSigned fails at boot.
	if _, err := bootApp(t, map[string]string{
		"SAML2_SP_ENTITYID":            c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":             c.Expected.SPACSURL,
		"SAML2_IDP_ENTITYID":           c.Expected.IDPEntityID,
		"SAML2_IDP_SSO":                "https://idp.example.com/sso",
		"SAML2_IDP_x509":               c.Expected.IDPCertPEM,
		"SAML2_WANT_ASSERTIONS_SIGNED": "false",
		"SAML2_WANT_MESSAGES_SIGNED":   "false",
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration when disabling all signature checks, got %v", err)
	}

	// 2. Non-loopback plain http:// endpoint fails unless SAML2_ALLOW_INSECURE_HTTP=true.
	if _, err := bootApp(t, map[string]string{
		"SAML2_SP_ENTITYID":  c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":   "http://sp.example.com/saml2/acs",
		"SAML2_IDP_ENTITYID": c.Expected.IDPEntityID,
		"SAML2_IDP_SSO":      "https://idp.example.com/sso",
		"SAML2_IDP_x509":     c.Expected.IDPCertPEM,
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for http:// ACS URL, got %v", err)
	}

	// 3. Invalid boolean / clock skew env value fails without echoing raw secret-like env value.
	_, err := bootApp(t, map[string]string{
		"SAML2_CLOCK_SKEW_SECONDS": "secret-bogus-skew",
	}, laravelsaml2.New())
	if !errors.Is(err, saml2.ErrConfiguration) || strings.Contains(err.Error(), "secret-bogus-skew") {
		t.Errorf("expected redacted ErrConfiguration for invalid skew, got %v", err)
	}

	// 4. Unconfigured app boots cleanly and returns ErrConfiguration from AuthFrom/ClientFrom.
	ctx := appContext(t, nil, laravelsaml2.New())
	if _, err := laravelsaml2.AuthFrom(ctx); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for unconfigured AuthFrom, got %v", err)
	}
	if _, err := laravelsaml2.ClientFrom(ctx); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for unconfigured ClientFrom, got %v", err)
	}

	// 5. Private key parse error never echoes key material.
	_, err = bootApp(t, map[string]string{
		"SAML2_SP_ENTITYID":        c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":         c.Expected.SPACSURL,
		"SAML2_IDP_ENTITYID":       c.Expected.IDPEntityID,
		"SAML2_IDP_SSO":            "https://idp.example.com/sso",
		"SAML2_IDP_x509":           c.Expected.IDPCertPEM,
		"SAML2_SP_CERT_PRIVATEKEY": "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYDATA\n-----END PRIVATE KEY-----",
	}, laravelsaml2.New())
	if !errors.Is(err, saml2.ErrInvalidKey) || strings.Contains(err.Error(), "TOPSECRETKEYDATA") {
		t.Errorf("private key error leaked material or wrong kind: %v", err)
	}
}

func TestPartialAndBookStackAutoloadConfigFailClosed(t *testing.T) {
	// Partial SAML2 configuration (e.g. only IdP entity ID set) must fail closed at boot.
	if _, err := bootApp(t, map[string]string{
		"SAML2_IDP_ENTITYID": "https://idp.example.com/metadata",
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for partial SAML2_* configuration, got %v", err)
	}

	// BookStack SAML2_AUTOLOAD_METADATA=true must fail closed rather than leaving SAML unconfigured.
	if _, err := bootApp(t, map[string]string{
		"SAML2_IDP_ENTITYID":      "https://idp.example.com/metadata",
		"SAML2_AUTOLOAD_METADATA": "true",
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for SAML2_AUTOLOAD_METADATA=true, got %v", err)
	}

	// Explicit signing flag alone (e.g. SAML2_SIGN_METADATA=true) must fail closed rather than silently staying unconfigured.
	if _, err := bootApp(t, map[string]string{
		"SAML2_SIGN_METADATA": "true",
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for standalone SAML2_SIGN_METADATA=true, got %v", err)
	}

	// Standalone SAML2_STRICT_RELAY_STATE_LIMIT=true also fails closed as partial config.
	if _, err := bootApp(t, map[string]string{
		"SAML2_STRICT_RELAY_STATE_LIMIT": "true",
	}, laravelsaml2.New()); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration for standalone SAML2_STRICT_RELAY_STATE_LIMIT=true, got %v", err)
	}
}

func TestStrictRelayStateLimitThroughLaravelAdapter(t *testing.T) {
	f := loadFirstResponseFixture(t)
	c := f.Cases[0]

	ctx := appContext(t, map[string]string{
		"SAML2_SP_ENTITY_ID":             c.Expected.SPEntityID,
		"SAML2_SP_ACS_URL":               c.Expected.SPACSURL,
		"SAML2_IDP_ENTITY_ID":            c.Expected.IDPEntityID,
		"SAML2_IDP_SSO_URL":              "https://idp.example.com/sso",
		"SAML2_IDP_CERTS":                c.Expected.IDPCertPEM,
		"SAML2_STRICT_RELAY_STATE_LIMIT": "true",
	}, laravelsaml2.New())

	auth, err := laravelsaml2.AuthFrom(ctx)
	if err != nil {
		t.Fatalf("AuthFrom: %v", err)
	}

	rs80 := "/" + strings.Repeat("a", 79)
	rs81 := "/" + strings.Repeat("a", 80)

	if got, err := auth.IntendedURL(rs80, nil); err != nil || got != rs80 {
		t.Fatalf("auth.IntendedURL(80 bytes) = (%q, %v)", got, err)
	}
	if _, err := auth.IntendedURL(rs81, nil); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Fatalf("expected ErrInvalidRelayState for 81-byte RelayState, got %v", err)
	}
	if _, err := auth.Login(saml2.AuthnRequestOptions{RelayState: rs81}); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Fatalf("expected ErrInvalidRelayState for 81-byte Login RelayState, got %v", err)
	}
}
