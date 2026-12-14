package laravelsaml2

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"

	"github.com/bowerbird-si/laravel-go-saml2"
)

const redactedMarker = "[REDACTED]"

// Config holds SAML 2.0 Service Provider settings loaded from SAML2_* environment variables.
//
// Mirrors config/saml2.php in scaler-tech/laravel-saml2 and BookStack's SAML2_* settings.
// Formatting, logging, and JSON marshaling always redact SPPrivateKey and raw certificates.
type Config struct {
	// SPEntityID is the SP Entity ID URI (SAML2_SP_ENTITYID or SAML2_SP_ENTITY_ID).
	SPEntityID string
	// SPACSURL is the SP Assertion Consumer Service URL (SAML2_SP_ACS_URL).
	SPACSURL string
	// SPSLSURL is the optional SP Single Logout Service URL (SAML2_SP_SLS_URL).
	SPSLSURL string
	// SPNameIDFormat is the requested SP NameIDFormat (SAML2_SP_NAMEID_FORMAT).
	SPNameIDFormat string
	// SPX509Cert is the optional SP signing certificate PEM/Base64 (SAML2_SP_CERT_x509 or SAML2_SP_x509).
	SPX509Cert string
	// SPPrivateKey is the optional SP private signing key PEM (SAML2_SP_CERT_PRIVATEKEY or SAML2_SP_x509_KEY).
	SPPrivateKey saml2.Secret

	// IDPEntityID is the IdP Entity ID URI (SAML2_IDP_ENTITYID or SAML2_IDP_ENTITY_ID).
	IDPEntityID string
	// IDPSSOURL is the IdP Single Sign-On URL (SAML2_IDP_SSO or SAML2_IDP_SSO_URL).
	IDPSSOURL string
	// IDPSLOURL is the optional IdP Single Logout URL (SAML2_IDP_SLO or SAML2_IDP_SLO_URL).
	IDPSLOURL string
	// IDPSLOResponseURL is the optional IdP SLO Response URL (SAML2_IDP_SLO_RESPONSE_URL).
	IDPSLOResponseURL string
	// IDPX509Certs holds trusted IdP signing certificates (SAML2_IDP_CERTS or SAML2_IDP_x509).
	IDPX509Certs []string

	// WantAssertionsSigned requires <saml:Assertion> to be signed (SAML2_WANT_ASSERTIONS_SIGNED, default true).
	WantAssertionsSigned bool
	// WantMessagesSigned requires <samlp:Response> to be signed (SAML2_WANT_MESSAGES_SIGNED, default false).
	WantMessagesSigned bool
	// AuthnRequestsSigned signs outgoing AuthnRequest messages (SAML2_AUTHN_REQUESTS_SIGNED, default false).
	AuthnRequestsSigned bool
	// LogoutRequestsSigned signs outgoing LogoutRequest messages (SAML2_LOGOUT_REQUESTS_SIGNED, default false).
	LogoutRequestsSigned bool
	// LogoutResponsesSigned signs outgoing LogoutResponse messages (SAML2_LOGOUT_RESPONSES_SIGNED, default false).
	LogoutResponsesSigned bool
	// WantLogoutRequestsSigned requires incoming LogoutRequest signatures (SAML2_WANT_LOGOUT_REQUESTS_SIGNED, default true).
	WantLogoutRequestsSigned bool
	// WantLogoutResponsesSigned requires incoming LogoutResponse signatures (SAML2_WANT_LOGOUT_RESPONSES_SIGNED, default true).
	WantLogoutResponsesSigned bool
	// SignMetadata signs generated SP metadata (SAML2_SIGN_METADATA, default false).
	SignMetadata bool
	// AllowUnsolicitedResponses permits IdP-initiated responses (SAML2_ALLOW_UNSOLICITED_RESPONSES, default false).
	AllowUnsolicitedResponses bool
	// AllowInsecureHTTP permits plain http:// non-loopback endpoints (SAML2_ALLOW_INSECURE_HTTP, default false).
	AllowInsecureHTTP bool
	// StrictRelayStateLimit enforces the SAML 2.0 Bindings 80-byte RelayState cap (SAML2_STRICT_RELAY_STATE_LIMIT, default false).
	StrictRelayStateLimit bool
	// ClockSkew is the allowed clock skew (SAML2_CLOCK_SKEW_SECONDS, default 180s, max 600s).
	ClockSkew time.Duration

	// LoginRoute is the optional login redirect route (SAML2_LOGIN_URL).
	LoginRoute string
	// LogoutRoute is the optional logout redirect route (SAML2_LOGOUT_URL).
	LogoutRoute string
	// ErrorRoute is the optional error redirect route (SAML2_ERROR_URL).
	ErrorRoute string

	// EmailAttribute names the email assertion attribute (SAML2_EMAIL_ATTRIBUTE, default "email").
	EmailAttribute string
	// DisplayNameAttributes lists attributes joined for display name (SAML2_DISPLAY_NAME_ATTRIBUTES, default ["username"]).
	DisplayNameAttributes []string
	// ExternalIDAttribute optionally overrides NameID for ExternalID (SAML2_EXTERNAL_ID_ATTRIBUTE).
	ExternalIDAttribute string
	// GroupAttribute names the group membership attribute (SAML2_GROUP_ATTRIBUTE, default "group").
	GroupAttribute string
	// UserToGroups extracts group memberships when true (SAML2_USER_TO_GROUPS, default false).
	UserToGroups bool
	// RemoveFromGroups indicates whether absent groups should be removed by the app (SAML2_REMOVE_FROM_GROUPS, default false).
	RemoveFromGroups bool
	// IDPAuthnContext controls RequestedAuthnContext (SAML2_IDP_AUTHNCONTEXT, default "true").
	IDPAuthnContext string

	// ReplayCache optionally wires an atomic assertion ReplayCache into the built Client.
	ReplayCache saml2.ReplayCache
	// ClientConfigOverride optionally replaces env-derived ClientConfig (useful in tests or multi-tenant apps).
	ClientConfigOverride *saml2.ClientConfig
}

// DefaultConfig returns fail-closed SAML 2.0 adapter defaults.
func DefaultConfig() Config {
	return Config{
		SPNameIDFormat:            saml2.NameIDPersistent,
		WantAssertionsSigned:      true,
		WantMessagesSigned:        false,
		WantLogoutRequestsSigned:  true,
		WantLogoutResponsesSigned: true,
		ClockSkew:                 saml2.DefaultClockSkew,
		EmailAttribute:            "email",
		DisplayNameAttributes:     []string{"username"},
		GroupAttribute:            "group",
		IDPAuthnContext:           "true",
	}
}

// ConfigFromEnv loads SAML 2.0 settings from a Laravel config.Env.
func ConfigFromEnv(env *config.Env) (Config, error) {
	cfg := DefaultConfig()
	if err := cfg.readFrom(env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// IsConfigured reports whether minimum SP and IdP settings (or a ClientConfigOverride) are populated.
func (c Config) IsConfigured() bool {
	if c.ClientConfigOverride != nil {
		return true
	}
	return strings.TrimSpace(c.SPEntityID) != "" &&
		strings.TrimSpace(c.SPACSURL) != "" &&
		strings.TrimSpace(c.IDPEntityID) != "" &&
		strings.TrimSpace(c.IDPSSOURL) != "" &&
		len(c.IDPX509Certs) > 0
}

// ToClientConfig translates c into a validated saml2.ClientConfig.
func (c Config) ToClientConfig() (saml2.ClientConfig, error) {
	if c.ClientConfigOverride != nil {
		cfg := *c.ClientConfigOverride
		if cfg.ReplayCache == nil && c.ReplayCache != nil {
			cfg.ReplayCache = c.ReplayCache
		}
		if err := cfg.Validate(); err != nil {
			return saml2.ClientConfig{}, err
		}
		return cfg, nil
	}

	sp := saml2.NewSPConfig(strings.TrimSpace(c.SPEntityID), strings.TrimSpace(c.SPACSURL))
	sp.SLSURL = strings.TrimSpace(c.SPSLSURL)
	if fmtURI := strings.TrimSpace(c.SPNameIDFormat); fmtURI != "" {
		sp.NameIDFormat = fmtURI
	}
	if certRaw := strings.TrimSpace(c.SPX509Cert); certRaw != "" {
		cert, err := saml2.ParseX509Certificate(certRaw)
		if err != nil {
			return saml2.ClientConfig{}, err
		}
		sp.Certificate = cert
	}
	if !c.SPPrivateKey.IsEmpty() {
		key, err := saml2.ParseSigningKeyPEM(c.SPPrivateKey.Value())
		if err != nil {
			return saml2.ClientConfig{}, err
		}
		sp.PrivateKey = key
	}

	idpCerts := make([]*saml2.X509Certificate, 0, len(c.IDPX509Certs))
	for _, rawCert := range c.IDPX509Certs {
		trimmed := strings.TrimSpace(rawCert)
		if trimmed == "" {
			continue
		}
		cert, err := saml2.ParseX509Certificate(trimmed)
		if err != nil {
			return saml2.ClientConfig{}, err
		}
		idpCerts = append(idpCerts, cert)
	}
	if len(idpCerts) == 0 {
		return saml2.ClientConfig{}, &saml2.Error{
			Kind:   saml2.ErrConfiguration,
			Detail: "at least one IdP X.509 certificate must be configured via SAML2_IDP_x509 or SAML2_IDP_CERTS",
		}
	}

	idp := saml2.NewIDPConfig(strings.TrimSpace(c.IDPEntityID), strings.TrimSpace(c.IDPSSOURL), idpCerts)
	idp.SLOURL = strings.TrimSpace(c.IDPSLOURL)
	idp.SLOResponseURL = strings.TrimSpace(c.IDPSLOResponseURL)

	sec := saml2.DefaultSecurityConfig()
	sec.WantAssertionsSigned = c.WantAssertionsSigned
	sec.WantMessagesSigned = c.WantMessagesSigned
	sec.AuthnRequestsSigned = c.AuthnRequestsSigned
	sec.LogoutRequestsSigned = c.LogoutRequestsSigned
	sec.LogoutResponsesSigned = c.LogoutResponsesSigned
	sec.WantLogoutRequestsSigned = c.WantLogoutRequestsSigned
	sec.WantLogoutResponsesSigned = c.WantLogoutResponsesSigned
	sec.SignMetadata = c.SignMetadata
	sec.AllowUnsolicitedResponses = c.AllowUnsolicitedResponses
	sec.AllowInsecureHTTPEndpoints = c.AllowInsecureHTTP
	sec.StrictRelayStateLimit = c.StrictRelayStateLimit
	sec.ClockSkew = c.ClockSkew
	sec.RequestedAuthnContext = parseAuthnContext(c.IDPAuthnContext)
	if sp.PrivateKey != nil {
		sec.SignatureAlgorithm = sp.PrivateKey.DefaultAlgorithm()
	}

	cfg := saml2.NewClientConfig(sp, idp)
	cfg.Security = sec
	cfg.ReplayCache = c.ReplayCache
	if err := cfg.Validate(); err != nil {
		return saml2.ClientConfig{}, err
	}
	return cfg, nil
}

// HasPartialConfig reports whether some SP/IdP or SAML2 security/signing fields are populated
// without a complete configuration (used by Package.Register to fail closed on partial migrations).
func (c Config) HasPartialConfig() bool {
	if c.IsConfigured() {
		return false
	}
	return strings.TrimSpace(c.SPEntityID) != "" ||
		strings.TrimSpace(c.SPACSURL) != "" ||
		strings.TrimSpace(c.SPSLSURL) != "" ||
		strings.TrimSpace(c.SPX509Cert) != "" ||
		!c.SPPrivateKey.IsEmpty() ||
		strings.TrimSpace(c.IDPEntityID) != "" ||
		strings.TrimSpace(c.IDPSSOURL) != "" ||
		strings.TrimSpace(c.IDPSLOURL) != "" ||
		strings.TrimSpace(c.IDPSLOResponseURL) != "" ||
		len(c.IDPX509Certs) > 0 ||
		c.WantMessagesSigned ||
		c.AuthnRequestsSigned ||
		c.LogoutRequestsSigned ||
		c.LogoutResponsesSigned ||
		c.SignMetadata ||
		c.AllowUnsolicitedResponses ||
		c.AllowInsecureHTTP ||
		c.StrictRelayStateLimit ||
		!c.WantAssertionsSigned ||
		!c.WantLogoutRequestsSigned ||
		!c.WantLogoutResponsesSigned ||
		c.ClockSkew != saml2.DefaultClockSkew
}

func (c Config) clone() Config {
	out := c
	out.IDPX509Certs = slices.Clone(c.IDPX509Certs)
	out.DisplayNameAttributes = slices.Clone(c.DisplayNameAttributes)
	if c.ClientConfigOverride != nil {
		copyCfg := c.ClientConfigOverride.Clone()
		out.ClientConfigOverride = &copyCfg
	}
	return out
}

// String returns a redacted representation of c.
func (c Config) String() string {
	return fmt.Sprintf(
		"laravelsaml2.Config{SPEntityID:%q, SPACSURL:%q, SPSLSURL:%q, HasSPCert:%t, SPPrivateKey:%s, IDPEntityID:%q, IDPSSOURL:%q, IDPCertsCount:%d, WantAssertionsSigned:%t, WantMessagesSigned:%t, ClockSkew:%s}",
		sanitizeConfigField(c.SPEntityID), sanitizeConfigField(c.SPACSURL), sanitizeConfigField(c.SPSLSURL),
		strings.TrimSpace(c.SPX509Cert) != "", redactedMarker,
		sanitizeConfigField(c.IDPEntityID), sanitizeConfigField(c.IDPSSOURL), len(c.IDPX509Certs),
		c.WantAssertionsSigned, c.WantMessagesSigned, c.ClockSkew,
	)
}

// GoString returns a redacted Go-syntax representation of c.
func (c Config) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog value.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON encodes only non-sensitive configuration metadata.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		SPEntityID           string `json:"sp_entity_id,omitempty"`
		SPACSURL             string `json:"sp_acs_url,omitempty"`
		SPSLSURL             string `json:"sp_sls_url,omitempty"`
		HasSPCert            bool   `json:"has_sp_cert"`
		SPPrivateKey         string `json:"sp_private_key"`
		IDPEntityID          string `json:"idp_entity_id,omitempty"`
		IDPSSOURL            string `json:"idp_sso_url,omitempty"`
		IDPCertsCount        int    `json:"idp_certs_count"`
		WantAssertionsSigned bool   `json:"want_assertions_signed"`
		WantMessagesSigned   bool   `json:"want_messages_signed"`
		ClockSkewSeconds     int64  `json:"clock_skew_seconds"`
	}{
		sanitizeConfigField(c.SPEntityID), sanitizeConfigField(c.SPACSURL), sanitizeConfigField(c.SPSLSURL),
		strings.TrimSpace(c.SPX509Cert) != "", redactedMarker,
		sanitizeConfigField(c.IDPEntityID), sanitizeConfigField(c.IDPSSOURL), len(c.IDPX509Certs),
		c.WantAssertionsSigned, c.WantMessagesSigned, int64(c.ClockSkew / time.Second),
	})
}

func sanitizeConfigField(raw string) string {
	// Mask URL userinfo if present and strip ASCII control chars before logging/formatting.
	if schemeIdx := strings.Index(raw, "://"); schemeIdx > 0 {
		rest := raw[schemeIdx+3:]
		endAuth := strings.IndexAny(rest, "/?#")
		auth := rest
		suffix := ""
		if endAuth >= 0 {
			auth = rest[:endAuth]
			suffix = rest[endAuth:]
		}
		if at := strings.LastIndexByte(auth, '@'); at >= 0 {
			raw = raw[:schemeIdx+3] + "***@" + auth[at+1:] + suffix
		}
	}
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (c *Config) readFrom(env *config.Env) error {
	if env == nil {
		return nil
	}
	for _, setting := range []struct {
		key    string
		target *string
	}{
		{firstEnv(env, "SAML2_SP_ENTITYID", "SAML2_SP_ENTITY_ID"), &c.SPEntityID},
		{"SAML2_SP_ACS_URL", &c.SPACSURL},
		{"SAML2_SP_SLS_URL", &c.SPSLSURL},
		{"SAML2_SP_NAMEID_FORMAT", &c.SPNameIDFormat},
		{firstEnv(env, "SAML2_SP_CERT_x509", "SAML2_SP_x509"), &c.SPX509Cert},
		{firstEnv(env, "SAML2_IDP_ENTITYID", "SAML2_IDP_ENTITY_ID"), &c.IDPEntityID},
		{firstEnv(env, "SAML2_IDP_SSO", "SAML2_IDP_SSO_URL"), &c.IDPSSOURL},
		{firstEnv(env, "SAML2_IDP_SLO", "SAML2_IDP_SLO_URL"), &c.IDPSLOURL},
		{"SAML2_IDP_SLO_RESPONSE_URL", &c.IDPSLOResponseURL},
		{"SAML2_LOGIN_URL", &c.LoginRoute},
		{"SAML2_LOGOUT_URL", &c.LogoutRoute},
		{"SAML2_ERROR_URL", &c.ErrorRoute},
		{"SAML2_EMAIL_ATTRIBUTE", &c.EmailAttribute},
		{"SAML2_EXTERNAL_ID_ATTRIBUTE", &c.ExternalIDAttribute},
		{"SAML2_GROUP_ATTRIBUTE", &c.GroupAttribute},
		{"SAML2_IDP_AUTHNCONTEXT", &c.IDPAuthnContext},
	} {
		if raw, ok := env.Lookup(setting.key); ok {
			*setting.target = raw
		}
	}

	if raw, ok := env.Lookup(firstEnv(env, "SAML2_SP_CERT_PRIVATEKEY", "SAML2_SP_x509_KEY")); ok {
		c.SPPrivateKey = saml2.NewSecret(raw)
	}
	if raw, ok := env.Lookup(firstEnv(env, "SAML2_IDP_CERTS", "SAML2_IDP_x509")); ok {
		c.IDPX509Certs = splitCertificates(raw)
	}
	if raw, ok := env.Lookup("SAML2_DISPLAY_NAME_ATTRIBUTES"); ok {
		var attrs []string
		for part := range strings.SplitSeq(raw, "|") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				attrs = append(attrs, trimmed)
			}
		}
		c.DisplayNameAttributes = attrs
	}

	for _, b := range []struct {
		key    string
		target *bool
	}{
		{"SAML2_WANT_ASSERTIONS_SIGNED", &c.WantAssertionsSigned},
		{"SAML2_WANT_MESSAGES_SIGNED", &c.WantMessagesSigned},
		{"SAML2_AUTHN_REQUESTS_SIGNED", &c.AuthnRequestsSigned},
		{"SAML2_LOGOUT_REQUESTS_SIGNED", &c.LogoutRequestsSigned},
		{"SAML2_LOGOUT_RESPONSES_SIGNED", &c.LogoutResponsesSigned},
		{"SAML2_WANT_LOGOUT_REQUESTS_SIGNED", &c.WantLogoutRequestsSigned},
		{"SAML2_WANT_LOGOUT_RESPONSES_SIGNED", &c.WantLogoutResponsesSigned},
		{"SAML2_SIGN_METADATA", &c.SignMetadata},
		{"SAML2_ALLOW_UNSOLICITED_RESPONSES", &c.AllowUnsolicitedResponses},
		{"SAML2_ALLOW_INSECURE_HTTP", &c.AllowInsecureHTTP},
		{"SAML2_STRICT_RELAY_STATE_LIMIT", &c.StrictRelayStateLimit},
		{"SAML2_USER_TO_GROUPS", &c.UserToGroups},
		{"SAML2_REMOVE_FROM_GROUPS", &c.RemoveFromGroups},
	} {
		if raw, ok := env.Lookup(b.key); ok {
			val, err := parseEnvBool(raw)
			if err != nil {
				return &saml2.Error{Kind: saml2.ErrConfiguration, Detail: fmt.Sprintf("%s: %s", b.key, err)}
			}
			*b.target = val
		}
	}

	if raw, ok := env.Lookup("SAML2_AUTOLOAD_METADATA"); ok {
		enabled, err := parseEnvBool(raw)
		if err != nil {
			return &saml2.Error{Kind: saml2.ErrConfiguration, Detail: fmt.Sprintf("SAML2_AUTOLOAD_METADATA: %s", err)}
		}
		if enabled {
			return &saml2.Error{
				Kind:   saml2.ErrConfiguration,
				Detail: "SAML2_AUTOLOAD_METADATA is not supported; fetch IdP metadata over HTTPS explicitly and import it via saml2.ParseIDPMetadata or configure SAML2_IDP_ENTITYID, SAML2_IDP_SSO, and SAML2_IDP_CERTS",
			}
		}
	}

	if raw, ok := env.Lookup("SAML2_CLOCK_SKEW_SECONDS"); ok {
		secs, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || secs < 0 || secs > int64(saml2.MaxClockSkew/time.Second) {
			return &saml2.Error{
				Kind:   saml2.ErrConfiguration,
				Detail: "SAML2_CLOCK_SKEW_SECONDS: must be an integer from 0 to 600",
			}
		}
		c.ClockSkew = time.Duration(secs) * time.Second
	}

	return nil
}

func firstEnv(env *config.Env, first string, aliases ...string) string {
	if _, ok := env.Lookup(first); ok {
		return first
	}
	for _, alias := range aliases {
		if _, ok := env.Lookup(alias); ok {
			return alias
		}
	}
	return first
}

func parseEnvBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "(true)":
		return true, nil
	case "0", "false", "no", "off", "(false)":
		return false, nil
	default:
		return false, errors.New("expected a boolean")
	}
}

func splitCertificates(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	const beginMarker = "-----BEGIN CERTIFICATE-----"
	const endMarker = "-----END CERTIFICATE-----"
	if strings.Contains(trimmed, beginMarker) {
		var certs []string
		rest := trimmed
		for {
			start := strings.Index(rest, beginMarker)
			if start < 0 {
				break
			}
			fromStart := rest[start:]
			end := strings.Index(fromStart, endMarker)
			if end < 0 {
				certs = append(certs, fromStart)
				break
			}
			certs = append(certs, fromStart[:end+len(endMarker)])
			rest = fromStart[end+len(endMarker):]
		}
		return certs
	}

	var certs []string
	for part := range strings.SplitSeq(trimmed, ",") {
		if p := strings.TrimSpace(part); p != "" {
			certs = append(certs, p)
		}
	}
	return certs
}

func parseAuthnContext(raw string) saml2.RequestedAuthnContext {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "false") || trimmed == "0" || trimmed == "" {
		return saml2.RequestedAuthnContext{Mode: saml2.RequestedAuthnContextDisabled}
	}
	if strings.EqualFold(trimmed, "true") || trimmed == "1" {
		return saml2.RequestedAuthnContext{Mode: saml2.RequestedAuthnContextDefault}
	}
	contexts := strings.Fields(trimmed)
	if len(contexts) == 0 {
		return saml2.RequestedAuthnContext{Mode: saml2.RequestedAuthnContextDisabled}
	}
	return saml2.RequestedAuthnContext{
		Mode:     saml2.RequestedAuthnContextExact,
		Contexts: contexts,
	}
}
