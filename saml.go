package saml2

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SPConfig holds Service Provider identity, endpoints, and optional signing credentials.
type SPConfig struct {
	// EntityID is the SP entityID URI.
	EntityID string
	// ACSURL is the Assertion Consumer Service endpoint URL.
	ACSURL string
	// ACSBinding is the ACS binding URI (defaults to BindingHTTPPost).
	ACSBinding string
	// SLSURL is the optional Single Logout Service endpoint URL.
	SLSURL string
	// SLSBinding is the SLS binding URI (defaults to BindingHTTPRedirect).
	SLSBinding string
	// NameIDFormat is the requested NameIDFormat URI (defaults to NameIDPersistent).
	NameIDFormat string
	// Certificate is the optional SP X.509 signing certificate.
	Certificate *X509Certificate
	// PrivateKey is the optional SP private signing key (redacted in all formatting/logging).
	PrivateKey *SigningKey
}

// NewSPConfig creates an SPConfig with required entityID and acsURL and standard SAML 2.0 defaults.
func NewSPConfig(entityID, acsURL string) SPConfig {
	return SPConfig{
		EntityID:     entityID,
		ACSURL:       acsURL,
		ACSBinding:   BindingHTTPPost,
		SLSBinding:   BindingHTTPRedirect,
		NameIDFormat: NameIDPersistent,
	}
}

// Validate checks that required SP fields are present and contain only XML-valid characters.
func (sp SPConfig) Validate() error {
	if strings.TrimSpace(sp.EntityID) == "" {
		return newError(ErrConfiguration, "SP EntityID must not be empty")
	}
	if strings.TrimSpace(sp.ACSURL) == "" {
		return newError(ErrConfiguration, "SP ACSURL must not be empty")
	}
	for _, pair := range [][2]string{
		{"sp.entity_id", sp.EntityID},
		{"sp.acs_url", sp.ACSURL},
		{"sp.acs_binding", sp.ACSBinding},
		{"sp.sls_url", sp.SLSURL},
		{"sp.sls_binding", sp.SLSBinding},
		{"sp.name_id_format", sp.NameIDFormat},
	} {
		if err := ensureXMLChars(pair[0], pair[1]); err != nil {
			return err
		}
	}
	return nil
}

// String returns a redacted representation of sp.
func (sp SPConfig) String() string {
	return fmt.Sprintf("saml2.SPConfig{EntityID:%q, ACSURL:%q, HasCert:%t, HasPrivateKey:%t}",
		sanitizeUntrusted(sp.EntityID), sanitizeUntrusted(sp.ACSURL), sp.Certificate != nil, sp.PrivateKey != nil)
}

// GoString returns a redacted Go-syntax representation of sp.
func (sp SPConfig) GoString() string { return sp.String() }

// Format writes the redacted representation for every fmt verb.
func (sp SPConfig) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, sp.String()) }

// LogValue returns a redacted slog value.
func (sp SPConfig) LogValue() slog.Value { return slog.StringValue(sp.String()) }

// MarshalJSON encodes only non-sensitive SP configuration metadata.
func (sp SPConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		EntityID      string `json:"entity_id"`
		ACSURL        string `json:"acs_url"`
		SLSURL        string `json:"sls_url,omitempty"`
		HasCert       bool   `json:"has_cert"`
		HasPrivateKey bool   `json:"has_private_key"`
	}{sanitizeUntrusted(sp.EntityID), sanitizeUntrusted(sp.ACSURL), sanitizeUntrusted(sp.SLSURL), sp.Certificate != nil, sp.PrivateKey != nil})
}

// IDPConfig holds Identity Provider identity, endpoints, and pinned X.509 verification certificates.
// Supports multiple certificates for zero-downtime IdP certificate rollover; fingerprint-only
// validation (certFingerprint) is intentionally excluded.
type IDPConfig struct {
	// EntityID is the IdP entityID URI.
	EntityID string
	// SSOURL is the IdP Single Sign-On endpoint URL.
	SSOURL string
	// SSOBinding is the IdP SSO binding URI (defaults to BindingHTTPRedirect).
	SSOBinding string
	// SLOURL is the optional IdP Single Logout endpoint URL.
	SLOURL string
	// SLOResponseURL is the optional IdP Single Logout ResponseLocation URL (falls back to SLOURL).
	SLOResponseURL string
	// SLOBinding is the IdP SLO binding URI (defaults to BindingHTTPRedirect).
	SLOBinding string
	// Certificates holds trusted IdP signing X.509 certificates (rollover supported; non-empty).
	Certificates []*X509Certificate
	// MetadataValidUntil optionally records the earliest validUntil timestamp from imported IdP metadata.
	MetadataValidUntil *time.Time
}

// String returns a redacted representation of idp.
func (idp IDPConfig) String() string {
	return fmt.Sprintf("saml2.IDPConfig{EntityID:%q, SSOURL:%q, SLOURL:%q, CertsCount:%d}",
		sanitizeUntrusted(idp.EntityID), sanitizeUntrusted(idp.SSOURL), sanitizeUntrusted(idp.SLOURL), len(idp.Certificates))
}

// GoString returns a redacted Go-syntax representation of idp.
func (idp IDPConfig) GoString() string { return idp.String() }

// Format writes the redacted representation for every fmt verb.
func (idp IDPConfig) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, idp.String()) }

// LogValue returns a redacted slog value.
func (idp IDPConfig) LogValue() slog.Value { return slog.StringValue(idp.String()) }

// MarshalJSON encodes only non-sensitive IdP configuration metadata.
func (idp IDPConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		EntityID       string `json:"entity_id"`
		SSOURL         string `json:"sso_url"`
		SLOURL         string `json:"slo_url,omitempty"`
		SLOResponseURL string `json:"slo_response_url,omitempty"`
		CertsCount     int    `json:"certs_count"`
	}{
		sanitizeUntrusted(idp.EntityID), sanitizeUntrusted(idp.SSOURL),
		sanitizeUntrusted(idp.SLOURL), sanitizeUntrusted(idp.SLOResponseURL),
		len(idp.Certificates),
	})
}

// NewIDPConfig creates an IDPConfig with required entityID, ssoURL, and pinned certificates.
func NewIDPConfig(entityID, ssoURL string, certificates []*X509Certificate) IDPConfig {
	return IDPConfig{
		EntityID:     entityID,
		SSOURL:       ssoURL,
		SSOBinding:   BindingHTTPRedirect,
		SLOBinding:   BindingHTTPRedirect,
		Certificates: slices.Clone(certificates),
	}
}

// IDPConfigFromMetadata constructs an IDPConfig from parsed IDPMetadata.
func IDPConfigFromMetadata(meta *IDPMetadata) (IDPConfig, error) {
	if meta == nil {
		return IDPConfig{}, newError(ErrInvalidMetadata, "IdP metadata is nil")
	}
	if meta.SSOService == nil {
		return IDPConfig{}, newError(ErrInvalidMetadata, "IdP metadata does not declare any SingleSignOnService")
	}
	if len(meta.SigningCertificates) == 0 {
		return IDPConfig{}, newError(ErrInvalidMetadata, "IdP metadata does not declare any signing X.509 certificate")
	}
	cfg := IDPConfig{
		EntityID:     meta.EntityID,
		SSOURL:       meta.SSOService.Location,
		SSOBinding:   meta.SSOService.Binding,
		SLOBinding:   BindingHTTPRedirect,
		Certificates: slices.Clone(meta.SigningCertificates),
	}
	if meta.SLOService != nil {
		cfg.SLOURL = meta.SLOService.Location
		cfg.SLOResponseURL = meta.SLOService.ResponseLocation
		cfg.SLOBinding = meta.SLOService.Binding
	}
	if meta.ValidUntil != nil {
		vu := meta.ValidUntil.UTC()
		cfg.MetadataValidUntil = &vu
	}
	return cfg, nil
}

// Validate checks that required IdP fields and at least one non-nil X.509 certificate are configured.
func (idp IDPConfig) Validate() error {
	if strings.TrimSpace(idp.EntityID) == "" {
		return newError(ErrConfiguration, "IdP EntityID must not be empty")
	}
	if strings.TrimSpace(idp.SSOURL) == "" {
		return newError(ErrConfiguration, "IdP SSOURL must not be empty")
	}
	validCerts := 0
	for _, c := range idp.Certificates {
		if c != nil {
			validCerts++
		}
	}
	if validCerts == 0 {
		return newError(ErrConfiguration, "IdP Certificates must contain at least one X.509 certificate")
	}
	for _, pair := range [][2]string{
		{"idp.entity_id", idp.EntityID},
		{"idp.sso_url", idp.SSOURL},
		{"idp.slo_url", idp.SLOURL},
		{"idp.slo_response_url", idp.SLOResponseURL},
	} {
		if err := ensureXMLChars(pair[0], pair[1]); err != nil {
			return err
		}
	}
	if idp.SSOBinding != "" && idp.SSOBinding != BindingHTTPRedirect && idp.SSOBinding != BindingHTTPPost {
		return newErrorf(ErrInvalidBinding, "unsupported IdP SSOBinding %q", idp.SSOBinding)
	}
	if idp.SLOURL != "" && idp.SLOBinding != "" && idp.SLOBinding != BindingHTTPRedirect && idp.SLOBinding != BindingHTTPPost {
		return newErrorf(ErrInvalidBinding, "unsupported IdP SLOBinding %q", idp.SLOBinding)
	}
	return nil
}

// RequestedAuthnContextMode configures how <samlp:RequestedAuthnContext> is emitted.
type RequestedAuthnContextMode int

const (
	// RequestedAuthnContextDefault emits Comparison="exact" with PasswordProtectedTransport.
	RequestedAuthnContextDefault RequestedAuthnContextMode = iota
	// RequestedAuthnContextDisabled omits <samlp:RequestedAuthnContext>.
	RequestedAuthnContextDisabled
	// RequestedAuthnContextExact emits Comparison="exact" with explicit Contexts.
	RequestedAuthnContextExact
	// RequestedAuthnContextCustom emits Comparison with explicit Contexts.
	RequestedAuthnContextCustom
)

// RequestedAuthnContext configures the requested authentication context on AuthnRequest.
type RequestedAuthnContext struct {
	// Mode controls how RequestedAuthnContext is rendered.
	Mode RequestedAuthnContextMode
	// Comparison is used when Mode == RequestedAuthnContextCustom (e.g. "exact", "minimum").
	Comparison string
	// Contexts lists explicit AuthnContextClassRef URIs for Exact or Custom modes.
	Contexts []string
}

// SecurityConfig holds fail-closed cryptographic and protocol verification settings.
type SecurityConfig struct {
	// WantAssertionsSigned requires <saml:Assertion> to carry a valid direct-child XML-DSig signature (default true).
	WantAssertionsSigned bool
	// WantMessagesSigned requires <samlp:Response> to carry a valid direct-child XML-DSig signature (default false).
	WantMessagesSigned bool
	// AuthnRequestsSigned signs outgoing <samlp:AuthnRequest> messages (default false).
	AuthnRequestsSigned bool
	// LogoutRequestsSigned signs outgoing <samlp:LogoutRequest> messages (default false).
	LogoutRequestsSigned bool
	// LogoutResponsesSigned signs outgoing <samlp:LogoutResponse> messages (default false).
	LogoutResponsesSigned bool
	// WantLogoutRequestsSigned requires incoming <samlp:LogoutRequest> messages to be signed (default true).
	WantLogoutRequestsSigned bool
	// WantLogoutResponsesSigned requires incoming <samlp:LogoutResponse> messages to be signed (default true).
	WantLogoutResponsesSigned bool
	// SignMetadata signs generated SP metadata XML (default false).
	SignMetadata bool
	// SignatureAlgorithm is the algorithm used when the SP signs messages/metadata (default SignatureRSASHA256).
	SignatureAlgorithm SignatureAlgorithm
	// DigestAlgorithm is the digest algorithm used when the SP signs XML (default DigestAlgSHA256).
	DigestAlgorithm DigestAlgorithm
	// AllowedSignatureAlgorithms pins accepted IdP signature algorithms (SHA-1 and HMAC excluded).
	AllowedSignatureAlgorithms []SignatureAlgorithm
	// ClockSkew is the allowed clock skew for NotBefore/NotOnOrAfter/SessionNotOnOrAfter (default 180s, max 600s).
	ClockSkew time.Duration
	// AllowUnsolicitedResponses permits IdP-initiated responses when expectedInResponseTo is "" (default false).
	AllowUnsolicitedResponses bool
	// RejectUnsolicitedResponsesWithInResponseTo rejects unsolicited responses carrying any InResponseTo (default true).
	RejectUnsolicitedResponsesWithInResponseTo bool
	// RequestedAuthnContext configures <samlp:RequestedAuthnContext> on AuthnRequest.
	RequestedAuthnContext RequestedAuthnContext
	// MaxPayloadBytes caps raw/Base64 SAML payloads (default 256 KiB).
	MaxPayloadBytes int
	// MaxInflatedBytes caps inflated HTTP-Redirect DEFLATE payloads (default 512 KiB).
	MaxInflatedBytes int
	// AllowInsecureHTTPEndpoints permits plain http:// on non-loopback hosts (default false; loopback always allowed).
	AllowInsecureHTTPEndpoints bool
	// AllowRepeatAttributeName merges repeated Attribute/@Name or FriendlyName elements (default false: reject).
	AllowRepeatAttributeName bool
	// StrictRelayStateLimit enforces the SAML 2.0 Bindings §§3.4.3/3.5.3 80-byte RelayState cap
	// (MaxBindingRelayStateBytes) on outbound and inbound messages (default false: MaxRelayStateBytes = 2048).
	StrictRelayStateLimit bool
}

// DefaultSecurityConfig returns fail-closed SAML 2.0 security defaults.
func DefaultSecurityConfig() SecurityConfig {
	return SecurityConfig{
		WantAssertionsSigned:                       true,
		WantMessagesSigned:                         false,
		AuthnRequestsSigned:                        false,
		LogoutRequestsSigned:                       false,
		LogoutResponsesSigned:                      false,
		WantLogoutRequestsSigned:                   true,
		WantLogoutResponsesSigned:                  true,
		SignMetadata:                               false,
		SignatureAlgorithm:                         SignatureRSASHA256,
		DigestAlgorithm:                            DigestAlgSHA256,
		AllowedSignatureAlgorithms:                 DefaultAllowedSignatureAlgorithms(),
		ClockSkew:                                  DefaultClockSkew,
		AllowUnsolicitedResponses:                  false,
		RejectUnsolicitedResponsesWithInResponseTo: true,
		RequestedAuthnContext:                      RequestedAuthnContext{Mode: RequestedAuthnContextDefault},
		MaxPayloadBytes:                            DefaultMaxPayloadBytes,
		MaxInflatedBytes:                           DefaultMaxInflatedBytes,
		AllowInsecureHTTPEndpoints:                 false,
		AllowRepeatAttributeName:                   false,
	}
}

// Validate checks fail-closed security invariants.
func (s SecurityConfig) Validate() error {
	if !s.WantAssertionsSigned && !s.WantMessagesSigned {
		return newError(ErrConfiguration, "at least one of WantAssertionsSigned or WantMessagesSigned must be true")
	}
	if len(s.AllowedSignatureAlgorithms) == 0 {
		return newError(ErrConfiguration, "AllowedSignatureAlgorithms must not be empty")
	}
	for _, alg := range s.AllowedSignatureAlgorithms {
		if _, err := ParseSignatureAlgorithm(string(alg)); err != nil {
			return newErrorf(ErrConfiguration, "disallowed signature algorithm %q in AllowedSignatureAlgorithms", string(alg))
		}
	}
	if s.ClockSkew < 0 || s.ClockSkew > MaxClockSkew {
		return newErrorf(ErrConfiguration, "ClockSkew (%s) must be between 0s and %s", s.ClockSkew, MaxClockSkew)
	}
	if s.MaxPayloadBytes <= 0 || s.MaxInflatedBytes <= 0 {
		return newError(ErrConfiguration, "payload and inflation size limits must be positive")
	}
	return nil
}

// OrganizationInfo holds optional <md:Organization> fields for SP metadata.
type OrganizationInfo struct {
	Lang        string
	Name        string
	DisplayName string
	URL         string
}

// ContactPerson holds an optional <md:ContactPerson> entry for SP metadata.
type ContactPerson struct {
	ContactType  string
	GivenName    string
	EmailAddress string
}

// ReplayCache records consumed assertion IDs atomically to prevent assertion replay.
//
// Implementations MUST perform an atomic insert-if-absent (such as Redis SET NX EXAT or
// a unique-key database INSERT) and retain assertionID until at least until. Return
// ErrAssertionReplayed (or an error wrapping it) when assertionID was already recorded.
type ReplayCache interface {
	Consume(assertionID string, until time.Time) error
}

// MemoryReplayCache is an in-process, concurrency-safe ReplayCache suitable for single-node
// deployments and tests. Multi-instance applications should back ReplayCache with Redis or
// a shared database.
type MemoryReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	nowFunc func() time.Time
	maxSize int
}

// NewMemoryReplayCache creates a new MemoryReplayCache using time.Now.
func NewMemoryReplayCache() *MemoryReplayCache {
	return NewMemoryReplayCacheWithClock(time.Now)
}

// NewMemoryReplayCacheWithClock creates a MemoryReplayCache using nowFunc (defaulting to time.Now
// when nil), useful for deterministic clock testing.
func NewMemoryReplayCacheWithClock(nowFunc func() time.Time) *MemoryReplayCache {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &MemoryReplayCache{
		entries: make(map[string]time.Time),
		nowFunc: nowFunc,
		maxSize: 100_000,
	}
}

// Consume atomically records assertionID until until, returning ErrAssertionReplayed if it is
// already active in the cache.
func (c *MemoryReplayCache) Consume(assertionID string, until time.Time) error {
	if assertionID == "" {
		return newError(ErrInvalidXML, "assertion ID must not be empty")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.nowFunc().UTC()
	if exp, exists := c.entries[assertionID]; exists && now.Before(exp) {
		return newError(ErrAssertionReplayed, "")
	}
	// Prune expired entries when the map grows large.
	if len(c.entries) >= c.maxSize {
		for id, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, id)
			}
		}
		if len(c.entries) >= c.maxSize {
			return newError(ErrXMLLimitExceeded, "in-memory replay cache is full")
		}
	}
	c.entries[assertionID] = until.UTC()
	return nil
}

// ClientConfig holds complete validated configuration for a SAML 2.0 Client.
type ClientConfig struct {
	SP           SPConfig
	IDP          IDPConfig
	Security     SecurityConfig
	Organization *OrganizationInfo
	Contacts     []ContactPerson
	// ReplayCache optionally enforces atomic assertion replay protection inside ProcessResponse*.
	// When nil (the default), the client is stateless and callers record Assertion.AssertionID
	// until Assertion.ReplayCacheUntil in their own shared store.
	ReplayCache ReplayCache
}

// NewClientConfig creates a ClientConfig with fail-closed DefaultSecurityConfig.
func NewClientConfig(sp SPConfig, idp IDPConfig) ClientConfig {
	return ClientConfig{
		SP:       sp,
		IDP:      idp,
		Security: DefaultSecurityConfig(),
	}
}

// Validate checks SP, IdP, security, endpoint URL, and signing key invariants.
func (c ClientConfig) Validate() error {
	if err := c.SP.Validate(); err != nil {
		return err
	}
	if err := c.IDP.Validate(); err != nil {
		return err
	}
	if err := c.Security.Validate(); err != nil {
		return err
	}

	insecure := c.Security.AllowInsecureHTTPEndpoints
	if err := ValidateEndpointURL(c.SP.ACSURL, "sp.acs_url", insecure); err != nil {
		return err
	}
	if c.SP.SLSURL != "" {
		if err := ValidateEndpointURL(c.SP.SLSURL, "sp.sls_url", insecure); err != nil {
			return err
		}
	}
	if err := ValidateEndpointURL(c.IDP.SSOURL, "idp.sso_url", insecure); err != nil {
		return err
	}
	if c.IDP.SLOURL != "" {
		if err := ValidateEndpointURL(c.IDP.SLOURL, "idp.slo_url", insecure); err != nil {
			return err
		}
	}
	if c.IDP.SLOResponseURL != "" {
		if err := ValidateEndpointURL(c.IDP.SLOResponseURL, "idp.slo_response_url", insecure); err != nil {
			return err
		}
	}

	needsKey := c.Security.AuthnRequestsSigned ||
		c.Security.LogoutRequestsSigned ||
		c.Security.LogoutResponsesSigned ||
		c.Security.SignMetadata
	if needsKey {
		if c.SP.PrivateKey == nil {
			return newError(ErrConfiguration, "SP PrivateKey is required when request/response/metadata signing is enabled")
		}
		sigAlg := c.Security.SignatureAlgorithm
		if sigAlg == "" {
			sigAlg = c.SP.PrivateKey.DefaultAlgorithm()
		}
		if _, err := ParseSignatureAlgorithm(string(sigAlg)); err != nil {
			return newErrorf(ErrConfiguration, "unsupported signing algorithm %q", string(sigAlg))
		}
		if !c.SP.PrivateKey.Supports(sigAlg) {
			return newErrorf(ErrConfiguration, "SP PrivateKey cannot sign with %q", sigAlg.URI())
		}
		digestAlg := c.Security.DigestAlgorithm
		if digestAlg != "" {
			if _, err := ParseDigestAlgorithm(string(digestAlg)); err != nil {
				return newErrorf(ErrConfiguration, "unsupported digest algorithm %q", string(digestAlg))
			}
		}
	}
	return nil
}

// Clone returns a deep copy of c (preserving shared references for immutable keys/certs and ReplayCache).
func (c ClientConfig) Clone() ClientConfig { return c.clone() }

// String returns a redacted representation of c.
func (c ClientConfig) String() string {
	return fmt.Sprintf("saml2.ClientConfig{SP:%s, IDP:%s, WantAssertionsSigned:%t, WantMessagesSigned:%t, HasReplayCache:%t}",
		c.SP.String(), c.IDP.String(),
		c.Security.WantAssertionsSigned, c.Security.WantMessagesSigned, c.ReplayCache != nil)
}

// GoString returns a redacted Go-syntax representation of c.
func (c ClientConfig) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c ClientConfig) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog value.
func (c ClientConfig) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON encodes only non-sensitive configuration metadata.
func (c ClientConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		SP                   SPConfig  `json:"sp"`
		IDP                  IDPConfig `json:"idp"`
		WantAssertionsSigned bool      `json:"want_assertions_signed"`
		WantMessagesSigned   bool      `json:"want_messages_signed"`
		HasReplayCache       bool      `json:"has_replay_cache"`
	}{
		c.SP, c.IDP,
		c.Security.WantAssertionsSigned, c.Security.WantMessagesSigned, c.ReplayCache != nil,
	})
}

func (c ClientConfig) clone() ClientConfig {
	out := c
	if out.SP.ACSBinding == "" {
		out.SP.ACSBinding = BindingHTTPPost
	}
	if out.SP.SLSBinding == "" {
		out.SP.SLSBinding = BindingHTTPRedirect
	}
	if out.SP.NameIDFormat == "" {
		out.SP.NameIDFormat = NameIDPersistent
	}
	if out.IDP.SSOBinding == "" {
		out.IDP.SSOBinding = BindingHTTPRedirect
	}
	if out.IDP.SLOBinding == "" {
		out.IDP.SLOBinding = BindingHTTPRedirect
	}
	out.IDP.Certificates = slices.Clone(c.IDP.Certificates)
	if c.IDP.MetadataValidUntil != nil {
		vu := c.IDP.MetadataValidUntil.UTC()
		out.IDP.MetadataValidUntil = &vu
	}
	out.Security.AllowedSignatureAlgorithms = slices.Clone(c.Security.AllowedSignatureAlgorithms)
	out.Security.RequestedAuthnContext.Contexts = slices.Clone(c.Security.RequestedAuthnContext.Contexts)
	if out.Security.SignatureAlgorithm == "" {
		if out.SP.PrivateKey != nil {
			out.Security.SignatureAlgorithm = out.SP.PrivateKey.DefaultAlgorithm()
		} else {
			out.Security.SignatureAlgorithm = SignatureRSASHA256
		}
	}
	if out.Security.DigestAlgorithm == "" {
		out.Security.DigestAlgorithm = DigestAlgSHA256
	}
	if c.Organization != nil {
		org := *c.Organization
		out.Organization = &org
	}
	out.Contacts = slices.Clone(c.Contacts)
	return out
}

// AuthnRequestOptions configures a generated <samlp:AuthnRequest>.
type AuthnRequestOptions struct {
	RelayState       string
	ForceAuthn       bool
	IsPassive        bool
	SetNameIDPolicy  bool
	NameIDValueReq   string
	RequestID        string
	IssueInstantUnix *int64
}

// DefaultAuthnRequestOptions returns default AuthnRequestOptions with SetNameIDPolicy = true.
func DefaultAuthnRequestOptions() AuthnRequestOptions {
	return AuthnRequestOptions{SetNameIDPolicy: true}
}

// String returns a redacted representation of o.
func (o AuthnRequestOptions) String() string {
	return fmt.Sprintf("saml2.AuthnRequestOptions{HasRelayState:%t, ForceAuthn:%t, IsPassive:%t, SetNameIDPolicy:%t, HasNameIDValueReq:%t, RequestID:%q}",
		o.RelayState != "", o.ForceAuthn, o.IsPassive, o.SetNameIDPolicy, o.NameIDValueReq != "", o.RequestID)
}

// GoString returns a redacted Go-syntax representation of o.
func (o AuthnRequestOptions) GoString() string { return o.String() }

// Format writes the redacted representation for every fmt verb.
func (o AuthnRequestOptions) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, o.String()) }

// LogValue returns a redacted slog value.
func (o AuthnRequestOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

// MarshalJSON encodes only non-sensitive request option flags, redacting RelayState and NameIDValueReq.
func (o AuthnRequestOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		HasRelayState     bool   `json:"has_relay_state"`
		ForceAuthn        bool   `json:"force_authn"`
		IsPassive         bool   `json:"is_passive"`
		SetNameIDPolicy   bool   `json:"set_name_id_policy"`
		HasNameIDValueReq bool   `json:"has_name_id_value_req"`
		RequestID         string `json:"request_id,omitempty"`
	}{
		o.RelayState != "", o.ForceAuthn, o.IsPassive, o.SetNameIDPolicy,
		o.NameIDValueReq != "", o.RequestID,
	})
}

// AuthnRequestResult holds the generated AuthnRequest ID, active SSO binding, XML, HTTP-Redirect URL
// (populated when IDPConfig.SSOBinding is HTTP-Redirect), and HTTP-POST payload.
type AuthnRequestResult struct {
	ID          string
	Binding     string
	XML         string
	RedirectURL string
	PostBinding HTTPPostBinding
}

// String returns a redacted representation of r.
func (r AuthnRequestResult) String() string {
	return fmt.Sprintf("saml2.AuthnRequestResult{ID:%q, Binding:%q, XMLLen:%d, RedirectURLLen:%d, PostBinding:%s}",
		r.ID, r.Binding, len(r.XML), len(r.RedirectURL), r.PostBinding.String())
}

// GoString returns a redacted Go-syntax representation of r.
func (r AuthnRequestResult) GoString() string { return r.String() }

// Format writes the redacted representation for every fmt verb.
func (r AuthnRequestResult) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog value.
func (r AuthnRequestResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON encodes only ID, binding, and sizes, never XML or RedirectURL.
func (r AuthnRequestResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID             string          `json:"id"`
		Binding        string          `json:"binding,omitempty"`
		XMLLen         int             `json:"xml_len"`
		RedirectURLLen int             `json:"redirect_url_len"`
		PostBinding    HTTPPostBinding `json:"post_binding"`
	}{r.ID, r.Binding, len(r.XML), len(r.RedirectURL), r.PostBinding})
}

// Assertion holds cryptographically verified SAML 2.0 Assertion claims extracted exclusively
// from the single verified direct-child <saml:Assertion> subtree.
//
// Its formatting, logging, and JSON marshaling methods redact NameID, attribute values,
// and SessionIndex.
//
// Replay protection: record AssertionID in a shared store with an atomic insert-if-absent
// until at least ReplayCacheUntil (or configure ClientConfig.ReplayCache).
type Assertion struct {
	ResponseID          string
	AssertionID         string
	InResponseTo        string
	Issuer              string
	NameID              string
	NameIDFormat        string
	SessionIndex        string
	SessionNotOnOrAfter *int64
	Attributes          map[string][]string
	FriendlyAttributes  map[string][]string
	NotOnOrAfter        int64
	ReplayCacheUntil    int64
	ResponseSigned      bool
	AssertionSigned     bool
	// RawXML holds the verified <saml:Assertion> XML element slice (redacted from formatting/JSON).
	RawXML string
}

// Attribute returns a copy of the values for SAML attribute name, or nil if absent.
func (a *Assertion) Attribute(name string) []string {
	if a == nil {
		return nil
	}
	vals, ok := a.Attributes[name]
	if !ok {
		return nil
	}
	return slices.Clone(vals)
}

// FirstAttribute returns the first value for SAML attribute name, if present.
func (a *Assertion) FirstAttribute(name string) (string, bool) {
	if a == nil {
		return "", false
	}
	vals := a.Attributes[name]
	if len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

// String returns a redacted representation of a (IDs, timestamps, flags, and attribute names only).
func (a Assertion) String() string {
	attrNames := slices.Sorted(maps.Keys(a.Attributes))
	return fmt.Sprintf(
		"saml2.Assertion{ResponseID:%q, AssertionID:%q, InResponseTo:%q, Issuer:%q, NameID:[REDACTED], NameIDFormat:%q, HasSessionIndex:%t, AttributeNames:%q, NotOnOrAfter:%d, ReplayCacheUntil:%d, ResponseSigned:%t, AssertionSigned:%t}",
		a.ResponseID, a.AssertionID, a.InResponseTo, a.Issuer, a.NameIDFormat, a.SessionIndex != "", attrNames,
		a.NotOnOrAfter, a.ReplayCacheUntil, a.ResponseSigned, a.AssertionSigned,
	)
}

// GoString returns a redacted Go-syntax representation of a.
func (a Assertion) GoString() string { return a.String() }

// Format writes the redacted representation for every fmt verb.
func (a Assertion) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, a.String()) }

// LogValue returns a redacted slog value.
func (a Assertion) LogValue() slog.Value { return slog.StringValue(a.String()) }

// MarshalJSON encodes only non-sensitive assertion metadata.
func (a Assertion) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ResponseID       string   `json:"response_id"`
		AssertionID      string   `json:"assertion_id"`
		InResponseTo     string   `json:"in_response_to,omitempty"`
		Issuer           string   `json:"issuer"`
		NameIDFormat     string   `json:"name_id_format,omitempty"`
		HasSessionIndex  bool     `json:"has_session_index"`
		AttributeNames   []string `json:"attribute_names,omitempty"`
		NotOnOrAfter     int64    `json:"not_on_or_after"`
		ReplayCacheUntil int64    `json:"replay_cache_until"`
		ResponseSigned   bool     `json:"response_signed"`
		AssertionSigned  bool     `json:"assertion_signed"`
	}{
		a.ResponseID, a.AssertionID, a.InResponseTo, a.Issuer, a.NameIDFormat,
		a.SessionIndex != "", slices.Sorted(maps.Keys(a.Attributes)),
		a.NotOnOrAfter, a.ReplayCacheUntil, a.ResponseSigned, a.AssertionSigned,
	})
}

// LogoutRequestOptions configures a generated <samlp:LogoutRequest>.
type LogoutRequestOptions struct {
	NameID                string
	NameIDFormat          string
	NameIDNameQualifier   string
	NameIDSPNameQualifier string
	SessionIndex          string
	RelayState            string
	RequestID             string
	IssueInstantUnix      *int64
}

// String returns a redacted representation of o.
func (o LogoutRequestOptions) String() string {
	return fmt.Sprintf("saml2.LogoutRequestOptions{HasNameID:%t, NameIDFormat:%q, HasSessionIndex:%t, HasRelayState:%t, RequestID:%q}",
		o.NameID != "", o.NameIDFormat, o.SessionIndex != "", o.RelayState != "", o.RequestID)
}

// GoString returns a redacted Go-syntax representation of o.
func (o LogoutRequestOptions) GoString() string { return o.String() }

// Format writes the redacted representation for every fmt verb.
func (o LogoutRequestOptions) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, o.String()) }

// LogValue returns a redacted slog value.
func (o LogoutRequestOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

// MarshalJSON encodes only non-sensitive logout option flags, redacting NameID, SessionIndex, and RelayState.
func (o LogoutRequestOptions) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		HasNameID       bool   `json:"has_name_id"`
		NameIDFormat    string `json:"name_id_format,omitempty"`
		HasSessionIndex bool   `json:"has_session_index"`
		HasRelayState   bool   `json:"has_relay_state"`
		RequestID       string `json:"request_id,omitempty"`
	}{
		o.NameID != "", o.NameIDFormat, o.SessionIndex != "", o.RelayState != "", o.RequestID,
	})
}

// LogoutRequestResult holds the generated <samlp:LogoutRequest> and HTTP-Redirect URL.
type LogoutRequestResult struct {
	ID          string
	XML         string
	RedirectURL string
}

// String returns a redacted representation of r.
func (r LogoutRequestResult) String() string {
	return fmt.Sprintf("saml2.LogoutRequestResult{ID:%q, XMLLen:%d, RedirectURLLen:%d}",
		r.ID, len(r.XML), len(r.RedirectURL))
}

// GoString returns a redacted Go-syntax representation of r.
func (r LogoutRequestResult) GoString() string { return r.String() }

// Format writes the redacted representation for every fmt verb.
func (r LogoutRequestResult) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog value.
func (r LogoutRequestResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON encodes only ID and sizes.
func (r LogoutRequestResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID             string `json:"id"`
		XMLLen         int    `json:"xml_len"`
		RedirectURLLen int    `json:"redirect_url_len"`
	}{r.ID, len(r.XML), len(r.RedirectURL)})
}

// LogoutResponseResult holds the generated <samlp:LogoutResponse> and HTTP-Redirect URL.
type LogoutResponseResult struct {
	ID          string
	XML         string
	RedirectURL string
}

// String returns a redacted representation of r.
func (r LogoutResponseResult) String() string {
	return fmt.Sprintf("saml2.LogoutResponseResult{ID:%q, XMLLen:%d, RedirectURLLen:%d}",
		r.ID, len(r.XML), len(r.RedirectURL))
}

// GoString returns a redacted Go-syntax representation of r.
func (r LogoutResponseResult) GoString() string { return r.String() }

// Format writes the redacted representation for every fmt verb.
func (r LogoutResponseResult) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog value.
func (r LogoutResponseResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON encodes only ID and sizes.
func (r LogoutResponseResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID             string `json:"id"`
		XMLLen         int    `json:"xml_len"`
		RedirectURLLen int    `json:"redirect_url_len"`
	}{r.ID, len(r.XML), len(r.RedirectURL)})
}

// ParsedLogoutRequest holds a verified incoming IdP-initiated <samlp:LogoutRequest>.
type ParsedLogoutRequest struct {
	ID               string
	Issuer           string
	IssueInstant     int64
	ReplayCacheUntil int64
	NameID           string
	NameIDFormat     string
	SessionIndexes   []string
	RelayState       string
	HasRelayState    bool
}

// String returns a redacted representation of r.
func (r ParsedLogoutRequest) String() string {
	return fmt.Sprintf("saml2.ParsedLogoutRequest{ID:%q, Issuer:%q, IssueInstant:%d, ReplayCacheUntil:%d, NameID:[REDACTED], NameIDFormat:%q, SessionIndexCount:%d, HasRelayState:%t}",
		r.ID, r.Issuer, r.IssueInstant, r.ReplayCacheUntil, r.NameIDFormat, len(r.SessionIndexes), r.HasRelayState)
}

// GoString returns a redacted Go-syntax representation of r.
func (r ParsedLogoutRequest) GoString() string { return r.String() }

// Format writes the redacted representation for every fmt verb.
func (r ParsedLogoutRequest) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog value.
func (r ParsedLogoutRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON encodes only non-sensitive metadata.
func (r ParsedLogoutRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID                string `json:"id"`
		Issuer            string `json:"issuer"`
		IssueInstant      int64  `json:"issue_instant"`
		ReplayCacheUntil  int64  `json:"replay_cache_until"`
		NameIDFormat      string `json:"name_id_format,omitempty"`
		SessionIndexCount int    `json:"session_index_count"`
		HasRelayState     bool   `json:"has_relay_state"`
	}{r.ID, r.Issuer, r.IssueInstant, r.ReplayCacheUntil, r.NameIDFormat, len(r.SessionIndexes), r.HasRelayState})
}

// ParsedLogoutResponse holds a verified incoming <samlp:LogoutResponse>.
type ParsedLogoutResponse struct {
	ID            string
	InResponseTo  string
	Issuer        string
	IssueInstant  int64
	StatusCode    string
	RelayState    string
	HasRelayState bool
}

// String returns a redacted representation of r.
func (r ParsedLogoutResponse) String() string {
	return fmt.Sprintf("saml2.ParsedLogoutResponse{ID:%q, InResponseTo:%q, Issuer:%q, IssueInstant:%d, StatusCode:%q, HasRelayState:%t}",
		r.ID, r.InResponseTo, r.Issuer, r.IssueInstant, r.StatusCode, r.HasRelayState)
}

// GoString returns a redacted Go-syntax representation of r.
func (r ParsedLogoutResponse) GoString() string { return r.String() }

// Format writes the redacted representation for every fmt verb.
func (r ParsedLogoutResponse) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, r.String()) }

// LogValue returns a redacted slog value.
func (r ParsedLogoutResponse) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON encodes only non-sensitive metadata.
func (r ParsedLogoutResponse) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID            string `json:"id"`
		InResponseTo  string `json:"in_response_to,omitempty"`
		Issuer        string `json:"issuer"`
		IssueInstant  int64  `json:"issue_instant"`
		StatusCode    string `json:"status_code"`
		HasRelayState bool   `json:"has_relay_state"`
	}{r.ID, r.InResponseTo, r.Issuer, r.IssueInstant, r.StatusCode, r.HasRelayState})
}

// Client is a validated SAML 2.0 Service Provider client.
//
// PHP equivalent: OneLogin\Saml2\Auth in onelogin/php-saml and Slides\Saml2\Auth in
// scaler-tech/laravel-saml2.
type Client struct {
	config ClientConfig
}

// String returns a redacted representation of c.
func (c Client) String() string {
	return fmt.Sprintf("saml2.Client{Config:%s}", c.config.String())
}

// GoString returns a redacted Go-syntax representation of c.
func (c Client) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c Client) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog value.
func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON encodes only redacted client configuration metadata.
func (c Client) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Config ClientConfig `json:"config"`
	}{c.config})
}

// NewClient validates cfg and returns an immutable Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	cloned := cfg.clone()
	if err := cloned.Validate(); err != nil {
		return nil, err
	}
	return &Client{config: cloned}, nil
}

// Config returns a copy of the client's validated configuration.
func (c *Client) Config() ClientConfig {
	return c.config.clone()
}

func (c *Client) relayStateLimit() int {
	if c != nil && c.config.Security.StrictRelayStateLimit {
		return MaxBindingRelayStateBytes
	}
	return MaxRelayStateBytes
}

// ValidateRelayState validates relayState against allowedOrigins using the client's configured
// RelayState byte cap (MaxBindingRelayStateBytes when StrictRelayStateLimit is true, otherwise MaxRelayStateBytes).
func (c *Client) ValidateRelayState(relayState string, allowedOrigins []string) (string, error) {
	return ValidateRelayStateWithLimit(relayState, allowedOrigins, c.relayStateLimit())
}

// BuildSPMetadata generates local SP metadata XML (<md:EntityDescriptor>).
//
// PHP equivalent: Slides\Saml2\Auth::getMetadata() / OneLogin\Saml2\Settings::getSPMetadata().
func (c *Client) BuildSPMetadata() (string, error) {
	return BuildSPMetadata(c.config)
}

// BuildAuthnRequest builds a SAML 2.0 <samlp:AuthnRequest>, its HTTP-Redirect URL, and
// its HTTP-POST form payload.
//
// PHP equivalent: Slides\Saml2\Auth::login() / OneLogin\Saml2\AuthnRequest.
func (c *Client) BuildAuthnRequest(opts AuthnRequestOptions) (AuthnRequestResult, error) {
	if err := ensureXMLChars("request_id", opts.RequestID); err != nil {
		return AuthnRequestResult{}, err
	}
	if err := ensureXMLChars("name_id_value_req", opts.NameIDValueReq); err != nil {
		return AuthnRequestResult{}, err
	}
	if c.config.Organization != nil {
		if err := ensureXMLChars("organization.display_name", c.config.Organization.DisplayName); err != nil {
			return AuthnRequestResult{}, err
		}
	}
	for _, ctxURI := range c.config.Security.RequestedAuthnContext.Contexts {
		if err := ensureXMLChars("requested_authn_context", ctxURI); err != nil {
			return AuthnRequestResult{}, err
		}
	}
	if err := ensureXMLChars("requested_authn_context.comparison", c.config.Security.RequestedAuthnContext.Comparison); err != nil {
		return AuthnRequestResult{}, err
	}

	id := opts.RequestID
	if id == "" {
		var err error
		id, err = GenerateSAMLID()
		if err != nil {
			return AuthnRequestResult{}, err
		}
	}

	now := time.Now().UTC().Unix()
	if opts.IssueInstantUnix != nil {
		now = *opts.IssueInstantUnix
	}
	issueInstant := FormatSAMLTimestamp(now)

	var extraAttrs strings.Builder
	if c.config.Organization != nil && strings.TrimSpace(c.config.Organization.DisplayName) != "" {
		fmt.Fprintf(&extraAttrs, "\n    ProviderName=\"%s\"", EscapeXMLAttr(strings.TrimSpace(c.config.Organization.DisplayName)))
	}
	if opts.ForceAuthn {
		extraAttrs.WriteString("\n    ForceAuthn=\"true\"")
	}
	if opts.IsPassive {
		extraAttrs.WriteString("\n    IsPassive=\"true\"")
	}

	subjectXML := ""
	if opts.NameIDValueReq != "" {
		subjectXML = fmt.Sprintf(
			"\n    <saml:Subject>\n"+
				"        <saml:NameID Format=\"%s\">%s</saml:NameID>\n"+
				"        <saml:SubjectConfirmation Method=\"%s\"></saml:SubjectConfirmation>\n"+
				"    </saml:Subject>",
			EscapeXMLAttr(c.config.SP.NameIDFormat),
			EscapeXMLText(opts.NameIDValueReq),
			CMBearer,
		)
	}

	nameIDPolicyXML := ""
	if opts.SetNameIDPolicy {
		nameIDPolicyXML = fmt.Sprintf(
			"\n    <samlp:NameIDPolicy Format=\"%s\" AllowCreate=\"true\" />",
			EscapeXMLAttr(c.config.SP.NameIDFormat),
		)
	}

	authnCtxXML := renderRequestedAuthnContext(c.config.Security.RequestedAuthnContext)

	unsignedXML := fmt.Sprintf(
		"<samlp:AuthnRequest"+
			"\n    xmlns:samlp=\"%s\""+
			"\n    xmlns:saml=\"%s\""+
			"\n    ID=\"%s\""+
			"\n    Version=\"2.0\"%s"+
			"\n    IssueInstant=\"%s\""+
			"\n    Destination=\"%s\""+
			"\n    ProtocolBinding=\"%s\""+
			"\n    AssertionConsumerServiceURL=\"%s\">"+
			"\n    <saml:Issuer>%s</saml:Issuer>%s%s%s"+
			"\n</samlp:AuthnRequest>",
		NSSAMLP,
		NSSAML,
		EscapeXMLAttr(id),
		extraAttrs.String(),
		issueInstant,
		EscapeXMLAttr(c.config.IDP.SSOURL),
		EscapeXMLAttr(c.config.SP.ACSBinding),
		EscapeXMLAttr(c.config.SP.ACSURL),
		EscapeXMLText(c.config.SP.EntityID),
		subjectXML,
		nameIDPolicyXML,
		authnCtxXML,
	)

	var redirectKey *SigningKey
	var redirectAlg SignatureAlgorithm
	if c.config.Security.AuthnRequestsSigned {
		redirectKey = c.config.SP.PrivateKey
		redirectAlg = c.config.Security.SignatureAlgorithm
	}

	if c.config.Security.StrictRelayStateLimit && len(opts.RelayState) > MaxBindingRelayStateBytes {
		return AuthnRequestResult{}, newErrorf(ErrInvalidRelayState, "RelayState exceeds %d bytes", MaxBindingRelayStateBytes)
	}

	var rsPtr *string
	if opts.RelayState != "" {
		rs := opts.RelayState
		rsPtr = &rs
	}

	ssoBinding := c.config.IDP.SSOBinding
	if ssoBinding == "" {
		ssoBinding = BindingHTTPRedirect
	}

	var redirectURL string
	if ssoBinding == BindingHTTPRedirect {
		var err error
		redirectURL, err = BuildRedirectURL(c.config.IDP.SSOURL, "SAMLRequest", unsignedXML, rsPtr, redirectKey, redirectAlg)
		if err != nil {
			return AuthnRequestResult{}, err
		}
	}

	postXML := unsignedXML
	if c.config.Security.AuthnRequestsSigned {
		if c.config.SP.PrivateKey == nil {
			return AuthnRequestResult{}, newError(ErrConfiguration, "SP PrivateKey is required when AuthnRequestsSigned is true")
		}
		var err error
		postXML, err = SignEnvelopedXML(
			unsignedXML,
			c.config.SP.PrivateKey,
			c.config.SP.Certificate,
			c.config.Security.SignatureAlgorithm,
			c.config.Security.DigestAlgorithm,
		)
		if err != nil {
			return AuthnRequestResult{}, err
		}
	}

	postBinding := HTTPPostBinding{
		ActionURL:     c.config.IDP.SSOURL,
		FieldName:     "SAMLRequest",
		SAMLMessage:   base64.StdEncoding.EncodeToString([]byte(postXML)),
		RelayState:    opts.RelayState,
		HasRelayState: opts.RelayState != "",
	}

	return AuthnRequestResult{
		ID:          id,
		Binding:     ssoBinding,
		XML:         unsignedXML,
		RedirectURL: redirectURL,
		PostBinding: postBinding,
	}, nil
}

// ProcessResponse verifies a Base64-encoded HTTP-POST SAMLResponse using the current UTC time.
//
// PHP equivalent: Slides\Saml2\Auth::acs() / OneLogin\Saml2\Auth::processResponse().
func (c *Client) ProcessResponse(samlResponseBase64, expectedInResponseTo string) (*Assertion, error) {
	return c.ProcessResponseAt(samlResponseBase64, expectedInResponseTo, time.Now().UTC().Unix())
}

// ProcessResponseAt verifies a Base64-encoded HTTP-POST SAMLResponse at an explicit Unix timestamp.
func (c *Client) ProcessResponseAt(samlResponseBase64, expectedInResponseTo string, nowUnixSecs int64) (*Assertion, error) {
	if len(samlResponseBase64) > c.config.Security.MaxPayloadBytes {
		return nil, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(samlResponseBase64), c.config.Security.MaxPayloadBytes)
	}
	rawBytes, err := decodeBase64WhitespaceTolerant(samlResponseBase64)
	if err != nil {
		return nil, err
	}
	if len(rawBytes) > c.config.Security.MaxPayloadBytes {
		return nil, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(rawBytes), c.config.Security.MaxPayloadBytes)
	}
	if !utf8.Valid(rawBytes) {
		return nil, newError(ErrInvalidXML, "SAMLResponse is not valid UTF-8")
	}
	return c.ProcessResponseXMLAt(string(rawBytes), expectedInResponseTo, nowUnixSecs)
}

// ProcessResponseXMLAt verifies a raw XML SAML 2.0 <samlp:Response> at nowUnixSecs.
func (c *Client) ProcessResponseXMLAt(rawXML, expectedInResponseTo string, nowUnixSecs int64) (*Assertion, error) {
	doc, err := ParseStrictXML(rawXML, c.config.Security.MaxPayloadBytes)
	if err != nil {
		return nil, err
	}
	response := doc.Root

	// 1. Validate root <samlp:Response>.
	if response.Namespace != NSSAMLP || response.Local != "Response" {
		return nil, newErrorf(ErrInvalidXML, "expected root <samlp:Response>, found <%s>", response.Local)
	}
	if response.AttrValue("Version") != "2.0" {
		return nil, newError(ErrInvalidXML, "SAML Response Version must be 2.0")
	}
	responseID := response.AttrValue("ID")
	if responseID == "" {
		return nil, newError(ErrInvalidXML, "SAML Response is missing non-empty ID")
	}
	respIssueRaw, hasRespIssue := response.Attr("IssueInstant")
	if !hasRespIssue || strings.TrimSpace(respIssueRaw) == "" {
		return nil, newError(ErrInvalidXML, "SAML Response is missing IssueInstant")
	}
	if _, err := ParseSAMLTimestampTime(respIssueRaw); err != nil {
		return nil, err
	}

	// 2. Reject any <saml:EncryptedAssertion> anywhere in the document (fail closed).
	hasEncrypted := false
	doc.Root.WalkElements(func(n *XMLNode) bool {
		if n.Namespace == NSSAML && n.Local == "EncryptedAssertion" {
			hasEncrypted = true
			return false
		}
		return true
	})
	if hasEncrypted {
		return nil, newError(ErrEncryptedAssertionUnsupported, "")
	}

	// 3. Enforce XSW 1-8 structural invariant:
	//    EXACTLY ONE <saml:Assertion> in the entire document, and it MUST be a direct child of <samlp:Response>.
	var allAssertions []*XMLNode
	doc.Root.WalkElements(func(n *XMLNode) bool {
		if n.Namespace == NSSAML && n.Local == "Assertion" {
			allAssertions = append(allAssertions, n)
		}
		return true
	})
	directAssertions := response.DirectChildren(NSSAML, "Assertion")

	if len(allAssertions) == 0 {
		if err := validateResponseStatus(response); err != nil {
			return nil, err
		}
		return nil, newError(ErrMissingAssertion, "")
	}
	if len(allAssertions) != 1 || len(directAssertions) != 1 {
		return nil, newErrorf(ErrMultipleAssertions, "found %d", len(allAssertions))
	}
	assertion := directAssertions[0]

	// 4. Verify XML-DSig signatures BEFORE trusting any claim.
	responseSigs := response.DirectChildren(NSDS, "Signature")
	assertionSigs := assertion.DirectChildren(NSDS, "Signature")

	responseSigned := false
	assertionSigned := false

	if len(responseSigs) > 0 {
		if _, err := VerifyEnvelopedSignature(response, c.config.IDP.Certificates, c.config.Security.AllowedSignatureAlgorithms); err != nil {
			return nil, err
		}
		responseSigned = true
	}
	if len(assertionSigs) > 0 {
		if _, err := VerifyEnvelopedSignature(assertion, c.config.IDP.Certificates, c.config.Security.AllowedSignatureAlgorithms); err != nil {
			return nil, err
		}
		assertionSigned = true
	}

	if c.config.Security.WantMessagesSigned && !responseSigned {
		return nil, newError(ErrSignatureMissing, "SAML Response message must be signed (WantMessagesSigned = true)")
	}
	if c.config.Security.WantAssertionsSigned && !assertionSigned {
		return nil, newError(ErrSignatureMissing, "SAML Assertion must be signed (WantAssertionsSigned = true)")
	}
	if !responseSigned && !assertionSigned {
		return nil, newError(ErrSignatureMissing, "neither SAML Response nor Assertion is signed")
	}

	// 5. Validate Status == Success (including rejecting non-Success nested StatusCode).
	if err := validateResponseStatus(response); err != nil {
		return nil, err
	}

	// 6. Validate Destination on <Response> (required when Response is signed).
	if dest, hasDest := response.Attr("Destination"); hasDest {
		if dest != c.config.SP.ACSURL {
			return nil, newErrorf(ErrInvalidDestination, "expected %q, got %q", c.config.SP.ACSURL, dest)
		}
	} else if responseSigned {
		return nil, newErrorf(ErrInvalidDestination, "expected %q, got empty Destination on signed Response", c.config.SP.ACSURL)
	}

	// 7. Validate InResponseTo on <Response>.
	respIRT, hasRespIRT := response.Attr("InResponseTo")
	if expectedInResponseTo != "" {
		if !hasRespIRT || respIRT != expectedInResponseTo {
			return nil, newErrorf(ErrInvalidInResponseTo, "expected %q, got %q", expectedInResponseTo, respIRT)
		}
	} else {
		if !c.config.Security.AllowUnsolicitedResponses {
			return nil, newError(ErrInvalidInResponseTo, "unsolicited responses are disabled")
		}
		if c.config.Security.RejectUnsolicitedResponsesWithInResponseTo && hasRespIRT {
			return nil, newErrorf(ErrInvalidInResponseTo, "expected none (unsolicited response), got %q", respIRT)
		}
	}

	// 8. Validate optional direct <saml:Issuer> on <Response>.
	respIssuers := response.DirectChildren(NSSAML, "Issuer")
	if len(respIssuers) > 1 {
		return nil, newError(ErrInvalidXML, "SAML Response must contain at most one <saml:Issuer>")
	}
	if len(respIssuers) == 1 {
		respIssuer, err := StrictElementText(respIssuers[0], "saml:Issuer")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(respIssuer) != c.config.IDP.EntityID {
			return nil, newErrorf(ErrInvalidIssuer, "expected %q, got %q", c.config.IDP.EntityID, strings.TrimSpace(respIssuer))
		}
	}

	// 9. Validate ALL claims EXCLUSIVELY from the single verified direct-child <saml:Assertion>.
	skew := int64(c.config.Security.ClockSkew / time.Second)

	if assertion.AttrValue("Version") != "2.0" {
		return nil, newError(ErrInvalidXML, "SAML Assertion Version must be 2.0")
	}
	assertionID := assertion.AttrValue("ID")
	if assertionID == "" {
		return nil, newError(ErrInvalidXML, "SAML Assertion is missing non-empty ID")
	}
	assertIssueRaw, hasAssertIssue := assertion.Attr("IssueInstant")
	if !hasAssertIssue || strings.TrimSpace(assertIssueRaw) == "" {
		return nil, newError(ErrInvalidXML, "SAML Assertion is missing IssueInstant")
	}
	if _, err := ParseSAMLTimestampTime(assertIssueRaw); err != nil {
		return nil, err
	}

	assertionIssuers := assertion.DirectChildren(NSSAML, "Issuer")
	if len(assertionIssuers) != 1 {
		return nil, newError(ErrInvalidXML, "SAML Assertion must contain exactly one direct <saml:Issuer>")
	}
	assertionIssuerRaw, err := StrictElementText(assertionIssuers[0], "saml:Issuer")
	if err != nil {
		return nil, err
	}
	assertionIssuer := strings.TrimSpace(assertionIssuerRaw)
	if assertionIssuer != c.config.IDP.EntityID {
		return nil, newErrorf(ErrInvalidIssuer, "expected %q, got %q", c.config.IDP.EntityID, assertionIssuer)
	}

	subjects := assertion.DirectChildren(NSSAML, "Subject")
	if len(subjects) != 1 {
		return nil, newError(ErrInvalidSubjectConfirmation, "SAML Assertion must contain exactly one direct <saml:Subject>")
	}
	subject := subjects[0]

	if len(subject.DirectChildren(NSSAML, "EncryptedID")) > 0 {
		return nil, newError(ErrEncryptedNameIDUnsupported, "")
	}
	nameIDNodes := subject.DirectChildren(NSSAML, "NameID")
	if len(nameIDNodes) != 1 {
		return nil, newError(ErrMissingNameID, "")
	}
	nameID, err := StrictElementText(nameIDNodes[0], "saml:NameID")
	if err != nil {
		return nil, err
	}
	if nameID == "" {
		return nil, newError(ErrMissingNameID, "")
	}
	nameIDFormat := nameIDNodes[0].AttrValue("Format")

	scMatch, err := validateSubjectConfirmation(subject, c.config.SP.ACSURL, expectedInResponseTo, nowUnixSecs, skew)
	if err != nil {
		return nil, err
	}

	if expectedInResponseTo == "" &&
		c.config.Security.RejectUnsolicitedResponsesWithInResponseTo &&
		scMatch.hasInResponseTo {
		return nil, newErrorf(ErrInvalidInResponseTo, "expected none (unsolicited response), got %q", scMatch.inResponseTo)
	}

	condNotOnOrAfter, err := validateConditions(assertion, c.config.SP.EntityID, nowUnixSecs, skew)
	if err != nil {
		return nil, err
	}

	effectiveNotOnOrAfter := scMatch.notOnOrAfter
	if condNotOnOrAfter != nil && *condNotOnOrAfter < effectiveNotOnOrAfter {
		effectiveNotOnOrAfter = *condNotOnOrAfter
	}

	authnStmts := assertion.DirectChildren(NSSAML, "AuthnStatement")
	if len(authnStmts) != 1 {
		return nil, newErrorf(ErrInvalidAuthnStatementCount, "found %d", len(authnStmts))
	}
	stmt := authnStmts[0]
	authnInstantRaw, hasAuthnInstant := stmt.Attr("AuthnInstant")
	if !hasAuthnInstant || strings.TrimSpace(authnInstantRaw) == "" {
		return nil, newError(ErrInvalidXML, "<saml:AuthnStatement> is missing required AuthnInstant")
	}
	if _, err := ParseSAMLTimestampTime(authnInstantRaw); err != nil {
		return nil, err
	}
	if len(stmt.DirectChildren(NSSAML, "AuthnContext")) != 1 {
		return nil, newError(ErrInvalidXML, "<saml:AuthnStatement> must contain exactly one <saml:AuthnContext>")
	}
	sessionIndex := stmt.AttrValue("SessionIndex")
	var sessionNotOnOrAfter *int64
	if snoaRaw, ok := stmt.Attr("SessionNotOnOrAfter"); ok {
		snoa, err := ParseSAMLTimestamp(snoaRaw)
		if err != nil {
			return nil, err
		}
		if nowUnixSecs >= saturatingAddInt64(snoa, skew) {
			return nil, newError(ErrSessionExpired, "")
		}
		sessionNotOnOrAfter = &snoa
	}

	attributes := make(map[string][]string)
	friendlyAttributes := make(map[string][]string)
	for _, attrStmt := range assertion.DirectChildren(NSSAML, "AttributeStatement") {
		for _, attrNode := range attrStmt.DirectChildren(NSSAML, "Attribute") {
			attrName := attrNode.AttrValue("Name")
			if attrName == "" {
				continue
			}
			friendlyName := attrNode.AttrValue("FriendlyName")

			var values []string
			for _, valNode := range attrNode.DirectChildren(NSSAML, "AttributeValue") {
				val, err := StrictElementText(valNode, "saml:AttributeValue")
				if err != nil {
					return nil, err
				}
				values = append(values, val)
			}

			if !c.config.Security.AllowRepeatAttributeName {
				if _, dup := attributes[attrName]; dup {
					return nil, newErrorf(ErrDuplicateAttributeName, "%q", attrName)
				}
			}
			attributes[attrName] = append(attributes[attrName], values...)

			if friendlyName != "" {
				if !c.config.Security.AllowRepeatAttributeName {
					if _, dup := friendlyAttributes[friendlyName]; dup {
						return nil, newErrorf(ErrDuplicateAttributeName, "%q", friendlyName)
					}
				}
				friendlyAttributes[friendlyName] = append(friendlyAttributes[friendlyName], values...)
			}
		}
	}

	replayNotOnOrAfter := scMatch.maxReplayNotOnOrAfter
	if condNotOnOrAfter != nil && *condNotOnOrAfter < replayNotOnOrAfter {
		replayNotOnOrAfter = *condNotOnOrAfter
	}
	if sessionNotOnOrAfter != nil && *sessionNotOnOrAfter < replayNotOnOrAfter {
		replayNotOnOrAfter = *sessionNotOnOrAfter
	}
	replayCacheUntil := saturatingAddInt64(replayNotOnOrAfter, skew)

	if c.config.ReplayCache != nil {
		if err := c.config.ReplayCache.Consume(assertionID, time.Unix(replayCacheUntil, 0).UTC()); err != nil {
			return nil, err
		}
	}

	inResponseTo := respIRT
	if !hasRespIRT && scMatch.hasInResponseTo {
		inResponseTo = scMatch.inResponseTo
	}

	rawAssertionXML := ""
	if assertion.StartOffset >= 0 && assertion.EndOffset <= len(doc.RawInput) && assertion.StartOffset < assertion.EndOffset {
		rawAssertionXML = doc.RawInput[assertion.StartOffset:assertion.EndOffset]
	}

	return &Assertion{
		ResponseID:          responseID,
		AssertionID:         assertionID,
		InResponseTo:        inResponseTo,
		Issuer:              assertionIssuer,
		NameID:              nameID,
		NameIDFormat:        nameIDFormat,
		SessionIndex:        sessionIndex,
		SessionNotOnOrAfter: sessionNotOnOrAfter,
		Attributes:          attributes,
		FriendlyAttributes:  friendlyAttributes,
		NotOnOrAfter:        effectiveNotOnOrAfter,
		ReplayCacheUntil:    replayCacheUntil,
		ResponseSigned:      responseSigned,
		AssertionSigned:     assertionSigned,
		RawXML:              rawAssertionXML,
	}, nil
}

// BuildLogoutRequest builds an SP-initiated <samlp:LogoutRequest> and its HTTP-Redirect URL.
//
// PHP equivalent: Slides\Saml2\Auth::logout() / OneLogin\Saml2\LogoutRequest.
func (c *Client) BuildLogoutRequest(opts LogoutRequestOptions) (LogoutRequestResult, error) {
	for _, pair := range [][2]string{
		{"name_id", opts.NameID},
		{"name_id_format", opts.NameIDFormat},
		{"name_id_name_qualifier", opts.NameIDNameQualifier},
		{"name_id_sp_name_qualifier", opts.NameIDSPNameQualifier},
		{"session_index", opts.SessionIndex},
		{"request_id", opts.RequestID},
	} {
		if err := ensureXMLChars(pair[0], pair[1]); err != nil {
			return LogoutRequestResult{}, err
		}
	}
	sloURL := strings.TrimSpace(c.config.IDP.SLOURL)
	if sloURL == "" {
		return LogoutRequestResult{}, newError(ErrSingleLogoutNotSupported, "")
	}
	if c.config.IDP.SLOBinding != "" && c.config.IDP.SLOBinding != BindingHTTPRedirect {
		return LogoutRequestResult{}, newErrorf(ErrInvalidBinding, "unsupported IdP SLOBinding %q (only HTTP-Redirect SLO is supported)", c.config.IDP.SLOBinding)
	}

	id := opts.RequestID
	if id == "" {
		var err error
		id, err = GenerateSAMLID()
		if err != nil {
			return LogoutRequestResult{}, err
		}
	}
	now := time.Now().UTC().Unix()
	if opts.IssueInstantUnix != nil {
		now = *opts.IssueInstantUnix
	}
	issueInstant := FormatSAMLTimestamp(now)

	var nameIDValue, format, nameQual, spNameQual string
	if opts.NameID != "" {
		nameIDValue = opts.NameID
		format = opts.NameIDFormat
		if format == "" && c.config.SP.NameIDFormat != NameIDUnspecified {
			format = c.config.SP.NameIDFormat
		}
		nameQual = opts.NameIDNameQualifier
		spNameQual = opts.NameIDSPNameQualifier
	} else {
		nameIDValue = c.config.IDP.EntityID
		format = NameIDEntity
	}

	// Per SAML 2.0 Core §8.3.6, omit qualifiers for entity format; omit Format for unspecified.
	if format == NameIDEntity {
		nameQual = ""
		spNameQual = ""
	}
	if format == NameIDUnspecified {
		format = ""
	}

	var nidAttrs strings.Builder
	if spNameQual != "" {
		fmt.Fprintf(&nidAttrs, ` SPNameQualifier="%s"`, EscapeXMLAttr(spNameQual))
	}
	if format != "" {
		fmt.Fprintf(&nidAttrs, ` Format="%s"`, EscapeXMLAttr(format))
	}
	if nameQual != "" {
		fmt.Fprintf(&nidAttrs, ` NameQualifier="%s"`, EscapeXMLAttr(nameQual))
	}

	sessionIndexXML := ""
	if opts.SessionIndex != "" {
		sessionIndexXML = fmt.Sprintf("\n    <samlp:SessionIndex>%s</samlp:SessionIndex>", EscapeXMLText(opts.SessionIndex))
	}

	rawXML := fmt.Sprintf(
		"<samlp:LogoutRequest"+
			"\n    xmlns:samlp=\"%s\""+
			"\n    xmlns:saml=\"%s\""+
			"\n    ID=\"%s\""+
			"\n    Version=\"2.0\""+
			"\n    IssueInstant=\"%s\""+
			"\n    Destination=\"%s\">"+
			"\n    <saml:Issuer>%s</saml:Issuer>"+
			"\n    <saml:NameID%s>%s</saml:NameID>%s"+
			"\n</samlp:LogoutRequest>",
		NSSAMLP,
		NSSAML,
		EscapeXMLAttr(id),
		issueInstant,
		EscapeXMLAttr(sloURL),
		EscapeXMLText(c.config.SP.EntityID),
		nidAttrs.String(),
		EscapeXMLText(nameIDValue),
		sessionIndexXML,
	)

	var signingKey *SigningKey
	var sigAlg SignatureAlgorithm
	if c.config.Security.LogoutRequestsSigned {
		signingKey = c.config.SP.PrivateKey
		sigAlg = c.config.Security.SignatureAlgorithm
	}

	if c.config.Security.StrictRelayStateLimit && len(opts.RelayState) > MaxBindingRelayStateBytes {
		return LogoutRequestResult{}, newErrorf(ErrInvalidRelayState, "RelayState exceeds %d bytes", MaxBindingRelayStateBytes)
	}

	var rsPtr *string
	if opts.RelayState != "" {
		rs := opts.RelayState
		rsPtr = &rs
	}

	redirectURL, err := BuildRedirectURL(sloURL, "SAMLRequest", rawXML, rsPtr, signingKey, sigAlg)
	if err != nil {
		return LogoutRequestResult{}, err
	}
	return LogoutRequestResult{ID: id, XML: rawXML, RedirectURL: redirectURL}, nil
}

// BuildLogoutResponse builds a <samlp:LogoutResponse> and its HTTP-Redirect URL.
//
// PHP equivalent: OneLogin\Saml2\LogoutResponse::build().
func (c *Client) BuildLogoutResponse(inResponseTo, relayState, statusCode string) (LogoutResponseResult, error) {
	return c.BuildLogoutResponseAt(inResponseTo, relayState, statusCode, "", time.Now().UTC().Unix())
}

// BuildLogoutResponseAt builds a <samlp:LogoutResponse> with explicit ID and timestamp.
func (c *Client) BuildLogoutResponseAt(inResponseTo, relayState, statusCode, responseID string, issueInstantUnix int64) (LogoutResponseResult, error) {
	for _, pair := range [][2]string{
		{"in_response_to", inResponseTo},
		{"status_code", statusCode},
		{"response_id", responseID},
	} {
		if err := ensureXMLChars(pair[0], pair[1]); err != nil {
			return LogoutResponseResult{}, err
		}
	}
	sloRespURL := strings.TrimSpace(c.config.IDP.SLOResponseURL)
	if sloRespURL == "" {
		sloRespURL = strings.TrimSpace(c.config.IDP.SLOURL)
	}
	if sloRespURL == "" {
		return LogoutResponseResult{}, newError(ErrSingleLogoutNotSupported, "")
	}
	if c.config.IDP.SLOBinding != "" && c.config.IDP.SLOBinding != BindingHTTPRedirect {
		return LogoutResponseResult{}, newErrorf(ErrInvalidBinding, "unsupported IdP SLOBinding %q (only HTTP-Redirect SLO is supported)", c.config.IDP.SLOBinding)
	}

	id := responseID
	if id == "" {
		var err error
		id, err = GenerateSAMLID()
		if err != nil {
			return LogoutResponseResult{}, err
		}
	}
	if statusCode == "" {
		statusCode = StatusSuccess
	}

	rawXML := fmt.Sprintf(
		"<samlp:LogoutResponse"+
			"\n    xmlns:samlp=\"%s\""+
			"\n    xmlns:saml=\"%s\""+
			"\n    ID=\"%s\""+
			"\n    Version=\"2.0\""+
			"\n    IssueInstant=\"%s\""+
			"\n    Destination=\"%s\""+
			"\n    InResponseTo=\"%s\">"+
			"\n    <saml:Issuer>%s</saml:Issuer>"+
			"\n    <samlp:Status>"+
			"\n        <samlp:StatusCode Value=\"%s\" />"+
			"\n    </samlp:Status>"+
			"\n</samlp:LogoutResponse>",
		NSSAMLP,
		NSSAML,
		EscapeXMLAttr(id),
		FormatSAMLTimestamp(issueInstantUnix),
		EscapeXMLAttr(sloRespURL),
		EscapeXMLAttr(inResponseTo),
		EscapeXMLText(c.config.SP.EntityID),
		EscapeXMLAttr(statusCode),
	)

	var signingKey *SigningKey
	var sigAlg SignatureAlgorithm
	if c.config.Security.LogoutResponsesSigned {
		signingKey = c.config.SP.PrivateKey
		sigAlg = c.config.Security.SignatureAlgorithm
	}

	if c.config.Security.StrictRelayStateLimit && len(relayState) > MaxBindingRelayStateBytes {
		return LogoutResponseResult{}, newErrorf(ErrInvalidRelayState, "RelayState exceeds %d bytes", MaxBindingRelayStateBytes)
	}

	var rsPtr *string
	if relayState != "" {
		rs := relayState
		rsPtr = &rs
	}

	redirectURL, err := BuildRedirectURL(sloRespURL, "SAMLResponse", rawXML, rsPtr, signingKey, sigAlg)
	if err != nil {
		return LogoutResponseResult{}, err
	}
	return LogoutResponseResult{ID: id, XML: rawXML, RedirectURL: redirectURL}, nil
}

// ProcessLogoutRequestRedirect verifies and parses an incoming HTTP-Redirect <samlp:LogoutRequest>.
//
// PHP equivalent: Slides\Saml2\Auth::sls() / OneLogin\Saml2\LogoutRequest::isValid().
func (c *Client) ProcessLogoutRequestRedirect(rawQuery string) (*ParsedLogoutRequest, error) {
	return c.ProcessLogoutRequestRedirectAt(rawQuery, time.Now().UTC().Unix())
}

// ProcessLogoutRequestRedirectAt verifies and parses an incoming HTTP-Redirect <samlp:LogoutRequest>
// at an explicit Unix timestamp.
func (c *Client) ProcessLogoutRequestRedirectAt(rawQuery string, nowUnixSecs int64) (*ParsedLogoutRequest, error) {
	params, err := parseAndVerifyRedirectQuery(
		rawQuery,
		"SAMLRequest",
		c.config.Security.WantLogoutRequestsSigned,
		c.config.IDP.Certificates,
		c.config.Security.AllowedSignatureAlgorithms,
		c.config.Security.MaxPayloadBytes,
		c.config.Security.MaxInflatedBytes,
		c.relayStateLimit(),
	)
	if err != nil {
		return nil, err
	}

	doc, err := ParseStrictXML(params.XML, c.config.Security.MaxInflatedBytes)
	if err != nil {
		return nil, err
	}
	root := doc.Root

	if root.Namespace != NSSAMLP || root.Local != "LogoutRequest" {
		return nil, newErrorf(ErrInvalidXML, "expected <samlp:LogoutRequest>, found <%s>", root.Local)
	}
	if root.AttrValue("Version") != "2.0" {
		return nil, newError(ErrInvalidXML, "LogoutRequest Version must be 2.0")
	}
	id := root.AttrValue("ID")
	if id == "" {
		return nil, newError(ErrInvalidXML, "LogoutRequest is missing non-empty ID")
	}

	skew := int64(c.config.Security.ClockSkew / time.Second)
	maxAge := int64(DefaultMaxLogoutAge / time.Second)
	issueInstantRaw, hasIssueInstant := root.Attr("IssueInstant")
	if !hasIssueInstant || strings.TrimSpace(issueInstantRaw) == "" {
		return nil, newError(ErrInvalidXML, "LogoutRequest is missing IssueInstant")
	}
	issueInstant, err := ParseSAMLTimestamp(issueInstantRaw)
	if err != nil {
		return nil, err
	}
	if issueInstant > saturatingAddInt64(nowUnixSecs, skew) {
		return nil, newError(ErrAssertionNotYetValid, "")
	}
	ageCutoff := saturatingAddInt64(saturatingAddInt64(issueInstant, maxAge), skew)
	if nowUnixSecs >= ageCutoff {
		return nil, newError(ErrAssertionExpired, "")
	}
	replayUntil := ageCutoff

	if noaRaw, ok := root.Attr("NotOnOrAfter"); ok {
		noa, err := ParseSAMLTimestamp(noaRaw)
		if err != nil {
			return nil, err
		}
		noaCutoff := saturatingAddInt64(noa, skew)
		if nowUnixSecs >= noaCutoff {
			return nil, newError(ErrAssertionExpired, "")
		}
		if noaCutoff < replayUntil {
			replayUntil = noaCutoff
		}
	}

	if err := c.validateLogoutDestination(root, params.VerifiedAlgorithm != ""); err != nil {
		return nil, err
	}

	issuers := root.DirectChildren(NSSAML, "Issuer")
	if len(issuers) != 1 {
		return nil, newError(ErrInvalidXML, "LogoutRequest must contain exactly one <saml:Issuer>")
	}
	issuerRaw, err := StrictElementText(issuers[0], "saml:Issuer")
	if err != nil {
		return nil, err
	}
	issuer := strings.TrimSpace(issuerRaw)
	if issuer != c.config.IDP.EntityID {
		return nil, newErrorf(ErrInvalidIssuer, "expected %q, got %q", c.config.IDP.EntityID, issuer)
	}

	if len(root.DirectChildren(NSSAML, "EncryptedID")) > 0 {
		return nil, newError(ErrEncryptedNameIDUnsupported, "")
	}
	nameIDs := root.DirectChildren(NSSAML, "NameID")
	if len(nameIDs) != 1 {
		return nil, newError(ErrMissingNameID, "")
	}
	nameID, err := StrictElementText(nameIDs[0], "saml:NameID")
	if err != nil {
		return nil, err
	}
	if nameID == "" {
		return nil, newError(ErrMissingNameID, "")
	}

	var sessionIndexes []string
	for _, si := range root.DirectChildren(NSSAMLP, "SessionIndex") {
		text, err := StrictElementText(si, "samlp:SessionIndex")
		if err != nil {
			return nil, err
		}
		if text != "" {
			sessionIndexes = append(sessionIndexes, text)
		}
	}

	if c.config.ReplayCache != nil {
		if err := c.config.ReplayCache.Consume("LogoutRequest:"+id, time.Unix(replayUntil, 0).UTC()); err != nil {
			return nil, err
		}
	}

	return &ParsedLogoutRequest{
		ID:               id,
		Issuer:           issuer,
		IssueInstant:     issueInstant,
		ReplayCacheUntil: replayUntil,
		NameID:           nameID,
		NameIDFormat:     nameIDs[0].AttrValue("Format"),
		SessionIndexes:   sessionIndexes,
		RelayState:       params.RelayState,
		HasRelayState:    params.HasRelayState,
	}, nil
}

// ProcessLogoutResponseRedirect verifies and parses an incoming HTTP-Redirect <samlp:LogoutResponse>.
// expectedInResponseTo must be the non-empty LogoutRequestResult.ID stored when starting SP-initiated logout.
//
// PHP equivalent: Slides\Saml2\Auth::sls() / OneLogin\Saml2\LogoutResponse::isValid().
func (c *Client) ProcessLogoutResponseRedirect(rawQuery, expectedInResponseTo string) (*ParsedLogoutResponse, error) {
	return c.ProcessLogoutResponseRedirectAt(rawQuery, expectedInResponseTo, time.Now().UTC().Unix())
}

// ProcessLogoutResponseRedirectAt verifies and parses an incoming HTTP-Redirect <samlp:LogoutResponse>
// at an explicit Unix timestamp. expectedInResponseTo must be non-empty.
func (c *Client) ProcessLogoutResponseRedirectAt(rawQuery, expectedInResponseTo string, nowUnixSecs int64) (*ParsedLogoutResponse, error) {
	if strings.TrimSpace(expectedInResponseTo) == "" {
		return nil, newError(ErrInvalidInResponseTo, "expectedInResponseTo is required for SP-initiated LogoutResponse correlation")
	}

	params, err := parseAndVerifyRedirectQuery(
		rawQuery,
		"SAMLResponse",
		c.config.Security.WantLogoutResponsesSigned,
		c.config.IDP.Certificates,
		c.config.Security.AllowedSignatureAlgorithms,
		c.config.Security.MaxPayloadBytes,
		c.config.Security.MaxInflatedBytes,
		c.relayStateLimit(),
	)
	if err != nil {
		return nil, err
	}

	doc, err := ParseStrictXML(params.XML, c.config.Security.MaxInflatedBytes)
	if err != nil {
		return nil, err
	}
	root := doc.Root

	if root.Namespace != NSSAMLP || root.Local != "LogoutResponse" {
		return nil, newErrorf(ErrInvalidXML, "expected <samlp:LogoutResponse>, found <%s>", root.Local)
	}
	if root.AttrValue("Version") != "2.0" {
		return nil, newError(ErrInvalidXML, "LogoutResponse Version must be 2.0")
	}
	id := root.AttrValue("ID")
	if id == "" {
		return nil, newError(ErrInvalidXML, "LogoutResponse is missing non-empty ID")
	}

	skew := int64(c.config.Security.ClockSkew / time.Second)
	maxAge := int64(DefaultMaxLogoutAge / time.Second)
	issueInstantRaw, hasIssueInstant := root.Attr("IssueInstant")
	if !hasIssueInstant || strings.TrimSpace(issueInstantRaw) == "" {
		return nil, newError(ErrInvalidXML, "LogoutResponse is missing IssueInstant")
	}
	issueInstant, err := ParseSAMLTimestamp(issueInstantRaw)
	if err != nil {
		return nil, err
	}
	if issueInstant > saturatingAddInt64(nowUnixSecs, skew) {
		return nil, newError(ErrAssertionNotYetValid, "")
	}
	if nowUnixSecs >= saturatingAddInt64(saturatingAddInt64(issueInstant, maxAge), skew) {
		return nil, newError(ErrAssertionExpired, "")
	}

	irt, hasIRT := root.Attr("InResponseTo")
	if !hasIRT || irt != expectedInResponseTo {
		return nil, newErrorf(ErrInvalidInResponseTo, "expected %q, got %q", expectedInResponseTo, irt)
	}

	if err := c.validateLogoutDestination(root, params.VerifiedAlgorithm != ""); err != nil {
		return nil, err
	}

	issuers := root.DirectChildren(NSSAML, "Issuer")
	if len(issuers) != 1 {
		return nil, newError(ErrInvalidXML, "LogoutResponse must contain exactly one <saml:Issuer>")
	}
	issuerRaw, err := StrictElementText(issuers[0], "saml:Issuer")
	if err != nil {
		return nil, err
	}
	issuer := strings.TrimSpace(issuerRaw)
	if issuer != c.config.IDP.EntityID {
		return nil, newErrorf(ErrInvalidIssuer, "expected %q, got %q", c.config.IDP.EntityID, issuer)
	}

	if err := validateResponseStatus(root); err != nil {
		return nil, err
	}

	return &ParsedLogoutResponse{
		ID:            id,
		InResponseTo:  irt,
		Issuer:        issuer,
		IssueInstant:  issueInstant,
		StatusCode:    StatusSuccess,
		RelayState:    params.RelayState,
		HasRelayState: params.HasRelayState,
	}, nil
}

func (c *Client) validateLogoutDestination(root *XMLNode, signed bool) error {
	dest, hasDest := root.Attr("Destination")
	slsURL := strings.TrimSpace(c.config.SP.SLSURL)
	switch {
	case slsURL != "" && hasDest && dest != slsURL:
		return newErrorf(ErrInvalidDestination, "expected %q, got %q", slsURL, dest)
	case slsURL != "" && !hasDest && signed:
		return newErrorf(ErrInvalidDestination, "expected %q, got empty Destination on signed logout message", slsURL)
	case slsURL == "" && signed:
		return newError(ErrConfiguration, "SP SLSURL must be configured to accept signed logout messages")
	default:
		return nil
	}
}

func renderRequestedAuthnContext(policy RequestedAuthnContext) string {
	switch policy.Mode {
	case RequestedAuthnContextDisabled:
		return ""
	case RequestedAuthnContextDefault:
		return fmt.Sprintf(
			"\n    <samlp:RequestedAuthnContext Comparison=\"exact\">\n"+
				"        <saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>\n"+
				"    </samlp:RequestedAuthnContext>",
			ACPasswordProtected,
		)
	case RequestedAuthnContextExact:
		if len(policy.Contexts) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteString("\n    <samlp:RequestedAuthnContext Comparison=\"exact\">")
		for _, ctx := range policy.Contexts {
			fmt.Fprintf(&b, "\n        <saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>", EscapeXMLText(ctx))
		}
		b.WriteString("\n    </samlp:RequestedAuthnContext>")
		return b.String()
	case RequestedAuthnContextCustom:
		if len(policy.Contexts) == 0 {
			return ""
		}
		comp := policy.Comparison
		if comp == "" {
			comp = "exact"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n    <samlp:RequestedAuthnContext Comparison=\"%s\">", EscapeXMLAttr(comp))
		for _, ctx := range policy.Contexts {
			fmt.Fprintf(&b, "\n        <saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>", EscapeXMLText(ctx))
		}
		b.WriteString("\n    </samlp:RequestedAuthnContext>")
		return b.String()
	default:
		return ""
	}
}

func validateResponseStatus(response *XMLNode) error {
	statuses := response.DirectChildren(NSSAMLP, "Status")
	if len(statuses) != 1 {
		return newError(ErrInvalidXML, "expected exactly one direct <samlp:Status>")
	}
	status := statuses[0]
	codes := status.DirectChildren(NSSAMLP, "StatusCode")
	if len(codes) != 1 {
		return newError(ErrInvalidXML, "expected exactly one <samlp:StatusCode> inside <samlp:Status>")
	}
	topCode := codes[0]
	value := topCode.AttrValue("Value")
	if value == "" {
		return newError(ErrInvalidXML, "<samlp:StatusCode> is missing Value attribute")
	}

	if value == StatusSuccess {
		var nestedErr error
		first := true
		topCode.WalkElements(func(n *XMLNode) bool {
			if first {
				first = false
				return true
			}
			isStatusCode := n.Namespace == NSSAMLP && n.Local == "StatusCode"
			nestedVal := n.AttrValue("Value")
			if !isStatusCode || nestedVal != StatusSuccess {
				code := value
				if isStatusCode && nestedVal != "" {
					code = nestedVal
				}
				nestedErr = newErrorf(ErrStatusNotSuccess, "%q", code)
				return false
			}
			return true
		})
		if nestedErr != nil {
			return nestedErr
		}
		return nil
	}

	return newErrorf(ErrStatusNotSuccess, "%q", value)
}

type subjectConfirmationMatch struct {
	notOnOrAfter          int64
	maxReplayNotOnOrAfter int64
	inResponseTo          string
	hasInResponseTo       bool
}

func validateSubjectConfirmation(subject *XMLNode, expectedACSURL, expectedInResponseTo string, nowUnixSecs, skew int64) (subjectConfirmationMatch, error) {
	confirmations := subject.DirectChildren(NSSAML, "SubjectConfirmation")
	var (
		lastErr      error
		selected     bool
		selNOA       int64
		selIRT       string
		selHasIRT    bool
		maxReplayNOA int64
		hasMaxReplay bool
	)

	for _, sc := range confirmations {
		if sc.AttrValue("Method") != CMBearer {
			continue
		}
		dataNodes := sc.DirectChildren(NSSAML, "SubjectConfirmationData")
		if len(dataNodes) != 1 {
			if !selected {
				lastErr = newError(ErrInvalidSubjectConfirmation, "bearer SubjectConfirmation must have exactly one <saml:SubjectConfirmationData>")
			}
			continue
		}
		data := dataNodes[0]

		recipient, hasRecip := data.Attr("Recipient")
		if !hasRecip {
			if !selected {
				lastErr = newError(ErrInvalidSubjectConfirmation, "SubjectConfirmationData is missing Recipient")
			}
			continue
		}
		if recipient != expectedACSURL {
			if !selected {
				lastErr = newErrorf(ErrInvalidSubjectConfirmation, "Recipient mismatch: expected %q, got %q", expectedACSURL, recipient)
			}
			continue
		}

		noaRaw, hasNOA := data.Attr("NotOnOrAfter")
		if !hasNOA {
			if !selected {
				lastErr = newError(ErrInvalidSubjectConfirmation, "SubjectConfirmationData is missing NotOnOrAfter")
			}
			continue
		}
		noaTime, err := ParseSAMLTimestampTime(noaRaw)
		if err != nil {
			if !selected {
				return subjectConfirmationMatch{}, err
			}
			continue
		}
		noa := noaTime.Unix()

		var nbTime time.Time
		hasNB := false
		if nbRaw, ok := data.Attr("NotBefore"); ok {
			nbTime, err = ParseSAMLTimestampTime(nbRaw)
			if err != nil {
				if !selected {
					return subjectConfirmationMatch{}, err
				}
				continue
			}
			hasNB = true
			if !nbTime.Before(noaTime) {
				if !selected {
					lastErr = newError(ErrAssertionExpired, "")
				}
				continue
			}
		}

		// Track the latest parseable NotOnOrAfter across every bearer confirmation for our ACS,
		// so ReplayCacheUntil covers every window in which this assertion could be accepted.
		if !hasMaxReplay || noa > maxReplayNOA {
			maxReplayNOA = noa
			hasMaxReplay = true
		}

		if selected {
			continue
		}

		nowTime := time.Unix(nowUnixSecs, 0).UTC()
		skewDur := time.Duration(skew) * time.Second
		if !nowTime.Before(noaTime.Add(skewDur)) {
			lastErr = newError(ErrAssertionExpired, "")
			continue
		}

		if hasNB && nbTime.After(nowTime.Add(skewDur)) {
			lastErr = newError(ErrAssertionNotYetValid, "")
			continue
		}

		scIRT, hasSCIRT := data.Attr("InResponseTo")
		if expectedInResponseTo != "" && (!hasSCIRT || scIRT != expectedInResponseTo) {
			lastErr = newErrorf(ErrInvalidInResponseTo, "expected %q, got %q", expectedInResponseTo, scIRT)
			continue
		}

		selected = true
		selNOA = noa
		selIRT = scIRT
		selHasIRT = hasSCIRT
	}

	if selected {
		replayNOA := selNOA
		if hasMaxReplay {
			replayNOA = maxReplayNOA
		}
		return subjectConfirmationMatch{
			notOnOrAfter:          selNOA,
			maxReplayNotOnOrAfter: replayNOA,
			inResponseTo:          selIRT,
			hasInResponseTo:       selHasIRT,
		}, nil
	}

	if lastErr != nil {
		return subjectConfirmationMatch{}, lastErr
	}
	return subjectConfirmationMatch{}, newError(ErrInvalidSubjectConfirmation, "no valid bearer <saml:SubjectConfirmation> found")
}

func validateConditions(assertion *XMLNode, spEntityID string, nowUnixSecs, skew int64) (*int64, error) {
	conditionsNodes := assertion.DirectChildren(NSSAML, "Conditions")
	if len(conditionsNodes) != 1 {
		return nil, newError(ErrInvalidXML, "SAML Assertion must contain exactly one direct <saml:Conditions>")
	}
	conditions := conditionsNodes[0]

	for _, attr := range conditions.Attrs {
		if attr.Namespace != "" || (attr.Local != "NotBefore" && attr.Local != "NotOnOrAfter") {
			return nil, newError(ErrUnsupportedCondition, "<saml:Conditions> accepts only NotBefore and NotOnOrAfter attributes")
		}
	}

	nowTime := time.Unix(nowUnixSecs, 0).UTC()
	skewDur := time.Duration(skew) * time.Second

	var nbTime time.Time
	hasNB := false
	if nbRaw, ok := conditions.Attr("NotBefore"); ok {
		var err error
		nbTime, err = ParseSAMLTimestampTime(nbRaw)
		if err != nil {
			return nil, err
		}
		hasNB = true
	}

	var condNOA *int64
	var noaTime time.Time
	hasNOA := false
	if noaRaw, ok := conditions.Attr("NotOnOrAfter"); ok {
		var err error
		noaTime, err = ParseSAMLTimestampTime(noaRaw)
		if err != nil {
			return nil, err
		}
		hasNOA = true
		noaSecs := noaTime.Unix()
		condNOA = &noaSecs
	}

	// SAML 2.0 Core §2.5.1.2: if NotBefore >= NotOnOrAfter, the validity interval is empty/invalid.
	if hasNB && hasNOA && !nbTime.Before(noaTime) {
		return nil, newError(ErrAssertionExpired, "")
	}
	if hasNB && nbTime.After(nowTime.Add(skewDur)) {
		return nil, newError(ErrAssertionNotYetValid, "")
	}
	if hasNOA && !nowTime.Before(noaTime.Add(skewDur)) {
		return nil, newError(ErrAssertionExpired, "")
	}

	// SAML 2.0 Core §2.5.1.1: inspect every child; unknown/malformed conditions reject the assertion.
	audienceRestrictions := 0
	oneTimeUse := 0
	proxyRestrictions := 0
	for _, child := range conditions.Children {
		switch child.Kind {
		case XMLNodeText:
			if !isXMLWhitespaceOnly(child.Text) {
				return nil, newError(ErrUnsupportedCondition, "<saml:Conditions> must not contain character data")
			}
			continue
		case XMLNodeComment:
			continue
		case XMLNodeElement:
		}
		if child.Namespace != NSSAML {
			return nil, newErrorf(ErrUnsupportedCondition, "unknown condition element %q", child.Local)
		}
		switch child.Local {
		case "AudienceRestriction":
			audienceRestrictions++
			if err := validateAudienceRestriction(child, spEntityID); err != nil {
				return nil, err
			}
		case "OneTimeUse":
			oneTimeUse++
			if oneTimeUse > 1 || len(child.Children) > 0 || len(child.Attrs) > 0 {
				return nil, newError(ErrUnsupportedCondition, "<saml:OneTimeUse> must appear at most once and be empty")
			}
		case "ProxyRestriction":
			proxyRestrictions++
			if proxyRestrictions > 1 {
				return nil, newError(ErrUnsupportedCondition, "<saml:ProxyRestriction> must appear at most once")
			}
			if err := validateProxyRestriction(child); err != nil {
				return nil, err
			}
		default:
			return nil, newErrorf(ErrUnsupportedCondition, "unknown condition element saml:%s", child.Local)
		}
	}

	if audienceRestrictions == 0 {
		return nil, newErrorf(ErrInvalidAudience, "expected %q", spEntityID)
	}
	return condNOA, nil
}

func validateAudienceRestriction(node *XMLNode, spEntityID string) error {
	if len(node.Attrs) > 0 {
		return newError(ErrUnsupportedCondition, "<saml:AudienceRestriction> must not carry attributes")
	}
	matched := false
	for _, child := range node.Children {
		switch child.Kind {
		case XMLNodeElement:
			if child.Namespace != NSSAML || child.Local != "Audience" || len(child.Attrs) > 0 {
				return newError(ErrUnsupportedCondition, "<saml:AudienceRestriction> may only contain <saml:Audience>")
			}
			audText, err := StrictElementText(child, "saml:Audience")
			if err != nil {
				return err
			}
			if strings.TrimSpace(audText) == spEntityID {
				matched = true
			}
		case XMLNodeText:
			if !isXMLWhitespaceOnly(child.Text) {
				return newError(ErrUnsupportedCondition, "<saml:AudienceRestriction> must not contain character data")
			}
		}
	}
	if !matched {
		return newErrorf(ErrInvalidAudience, "expected %q", spEntityID)
	}
	return nil
}

func validateProxyRestriction(node *XMLNode) error {
	for _, attr := range node.Attrs {
		if attr.Namespace != "" || attr.Local != "Count" || !isASCIIDigits(attr.Value) {
			return newError(ErrUnsupportedCondition, "<saml:ProxyRestriction> accepts only a non-negative integer Count")
		}
	}
	for _, child := range node.Children {
		switch child.Kind {
		case XMLNodeElement:
			if child.Namespace != NSSAML || child.Local != "Audience" || len(child.Attrs) > 0 {
				return newError(ErrUnsupportedCondition, "<saml:ProxyRestriction> may only contain <saml:Audience>")
			}
			if _, err := StrictElementText(child, "saml:Audience"); err != nil {
				return err
			}
		case XMLNodeText:
			if !isXMLWhitespaceOnly(child.Text) {
				return newError(ErrUnsupportedCondition, "<saml:ProxyRestriction> must not contain character data")
			}
		}
	}
	return nil
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func saturatingAddInt64(a, b int64) int64 {
	const maxInt64 = 1<<63 - 1
	const minInt64 = -1 << 63
	if b > 0 && a > maxInt64-b {
		return maxInt64
	}
	if b < 0 && a < minInt64-b {
		return minInt64
	}
	return a + b
}
