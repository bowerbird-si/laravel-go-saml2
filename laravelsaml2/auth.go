package laravelsaml2

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-saml2"
)

// User wraps a cryptographically verified *saml2.Assertion.
//
// PHP equivalent: Slides\Saml2\Saml2User in scaler-tech/laravel-saml2.
// Formatting, logging, and JSON marshaling redact NameID, attribute values, and SessionIndex.
type User struct {
	assertion *saml2.Assertion
}

// NewUser wraps a verified *saml2.Assertion.
func NewUser(assertion *saml2.Assertion) *User {
	return &User{assertion: assertion}
}

// UserID returns the user identifier (NameID).
//
// PHP equivalent: Saml2User::getUserId().
func (u *User) UserID() string {
	if u == nil || u.assertion == nil {
		return ""
	}
	return u.assertion.NameID
}

// NameID returns the subject NameID.
//
// PHP equivalent: Saml2User::getNameId().
func (u *User) NameID() string { return u.UserID() }

// NameIDFormat returns the NameID format URI, if present.
func (u *User) NameIDFormat() string {
	if u == nil || u.assertion == nil {
		return ""
	}
	return u.assertion.NameIDFormat
}

// SessionIndex returns the SAML SessionIndex, if present.
//
// PHP equivalent: Saml2User::getSessionIndex().
func (u *User) SessionIndex() string {
	if u == nil || u.assertion == nil {
		return ""
	}
	return u.assertion.SessionIndex
}

// Attributes returns a copy of all SAML attributes keyed by Name.
//
// PHP equivalent: Saml2User::getAttributes().
func (u *User) Attributes() map[string][]string {
	if u == nil || u.assertion == nil {
		return nil
	}
	out := make(map[string][]string, len(u.assertion.Attributes))
	for k, v := range u.assertion.Attributes {
		out[k] = slices.Clone(v)
	}
	return out
}

// Attribute returns a copy of a single SAML attribute's values by Name.
//
// PHP equivalent: Saml2User::getAttribute($name).
func (u *User) Attribute(name string) []string {
	if u == nil || u.assertion == nil {
		return nil
	}
	return u.assertion.Attribute(name)
}

// AttributesWithFriendlyName returns a copy of all SAML attributes keyed by FriendlyName.
//
// PHP equivalent: Saml2User::getAttributesWithFriendlyName().
func (u *User) AttributesWithFriendlyName() map[string][]string {
	if u == nil || u.assertion == nil {
		return nil
	}
	out := make(map[string][]string, len(u.assertion.FriendlyAttributes))
	for k, v := range u.assertion.FriendlyAttributes {
		out[k] = slices.Clone(v)
	}
	return out
}

// ParseAttributes maps SAML attribute names into application property names.
// Each pair is [propertyName, samlAttrName].
//
// PHP equivalent: Saml2User::parseAttributes($attributes).
func (u *User) ParseAttributes(mapping [][2]string) map[string][]string {
	out := make(map[string][]string, len(mapping))
	if u == nil || u.assertion == nil {
		return out
	}
	for _, pair := range mapping {
		if vals := u.assertion.Attribute(pair[1]); vals != nil {
			out[pair[0]] = vals
		}
	}
	return out
}

// Assertion returns the underlying verified *saml2.Assertion.
func (u *User) Assertion() *saml2.Assertion {
	if u == nil {
		return nil
	}
	return u.assertion
}

// RawSAMLAssertion returns the raw verified <saml:Assertion> XML element string.
//
// PHP equivalent: Saml2User::getRawSamlAssertion().
func (u *User) RawSAMLAssertion() string {
	if u == nil || u.assertion == nil {
		return ""
	}
	return u.assertion.RawXML
}

// IntendedURL safely validates an optional RelayState redirect URL against allowedOrigins.
// Returns ("", nil) when relayState is empty or whitespace-only.
//
// Hardened replacement for Saml2User::getIntendedUrl().
func IntendedURL(relayState string, allowedOrigins []string) (string, error) {
	if strings.TrimSpace(relayState) == "" {
		return "", nil
	}
	return saml2.ValidateRelayState(relayState, allowedOrigins)
}

// String returns a redacted representation of u.
func (u User) String() string {
	if u.assertion == nil {
		return "laravelsaml2.User{<nil>}"
	}
	return fmt.Sprintf("laravelsaml2.User{Assertion:%s}", u.assertion.String())
}

// GoString returns a redacted Go-syntax representation of u.
func (u User) GoString() string { return u.String() }

// Format writes the redacted representation for every fmt verb.
func (u User) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, u.String()) }

// LogValue returns a redacted slog value.
func (u User) LogValue() slog.Value { return slog.StringValue(u.String()) }

// MarshalJSON encodes only the redacted assertion metadata.
func (u User) MarshalJSON() ([]byte, error) {
	if u.assertion == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Assertion saml2.Assertion `json:"assertion"`
	}{Assertion: *u.assertion})
}

// Auth is the Laravel SAML 2.0 authentication facade wrapping *saml2.Client.
//
// PHP equivalent: Slides\Saml2\Auth in scaler-tech/laravel-saml2.
type Auth struct {
	client *saml2.Client
}

// String returns a redacted representation of a.
func (a Auth) String() string {
	if a.client == nil {
		return "laravelsaml2.Auth{<nil>}"
	}
	return fmt.Sprintf("laravelsaml2.Auth{Client:%s}", a.client.String())
}

// GoString returns a redacted Go-syntax representation of a.
func (a Auth) GoString() string { return a.String() }

// Format writes the redacted representation for every fmt verb.
func (a Auth) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, a.String()) }

// LogValue returns a redacted slog value.
func (a Auth) LogValue() slog.Value { return slog.StringValue(a.String()) }

// MarshalJSON encodes only the redacted client metadata.
func (a Auth) MarshalJSON() ([]byte, error) {
	if a.client == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Client *saml2.Client `json:"client"`
	}{a.client})
}

// NewAuth wraps a validated *saml2.Client.
func NewAuth(client *saml2.Client) *Auth {
	return &Auth{client: client}
}

// NewAuthFromConfig validates cfg and returns an *Auth.
func NewAuthFromConfig(cfg saml2.ClientConfig) (*Auth, error) {
	client, err := saml2.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Auth{client: client}, nil
}

// Client returns the underlying *saml2.Client.
func (a *Auth) Client() *saml2.Client {
	if a == nil {
		return nil
	}
	return a.client
}

// Login initiates a SAML 2.0 login flow, returning the AuthnRequest ID, XML,
// HTTP-Redirect URL, and HTTP-POST payload.
//
// PHP equivalent: Slides\Saml2\Auth::login().
func (a *Auth) Login(opts saml2.AuthnRequestOptions) (saml2.AuthnRequestResult, error) {
	return a.client.BuildAuthnRequest(opts)
}

// ACS processes and verifies a Base64-encoded SAMLResponse, returning the verified *User.
//
// PHP equivalent: Slides\Saml2\Auth::acs() + Slides\Saml2\Auth::getSaml2User().
func (a *Auth) ACS(samlResponseBase64, expectedInResponseTo string) (*User, error) {
	assertion, err := a.client.ProcessResponse(samlResponseBase64, expectedInResponseTo)
	if err != nil {
		return nil, err
	}
	return NewUser(assertion), nil
}

// ACSAt is the deterministic-time variant of ACS for testing.
func (a *Auth) ACSAt(samlResponseBase64, expectedInResponseTo string, nowUnixSecs int64) (*User, error) {
	assertion, err := a.client.ProcessResponseAt(samlResponseBase64, expectedInResponseTo, nowUnixSecs)
	if err != nil {
		return nil, err
	}
	return NewUser(assertion), nil
}

// Logout initiates an SP-initiated Single Logout flow.
//
// PHP equivalent: Slides\Saml2\Auth::logout().
func (a *Auth) Logout(opts saml2.LogoutRequestOptions) (saml2.LogoutRequestResult, error) {
	return a.client.BuildLogoutRequest(opts)
}

// LogoutResponse builds a SAML 2.0 LogoutResponse for an IdP-initiated LogoutRequest.
func (a *Auth) LogoutResponse(inResponseTo, relayState, statusCode string) (saml2.LogoutResponseResult, error) {
	return a.client.BuildLogoutResponse(inResponseTo, relayState, statusCode)
}

// SLSRequest verifies and parses an incoming HTTP-Redirect IdP-initiated LogoutRequest.
//
// PHP equivalent: Slides\Saml2\Auth::sls() (request branch).
func (a *Auth) SLSRequest(rawQuery string) (*saml2.ParsedLogoutRequest, error) {
	return a.client.ProcessLogoutRequestRedirect(rawQuery)
}

// SLSRequestAt is the deterministic-time variant of SLSRequest for testing.
func (a *Auth) SLSRequestAt(rawQuery string, nowUnixSecs int64) (*saml2.ParsedLogoutRequest, error) {
	return a.client.ProcessLogoutRequestRedirectAt(rawQuery, nowUnixSecs)
}

// SLSResponse verifies and parses an incoming HTTP-Redirect LogoutResponse.
// expectedInResponseTo must be the non-empty LogoutRequestResult.ID stored when starting logout.
//
// PHP equivalent: Slides\Saml2\Auth::sls() (response branch).
func (a *Auth) SLSResponse(rawQuery, expectedInResponseTo string) (*saml2.ParsedLogoutResponse, error) {
	return a.client.ProcessLogoutResponseRedirect(rawQuery, expectedInResponseTo)
}

// SLSResponseAt is the deterministic-time variant of SLSResponse for testing.
func (a *Auth) SLSResponseAt(rawQuery, expectedInResponseTo string, nowUnixSecs int64) (*saml2.ParsedLogoutResponse, error) {
	return a.client.ProcessLogoutResponseRedirectAt(rawQuery, expectedInResponseTo, nowUnixSecs)
}

// Metadata generates local Service Provider metadata XML.
//
// PHP equivalent: Slides\Saml2\Auth::getMetadata().
func (a *Auth) Metadata() (string, error) {
	return a.client.BuildSPMetadata()
}

// IntendedURL safely validates an optional RelayState redirect URL against allowedOrigins using
// this Auth client's configured RelayState byte cap (80 bytes when StrictRelayStateLimit is true).
// Returns ("", nil) when relayState is empty or whitespace-only.
func (a *Auth) IntendedURL(relayState string, allowedOrigins []string) (string, error) {
	if strings.TrimSpace(relayState) == "" {
		return "", nil
	}
	return a.client.ValidateRelayState(relayState, allowedOrigins)
}
