package laravelsaml2

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"unicode"

	"github.com/bowerbird-si/laravel-go-saml2"
)

// UserDetails holds mapped application user attributes extracted from a verified *saml2.Assertion.
//
// Mirrors BookStack\Access\Saml2Service::getUserDetails() and getUserGroups().
// Formatting, logging, and JSON marshaling redact identifiers, name, email, and group names.
type UserDetails struct {
	// ExternalID links the IdP subject to the local application user.
	ExternalID string
	// Name is the display name joined from DisplayNameAttributes (falling back to ExternalID).
	Name string
	// Email is the resolved email address (from EmailAttribute, or NameID if email-shaped).
	Email string
	// SAMLID is the raw SAML NameID.
	SAMLID string
	// Groups holds extracted group memberships when UserToGroups is enabled.
	Groups []string
}

// String returns a redacted representation of d.
func (d UserDetails) String() string {
	return fmt.Sprintf("laravelsaml2.UserDetails{HasEmail:%t, GroupCount:%d}", d.Email != "", len(d.Groups))
}

// GoString returns a redacted Go-syntax representation of d.
func (d UserDetails) GoString() string { return d.String() }

// Format writes the redacted representation for every fmt verb.
func (d UserDetails) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, d.String()) }

// LogValue returns a redacted slog value.
func (d UserDetails) LogValue() slog.Value { return slog.StringValue(d.String()) }

// MarshalJSON encodes only non-sensitive summary flags and counts.
func (d UserDetails) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		HasEmail   bool `json:"has_email"`
		GroupCount int  `json:"group_count"`
	}{d.Email != "", len(d.Groups)})
}

// Service maps verified SAML 2.0 assertions into application UserDetails according to Config.
//
// PHP equivalent: BookStack\Access\Saml2Service.
type Service struct {
	config Config
}

// String returns a redacted representation of s.
func (s *Service) String() string {
	if s == nil {
		return "laravelsaml2.Service{<nil>}"
	}
	return fmt.Sprintf("laravelsaml2.Service{Config:%s}", s.config.String())
}

// GoString returns a redacted Go-syntax representation of s.
func (s *Service) GoString() string { return s.String() }

// Format writes the redacted representation for every fmt verb.
func (s *Service) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, s.String()) }

// LogValue returns a redacted slog value.
func (s *Service) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalJSON encodes only redacted service configuration metadata.
func (s *Service) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Config Config `json:"config"`
	}{s.config})
}

// NewService creates a Service backed by cfg.
func NewService(cfg Config) *Service {
	return &Service{config: cfg.clone()}
}

// Config returns a copy of the service's Config.
func (s *Service) Config() Config {
	if s == nil {
		return DefaultConfig()
	}
	return s.config.clone()
}

// ExtractUserDetails maps a verified *saml2.Assertion into UserDetails.
//
// PHP equivalent: BookStack\Access\Saml2Service::getUserDetails() and getUserGroups().
func (s *Service) ExtractUserDetails(assertion *saml2.Assertion) UserDetails {
	if s == nil || assertion == nil {
		return UserDetails{}
	}
	samlID := assertion.NameID

	externalID := samlID
	if extKey := strings.TrimSpace(s.config.ExternalIDAttribute); extKey != "" {
		if val, ok := assertion.FirstAttribute(extKey); ok && val != "" {
			externalID = val
		}
	}

	email := ""
	if val, ok := assertion.FirstAttribute(s.config.EmailAttribute); ok && val != "" {
		email = val
	} else if looksLikeEmail(samlID) {
		email = samlID
	}

	var nameParts []string
	for _, attrKey := range s.config.DisplayNameAttributes {
		if val, ok := assertion.FirstAttribute(attrKey); ok && val != "" {
			nameParts = append(nameParts, val)
		}
	}
	name := externalID
	if len(nameParts) > 0 {
		name = strings.Join(nameParts, " ")
	}

	var groups []string
	if s.config.UserToGroups {
		groups = slices.Clone(assertion.Attribute(s.config.GroupAttribute))
	}

	return UserDetails{
		ExternalID: externalID,
		Name:       name,
		Email:      email,
		SAMLID:     samlID,
		Groups:     groups,
	}
}

func looksLikeEmail(value string) bool {
	local, domain, ok := strings.Cut(value, "@")
	if !ok || local == "" || domain == "" || !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range value {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
