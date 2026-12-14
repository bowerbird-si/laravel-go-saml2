package saml2

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode"
)

const maxDisplayRunes = 256

// Sentinel errors returned wrapped in *Error so callers can inspect failure causes with errors.Is.
var (
	// ErrConfiguration reports invalid or incomplete SP, IdP, or security configuration.
	ErrConfiguration = errors.New("SAML2 configuration error")
	// ErrInvalidXML reports malformed XML or structural violations.
	ErrInvalidXML = errors.New("invalid XML")
	// ErrDTDForbidden reports a forbidden <!DOCTYPE> or <!ENTITY> declaration (XXE defense).
	ErrDTDForbidden = errors.New("XML DTD and entity declarations are forbidden")
	// ErrXMLLimitExceeded reports an exceeded nesting depth, namespace-inheritance budget, node cap, or C14N output cap.
	ErrXMLLimitExceeded = errors.New("XML resource limit exceeded")
	// ErrProcessingInstructionForbidden reports a forbidden processing instruction (other than the XML declaration).
	ErrProcessingInstructionForbidden = errors.New("XML processing instructions are forbidden")
	// ErrDuplicateID reports a duplicate ID/Id/id/xml:id attribute value anywhere in the document (XSW defense).
	ErrDuplicateID = errors.New("duplicate XML ID attribute detected")
	// ErrCommentSplitting reports an XML comment inside a security-sensitive text element.
	ErrCommentSplitting = errors.New("XML comment inside security-sensitive element is forbidden")
	// ErrPayloadTooLarge reports a payload exceeding the configured byte size limit.
	ErrPayloadTooLarge = errors.New("payload exceeds size limit")
	// ErrDecompressionLimitExceeded reports an HTTP-Redirect DEFLATE stream exceeding its inflated limit.
	ErrDecompressionLimitExceeded = errors.New("decompressed payload exceeded limit")
	// ErrBase64Decode reports a Base64 decoding failure.
	ErrBase64Decode = errors.New("base64 decode error")
	// ErrDecompression reports a DEFLATE compression or inflation failure.
	ErrDecompression = errors.New("DEFLATE error")
	// ErrCanonicalization reports an Exclusive XML Canonicalization failure.
	ErrCanonicalization = errors.New("canonicalization error")
	// ErrUnsupportedAlgorithm reports a disallowed, deprecated (SHA-1, HMAC), or unknown algorithm URI.
	ErrUnsupportedAlgorithm = errors.New("unsupported or disallowed algorithm")
	// ErrUnsupportedTransform reports an unsupported or disallowed XML-DSig transform URI.
	ErrUnsupportedTransform = errors.New("unsupported or disallowed XML-DSig transform")
	// ErrInvalidKey reports an invalid X.509 certificate, SPKI public key, or private signing key.
	ErrInvalidKey = errors.New("invalid cryptographic key or certificate")
	// ErrSignatureMissing reports a missing required XML-DSig or HTTP-Redirect signature.
	ErrSignatureMissing = errors.New("required signature is missing")
	// ErrSignatureStructure reports a malformed <ds:Signature> structure or invalid reference target.
	ErrSignatureStructure = errors.New("invalid XML-DSig signature structure")
	// ErrDigestMismatch reports a constant-time digest comparison mismatch.
	ErrDigestMismatch = errors.New("XML-DSig reference digest mismatch")
	// ErrInvalidSignature reports a failed cryptographic signature verification against all configured IdP certificates.
	ErrInvalidSignature = errors.New("cryptographic signature verification failed")
	// ErrEncryptedAssertionUnsupported reports an unsupported <saml:EncryptedAssertion> element.
	ErrEncryptedAssertionUnsupported = errors.New("encrypted SAML assertions are not supported")
	// ErrEncryptedNameIDUnsupported reports an unsupported <saml:EncryptedID> element.
	ErrEncryptedNameIDUnsupported = errors.New("encrypted SAML NameIDs are not supported")
	// ErrStatusNotSuccess reports a SAML Response or LogoutResponse status code other than Success.
	ErrStatusNotSuccess = errors.New("SAML status was not Success")
	// ErrInvalidIssuer reports an <Issuer> mismatch against the configured IdP entity ID.
	ErrInvalidIssuer = errors.New("SAML issuer mismatch")
	// ErrInvalidDestination reports a missing or mismatched Destination attribute.
	ErrInvalidDestination = errors.New("SAML destination mismatch")
	// ErrInvalidInResponseTo reports a missing, unexpected, or mismatched InResponseTo attribute.
	ErrInvalidInResponseTo = errors.New("SAML InResponseTo mismatch")
	// ErrInvalidSubjectConfirmation reports an invalid or missing bearer <saml:SubjectConfirmation>.
	ErrInvalidSubjectConfirmation = errors.New("invalid SAML SubjectConfirmation")
	// ErrInvalidAudience reports an <AudienceRestriction> that does not include the SP entity ID.
	ErrInvalidAudience = errors.New("SAML assertion audience does not include SP entity ID")
	// ErrAssertionNotYetValid reports an assertion whose NotBefore is in the future beyond clock skew.
	ErrAssertionNotYetValid = errors.New("SAML assertion is not yet valid")
	// ErrAssertionExpired reports an assertion or SubjectConfirmation whose NotOnOrAfter has passed.
	ErrAssertionExpired = errors.New("SAML assertion has expired")
	// ErrSessionExpired reports an AuthnStatement whose SessionNotOnOrAfter has passed.
	ErrSessionExpired = errors.New("SAML session has expired")
	// ErrInvalidAuthnStatementCount reports an assertion that does not contain exactly one direct AuthnStatement.
	ErrInvalidAuthnStatementCount = errors.New("SAML assertion must contain exactly one AuthnStatement")
	// ErrUnsupportedCondition reports an unknown or malformed <saml:Conditions> child or attribute.
	ErrUnsupportedCondition = errors.New("unsupported or invalid SAML assertion condition")
	// ErrMissingAssertion reports a SAML Response containing no assertion.
	ErrMissingAssertion = errors.New("SAML response contains no assertion")
	// ErrMultipleAssertions reports a SAML Response containing more than one assertion or a misplaced assertion.
	ErrMultipleAssertions = errors.New("SAML response must contain exactly one direct-child assertion")
	// ErrDuplicateAttributeName reports repeated Attribute/@Name or FriendlyName when disallowed.
	ErrDuplicateAttributeName = errors.New("SAML assertion repeats attribute name")
	// ErrMissingNameID reports a missing or empty <saml:NameID>.
	ErrMissingNameID = errors.New("SAML assertion is missing a valid NameID")
	// ErrInvalidTimestamp reports an invalid ISO-8601 / SAML 2.0 UTC timestamp.
	ErrInvalidTimestamp = errors.New("invalid SAML timestamp")
	// ErrInvalidMetadata reports invalid SAML 2.0 metadata XML.
	ErrInvalidMetadata = errors.New("invalid SAML metadata")
	// ErrInvalidRelayState reports an unsafe or malformed RelayState value.
	ErrInvalidRelayState = errors.New("invalid RelayState")
	// ErrInvalidBinding reports an invalid SAML binding or query string encoding.
	ErrInvalidBinding = errors.New("invalid SAML binding")
	// ErrSingleLogoutNotSupported reports that Single Logout is not configured for the IdP.
	ErrSingleLogoutNotSupported = errors.New("single logout (SLO) is not configured for this Identity Provider")
	// ErrSigningFailed reports a cryptographic signing failure.
	ErrSigningFailed = errors.New("signing failed")
	// ErrAssertionReplayed reports an assertion ID already recorded in a ReplayCache.
	ErrAssertionReplayed = errors.New("SAML assertion has already been consumed")
)

// Error is a structured, log-sanitized error returned by this package.
//
// Values copied from untrusted input are rendered with control characters escaped,
// URL userinfo masked (`scheme://***@host`), and truncated to 256 runes. Formatting
// and structured logging methods never bypass this sanitization.
type Error struct {
	// Kind is the sentinel error matched by errors.Is.
	Kind error
	// Detail is the sanitized diagnostic detail, if any.
	Detail string
}

// NewError creates a sanitized *Error wrapping kind.
func newError(kind error, detail string) *Error {
	if detail == "" {
		return &Error{Kind: kind}
	}
	return &Error{Kind: kind, Detail: sanitizeUntrusted(detail)}
}

func newErrorf(kind error, format string, args ...any) *Error {
	return newError(kind, fmt.Sprintf(format, args...))
}

// Error implements the error interface using the sanitized message.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Kind == nil {
		return e.Detail
	}
	if e.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Detail
}

// Unwrap returns Kind so errors.Is matches the sentinel category.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

// String returns the sanitized error message.
func (e *Error) String() string { return e.Error() }

// GoString returns a sanitized Go-syntax representation of the error.
func (e *Error) GoString() string { return fmt.Sprintf("saml2.Error{%q}", e.Error()) }

// Format writes the sanitized message for every fmt verb.
func (e *Error) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, e.Error()) }

// LogValue returns a sanitized slog representation of the error.
func (e *Error) LogValue() slog.Value { return slog.StringValue(e.Error()) }

// sanitizeUntrusted masks URL userinfo, escapes control characters, and caps
// length at maxDisplayRunes so attacker-controlled input cannot forge log lines
// or leak credentials embedded in URLs.
func sanitizeUntrusted(value string) string {
	masked := maskURLUserinfo(value)
	var b strings.Builder
	b.Grow(min(len(masked), maxDisplayRunes))
	count := 0
	for _, r := range masked {
		if count == maxDisplayRunes {
			b.WriteRune('…')
			break
		}
		count++
		if unicode.IsControl(r) {
			switch r {
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// maskURLUserinfo replaces the userinfo portion (`user:pass@`) of every
// `scheme://` authority in value with `***@`. Per RFC 3986 §3.2.1, single
// quote `'` is a valid sub-delim in userinfo and does not end the authority.
func maskURLUserinfo(value string) string {
	if !strings.Contains(value, "://") || !strings.Contains(value, "@") {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	rest := value
	for {
		pos := strings.Index(rest, "://")
		if pos < 0 {
			out.WriteString(rest)
			return out.String()
		}
		out.WriteString(rest[:pos+3])
		tail := rest[pos+3:]
		authorityEnd := len(tail)
		for i, r := range tail {
			if r == '/' || r == '?' || r == '#' || r == '`' || r == '"' || unicode.IsSpace(r) {
				authorityEnd = i
				break
			}
		}
		authority := tail[:authorityEnd]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			out.WriteString("***")
			out.WriteString(authority[at:])
		} else {
			out.WriteString(authority)
		}
		rest = tail[authorityEnd:]
	}
}
