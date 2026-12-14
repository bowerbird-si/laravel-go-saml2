package saml2

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	percentEncodingFactor      = 3
	redirectQueryOverheadBytes = 2048
)

// MaxRedirectQueryBytes returns the longest raw HTTP-Redirect query string accepted
// for a given decoded Base64 payload limit.
func MaxRedirectQueryBytes(maxB64Bytes int) int {
	if maxB64Bytes < 0 {
		maxB64Bytes = 0
	}
	return (maxB64Bytes+MaxRelayStateBytes)*percentEncodingFactor +
		MaxRedirectSigAlgBytes +
		MaxRedirectSignatureBytes +
		redirectQueryOverheadBytes
}

// HTTPPostBinding holds the form payload for submitting a SAML 2.0 message via HTTP-POST.
//
// Its formatting, logging, and JSON marshaling methods redact ActionURL, SAMLMessage, and RelayState.
type HTTPPostBinding struct {
	// ActionURL is the target IdP or SP endpoint URL (form action).
	ActionURL string
	// FieldName is the form field name ("SAMLRequest" or "SAMLResponse").
	FieldName string
	// SAMLMessage is the standard Base64-encoded XML message (not deflated for HTTP-POST).
	SAMLMessage string
	// RelayState is the optional RelayState form field value.
	RelayState string
	// HasRelayState reports whether RelayState was explicitly set.
	HasRelayState bool
}

// String returns a redacted representation of b.
func (b HTTPPostBinding) String() string {
	return fmt.Sprintf("saml2.HTTPPostBinding{ActionURLLen:%d, FieldName:%q, SAMLMessageLen:%d, HasRelayState:%t}",
		len(b.ActionURL), b.FieldName, len(b.SAMLMessage), b.HasRelayState)
}

// GoString returns a redacted Go-syntax representation of b.
func (b HTTPPostBinding) GoString() string { return b.String() }

// Format writes the redacted representation for every fmt verb.
func (b HTTPPostBinding) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, b.String()) }

// LogValue returns a redacted slog value.
func (b HTTPPostBinding) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes only non-sensitive metadata about b.
func (b HTTPPostBinding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ActionURLLen   int    `json:"action_url_len"`
		FieldName      string `json:"field_name"`
		SAMLMessageLen int    `json:"saml_message_len"`
		HasRelayState  bool   `json:"has_relay_state"`
	}{len(b.ActionURL), b.FieldName, len(b.SAMLMessage), b.HasRelayState})
}

// RedirectBindingParams holds decoded parameters from an incoming HTTP-Redirect raw query string.
//
// Its formatting, logging, and JSON marshaling methods redact XML and RelayState.
type RedirectBindingParams struct {
	// XML is the decoded and inflated SAML XML message.
	XML string
	// RelayState is the optional percent-decoded RelayState value.
	RelayState string
	// HasRelayState reports whether RelayState was present in the query string.
	HasRelayState bool
	// VerifiedAlgorithm is the verified SignatureAlgorithm when Signature was present and verified.
	VerifiedAlgorithm SignatureAlgorithm
}

// String returns a redacted representation of p.
func (p RedirectBindingParams) String() string {
	return fmt.Sprintf("saml2.RedirectBindingParams{XMLLen:%d, HasRelayState:%t, VerifiedAlgorithm:%q}",
		len(p.XML), p.HasRelayState, string(p.VerifiedAlgorithm))
}

// GoString returns a redacted Go-syntax representation of p.
func (p RedirectBindingParams) GoString() string { return p.String() }

// Format writes the redacted representation for every fmt verb.
func (p RedirectBindingParams) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, p.String()) }

// LogValue returns a redacted slog value.
func (p RedirectBindingParams) LogValue() slog.Value { return slog.StringValue(p.String()) }

// MarshalJSON encodes only non-sensitive metadata about p.
func (p RedirectBindingParams) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		XMLLen            int    `json:"xml_len"`
		HasRelayState     bool   `json:"has_relay_state"`
		VerifiedAlgorithm string `json:"verified_algorithm,omitempty"`
	}{len(p.XML), p.HasRelayState, string(p.VerifiedAlgorithm)})
}

// RFC3986Encode percent-encodes input per RFC 3986 §2.3 with uppercase hex digits,
// matching PHP rawurlencode.
func RFC3986Encode(input string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(input))
	for i := 0; i < len(input); i++ {
		c := input[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0F])
		}
	}
	return b.String()
}

// GenerateSAMLID generates a cryptographically random SAML 2.0 XML NCName identifier
// ("_" followed by 40 lowercase hex characters).
func GenerateSAMLID() (string, error) {
	var raw [20]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", newError(ErrSigningFailed, "CSPRNG failed to generate SAML ID")
	}
	return "_" + hex.EncodeToString(raw[:]), nil
}

// FormatSAMLTimestamp formats a Unix timestamp (seconds) as SAML 2.0 UTC ISO-8601
// (`YYYY-MM-DDTHH:MM:SSZ`).
//
// PHP equivalent: OneLogin\Saml2\Utils::parseTime2SAML().
func FormatSAMLTimestamp(unixSecs int64) string {
	return time.Unix(unixSecs, 0).UTC().Format("2006-01-02T15:04:05Z")
}

// ParseSAMLTimestamp parses a SAML 2.0 ISO-8601 UTC timestamp into Unix seconds.
// Non-UTC timezone offsets are rejected.
//
// PHP equivalent: OneLogin\Saml2\Utils::parseSAML2Time().
func ParseSAMLTimestamp(raw string) (int64, error) {
	t, err := ParseSAMLTimestampTime(raw)
	if err != nil {
		return 0, err
	}
	return t.Unix(), nil
}

// ParseSAMLTimestampTime parses a SAML 2.0 ISO-8601 UTC timestamp preserving fractional-second
// precision. Non-UTC timezone offsets are rejected.
func ParseSAMLTimestampTime(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, newError(ErrInvalidTimestamp, "empty timestamp")
	}
	t, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}, newErrorf(ErrInvalidTimestamp, "%q", trimmed)
	}
	_, offset := t.Zone()
	if offset != 0 {
		return time.Time{}, newErrorf(ErrInvalidTimestamp, "SAML timestamp %q must be in UTC (Z or +00:00)", trimmed)
	}
	return t.UTC(), nil
}

// EncodeRedirectPayload encodes XML for SAML 2.0 HTTP-Redirect binding: raw DEFLATE (RFC 1951)
// followed by standard Base64.
//
// PHP equivalent: base64_encode(gzdeflate($xml)) in OneLogin\Saml2\AuthnRequest::getRequest().
func EncodeRedirectPayload(xmlStr string) (string, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return "", newError(ErrDecompression, err.Error())
	}
	if _, err := w.Write([]byte(xmlStr)); err != nil {
		_ = w.Close()
		return "", newError(ErrDecompression, err.Error())
	}
	if err := w.Close(); err != nil {
		return "", newError(ErrDecompression, err.Error())
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// DecodeRedirectPayload decodes a SAML 2.0 HTTP-Redirect payload (Base64 + bounded raw DEFLATE
// inflation). Enforces maxB64Bytes before decoding and maxInflatedBytes via io.LimitReader to
// prevent zip-bomb memory exhaustion.
func DecodeRedirectPayload(encodedB64 string, maxB64Bytes, maxInflatedBytes int) (string, error) {
	if len(encodedB64) > maxB64Bytes {
		return "", newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(encodedB64), maxB64Bytes)
	}
	compressed, err := decodeBase64WhitespaceTolerant(encodedB64)
	if err != nil {
		return "", err
	}
	r := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = r.Close() }()

	limited := io.LimitReader(r, int64(maxInflatedBytes)+1)
	inflated, err := io.ReadAll(limited)
	if err != nil {
		return "", newError(ErrDecompression, err.Error())
	}
	if len(inflated) > maxInflatedBytes {
		return "", newErrorf(ErrDecompressionLimitExceeded, "decompressed payload exceeded limit of %d bytes", maxInflatedBytes)
	}
	if !utf8.Valid(inflated) {
		return "", newError(ErrInvalidXML, "inflated SAML payload is not valid UTF-8")
	}
	return string(inflated), nil
}

// BuildRedirectURL builds a SAML 2.0 HTTP-Redirect URL with optional detached query-string
// signature per SAML 2.0 Bindings §3.4.4.1.
func BuildRedirectURL(targetURL, paramName, xmlStr string, relayState *string, signingKey *SigningKey, sigAlg SignatureAlgorithm) (string, error) {
	encodedPayload, err := EncodeRedirectPayload(xmlStr)
	if err != nil {
		return "", err
	}
	var query strings.Builder
	query.WriteString(paramName)
	query.WriteByte('=')
	query.WriteString(RFC3986Encode(encodedPayload))

	if relayState != nil && *relayState != "" {
		query.WriteString("&RelayState=")
		query.WriteString(RFC3986Encode(*relayState))
	}

	if signingKey != nil {
		alg := sigAlg
		if alg == "" {
			alg = signingKey.DefaultAlgorithm()
		}
		query.WriteString("&SigAlg=")
		query.WriteString(RFC3986Encode(alg.URI()))

		sigBytes, err := signingKey.Sign(alg, []byte(query.String()))
		if err != nil {
			return "", err
		}
		sigB64 := base64.StdEncoding.EncodeToString(sigBytes)
		query.WriteString("&Signature=")
		query.WriteString(RFC3986Encode(sigB64))
	}

	sep := "?"
	if strings.Contains(targetURL, "?") {
		sep = "&"
	}
	return targetURL + sep + query.String(), nil
}

// ParseAndVerifyRedirectQuery parses and cryptographically verifies an incoming HTTP-Redirect
// raw query string per SAML 2.0 Bindings §3.4.4.1.
//
// Operates directly on the raw wire query string (never re-encoding) so lowercase percent-encoding
// from IdPs such as ADFS verifies identically. Rejects duplicate binding parameters, queries
// carrying both SAMLRequest and SAMLResponse, percent-encoded or '+'-encoded binding parameter
// names, and oversized raw/decoded parameters before any Base64, DEFLATE, or signature work.
func ParseAndVerifyRedirectQuery(
	rawQuery string,
	paramName string,
	requireSignature bool,
	idpCerts []*X509Certificate,
	allowedAlgorithms []SignatureAlgorithm,
	maxB64Bytes int,
	maxInflatedBytes int,
) (RedirectBindingParams, error) {
	return parseAndVerifyRedirectQuery(
		rawQuery,
		paramName,
		requireSignature,
		idpCerts,
		allowedAlgorithms,
		maxB64Bytes,
		maxInflatedBytes,
		MaxRelayStateBytes,
	)
}

func parseAndVerifyRedirectQuery(
	rawQuery string,
	paramName string,
	requireSignature bool,
	idpCerts []*X509Certificate,
	allowedAlgorithms []SignatureAlgorithm,
	maxB64Bytes int,
	maxInflatedBytes int,
	maxRelayStateBytes int,
) (RedirectBindingParams, error) {
	if maxRelayStateBytes <= 0 {
		maxRelayStateBytes = MaxRelayStateBytes
	}
	maxQuery := MaxRedirectQueryBytes(maxB64Bytes)
	if len(rawQuery) > maxQuery {
		return RedirectBindingParams{}, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(rawQuery), maxQuery)
	}
	stripped := strings.TrimPrefix(rawQuery, "?")

	var (
		rawPayload    string
		hasPayload    bool
		rawRelayState string
		hasRelayState bool
		rawSigAlg     string
		hasSigAlg     bool
		rawSignature  string
		hasSignature  bool
	)

	otherMessageParam := "SAMLRequest"
	if paramName == "SAMLRequest" {
		otherMessageParam = "SAMLResponse"
	}

	for pair := range strings.SplitSeq(stripped, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")

		decodedKey := decodeQueryKeyLossy(key)
		isBindingKey := decodedKey == paramName ||
			decodedKey == otherMessageParam ||
			decodedKey == "RelayState" ||
			decodedKey == "SigAlg" ||
			decodedKey == "Signature"
		if isBindingKey && decodedKey != key {
			return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "percent-encoded query parameter name %q", decodedKey)
		}

		rawLimit := -1
		switch key {
		case paramName, otherMessageParam:
			rawLimit = maxB64Bytes * percentEncodingFactor
		case "RelayState":
			rawLimit = maxRelayStateBytes * percentEncodingFactor
		case "SigAlg":
			rawLimit = MaxRedirectSigAlgBytes
		case "Signature":
			rawLimit = MaxRedirectSignatureBytes
		}
		if rawLimit >= 0 && len(value) > rawLimit {
			return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "query parameter %q exceeds %d bytes", key, rawLimit)
		}

		switch key {
		case paramName:
			if hasPayload {
				return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "duplicate query parameter %q", paramName)
			}
			rawPayload, hasPayload = value, true
		case otherMessageParam:
			return RedirectBindingParams{}, newError(ErrInvalidBinding, "query carries both SAMLRequest and SAMLResponse")
		case "RelayState":
			if hasRelayState {
				return RedirectBindingParams{}, newError(ErrInvalidBinding, "duplicate query parameter RelayState")
			}
			rawRelayState, hasRelayState = value, true
		case "SigAlg":
			if hasSigAlg {
				return RedirectBindingParams{}, newError(ErrInvalidBinding, "duplicate query parameter SigAlg")
			}
			rawSigAlg, hasSigAlg = value, true
		case "Signature":
			if hasSignature {
				return RedirectBindingParams{}, newError(ErrInvalidBinding, "duplicate query parameter Signature")
			}
			rawSignature, hasSignature = value, true
		}
	}

	if !hasPayload {
		return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "missing query parameter %q", paramName)
	}

	decodedPayloadB64, err := percentDecodeStrictUTF8(rawPayload)
	if err != nil {
		return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "invalid %q percent-encoding", paramName)
	}
	if len(decodedPayloadB64) > maxB64Bytes {
		return RedirectBindingParams{}, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(decodedPayloadB64), maxB64Bytes)
	}

	relayState := ""
	if hasRelayState {
		decodedRS, err := percentDecodeStrictUTF8(rawRelayState)
		if err != nil {
			return RedirectBindingParams{}, newError(ErrInvalidBinding, "invalid RelayState percent-encoding")
		}
		if len(decodedRS) > maxRelayStateBytes {
			return RedirectBindingParams{}, newErrorf(ErrInvalidBinding, "RelayState exceeds %d bytes", maxRelayStateBytes)
		}
		relayState = decodedRS
	}

	var verifiedAlg SignatureAlgorithm
	switch {
	case hasSigAlg && hasSignature:
		if len(idpCerts) == 0 {
			return RedirectBindingParams{}, newError(ErrConfiguration, "at least one IdP X.509 certificate is required to verify HTTP-Redirect signature")
		}
		algURI, err := percentDecodeStrictUTF8(rawSigAlg)
		if err != nil {
			return RedirectBindingParams{}, newError(ErrInvalidBinding, "invalid SigAlg percent-encoding")
		}
		sigAlg, err := ParseSignatureAlgorithm(algURI)
		if err != nil {
			return RedirectBindingParams{}, err
		}
		if !slices.Contains(allowedAlgorithms, sigAlg) {
			return RedirectBindingParams{}, newErrorf(ErrUnsupportedAlgorithm, "%q", algURI)
		}
		sigB64, err := percentDecodeStrictUTF8(rawSignature)
		if err != nil {
			return RedirectBindingParams{}, newError(ErrInvalidBinding, "invalid Signature percent-encoding")
		}
		sigBytes, err := decodeBase64WhitespaceTolerant(sigB64)
		if err != nil {
			return RedirectBindingParams{}, err
		}

		// Exact SAML 2.0 Bindings §3.4.4.1 signed byte sequence from raw wire values.
		var signedQuery strings.Builder
		signedQuery.WriteString(paramName)
		signedQuery.WriteByte('=')
		signedQuery.WriteString(rawPayload)
		if hasRelayState {
			signedQuery.WriteString("&RelayState=")
			signedQuery.WriteString(rawRelayState)
		}
		signedQuery.WriteString("&SigAlg=")
		signedQuery.WriteString(rawSigAlg)

		verified := false
		signedBytes := []byte(signedQuery.String())
		for _, cert := range idpCerts {
			if cert != nil && cert.Verify(sigAlg, signedBytes, sigBytes) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return RedirectBindingParams{}, newError(ErrInvalidSignature, "")
		}
		verifiedAlg = sigAlg

	case !hasSigAlg && !hasSignature:
		if requireSignature {
			return RedirectBindingParams{}, newError(ErrSignatureMissing, "HTTP-Redirect Signature and SigAlg parameters are required")
		}

	default:
		return RedirectBindingParams{}, newError(ErrSignatureStructure, "HTTP-Redirect query must include both SigAlg and Signature")
	}

	xmlStr, err := DecodeRedirectPayload(decodedPayloadB64, maxB64Bytes, maxInflatedBytes)
	if err != nil {
		return RedirectBindingParams{}, err
	}

	return RedirectBindingParams{
		XML:               xmlStr,
		RelayState:        relayState,
		HasRelayState:     hasRelayState,
		VerifiedAlgorithm: verifiedAlg,
	}, nil
}

// decodeQueryKeyLossy decodes percent-escapes and '+' as space for detecting obfuscated
// binding parameter names like `SAML%52equest` or `Sig+Alg`.
func decodeQueryKeyLossy(raw string) string {
	replaced := strings.ReplaceAll(raw, "+", " ")
	out, err := url.PathUnescape(replaced)
	if err != nil {
		return raw
	}
	return out
}

// percentDecodeStrictUTF8 decodes %XX escapes without treating '+' as space (matching RFC 3986
// SAML HTTP-Redirect percent-encoding) and verifies the result is valid UTF-8.
func percentDecodeStrictUTF8(raw string) (string, error) {
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(decoded) {
		return "", fmt.Errorf("invalid UTF-8")
	}
	return decoded, nil
}

// ValidateRelayState validates a RelayState redirect target to prevent header injection,
// non-HTTP(S) schemes (javascript:, data:), and open redirects.
//
// Rules:
//   - Rejects empty values, values exceeding MaxRelayStateBytes, control characters,
//     leading/trailing whitespace, and backslashes ('\').
//   - Relative paths starting with a single '/' (not '//') are accepted as-is.
//   - Absolute URLs must use literal https:// or http://, carry no userinfo, and match
//     one of allowedOrigins by normalized origin (scheme://host[:port]).
//   - Returns the normalized URL string so browsers follow exactly what was verified.
func ValidateRelayState(relayState string, allowedOrigins []string) (string, error) {
	return ValidateRelayStateWithLimit(relayState, allowedOrigins, MaxRelayStateBytes)
}

// ValidateRelayStateWithLimit validates a RelayState value like ValidateRelayState while enforcing
// an explicit maximum byte length (for example MaxBindingRelayStateBytes = 80 per SAML 2.0 Bindings
// §§3.4.3 and 3.5.3). When maxBytes <= 0, MaxRelayStateBytes is used.
func ValidateRelayStateWithLimit(relayState string, allowedOrigins []string, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = MaxRelayStateBytes
	}
	if relayState == "" {
		return "", newError(ErrInvalidRelayState, "RelayState must not be empty")
	}
	if len(relayState) > maxBytes {
		return "", newErrorf(ErrInvalidRelayState, "RelayState exceeds %d bytes", maxBytes)
	}
	for _, r := range relayState {
		if unicode.IsControl(r) {
			return "", newError(ErrInvalidRelayState, "RelayState must not contain control characters")
		}
	}
	if strings.TrimSpace(relayState) != relayState {
		return "", newError(ErrInvalidRelayState, "RelayState must not have leading or trailing whitespace")
	}
	if strings.ContainsRune(relayState, '\\') {
		return "", newError(ErrInvalidRelayState, "RelayState must not contain backslashes")
	}

	if strings.HasPrefix(relayState, "/") {
		if strings.HasPrefix(relayState, "//") {
			return "", newError(ErrInvalidRelayState, "protocol-relative RelayState URLs are forbidden")
		}
		return relayState, nil
	}

	parsed, err := url.Parse(relayState)
	if err != nil {
		return "", newError(ErrInvalidRelayState, "invalid RelayState URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", newErrorf(ErrInvalidRelayState, "disallowed RelayState scheme %q", scheme)
	}
	if !hasLiteralSchemeAuthority(relayState, scheme) || parsed.Opaque != "" {
		return "", newError(ErrInvalidRelayState, "RelayState URL must use literal scheme://host form")
	}
	if parsed.User != nil {
		return "", newError(ErrInvalidRelayState, "RelayState URL must not contain userinfo")
	}
	candidateOrigin, ok := normalizedOrigin(parsed)
	if !ok {
		return "", newError(ErrInvalidRelayState, "RelayState URL must have a valid host")
	}

	allowed := false
	for _, rawAllowed := range allowedOrigins {
		au, err := url.Parse(strings.TrimSpace(rawAllowed))
		if err != nil {
			continue
		}
		if origin, ok := normalizedOrigin(au); ok && origin == candidateOrigin {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", newErrorf(ErrInvalidRelayState, "RelayState origin %q is not in the allowed origins list", candidateOrigin)
	}

	normalized := *parsed
	normalized.Scheme = scheme
	normalized.Host = normalizeHostPort(scheme, parsed.Host)
	return normalized.String(), nil
}

// ValidateEndpointURL validates a configured or metadata-supplied SAML endpoint URL
// (IdP SSO/SLO, SP ACS/SLS). Errors name label and the violated rule, never echoing rawURL.
func ValidateEndpointURL(rawURL, label string, allowInsecureHTTP bool) error {
	if why := endpointURLViolation(rawURL, allowInsecureHTTP); why != "" {
		return newErrorf(ErrConfiguration, "%q %s", label, why)
	}
	return nil
}

func endpointURLViolation(rawURL string, allowInsecureHTTP bool) string {
	if rawURL == "" || strings.TrimSpace(rawURL) != rawURL {
		return "must not be empty or contain whitespace padding"
	}
	for _, r := range rawURL {
		if unicode.IsControl(r) {
			return "must not contain control characters"
		}
	}
	if strings.ContainsRune(rawURL, '\\') {
		return "must start with https:// and contain no backslashes"
	}
	if strings.ContainsRune(rawURL, '#') {
		return "must not contain a fragment"
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" {
		return "must be an absolute URL"
	}
	scheme := strings.ToLower(parsed.Scheme)
	if !hasLiteralSchemeAuthority(rawURL, scheme) || parsed.Opaque != "" {
		return "must start with https:// and contain no backslashes"
	}
	switch scheme {
	case "https":
	case "http":
		if !allowInsecureHTTP && !isLoopbackHost(parsed) {
			return "must use https (http is allowed only for loopback hosts)"
		}
	default:
		return "must use the https scheme"
	}
	if parsed.Hostname() == "" {
		return "must have a host"
	}
	if parsed.User != nil {
		return "must not contain userinfo"
	}
	if parsed.Fragment != "" {
		return "must not contain a fragment"
	}
	return ""
}

func hasLiteralSchemeAuthority(raw, lowerScheme string) bool {
	prefix := lowerScheme + "://"
	if len(raw) < len(prefix) {
		return false
	}
	return strings.EqualFold(raw[:len(prefix)], prefix)
}

func isLoopbackHost(u *url.URL) bool {
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizedOrigin(u *url.URL) (string, bool) {
	if u == nil || u.Opaque != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.Hostname() == "" {
		return "", false
	}
	return scheme + "://" + normalizeHostPort(scheme, u.Host), true
}

func normalizeHostPort(scheme, hostport string) string {
	host := hostport
	port := ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		port = p
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(hostport, "]"), "[")
	}
	host = strings.ToLower(host)
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		if port != "" {
			return "[" + host + "]:" + port
		}
		return "[" + host + "]"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}
