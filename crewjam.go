package saml2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

var (
	inertCrewjamCertOnce   sync.Once
	inertCrewjamCertBase64 string
	inertCrewjamCertErr    error
)

// inertCrewjamSentinelCertBase64 returns raw Base64-encoded DER (the format expected by
// crewjam/saml's ServiceProvider.IDPCertificate / parseCert) for a self-signed certificate whose
// ephemeral private key is immediately discarded and whose validity window expired in 1970.
//
// Installing this certificate as crewjam/saml.ServiceProvider.IDPCertificate ensures crewjam's
// own detached verifiers (HTTP-POST-SimpleSign and HTTP-Redirect) can NEVER verify any message
// and bypass StrictSignatureVerifier, while XML-DSig verification always flows exclusively
// through StrictSignatureVerifier against Client's pinned IDPConfig.Certificates.
func inertCrewjamSentinelCertBase64() (string, error) {
	inertCrewjamCertOnce.Do(func() {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			inertCrewjamCertErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "inert-detached-verifier-sentinel.invalid"},
			NotBefore:    time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(1970, 1, 2, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			inertCrewjamCertErr = err
			return
		}
		// priv is intentionally discarded so no signature can ever verify under this certificate.
		inertCrewjamCertBase64 = base64.StdEncoding.EncodeToString(der)
	})
	return inertCrewjamCertBase64, inertCrewjamCertErr
}

// StrictSignatureVerifier implements github.com/crewjam/saml.SignedElementVerifier using this
// package's strict XML parser, Exclusive C14N engine, and pinned-algorithm XML-DSig verifier.
//
// When installed on a crewjam/saml.ServiceProvider, it enforces:
//   - direct-child <ds:Signature> only, exact XML-DSig schema shape (no <ds:Object>, no foreign children);
//   - pinned algorithms (RSA-SHA256/384/512, ECDSA-P256-SHA256, ECDSA-P384-SHA384 with IEEE P1363 raw r||s);
//   - pinned IdP X.509 certificates (rollover supported, embedded <ds:KeyInfo> never trusted);
//   - IdP metadata validUntil enforcement when MetadataValidUntil is configured;
//   - constant-time digest comparison and XML-DSig §4.4.3.3 bare #ID comment stripping;
//   - XSW single-direct-<Assertion> structural invariant and optional assertion-signature enforcement
//     when verifying <samlp:Response> elements;
//   - returning the exact canonicalized verified bytes produced during digest verification
//     (preserving InclusiveNamespaces PrefixList bindings), so crewjam/saml reads claims solely
//     from verified bytes.
type StrictSignatureVerifier struct {
	idpCerts               []*X509Certificate
	allowedAlgorithms      []SignatureAlgorithm
	maxPayloadBytes        int
	requireAssertionSigned bool
	metadataValidUntil     *time.Time
}

var _ crewjam.SignedElementVerifier = (*StrictSignatureVerifier)(nil)

// NewStrictSignatureVerifier constructs a hardened crewjam/saml.SignedElementVerifier pinned
// to idpCerts and allowedAlgorithms (defaulting to DefaultAllowedSignatureAlgorithms when empty).
func NewStrictSignatureVerifier(idpCerts []*X509Certificate, allowedAlgorithms []SignatureAlgorithm) *StrictSignatureVerifier {
	return newStrictSignatureVerifier(idpCerts, allowedAlgorithms, DefaultMaxPayloadBytes, false, nil)
}

func newStrictSignatureVerifier(
	idpCerts []*X509Certificate,
	allowedAlgorithms []SignatureAlgorithm,
	maxPayloadBytes int,
	requireAssertionSigned bool,
	metadataValidUntil *time.Time,
) *StrictSignatureVerifier {
	algs := slices.Clone(allowedAlgorithms)
	if len(algs) == 0 {
		algs = DefaultAllowedSignatureAlgorithms()
	}
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}
	var validUntil *time.Time
	if metadataValidUntil != nil {
		vu := metadataValidUntil.UTC()
		validUntil = &vu
	}
	return &StrictSignatureVerifier{
		idpCerts:               slices.Clone(idpCerts),
		allowedAlgorithms:      algs,
		maxPayloadBytes:        maxPayloadBytes,
		requireAssertionSigned: requireAssertionSigned,
		metadataValidUntil:     validUntil,
	}
}

// VerifySignature implements crewjam/saml.SignatureVerifier.
func (v *StrictSignatureVerifier) VerifySignature(validationContext *dsig.ValidationContext, el *etree.Element) error {
	_, err := v.VerifySignedElement(validationContext, el)
	return err
}

// VerifySignedElement implements crewjam/saml.SignedElementVerifier. It serializes el with its
// in-scope ancestor namespaces preserved, parses it strictly, verifies its direct-child
// enveloped <ds:Signature> against the pinned certificates and algorithms, and returns an
// *etree.Element parsed from the exact canonicalized bytes verified against the digest.
func (v *StrictSignatureVerifier) VerifySignedElement(validationContext *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	if v == nil || len(v.idpCerts) == 0 {
		return nil, newError(ErrConfiguration, "StrictSignatureVerifier requires at least one IdP certificate")
	}
	if el == nil {
		return nil, newError(ErrSignatureStructure, "signed element is nil")
	}
	if v.metadataValidUntil != nil {
		now := time.Now().UTC()
		if validationContext != nil && validationContext.Clock != nil {
			now = validationContext.Clock.Now().UTC()
		}
		if !now.Before(*v.metadataValidUntil) {
			return nil, newError(ErrInvalidMetadata, "IdP metadata validUntil has expired")
		}
	}

	rawXML, err := serializeEtreeWithInheritedNS(el)
	if err != nil {
		return nil, err
	}

	maxBytes := v.maxPayloadBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPayloadBytes
	}
	doc, err := ParseStrictXML(rawXML, maxBytes)
	if err != nil {
		return nil, err
	}

	_, canonicalSigned, err := verifyEnvelopedSignatureWithCanonical(doc.Root, v.idpCerts, v.allowedAlgorithms)
	if err != nil {
		return nil, err
	}

	// When verifying a <samlp:Response>, enforce the XSW single-direct-<Assertion> structural
	// invariant and, if WantAssertionsSigned is required, ensure the assertion itself is signed
	// (because crewjam/saml skips assertion signature checks once the Response signature passes).
	if doc.Root.Namespace == NSSAMLP && doc.Root.Local == "Response" {
		if err := v.verifyResponseAssertions(doc.Root); err != nil {
			return nil, err
		}
	}

	outDoc := etree.NewDocument()
	if err := outDoc.ReadFromBytes(canonicalSigned); err != nil {
		return nil, newError(ErrInvalidXML, err.Error())
	}
	if outDoc.Root() == nil {
		return nil, newError(ErrInvalidXML, "verified element has no root")
	}
	return outDoc.Root(), nil
}

func (v *StrictSignatureVerifier) verifyResponseAssertions(root *XMLNode) error {
	assertion, err := validateSingleDirectAssertion(root)
	if err != nil {
		return err
	}
	assertionHasSig := len(assertion.DirectChildren(NSDS, "Signature")) > 0
	if assertionHasSig {
		if _, err := VerifyEnvelopedSignature(assertion, v.idpCerts, v.allowedAlgorithms); err != nil {
			return err
		}
	} else if v.requireAssertionSigned {
		return newError(ErrSignatureMissing, "signed Response does not satisfy WantAssertionsSigned when Assertion is unsigned")
	}
	return nil
}

func validateSingleDirectAssertion(root *XMLNode) (*XMLNode, error) {
	if root == nil || root.Namespace != NSSAMLP || root.Local != "Response" {
		return nil, newError(ErrInvalidXML, "expected <samlp:Response> root element")
	}
	var allAssertions []*XMLNode
	var encryptedFound bool
	root.WalkElements(func(n *XMLNode) bool {
		if n.Namespace == NSSAML && n.Local == "EncryptedAssertion" {
			encryptedFound = true
			return false
		}
		if n.Namespace == NSSAML && n.Local == "Assertion" {
			allAssertions = append(allAssertions, n)
		}
		return true
	})
	if encryptedFound {
		return nil, newError(ErrEncryptedAssertionUnsupported, "")
	}
	directAssertions := root.DirectChildren(NSSAML, "Assertion")
	if len(allAssertions) == 0 || len(directAssertions) == 0 {
		return nil, newError(ErrMissingAssertion, "")
	}
	if len(allAssertions) != 1 || len(directAssertions) != 1 || allAssertions[0].ID != directAssertions[0].ID {
		return nil, newError(ErrMultipleAssertions, "Response must contain exactly one direct <saml:Assertion>")
	}
	return directAssertions[0], nil
}

// serializeEtreeWithInheritedNS copies el and attaches any namespace declarations inherited
// from its ancestor elements that are not shadowed on el, then serializes to XML bytes.
func serializeEtreeWithInheritedNS(el *etree.Element) (string, error) {
	cloned := el.Copy()
	declared := make(map[string]struct{})
	for _, a := range cloned.Attr {
		switch {
		case a.Space == "" && a.Key == "xmlns":
			declared[""] = struct{}{}
		case a.Space == "xmlns":
			declared[a.Key] = struct{}{}
		}
	}
	for parent := el.Parent(); parent != nil; parent = parent.Parent() {
		for _, a := range parent.Attr {
			switch {
			case a.Space == "" && a.Key == "xmlns":
				if _, seen := declared[""]; !seen {
					declared[""] = struct{}{}
					cloned.CreateAttr("xmlns", a.Value)
				}
			case a.Space == "xmlns":
				if _, seen := declared[a.Key]; !seen {
					declared[a.Key] = struct{}{}
					cloned.CreateAttr("xmlns:"+a.Key, a.Value)
				}
			}
		}
	}

	tmp := etree.NewDocument()
	tmp.SetRoot(cloned)
	// Preserve XML 1.0 §3.3.3 attribute character references (&#x9;, &#xA;, &#xD;) and
	// text carriage returns (&#xD;) across the etree serialization round-trip so the
	// subsequent strict XML parse does not turn decoded references into literal whitespace.
	tmp.WriteSettings.CanonicalAttrVal = true
	tmp.WriteSettings.CanonicalText = true
	bytes, err := tmp.WriteToBytes()
	if err != nil {
		return "", newError(ErrInvalidXML, err.Error())
	}
	return string(bytes), nil
}

type crewjamReplayCacheAdapter struct {
	cache ReplayCache
}

func (a *crewjamReplayCacheAdapter) Consume(id string, notOnOrAfter time.Time) error {
	if a == nil || a.cache == nil {
		return nil
	}
	// crewjam/saml already incorporates MaxClockSkew into notOnOrAfter and uses the
	// "LogoutRequest:<id>" prefix for SLO requests (matching native Client).
	if err := a.cache.Consume(id, notOnOrAfter.UTC()); err != nil {
		if errors.Is(err, ErrAssertionReplayed) {
			return crewjam.ErrAssertionReplayed
		}
		return err
	}
	return nil
}

// CrewjamResponseOptions configures Client.ParseCrewjamHTTPResponseWithOptions and
// Client.ParseCrewjamXMLResponseWithOptions.
type CrewjamResponseOptions struct {
	// AllowSimpleSign explicitly opts in to SAML 2.0 HTTP-POST-SimpleSign binding on the
	// hardened crewjam HTTP ACS path. Default is false: requests carrying Signature, SigAlg,
	// or KeyInfo form controls are rejected with ErrInvalidBinding. When true, the detached
	// SimpleSign signature is verified strictly against Client's pinned IDPConfig.Certificates
	// and SecurityConfig.AllowedSignatureAlgorithms (never crewjam's detached verifier), and
	// full-document strict XML parsing and WantAssertionsSigned still apply.
	AllowSimpleSign bool
	// Clock optionally overrides the clock used for crewjam response validation and IdP
	// metadata validUntil checks (for deterministic tests).
	Clock *dsig.Clock
}

// CrewjamServiceProvider returns a hardened *github.com/crewjam/saml.ServiceProvider
// configured from c's validated SP/IdP settings and wired with StrictSignatureVerifier,
// RejectSHA1Signatures=true, RejectUnknownConditions=true, RejectExpiredIDPMetadata=true,
// pinned IdP certificates, and c's ReplayCache (when configured).
//
// Security guarantees:
//   - Returns ErrConfiguration if WantMessagesSigned is true, because crewjam/saml accepts
//     assertion-only signatures when the outer Response is unsigned and cannot enforce
//     Response-level signature requirements; use Client.ProcessResponse directly for that policy.
//   - Installs an inert expired sentinel certificate as IDPCertificate (and omits signing keys
//     from the synthetic IDPMetadata) so crewjam's own detached verifiers (HTTP-POST-SimpleSign
//     and HTTP-Redirect) can NEVER verify any message and bypass StrictSignatureVerifier.
//   - Routes all XML-DSig verification exclusively through StrictSignatureVerifier against
//     c's pinned IDPConfig.Certificates, allowed algorithms, and MetadataValidUntil.
//   - For HTTP ACS handling that enforces MaxPayloadBytes before XML parsing, full-document
//     strict XML validation, and optional SimpleSign support, call Client.ParseCrewjamHTTPResponse
//     or Client.ParseCrewjamXMLResponse (or use Client.ProcessResponse directly).
func (c *Client) CrewjamServiceProvider() (*crewjam.ServiceProvider, error) {
	if c == nil {
		return nil, newError(ErrConfiguration, "client is nil")
	}
	if c.config.Security.WantMessagesSigned {
		return nil, newError(
			ErrConfiguration,
			"CrewjamServiceProvider cannot enforce WantMessagesSigned=true because crewjam/saml accepts assertion-only signatures; use Client.ProcessResponse directly",
		)
	}

	acsURL, err := url.Parse(c.config.SP.ACSURL)
	if err != nil {
		return nil, newError(ErrConfiguration, "invalid SP ACSURL")
	}

	var sloURL url.URL
	if c.config.SP.SLSURL != "" {
		parsedSLO, err := url.Parse(c.config.SP.SLSURL)
		if err != nil {
			return nil, newError(ErrConfiguration, "invalid SP SLSURL")
		}
		sloURL = *parsedSLO
	}

	var metadataURL url.URL
	if parsedMeta, err := url.Parse(c.config.SP.EntityID); err == nil && parsedMeta.Scheme != "" && parsedMeta.Host != "" {
		metadataURL = *parsedMeta
	}

	sentinelCert, err := inertCrewjamSentinelCertBase64()
	if err != nil {
		return nil, newError(ErrConfiguration, "failed to initialize crewjam sentinel certificate")
	}

	// Intentionally omit KeyDescriptors from synthetic IDPMetadata and set IDPCertificate to
	// the inert expired sentinel so crewjam's detached verifiers (SimpleSign / Redirect) can
	// never verify using crewjam's own verifier and bypass StrictSignatureVerifier.
	idpDesc := crewjam.IDPSSODescriptor{
		SSODescriptor: crewjam.SSODescriptor{
			RoleDescriptor: crewjam.RoleDescriptor{
				ProtocolSupportEnumeration: NSSAMLP,
			},
		},
		SingleSignOnServices: []crewjam.Endpoint{
			{
				Binding:  c.config.IDP.SSOBinding,
				Location: c.config.IDP.SSOURL,
			},
		},
	}
	if c.config.IDP.SLOURL != "" {
		idpDesc.SingleLogoutServices = []crewjam.Endpoint{
			{
				Binding:          c.config.IDP.SLOBinding,
				Location:         c.config.IDP.SLOURL,
				ResponseLocation: c.config.IDP.SLOResponseURL,
			},
		}
	}

	idpMeta := &crewjam.EntityDescriptor{
		EntityID:          c.config.IDP.EntityID,
		IDPSSODescriptors: []crewjam.IDPSSODescriptor{idpDesc},
	}
	if c.config.IDP.MetadataValidUntil != nil {
		idpMeta.ValidUntil = c.config.IDP.MetadataValidUntil.UTC()
	}

	var spCert *x509.Certificate
	if c.config.SP.Certificate != nil {
		spCert = c.config.SP.Certificate.RawCertificate()
	}

	sp := &crewjam.ServiceProvider{
		EntityID:                         c.config.SP.EntityID,
		Key:                              c.config.SP.PrivateKey.Signer(),
		Certificate:                      spCert,
		MetadataURL:                      metadataURL,
		AcsURL:                           *acsURL,
		SloURL:                           sloURL,
		IDPMetadata:                      idpMeta,
		IDPCertificate:                   &sentinelCert,
		AuthnNameIDFormat:                crewjam.NameIDFormat(c.config.SP.NameIDFormat),
		AssertionConsumerServiceBindings: []string{c.config.SP.ACSBinding},
		AllowIDPInitiated:                c.config.Security.AllowUnsolicitedResponses,
		SignMetadata:                     c.config.Security.SignMetadata,
		RejectSHA1Signatures:             true,
		RejectUnknownConditions:          true,
		RejectExpiredIDPMetadata:         true,
		LimitRelayStateLength:            c.config.Security.StrictRelayStateLimit,
		SignatureVerifier: newStrictSignatureVerifier(
			c.config.IDP.Certificates,
			c.config.Security.AllowedSignatureAlgorithms,
			c.config.Security.MaxPayloadBytes,
			c.config.Security.WantAssertionsSigned,
			c.config.IDP.MetadataValidUntil,
		),
	}
	if c.config.SP.SLSURL != "" {
		sp.LogoutBindings = []string{c.config.SP.SLSBinding}
	}
	if c.config.ReplayCache != nil {
		sp.ReplayCache = &crewjamReplayCacheAdapter{cache: c.config.ReplayCache}
	}
	if c.config.Security.AuthnRequestsSigned {
		sp.SignatureMethod = c.config.Security.SignatureAlgorithm.URI()
	}
	if c.config.Security.LogoutRequestsSigned || c.config.Security.LogoutResponsesSigned {
		sp.LogoutSignatureMethod = c.config.Security.SignatureAlgorithm.URI()
	}
	switch c.config.Security.RequestedAuthnContext.Mode {
	case RequestedAuthnContextDefault:
		sp.RequestedAuthnContext = &crewjam.RequestedAuthnContext{
			Comparison:            "exact",
			AuthnContextClassRefs: []string{ACPasswordProtected},
		}
	case RequestedAuthnContextExact:
		if len(c.config.Security.RequestedAuthnContext.Contexts) > 0 {
			sp.RequestedAuthnContext = &crewjam.RequestedAuthnContext{
				Comparison:            "exact",
				AuthnContextClassRefs: slices.Clone(c.config.Security.RequestedAuthnContext.Contexts),
			}
		}
	case RequestedAuthnContextCustom:
		if len(c.config.Security.RequestedAuthnContext.Contexts) > 0 {
			comp := c.config.Security.RequestedAuthnContext.Comparison
			if comp == "" {
				comp = "exact"
			}
			sp.RequestedAuthnContext = &crewjam.RequestedAuthnContext{
				Comparison:            comp,
				AuthnContextClassRefs: slices.Clone(c.config.Security.RequestedAuthnContext.Contexts),
			}
		}
	}
	return sp, nil
}

// ParseCrewjamHTTPResponse parses and verifies an incoming HTTP-POST SAML Response into a
// *crewjam/saml.Assertion while enforcing MaxPayloadBytes BEFORE form/XML parsing, rejecting
// HTTP-POST-SimpleSign by default, running strict full-document XML validation (DTD/PI/duplicate
// IDs/XSW single-direct-Assertion), and verifying signatures exclusively via StrictSignatureVerifier.
func (c *Client) ParseCrewjamHTTPResponse(req *http.Request, possibleRequestIDs []string) (*crewjam.Assertion, error) {
	return c.ParseCrewjamHTTPResponseWithOptions(req, possibleRequestIDs, CrewjamResponseOptions{})
}

// ParseCrewjamHTTPResponseWithOptions is ParseCrewjamHTTPResponse with explicit CrewjamResponseOptions.
func (c *Client) ParseCrewjamHTTPResponseWithOptions(req *http.Request, possibleRequestIDs []string, opts CrewjamResponseOptions) (*crewjam.Assertion, error) {
	if c == nil {
		return nil, newError(ErrConfiguration, "client is nil")
	}
	if req == nil || req.URL == nil {
		return nil, newError(ErrInvalidBinding, "HTTP request is nil")
	}
	if req.Method != http.MethodPost {
		return nil, newErrorf(ErrInvalidBinding, "expected HTTP POST for ACS response, got %q", req.Method)
	}
	if req.Body == nil {
		return nil, newError(ErrInvalidBinding, "HTTP request body is empty")
	}

	// Enforce a strict request-body and query cap BEFORE form parsing or Base64/XML allocation.
	maxPayload := c.config.Security.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = DefaultMaxPayloadBytes
	}
	maxRelayState := c.relayStateLimit()
	maxFormBytes := int64(maxPayload)*percentEncodingFactor + int64(maxRelayState)*percentEncodingFactor +
		MaxRedirectSigAlgBytes + MaxRedirectSignatureBytes + 4096

	// Reject oversized query strings and binding parameters smuggled in the URL query string
	// without allocating an unbounded url.Values map.
	if int64(len(req.URL.RawQuery)) > maxFormBytes {
		return nil, newErrorf(ErrPayloadTooLarge, "HTTP query string exceeds limit of %d bytes", maxFormBytes)
	}
	if err := rejectSmuggledQueryBindingParams(req.URL.RawQuery); err != nil {
		return nil, err
	}

	rawBody, err := io.ReadAll(io.LimitReader(req.Body, maxFormBytes+1))
	if err != nil {
		return nil, newError(ErrInvalidBinding, "failed to read HTTP request body")
	}
	if int64(len(rawBody)) > maxFormBytes {
		return nil, newErrorf(ErrPayloadTooLarge, "HTTP POST body exceeds limit of %d bytes", maxFormBytes)
	}

	fields, err := parseBoundedPOSTForm(string(rawBody), maxPayload, maxRelayState)
	if err != nil {
		return nil, err
	}
	if fields.rawSAMLResponse == "" {
		return nil, newError(ErrInvalidBinding, "missing SAMLResponse POST parameter")
	}

	hasSimpleSignControl := fields.hasSignature || fields.hasSigAlg || fields.hasKeyInfo
	if hasSimpleSignControl && !opts.AllowSimpleSign {
		return nil, newError(ErrInvalidBinding, "HTTP-POST-SimpleSign is disabled; enable CrewjamResponseOptions.AllowSimpleSign to accept it")
	}

	decodedXML, err := decodeBase64WhitespaceTolerant(fields.rawSAMLResponse)
	if err != nil {
		return nil, err
	}
	if len(decodedXML) == 0 {
		return nil, newError(ErrInvalidBinding, "decoded SAMLResponse XML is empty")
	}
	if len(decodedXML) > maxPayload {
		return nil, newErrorf(ErrPayloadTooLarge, "decoded XML size %d bytes exceeds limit of %d bytes", len(decodedXML), maxPayload)
	}

	if hasSimpleSignControl {
		if err := c.verifySimpleSignPOST(fields, decodedXML, opts.Clock); err != nil {
			return nil, err
		}
	}

	return c.ParseCrewjamXMLResponseWithOptions(decodedXML, possibleRequestIDs, *req.URL, opts)
}

type boundedPOSTFields struct {
	rawSAMLResponse string
	hasRelayState   bool
	relayState      string
	hasSigAlg       bool
	sigAlg          string
	hasSignature    bool
	signature       string
	hasKeyInfo      bool
}

func isSAMLBindingParamName(name string) bool {
	switch name {
	case "SAMLResponse", "SAMLRequest", "RelayState", "SigAlg", "Signature", "KeyInfo":
		return true
	default:
		return false
	}
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func decodedFormFieldLen(raw string) (int, error) {
	n := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' {
			if i+2 >= len(raw) || !isASCIIHexDigit(raw[i+1]) || !isASCIIHexDigit(raw[i+2]) {
				return 0, newError(ErrInvalidBinding, "malformed application/x-www-form-urlencoded POST body")
			}
			i += 2
		}
		n++
	}
	return n, nil
}

func rejectSmuggledQueryBindingParams(rawQuery string) error {
	for rawQuery != "" {
		var seg string
		if idx := strings.IndexAny(rawQuery, "&;"); idx >= 0 {
			seg = rawQuery[:idx]
			rawQuery = rawQuery[idx+1:]
		} else {
			seg = rawQuery
			rawQuery = ""
		}
		if seg == "" {
			continue
		}
		rawKey := seg
		if eq := strings.IndexByte(seg, '='); eq >= 0 {
			rawKey = seg[:eq]
		}
		// Longest SAML binding parameter name is "SAMLResponse" (12 bytes; at most 36 encoded bytes).
		if len(rawKey) > 36 {
			continue
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			continue
		}
		if isSAMLBindingParamName(key) {
			return newErrorf(ErrInvalidBinding, "binding parameter %q must not appear in the URL query", key)
		}
	}
	return nil
}

// parseBoundedPOSTForm scans an application/x-www-form-urlencoded POST body and enforces
// per-field decoded length limits BEFORE unescaping or allocating field values.
func parseBoundedPOSTForm(rawBody string, maxPayload int, maxRelayState int) (boundedPOSTFields, error) {
	var (
		out      boundedPOSTFields
		seenResp bool
	)
	rest := rawBody
	for rest != "" {
		var pair string
		if idx := strings.IndexByte(rest, '&'); idx >= 0 {
			pair = rest[:idx]
			rest = rest[idx+1:]
		} else {
			pair = rest
			rest = ""
		}
		if pair == "" {
			continue
		}
		if strings.ContainsRune(pair, ';') {
			return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed application/x-www-form-urlencoded POST body")
		}
		rawKey, rawVal := pair, ""
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			rawKey = pair[:eq]
			rawVal = pair[eq+1:]
		}
		keyLen, err := decodedFormFieldLen(rawKey)
		if err != nil {
			return boundedPOSTFields{}, err
		}
		valLen, err := decodedFormFieldLen(rawVal)
		if err != nil {
			return boundedPOSTFields{}, err
		}
		// Only binding keys can be up to 12 bytes ("SAMLResponse"); ignore unrelated form fields
		// after validating their percent-encoding syntax above.
		if keyLen > 12 {
			continue
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed application/x-www-form-urlencoded POST body")
		}
		switch key {
		case "SAMLRequest":
			return boundedPOSTFields{}, newError(ErrInvalidBinding, "ACS POST body must not contain SAMLRequest")
		case "SAMLResponse":
			if seenResp {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "duplicate POST form parameter %q", key)
			}
			if valLen > maxPayload {
				return boundedPOSTFields{}, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", valLen, maxPayload)
			}
			val, err := url.QueryUnescape(rawVal)
			if err != nil {
				return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed SAMLResponse POST parameter")
			}
			out.rawSAMLResponse = val
			seenResp = true
		case "RelayState":
			if out.hasRelayState {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "duplicate POST form parameter %q", key)
			}
			if valLen > maxRelayState {
				return boundedPOSTFields{}, newErrorf(ErrInvalidRelayState, "RelayState exceeds %d bytes", maxRelayState)
			}
			val, err := url.QueryUnescape(rawVal)
			if err != nil {
				return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed RelayState POST parameter")
			}
			out.hasRelayState = true
			out.relayState = val
		case "SigAlg":
			if out.hasSigAlg {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "duplicate POST form parameter %q", key)
			}
			if valLen > MaxRedirectSigAlgBytes {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "SigAlg exceeds %d bytes", MaxRedirectSigAlgBytes)
			}
			val, err := url.QueryUnescape(rawVal)
			if err != nil {
				return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed SigAlg POST parameter")
			}
			out.hasSigAlg = true
			out.sigAlg = val
		case "Signature":
			if out.hasSignature {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "duplicate POST form parameter %q", key)
			}
			if valLen > MaxRedirectSignatureBytes {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "Signature exceeds %d bytes", MaxRedirectSignatureBytes)
			}
			val, err := url.QueryUnescape(rawVal)
			if err != nil {
				return boundedPOSTFields{}, newError(ErrInvalidBinding, "malformed Signature POST parameter")
			}
			out.hasSignature = true
			out.signature = val
		case "KeyInfo":
			if out.hasKeyInfo {
				return boundedPOSTFields{}, newErrorf(ErrInvalidBinding, "duplicate POST form parameter %q", key)
			}
			out.hasKeyInfo = true
		}
	}
	return out, nil
}

func (c *Client) verifySimpleSignPOST(fields boundedPOSTFields, decodedXML []byte, clock *dsig.Clock) error {
	if c.config.IDP.MetadataValidUntil != nil {
		now := time.Now().UTC()
		if clock != nil {
			now = clock.Now().UTC()
		}
		if !now.Before(*c.config.IDP.MetadataValidUntil) {
			return newError(ErrInvalidMetadata, "IdP metadata validUntil has expired")
		}
	}
	sigAlgRaw := fields.sigAlg
	sigRaw := fields.signature
	if sigAlgRaw == "" || sigRaw == "" {
		return newError(ErrSignatureStructure, "HTTP-POST-SimpleSign requires both SigAlg and Signature parameters")
	}
	if len(sigAlgRaw) > MaxRedirectSigAlgBytes {
		return newErrorf(ErrInvalidBinding, "SigAlg exceeds %d bytes", MaxRedirectSigAlgBytes)
	}
	if len(sigRaw) > MaxRedirectSignatureBytes {
		return newErrorf(ErrInvalidBinding, "Signature exceeds %d bytes", MaxRedirectSignatureBytes)
	}
	sigAlg, err := ParseSignatureAlgorithm(sigAlgRaw)
	if err != nil {
		return err
	}
	if !slices.Contains(c.config.Security.AllowedSignatureAlgorithms, sigAlg) {
		return newErrorf(ErrUnsupportedAlgorithm, "%q", sigAlgRaw)
	}
	sigBytes, err := base64.StdEncoding.Strict().DecodeString(sigRaw)
	if err != nil {
		return newError(ErrBase64Decode, "invalid HTTP-POST-SimpleSign Signature base64")
	}

	// Exact sstc-saml-binding-simplesign-cs-01 §2.5 signed octet sequence:
	// SAMLResponse=<decodedXML>[&RelayState=<relayState>]&SigAlg=<sigAlg>
	var signedContent bytes.Buffer
	signedContent.WriteString("SAMLResponse=")
	signedContent.Write(decodedXML)
	if fields.hasRelayState {
		signedContent.WriteString("&RelayState=")
		signedContent.WriteString(fields.relayState)
	}
	signedContent.WriteString("&SigAlg=")
	signedContent.WriteString(sigAlgRaw)

	verified := false
	for _, cert := range c.config.IDP.Certificates {
		if cert != nil && cert.Verify(sigAlg, signedContent.Bytes(), sigBytes) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return newError(ErrInvalidSignature, "")
	}
	return nil
}

// ParseCrewjamXMLResponse parses and verifies a decoded SAML Response XML payload into a
// *crewjam/saml.Assertion while enforcing MaxPayloadBytes and strict full-document XML checks
// (DTD/PI/duplicate IDs/depth/XSW single-direct-Assertion) BEFORE invoking crewjam/saml.
func (c *Client) ParseCrewjamXMLResponse(decodedXML []byte, possibleRequestIDs []string, currentURL url.URL) (*crewjam.Assertion, error) {
	return c.ParseCrewjamXMLResponseWithOptions(decodedXML, possibleRequestIDs, currentURL, CrewjamResponseOptions{})
}

// ParseCrewjamXMLResponseWithOptions is ParseCrewjamXMLResponse with explicit CrewjamResponseOptions.
func (c *Client) ParseCrewjamXMLResponseWithOptions(decodedXML []byte, possibleRequestIDs []string, currentURL url.URL, opts CrewjamResponseOptions) (*crewjam.Assertion, error) {
	if c == nil {
		return nil, newError(ErrConfiguration, "client is nil")
	}
	maxPayload := c.config.Security.MaxPayloadBytes
	if maxPayload <= 0 {
		maxPayload = DefaultMaxPayloadBytes
	}
	if len(decodedXML) > maxPayload {
		return nil, newErrorf(ErrPayloadTooLarge, "payload size %d bytes exceeds limit of %d bytes", len(decodedXML), maxPayload)
	}

	// Enforce full-document strict XML parsing and XSW single-direct-<Assertion> invariant
	// BEFORE crewjam/saml allocates any etree DOM, even when only <Assertion> is signed.
	doc, err := ParseStrictXML(string(decodedXML), maxPayload)
	if err != nil {
		return nil, err
	}
	if _, err := validateSingleDirectAssertion(doc.Root); err != nil {
		return nil, err
	}

	sp, err := c.CrewjamServiceProvider()
	if err != nil {
		return nil, err
	}
	if opts.Clock != nil {
		sp.Clock = opts.Clock
	}

	return sp.ParseXMLResponse(normalizeXML10Input(decodedXML), possibleRequestIDs, currentURL)
}
