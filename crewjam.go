package saml2

import (
	"crypto/x509"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// StrictSignatureVerifier implements github.com/crewjam/saml.SignedElementVerifier using this
// package's strict XML parser, Exclusive C14N engine, and pinned-algorithm XML-DSig verifier.
//
// When installed on a crewjam/saml.ServiceProvider, it enforces:
//   - direct-child <ds:Signature> only, exact XML-DSig schema shape (no <ds:Object>, no foreign children);
//   - pinned algorithms (RSA-SHA256/384/512, ECDSA-P256-SHA256, ECDSA-P384-SHA384 with IEEE P1363 raw r||s);
//   - pinned IdP X.509 certificates (rollover supported, embedded <ds:KeyInfo> never trusted);
//   - constant-time digest comparison and XML-DSig §4.4.3.3 bare #ID comment stripping;
//   - XSW single-direct-<Assertion> structural invariant and optional assertion-signature enforcement
//     when verifying <samlp:Response> elements;
//   - returning the canonicalized verified element stripped of its <ds:Signature>, so crewjam/saml
//     reads claims solely from verified bytes.
type StrictSignatureVerifier struct {
	idpCerts               []*X509Certificate
	allowedAlgorithms      []SignatureAlgorithm
	maxPayloadBytes        int
	requireAssertionSigned bool
}

var _ crewjam.SignedElementVerifier = (*StrictSignatureVerifier)(nil)

// NewStrictSignatureVerifier constructs a hardened crewjam/saml.SignedElementVerifier pinned
// to idpCerts and allowedAlgorithms (defaulting to DefaultAllowedSignatureAlgorithms when empty).
func NewStrictSignatureVerifier(idpCerts []*X509Certificate, allowedAlgorithms []SignatureAlgorithm) *StrictSignatureVerifier {
	return newStrictSignatureVerifier(idpCerts, allowedAlgorithms, DefaultMaxPayloadBytes, false)
}

func newStrictSignatureVerifier(
	idpCerts []*X509Certificate,
	allowedAlgorithms []SignatureAlgorithm,
	maxPayloadBytes int,
	requireAssertionSigned bool,
) *StrictSignatureVerifier {
	algs := slices.Clone(allowedAlgorithms)
	if len(algs) == 0 {
		algs = DefaultAllowedSignatureAlgorithms()
	}
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}
	return &StrictSignatureVerifier{
		idpCerts:               slices.Clone(idpCerts),
		allowedAlgorithms:      algs,
		maxPayloadBytes:        maxPayloadBytes,
		requireAssertionSigned: requireAssertionSigned,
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
// *etree.Element parsed from the canonicalized signed bytes (excluding <ds:Signature>).
func (v *StrictSignatureVerifier) VerifySignedElement(_ *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	if v == nil || len(v.idpCerts) == 0 {
		return nil, newError(ErrConfiguration, "StrictSignatureVerifier requires at least one IdP certificate")
	}
	if el == nil {
		return nil, newError(ErrSignatureStructure, "signed element is nil")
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
		return newError(ErrEncryptedAssertionUnsupported, "")
	}
	directAssertions := root.DirectChildren(NSSAML, "Assertion")
	if len(allAssertions) == 0 || len(directAssertions) == 0 {
		return newError(ErrMissingAssertion, "")
	}
	if len(allAssertions) != 1 || len(directAssertions) != 1 || allAssertions[0].ID != directAssertions[0].ID {
		return newError(ErrMultipleAssertions, "Response must contain exactly one direct <saml:Assertion>")
	}
	assertion := directAssertions[0]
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

// CrewjamServiceProvider returns a hardened *github.com/crewjam/saml.ServiceProvider
// configured from c's validated SP/IdP settings and wired with StrictSignatureVerifier,
// RejectSHA1Signatures=true, RejectUnknownConditions=true, RejectExpiredIDPMetadata=true,
// pinned IdP certificates, and c's ReplayCache (when configured).
//
// Policy preservation and limitations:
//   - Returns ErrConfiguration if WantMessagesSigned is true, because crewjam/saml accepts
//     assertion-only signatures when the outer Response is unsigned and cannot enforce
//     Response-level signature requirements; use Client.ProcessResponse directly for that policy.
//   - When WantAssertionsSigned is true (the default), StrictSignatureVerifier enforces that
//     even a signed Response must contain a signed single direct-child Assertion.
//   - Callers using crewjam/saml's HTTP ParseResponse entry point MUST enforce an HTTP request
//     body cap (e.g. http.MaxBytesReader) before parsing and reject HTTP-POST-SimpleSign
//     requests (form field "Signature" != "") if strict WantAssertionsSigned and pre-parse
//     size limits are required; use Client.ProcessResponse directly for full SecurityConfig
//     enforcement across every binding.
//   - crewjam/saml evaluates clock skew with its package-level saml.MaxClockSkew variable
//     (default 180s) rather than per-client ClockSkew.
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

	keyDescriptors := make([]crewjam.KeyDescriptor, 0, len(c.config.IDP.Certificates))
	for _, cert := range c.config.IDP.Certificates {
		if cert == nil {
			continue
		}
		keyDescriptors = append(keyDescriptors, crewjam.KeyDescriptor{
			Use: "signing",
			KeyInfo: crewjam.KeyInfo{
				X509Data: crewjam.X509Data{
					X509Certificates: []crewjam.X509Certificate{
						{Data: cert.Base64()},
					},
				},
			},
		})
	}

	idpDesc := crewjam.IDPSSODescriptor{
		SSODescriptor: crewjam.SSODescriptor{
			RoleDescriptor: crewjam.RoleDescriptor{
				ProtocolSupportEnumeration: NSSAMLP,
				KeyDescriptors:             keyDescriptors,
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
		AuthnNameIDFormat:                crewjam.NameIDFormat(c.config.SP.NameIDFormat),
		AssertionConsumerServiceBindings: []string{c.config.SP.ACSBinding},
		AllowIDPInitiated:                c.config.Security.AllowUnsolicitedResponses,
		SignMetadata:                     c.config.Security.SignMetadata,
		RejectSHA1Signatures:             true,
		RejectUnknownConditions:          true,
		RejectExpiredIDPMetadata:         true,
		SignatureVerifier: newStrictSignatureVerifier(
			c.config.IDP.Certificates,
			c.config.Security.AllowedSignatureAlgorithms,
			c.config.Security.MaxPayloadBytes,
			c.config.Security.WantAssertionsSigned,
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
