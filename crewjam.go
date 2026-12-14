package saml2

import (
	"crypto/x509"
	"net/url"
	"slices"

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
//   - returning the canonicalized verified element stripped of its <ds:Signature>, so crewjam/saml
//     reads claims solely from verified bytes.
type StrictSignatureVerifier struct {
	idpCerts          []*X509Certificate
	allowedAlgorithms []SignatureAlgorithm
}

var _ crewjam.SignedElementVerifier = (*StrictSignatureVerifier)(nil)

// NewStrictSignatureVerifier constructs a hardened crewjam/saml.SignedElementVerifier pinned
// to idpCerts and allowedAlgorithms (defaulting to DefaultAllowedSignatureAlgorithms when empty).
func NewStrictSignatureVerifier(idpCerts []*X509Certificate, allowedAlgorithms []SignatureAlgorithm) *StrictSignatureVerifier {
	algs := slices.Clone(allowedAlgorithms)
	if len(algs) == 0 {
		algs = DefaultAllowedSignatureAlgorithms()
	}
	return &StrictSignatureVerifier{
		idpCerts:          slices.Clone(idpCerts),
		allowedAlgorithms: algs,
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

	doc, err := ParseStrictXMLDefault(rawXML)
	if err != nil {
		return nil, err
	}

	if _, err := VerifyEnvelopedSignature(doc.Root, v.idpCerts, v.allowedAlgorithms); err != nil {
		return nil, err
	}

	// Find the verified direct-child <ds:Signature> so we can return the signed element without it.
	sigNodes := doc.Root.DirectChildren(NSDS, "Signature")
	if len(sigNodes) != 1 {
		return nil, newError(ErrSignatureStructure, "expected exactly one direct <ds:Signature>")
	}
	canonicalSigned, err := CanonicalizeNode(doc.Root, C14NModeExclusive, nil, []int{sigNodes[0].ID})
	if err != nil {
		return nil, err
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

// CrewjamServiceProvider returns a hardened *github.com/crewjam/saml.ServiceProvider
// configured from c's validated SP/IdP settings and wired with StrictSignatureVerifier,
// RejectSHA1Signatures=true, RejectUnknownConditions=true, and pinned IdP certificates.
//
// Use this helper when integrating with HTTP middleware or handlers that expect a
// crewjam/saml.ServiceProvider while keeping this package's signature, algorithm, and
// certificate-pinning guarantees.
func (c *Client) CrewjamServiceProvider() (*crewjam.ServiceProvider, error) {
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

	var spCert *x509.Certificate
	if c.config.SP.Certificate != nil {
		spCert = c.config.SP.Certificate.RawCertificate()
	}

	sp := &crewjam.ServiceProvider{
		EntityID:                c.config.SP.EntityID,
		Key:                     c.config.SP.PrivateKey.Signer(),
		Certificate:             spCert,
		MetadataURL:             metadataURL,
		AcsURL:                  *acsURL,
		SloURL:                  sloURL,
		IDPMetadata:             idpMeta,
		AuthnNameIDFormat:       crewjam.NameIDFormat(c.config.SP.NameIDFormat),
		AllowIDPInitiated:       c.config.Security.AllowUnsolicitedResponses,
		RejectSHA1Signatures:    true,
		RejectUnknownConditions: true,
		SignatureVerifier:       NewStrictSignatureVerifier(c.config.IDP.Certificates, c.config.Security.AllowedSignatureAlgorithms),
	}
	if c.config.Security.AuthnRequestsSigned {
		sp.SignatureMethod = c.config.Security.SignatureAlgorithm.URI()
	}
	return sp, nil
}
