package saml2

import (
	"fmt"
	"strings"
	"time"
)

// MetadataEndpoint represents a SAML 2.0 metadata service endpoint (SingleSignOnService
// or SingleLogoutService).
type MetadataEndpoint struct {
	// Binding is the SAML 2.0 binding URI (for example BindingHTTPRedirect).
	Binding string
	// Location is the endpoint URL.
	Location string
	// ResponseLocation is the optional ResponseLocation URL (used on SingleLogoutService).
	ResponseLocation string
}

// IDPMetadata holds parsed SAML 2.0 Identity Provider metadata (<md:EntityDescriptor> /
// <md:IDPSSODescriptor>).
//
// PHP equivalent: array returned by OneLogin\Saml2\IdPMetadataParser::parseXML().
type IDPMetadata struct {
	// EntityID is the IdP entityID URI.
	EntityID string
	// SSOService is the selected Single Sign-On endpoint (matching DesiredSSOBinding, or first).
	SSOService *MetadataEndpoint
	// SSOServices lists all advertised Single Sign-On endpoints.
	SSOServices []MetadataEndpoint
	// SLOService is the selected Single Logout endpoint (matching DesiredSLOBinding, or first).
	SLOService *MetadataEndpoint
	// SLOServices lists all advertised Single Logout endpoints.
	SLOServices []MetadataEndpoint
	// SigningCertificates holds validated signing X.509 certificates (use="signing" or omitted use).
	SigningCertificates []*X509Certificate
	// EncryptionCertificates holds validated encryption X.509 certificates (use="encryption" or omitted use).
	EncryptionCertificates []*X509Certificate
	// NameIDFormat is the selected NameIDFormat (matching DesiredNameIDFormat, or first).
	NameIDFormat string
	// NameIDFormats lists all advertised NameIDFormat values.
	NameIDFormats []string
	// WantAuthnRequestsSigned reports whether WantAuthnRequestsSigned="true" or "1".
	WantAuthnRequestsSigned bool
	// ValidUntil is the earliest applicable validUntil timestamp across the metadata hierarchy, if any.
	ValidUntil *time.Time
}

// IDPMetadataParseOptions controls IdP metadata selection when multiple entities, bindings,
// or NameID formats appear in a metadata XML document.
type IDPMetadataParseOptions struct {
	// EntityID optionally selects a specific entityID from an <md:EntitiesDescriptor> federation bundle.
	EntityID string
	// DesiredSSOBinding is the preferred SSO binding URI (defaults to BindingHTTPRedirect).
	DesiredSSOBinding string
	// DesiredSLOBinding is the preferred SLO binding URI (defaults to BindingHTTPRedirect).
	DesiredSLOBinding string
	// DesiredNameIDFormat is an optional preferred NameIDFormat URI.
	DesiredNameIDFormat string
	// MaxBytes is the maximum allowed metadata XML size in bytes (defaults to DefaultMaxPayloadBytes).
	MaxBytes int
	// AllowInsecureHTTPEndpoints permits plain http:// on non-loopback endpoint hosts (default false;
	// loopback hosts are always allowed).
	AllowInsecureHTTPEndpoints bool
	// Now optionally overrides the UTC clock used when enforcing validUntil (defaults to time.Now().UTC()).
	Now *time.Time
}

// DefaultIDPMetadataParseOptions returns default metadata parse options (HTTP-Redirect preference).
func DefaultIDPMetadataParseOptions() IDPMetadataParseOptions {
	return IDPMetadataParseOptions{
		DesiredSSOBinding: BindingHTTPRedirect,
		DesiredSLOBinding: BindingHTTPRedirect,
		MaxBytes:          DefaultMaxPayloadBytes,
	}
}

// ParseIDPMetadata parses SAML 2.0 IdP metadata XML using default options.
//
// PHP equivalent: OneLogin\Saml2\IdPMetadataParser::parseXML($xml).
func ParseIDPMetadata(rawXML string) (*IDPMetadata, error) {
	return ParseIDPMetadataWithOptions(rawXML, DefaultIDPMetadataParseOptions())
}

// ParseIDPMetadataWithOptions parses SAML 2.0 IdP metadata XML with explicit entity, binding,
// and NameID selection options. Enforces strict XML parsing, strict <md:KeyDescriptor use>
// validation (only "signing", "encryption", or absent), absolute HTTP(S) endpoint URLs (never
// echoing rejected URLs in errors), and strict X.509 certificate validation.
//
// PHP equivalent: OneLogin\Saml2\IdPMetadataParser::parseXML(...).
func ParseIDPMetadataWithOptions(rawXML string, opts IDPMetadataParseOptions) (*IDPMetadata, error) {
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxPayloadBytes
	}
	if opts.DesiredSSOBinding == "" {
		opts.DesiredSSOBinding = BindingHTTPRedirect
	}
	if opts.DesiredSLOBinding == "" {
		opts.DesiredSLOBinding = BindingHTTPRedirect
	}

	doc, err := ParseStrictXML(rawXML, opts.MaxBytes)
	if err != nil {
		return nil, err
	}

	entityNode, idpDesc, validUntil, err := selectMetadataEntity(doc.Root, opts.EntityID, nil)
	if err != nil {
		return nil, err
	}
	if entityNode == nil || idpDesc == nil {
		return nil, newError(ErrInvalidMetadata, "no matching SAML 2.0 <md:EntityDescriptor> with <md:IDPSSODescriptor> found")
	}

	if validUntil != nil {
		now := time.Now().UTC()
		if opts.Now != nil {
			now = opts.Now.UTC()
		}
		if !now.Before(*validUntil) {
			return nil, newError(ErrInvalidMetadata, "IdP metadata validUntil has expired")
		}
	}

	entityID := entityNode.AttrValue("entityID")
	if entityID == "" {
		return nil, newError(ErrInvalidMetadata, "<md:EntityDescriptor> is missing a non-empty entityID attribute")
	}

	wantSignedAttr := idpDesc.AttrValue("WantAuthnRequestsSigned")
	wantSigned := wantSignedAttr == "true" || wantSignedAttr == "1"

	ssoServices, err := parseMetadataEndpoints(idpDesc, "SingleSignOnService", opts.AllowInsecureHTTPEndpoints)
	if err != nil {
		return nil, err
	}
	sloServices, err := parseMetadataEndpoints(idpDesc, "SingleLogoutService", opts.AllowInsecureHTTPEndpoints)
	if err != nil {
		return nil, err
	}

	var signingCerts []*X509Certificate
	var encryptionCerts []*X509Certificate

	for _, keyDesc := range idpDesc.DirectChildren(NSMD, "KeyDescriptor") {
		useVal, hasUse := keyDesc.Attr("use")
		var isSigning, isEncryption bool
		switch {
		case !hasUse:
			isSigning, isEncryption = true, true
		case useVal == "signing":
			isSigning = true
		case useVal == "encryption":
			isEncryption = true
		default:
			return nil, newError(ErrInvalidMetadata, "<md:KeyDescriptor> has an unsupported use value (expected signing or encryption)")
		}

		for _, keyInfo := range keyDesc.DirectChildren(NSDS, "KeyInfo") {
			for _, x509Data := range keyInfo.DirectChildren(NSDS, "X509Data") {
				for _, certNode := range x509Data.DirectChildren(NSDS, "X509Certificate") {
					rawB64, err := StrictElementText(certNode, "ds:X509Certificate")
					if err != nil {
						return nil, err
					}
					cert, err := ParseX509Certificate(rawB64)
					if err != nil {
						return nil, err
					}
					if isSigning {
						signingCerts = append(signingCerts, cert)
					}
					if isEncryption {
						encryptionCerts = append(encryptionCerts, cert)
					}
				}
			}
		}
	}

	var nameIDFormats []string
	for _, nidNode := range idpDesc.DirectChildren(NSMD, "NameIDFormat") {
		val, err := StrictElementText(nidNode, "md:NameIDFormat")
		if err != nil {
			return nil, err
		}
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			nameIDFormats = append(nameIDFormats, trimmed)
		}
	}

	selectedNameID := ""
	if opts.DesiredNameIDFormat != "" {
		for _, f := range nameIDFormats {
			if f == opts.DesiredNameIDFormat {
				selectedNameID = f
				break
			}
		}
	}
	if selectedNameID == "" && len(nameIDFormats) > 0 {
		selectedNameID = nameIDFormats[0]
	}

	return &IDPMetadata{
		EntityID:                entityID,
		SSOService:              selectMetadataEndpoint(ssoServices, opts.DesiredSSOBinding),
		SSOServices:             ssoServices,
		SLOService:              selectMetadataEndpoint(sloServices, opts.DesiredSLOBinding),
		SLOServices:             sloServices,
		SigningCertificates:     signingCerts,
		EncryptionCertificates:  encryptionCerts,
		NameIDFormat:            selectedNameID,
		NameIDFormats:           nameIDFormats,
		WantAuthnRequestsSigned: wantSigned,
		ValidUntil:              validUntil,
	}, nil
}

// selectMetadataEntity traverses only valid SAML 2.0 metadata containers (<md:EntitiesDescriptor>
// and <md:EntityDescriptor>), requires protocolSupportEnumeration to include SAML 2.0 protocol,
// and tracks the earliest applicable validUntil across enclosing containers and the selected role.
func selectMetadataEntity(node *XMLNode, targetEntityID string, inheritedValidUntil *time.Time) (*XMLNode, *XMLNode, *time.Time, error) {
	if node == nil || node.Namespace != NSMD {
		return nil, nil, nil, newError(ErrInvalidMetadata, "metadata root must be <md:EntityDescriptor> or <md:EntitiesDescriptor>")
	}
	curValid, err := mergeMetadataValidUntil(inheritedValidUntil, node)
	if err != nil {
		return nil, nil, nil, err
	}

	switch node.Local {
	case "EntityDescriptor":
		if targetEntityID != "" && node.AttrValue("entityID") != targetEntityID {
			return nil, nil, nil, nil
		}
		for _, desc := range node.DirectChildren(NSMD, "IDPSSODescriptor") {
			if !supportsSAML2Protocol(desc.AttrValue("protocolSupportEnumeration")) {
				continue
			}
			roleValid, err := mergeMetadataValidUntil(curValid, desc)
			if err != nil {
				return nil, nil, nil, err
			}
			return node, desc, roleValid, nil
		}
		return nil, nil, nil, nil

	case "EntitiesDescriptor":
		for _, child := range node.ElementChildren() {
			if child.Namespace != NSMD || (child.Local != "EntityDescriptor" && child.Local != "EntitiesDescriptor") {
				continue
			}
			e, d, v, err := selectMetadataEntity(child, targetEntityID, curValid)
			if err != nil {
				return nil, nil, nil, err
			}
			if e != nil && d != nil {
				return e, d, v, nil
			}
		}
		return nil, nil, nil, nil

	default:
		return nil, nil, nil, newErrorf(ErrInvalidMetadata, "unexpected metadata root <%s>", node.Local)
	}
}

func mergeMetadataValidUntil(current *time.Time, node *XMLNode) (*time.Time, error) {
	raw, ok := node.Attr("validUntil")
	if !ok || strings.TrimSpace(raw) == "" {
		return current, nil
	}
	t, err := ParseSAMLTimestampTime(raw)
	if err != nil {
		return nil, newError(ErrInvalidMetadata, "invalid metadata validUntil timestamp")
	}
	if current == nil || t.Before(*current) {
		cp := t
		return &cp, nil
	}
	return current, nil
}

func supportsSAML2Protocol(enumAttr string) bool {
	for _, tok := range ParsePrefixList(enumAttr) {
		if tok == NSSAMLP {
			return true
		}
	}
	return false
}

func parseMetadataEndpoints(idpDesc *XMLNode, localName string, allowInsecureHTTP bool) ([]MetadataEndpoint, error) {
	var endpoints []MetadataEndpoint
	for _, ep := range idpDesc.DirectChildren(NSMD, localName) {
		binding, hasBinding := ep.Attr("Binding")
		location, hasLocation := ep.Attr("Location")
		if !hasBinding || !hasLocation {
			continue
		}
		binding = strings.TrimSpace(binding)
		location = strings.TrimSpace(location)
		if binding == "" || location == "" {
			continue
		}
		respLoc := strings.TrimSpace(ep.AttrValue("ResponseLocation"))

		// Name the field and violated rule only: never echo the URL (which may carry credentials).
		if why := endpointURLViolation(location, allowInsecureHTTP); why != "" {
			return nil, newErrorf(ErrInvalidMetadata, "<md:%s> Location %s", localName, why)
		}
		if respLoc != "" {
			if why := endpointURLViolation(respLoc, allowInsecureHTTP); why != "" {
				return nil, newErrorf(ErrInvalidMetadata, "<md:%s> ResponseLocation %s", localName, why)
			}
		}

		endpoints = append(endpoints, MetadataEndpoint{
			Binding:          binding,
			Location:         location,
			ResponseLocation: respLoc,
		})
	}
	return endpoints, nil
}

func selectMetadataEndpoint(endpoints []MetadataEndpoint, desiredBinding string) *MetadataEndpoint {
	for i := range endpoints {
		if endpoints[i].Binding == desiredBinding {
			ep := endpoints[i]
			return &ep
		}
	}
	if len(endpoints) > 0 {
		ep := endpoints[0]
		return &ep
	}
	return nil
}

// BuildSPMetadata generates SAML 2.0 Service Provider metadata XML (<md:EntityDescriptor>).
//
// PHP equivalent: OneLogin\Saml2\Metadata::builder() and Slides\Saml2\Auth::getMetadata().
func BuildSPMetadata(cfg ClientConfig) (string, error) {
	now := time.Now().UTC().Unix()
	validUntil := now + DefaultMetadataValidSeconds
	cacheDur := DefaultMetadataCacheSeconds
	return BuildSPMetadataAt(cfg, &validUntil, &cacheDur, "")
}

// BuildSPMetadataAt generates SAML 2.0 Service Provider metadata XML with explicit validUntil,
// cacheDuration, and optional metadataID (used when signing metadata or in deterministic tests).
func BuildSPMetadataAt(cfg ClientConfig, validUntilUnix *int64, cacheDurationSecs *uint64, metadataID string) (string, error) {
	if err := cfg.SP.Validate(); err != nil {
		return "", err
	}
	insecure := cfg.Security.AllowInsecureHTTPEndpoints
	if err := ValidateEndpointURL(cfg.SP.ACSURL, "sp.acs_url", insecure); err != nil {
		return "", err
	}
	if cfg.SP.SLSURL != "" {
		if err := ValidateEndpointURL(cfg.SP.SLSURL, "sp.sls_url", insecure); err != nil {
			return "", err
		}
	}
	if err := ensureXMLChars("metadata_id", metadataID); err != nil {
		return "", err
	}
	if cfg.Organization != nil {
		for _, pair := range [][2]string{
			{"organization.lang", cfg.Organization.Lang},
			{"organization.name", cfg.Organization.Name},
			{"organization.display_name", cfg.Organization.DisplayName},
			{"organization.url", cfg.Organization.URL},
		} {
			if err := ensureXMLChars(pair[0], pair[1]); err != nil {
				return "", err
			}
		}
	}
	for _, contact := range cfg.Contacts {
		for _, pair := range [][2]string{
			{"contact.contact_type", contact.ContactType},
			{"contact.given_name", contact.GivenName},
			{"contact.email_address", contact.EmailAddress},
		} {
			if err := ensureXMLChars(pair[0], pair[1]); err != nil {
				return "", err
			}
		}
	}

	var entityAttrs strings.Builder
	if metadataID != "" {
		entityAttrs.WriteString(` ID="`)
		entityAttrs.WriteString(EscapeXMLAttr(metadataID))
		entityAttrs.WriteByte('"')
	} else if cfg.Security.SignMetadata {
		genID, err := GenerateSAMLID()
		if err != nil {
			return "", err
		}
		entityAttrs.WriteString(` ID="`)
		entityAttrs.WriteString(EscapeXMLAttr(genID))
		entityAttrs.WriteByte('"')
	}

	if validUntilUnix != nil {
		entityAttrs.WriteString(` validUntil="`)
		entityAttrs.WriteString(FormatSAMLTimestamp(*validUntilUnix))
		entityAttrs.WriteByte('"')
	}
	if cacheDurationSecs != nil {
		fmt.Fprintf(&entityAttrs, ` cacheDuration="PT%dS"`, *cacheDurationSecs)
	}

	authnSigned := "false"
	if cfg.Security.AuthnRequestsSigned {
		authnSigned = "true"
	}
	wantAssertionsSigned := "false"
	if cfg.Security.WantAssertionsSigned {
		wantAssertionsSigned = "true"
	}

	keyDescXML := ""
	if cfg.SP.Certificate != nil {
		keyDescXML = fmt.Sprintf(
			"        <md:KeyDescriptor use=\"signing\">\n"+
				"            <ds:KeyInfo xmlns:ds=\"%s\">\n"+
				"                <ds:X509Data>\n"+
				"                    <ds:X509Certificate>%s</ds:X509Certificate>\n"+
				"                </ds:X509Data>\n"+
				"            </ds:KeyInfo>\n"+
				"        </md:KeyDescriptor>\n",
			NSDS,
			cfg.SP.Certificate.Base64(),
		)
	}

	slsXML := ""
	if slsURL := strings.TrimSpace(cfg.SP.SLSURL); slsURL != "" {
		slsBinding := cfg.SP.SLSBinding
		if slsBinding == "" {
			slsBinding = BindingHTTPRedirect
		}
		slsXML = fmt.Sprintf(
			"        <md:SingleLogoutService Binding=\"%s\" Location=\"%s\" />\n",
			EscapeXMLAttr(slsBinding),
			EscapeXMLAttr(slsURL),
		)
	}

	orgXML := ""
	if cfg.Organization != nil {
		lang := EscapeXMLAttr(cfg.Organization.Lang)
		orgXML = fmt.Sprintf(
			"\n    <md:Organization>\n"+
				"        <md:OrganizationName xml:lang=\"%s\">%s</md:OrganizationName>\n"+
				"        <md:OrganizationDisplayName xml:lang=\"%s\">%s</md:OrganizationDisplayName>\n"+
				"        <md:OrganizationURL xml:lang=\"%s\">%s</md:OrganizationURL>\n"+
				"    </md:Organization>",
			lang, EscapeXMLText(cfg.Organization.Name),
			lang, EscapeXMLText(cfg.Organization.DisplayName),
			lang, EscapeXMLText(cfg.Organization.URL),
		)
	}

	var contactsXML strings.Builder
	for _, contact := range cfg.Contacts {
		fmt.Fprintf(&contactsXML,
			"\n    <md:ContactPerson contactType=\"%s\">\n"+
				"        <md:GivenName>%s</md:GivenName>\n"+
				"        <md:EmailAddress>%s</md:EmailAddress>\n"+
				"    </md:ContactPerson>",
			EscapeXMLAttr(contact.ContactType),
			EscapeXMLText(contact.GivenName),
			EscapeXMLText(contact.EmailAddress),
		)
	}

	nameIDFormat := cfg.SP.NameIDFormat
	if nameIDFormat == "" {
		nameIDFormat = NameIDPersistent
	}
	acsBinding := cfg.SP.ACSBinding
	if acsBinding == "" {
		acsBinding = BindingHTTPPost
	}

	rawXML := fmt.Sprintf(
		"<?xml version=\"1.0\"?>\n"+
			"<md:EntityDescriptor xmlns:md=\"%s\"%s entityID=\"%s\">\n"+
			"    <md:SPSSODescriptor AuthnRequestsSigned=\"%s\" WantAssertionsSigned=\"%s\" protocolSupportEnumeration=\"%s\">\n"+
			"%s%s"+
			"        <md:NameIDFormat>%s</md:NameIDFormat>\n"+
			"        <md:AssertionConsumerService Binding=\"%s\" Location=\"%s\" index=\"1\" />\n"+
			"    </md:SPSSODescriptor>%s%s\n"+
			"</md:EntityDescriptor>",
		NSMD,
		entityAttrs.String(),
		EscapeXMLAttr(cfg.SP.EntityID),
		authnSigned,
		wantAssertionsSigned,
		NSSAMLP,
		keyDescXML,
		slsXML,
		EscapeXMLText(nameIDFormat),
		EscapeXMLAttr(acsBinding),
		EscapeXMLAttr(cfg.SP.ACSURL),
		orgXML,
		contactsXML.String(),
	)

	if cfg.Security.SignMetadata {
		if cfg.SP.PrivateKey == nil {
			return "", newError(ErrConfiguration, "SP PrivateKey is required when SignMetadata is enabled")
		}
		sigAlg := cfg.Security.SignatureAlgorithm
		if sigAlg == "" {
			sigAlg = cfg.SP.PrivateKey.DefaultAlgorithm()
		}
		digestAlg := cfg.Security.DigestAlgorithm
		if digestAlg == "" {
			digestAlg = DigestAlgSHA256
		}
		return SignEnvelopedXML(rawXML, cfg.SP.PrivateKey, cfg.SP.Certificate, sigAlg, digestAlg)
	}
	return rawXML, nil
}
