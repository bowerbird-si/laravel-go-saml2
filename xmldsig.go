package saml2

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
)

// VerifiedSignature holds metadata returned after an enveloped XML-DSig signature verifies.
type VerifiedSignature struct {
	// SignatureAlgorithm is the verified asymmetric signature algorithm.
	SignatureAlgorithm SignatureAlgorithm
	// DigestAlgorithm is the verified digest algorithm.
	DigestAlgorithm DigestAlgorithm
	// ReferenceID is the element ID covered by <ds:Reference URI="#...">.
	ReferenceID string
}

// VerifyEnvelopedSignature verifies the direct-child enveloped <ds:Signature> of targetElement
// against idpCerts and allowedAlgorithms.
//
// Security invariants enforced:
//   - <ds:Signature> MUST be a direct child of targetElement (at most one).
//   - <ds:Signature> = SignedInfo, SignatureValue, KeyInfo? (no <ds:Object>, no foreign children).
//   - <ds:SignedInfo> = CanonicalizationMethod, SignatureMethod, Reference (exactly one each).
//   - <ds:Reference URI> MUST equal "#" + targetElement/@ID (no URI="", no external URIs).
//   - <ds:Transforms> MUST be exactly enveloped-signature followed by one Exclusive C14N transform.
//   - Bare #ID references are always digested without comments (XML-DSig §4.4.3.3), while
//     <ds:SignedInfo> uses its own declared CanonicalizationMethod.
//   - Embedded <ds:KeyInfo> is never trusted; verification uses only idpCerts (rollover supported).
//   - Digest comparison runs in constant time via crypto/subtle.ConstantTimeCompare.
//
// PHP equivalent: hardened replacement for OneLogin\Saml2\Utils::validateSign().
func VerifyEnvelopedSignature(targetElement *XMLNode, idpCerts []*X509Certificate, allowedAlgorithms []SignatureAlgorithm) (VerifiedSignature, error) {
	sig, _, err := verifyEnvelopedSignatureWithCanonical(targetElement, idpCerts, allowedAlgorithms)
	return sig, err
}

func verifyEnvelopedSignatureWithCanonical(targetElement *XMLNode, idpCerts []*X509Certificate, allowedAlgorithms []SignatureAlgorithm) (VerifiedSignature, []byte, error) {
	if len(idpCerts) == 0 {
		return VerifiedSignature{}, nil, newError(ErrConfiguration, "at least one IdP X.509 certificate is required for signature verification")
	}
	if targetElement == nil || targetElement.Kind != XMLNodeElement {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "signature target must be an XML element")
	}

	targetID, ok := targetElement.Attr("ID")
	if !ok || targetID == "" {
		return VerifiedSignature{}, nil, newErrorf(ErrSignatureStructure, "signed target <%s> is missing a non-empty ID attribute", targetElement.Local)
	}

	sigNodes := targetElement.DirectChildren(NSDS, "Signature")
	if len(sigNodes) == 0 {
		return VerifiedSignature{}, nil, newErrorf(ErrSignatureMissing, "missing direct <ds:Signature> child on <%s>", targetElement.Local)
	}
	if len(sigNodes) > 1 {
		return VerifiedSignature{}, nil, newErrorf(ErrSignatureStructure, "expected at most one direct <ds:Signature> child on <%s>, found %d", targetElement.Local, len(sigNodes))
	}
	sigNode := sigNodes[0]
	if err := checkAllowedAttrs(sigNode, "ds:Signature", "Id"); err != nil {
		return VerifiedSignature{}, nil, err
	}

	// <ds:Signature> = SignedInfo, SignatureValue, KeyInfo? (no <ds:Object>, no foreign elements, no stray text).
	sigChildren, err := strictDSContainerChildren(sigNode, "ds:Signature")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(sigChildren) != 2 && len(sigChildren) != 3 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:Signature> must contain exactly <ds:SignedInfo>, <ds:SignatureValue> and an optional <ds:KeyInfo>")
	}
	signedInfo := sigChildren[0]
	sigValNode := sigChildren[1]
	if err := expectDS(signedInfo, "SignedInfo"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(sigValNode, "SignatureValue"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := checkAllowedAttrs(sigValNode, "ds:SignatureValue", "Id"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(sigChildren) == 3 {
		// Parsed for shape only; embedded keys are never used to verify.
		if err := expectDS(sigChildren[2], "KeyInfo"); err != nil {
			return VerifiedSignature{}, nil, err
		}
	}

	// <ds:SignedInfo> = CanonicalizationMethod, SignatureMethod, Reference (exactly one each).
	if err := checkAllowedAttrs(signedInfo, "ds:SignedInfo", "Id"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	siChildren, err := strictDSContainerChildren(signedInfo, "ds:SignedInfo")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(siChildren) != 3 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:SignedInfo> must contain exactly one <ds:CanonicalizationMethod>, <ds:SignatureMethod> and <ds:Reference>")
	}
	c14nNode, sigMethodNode, reference := siChildren[0], siChildren[1], siChildren[2]
	if err := expectDS(c14nNode, "CanonicalizationMethod"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(sigMethodNode, "SignatureMethod"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(reference, "Reference"); err != nil {
		return VerifiedSignature{}, nil, err
	}

	if err := checkAllowedAttrs(c14nNode, "ds:CanonicalizationMethod", "Algorithm"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	c14nAlgURI, err := algorithmAttr(c14nNode, "ds:CanonicalizationMethod")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	signedInfoC14NMode, err := ParseC14NMode(c14nAlgURI)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	signedInfoPrefixList, err := extractInclusivePrefixList(c14nNode)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	// <ds:SignatureMethod> takes no parameters (rejects HMACOutputLength truncation tricks).
	if err := checkAllowedAttrs(sigMethodNode, "ds:SignatureMethod", "Algorithm"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if smChildren, err := strictDSContainerChildren(sigMethodNode, "ds:SignatureMethod"); err != nil {
		return VerifiedSignature{}, nil, err
	} else if len(smChildren) != 0 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:SignatureMethod> must not have child elements")
	}
	sigMethodURI, err := algorithmAttr(sigMethodNode, "ds:SignatureMethod")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	sigAlg, err := ParseSignatureAlgorithm(sigMethodURI)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if !slices.Contains(allowedAlgorithms, sigAlg) {
		return VerifiedSignature{}, nil, newErrorf(ErrUnsupportedAlgorithm, "%q", sigMethodURI)
	}

	// <ds:Reference URI="#<targetID>"> — reject URI="", external URIs, or unexpected attributes.
	if err := checkAllowedAttrs(reference, "ds:Reference", "URI", "Id", "Type"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	refURI, hasRefURI := reference.Attr("URI")
	if !hasRefURI {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:Reference> is missing URI attribute")
	}
	expectedURI := "#" + targetID
	if refURI != expectedURI {
		return VerifiedSignature{}, nil, newErrorf(ErrSignatureStructure, "<ds:Reference URI> mismatch: expected %q, got %q", expectedURI, refURI)
	}

	// <ds:Reference> = Transforms, DigestMethod, DigestValue.
	refChildren, err := strictDSContainerChildren(reference, "ds:Reference")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(refChildren) != 3 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:Reference> must contain exactly one <ds:Transforms>, <ds:DigestMethod> and <ds:DigestValue>")
	}
	transformsNode, digestMethodNode, digestValueNode := refChildren[0], refChildren[1], refChildren[2]
	if err := expectDS(transformsNode, "Transforms"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(digestMethodNode, "DigestMethod"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(digestValueNode, "DigestValue"); err != nil {
		return VerifiedSignature{}, nil, err
	}

	// <ds:Transforms> = enveloped-signature, then one Exclusive C14N transform.
	if err := checkAllowedAttrs(transformsNode, "ds:Transforms"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	transformNodes, err := strictDSContainerChildren(transformsNode, "ds:Transforms")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(transformNodes) != 2 {
		return VerifiedSignature{}, nil, newErrorf(ErrSignatureStructure, "expected exactly 2 <ds:Transform> entries (enveloped-signature, Exclusive C14N), found %d", len(transformNodes))
	}
	envelopedNode, c14nTransformNode := transformNodes[0], transformNodes[1]
	if err := expectDS(envelopedNode, "Transform"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := expectDS(c14nTransformNode, "Transform"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := checkAllowedAttrs(envelopedNode, "ds:Transform", "Algorithm"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if err := checkAllowedAttrs(c14nTransformNode, "ds:Transform", "Algorithm"); err != nil {
		return VerifiedSignature{}, nil, err
	}

	envelopedAlg, err := algorithmAttr(envelopedNode, "ds:Transform")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if envelopedAlg != TransformEnvelopedSignature {
		if _, c14nErr := ParseC14NMode(envelopedAlg); c14nErr == nil {
			return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "the enveloped-signature transform must come first")
		}
		return VerifiedSignature{}, nil, newErrorf(ErrUnsupportedTransform, "%q", envelopedAlg)
	}
	if envChildren, err := strictDSContainerChildren(envelopedNode, "ds:Transform"); err != nil {
		return VerifiedSignature{}, nil, err
	} else if len(envChildren) != 0 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "the enveloped-signature transform takes no parameters")
	}

	c14nTransformAlg, err := algorithmAttr(c14nTransformNode, "ds:Transform")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if c14nTransformAlg == TransformEnvelopedSignature {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "duplicate enveloped-signature transform")
	}
	// XML-DSig §4.4.3.3: dereferencing a bare same-document #ID reference yields the element's
	// node-set with comments removed before any transform runs, so the reference is always
	// digested without comments even if the transform names #WithComments.
	if _, err := ParseC14NMode(c14nTransformAlg); err != nil {
		return VerifiedSignature{}, nil, newErrorf(ErrUnsupportedTransform, "%q", c14nTransformAlg)
	}
	refPrefixList, err := extractInclusivePrefixList(c14nTransformNode)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	// DigestMethod & DigestValue.
	if err := checkAllowedAttrs(digestMethodNode, "ds:DigestMethod", "Algorithm"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	if dmChildren, err := strictDSContainerChildren(digestMethodNode, "ds:DigestMethod"); err != nil {
		return VerifiedSignature{}, nil, err
	} else if len(dmChildren) != 0 {
		return VerifiedSignature{}, nil, newError(ErrSignatureStructure, "<ds:DigestMethod> must not have child elements")
	}
	digestURI, err := algorithmAttr(digestMethodNode, "ds:DigestMethod")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	digestAlg, err := ParseDigestAlgorithm(digestURI)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	if err := checkAllowedAttrs(digestValueNode, "ds:DigestValue"); err != nil {
		return VerifiedSignature{}, nil, err
	}
	digestB64, err := StrictElementText(digestValueNode, "ds:DigestValue")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	expectedDigest, err := decodeBase64WhitespaceTolerant(digestB64)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	// Step 1: Verify cryptographic signature over canonicalized <ds:SignedInfo> first.
	sigB64, err := StrictElementText(sigValNode, "ds:SignatureValue")
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	sigBytes, err := decodeBase64WhitespaceTolerant(sigB64)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	canonicalSignedInfo, err := CanonicalizeNode(signedInfo, signedInfoC14NMode, signedInfoPrefixList, nil)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}

	verified := false
	for _, cert := range idpCerts {
		if cert != nil && cert.Verify(sigAlg, canonicalSignedInfo, sigBytes) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return VerifiedSignature{}, nil, newError(ErrInvalidSignature, "")
	}

	// Step 2: Canonicalize targetElement excluding <ds:Signature> and verify digest in constant time.
	canonicalTarget, err := CanonicalizeNode(targetElement, C14NModeExclusive, refPrefixList, []int{sigNode.ID})
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	computedDigest, err := digestAlg.Compute(canonicalTarget)
	if err != nil {
		return VerifiedSignature{}, nil, err
	}
	if len(computedDigest) != len(expectedDigest) || subtle.ConstantTimeCompare(computedDigest, expectedDigest) != 1 {
		return VerifiedSignature{}, nil, newError(ErrDigestMismatch, "")
	}

	return VerifiedSignature{
		SignatureAlgorithm: sigAlg,
		DigestAlgorithm:    digestAlg,
		ReferenceID:        targetID,
	}, canonicalTarget, nil
}

// SignEnvelopedXML signs the root element of rawXML with an enveloped XML-DSig <ds:Signature>
// using Exclusive C14N (http://www.w3.org/2001/10/xml-exc-c14n#).
//
// The root element must carry a non-empty ID attribute. The <ds:Signature> is inserted
// immediately after the first direct <saml:Issuer> closing tag (checking the SAML assertion
// namespace) if present, or immediately after the root start tag otherwise (using a quote-aware
// scan and expanding self-closing roots).
func SignEnvelopedXML(rawXML string, signingKey *SigningKey, certificate *X509Certificate, sigAlg SignatureAlgorithm, digestAlg DigestAlgorithm) (string, error) {
	if signingKey == nil {
		return "", newError(ErrSigningFailed, "signing key is nil")
	}
	doc, err := ParseStrictXMLDefault(rawXML)
	if err != nil {
		return "", err
	}
	root := doc.Root
	targetID, ok := root.Attr("ID")
	if !ok || targetID == "" {
		return "", newError(ErrSigningFailed, "root XML element must have a non-empty ID attribute to sign")
	}

	canonicalTarget, err := CanonicalizeNode(root, C14NModeExclusive, nil, nil)
	if err != nil {
		return "", err
	}
	digestBytes, err := digestAlg.Compute(canonicalTarget)
	if err != nil {
		return "", err
	}
	digestB64 := base64.StdEncoding.EncodeToString(digestBytes)

	signedInfoXML := fmt.Sprintf(
		`<ds:SignedInfo xmlns:ds="%s">`+
			`<ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod>`+
			`<ds:SignatureMethod Algorithm="%s"></ds:SignatureMethod>`+
			`<ds:Reference URI="#%s">`+
			`<ds:Transforms>`+
			`<ds:Transform Algorithm="%s"></ds:Transform>`+
			`<ds:Transform Algorithm="%s"></ds:Transform>`+
			`</ds:Transforms>`+
			`<ds:DigestMethod Algorithm="%s"></ds:DigestMethod>`+
			`<ds:DigestValue>%s</ds:DigestValue>`+
			`</ds:Reference>`+
			`</ds:SignedInfo>`,
		NSDS,
		C14NExclusive,
		sigAlg.URI(),
		EscapeXMLAttr(targetID),
		TransformEnvelopedSignature,
		C14NExclusive,
		digestAlg.URI(),
		digestB64,
	)

	siDoc, err := ParseStrictXMLDefault(signedInfoXML)
	if err != nil {
		return "", err
	}
	canonicalSignedInfo, err := CanonicalizeNode(siDoc.Root, C14NModeExclusive, nil, nil)
	if err != nil {
		return "", err
	}
	sigBytes, err := signingKey.Sign(sigAlg, canonicalSignedInfo)
	if err != nil {
		return "", err
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	keyInfoXML := ""
	if certificate != nil {
		keyInfoXML = fmt.Sprintf(
			`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`,
			certificate.Base64(),
		)
	}

	innerSignedInfo := strings.Replace(
		signedInfoXML,
		fmt.Sprintf(`<ds:SignedInfo xmlns:ds="%s">`, NSDS),
		`<ds:SignedInfo>`,
		1,
	)

	signatureBlock := fmt.Sprintf(
		`<ds:Signature xmlns:ds="%s">%s<ds:SignatureValue>%s</ds:SignatureValue>%s</ds:Signature>`,
		NSDS,
		innerSignedInfo,
		sigB64,
		keyInfoXML,
	)

	// Insertion point: immediately after a direct <saml:Issuer>...</saml:Issuer> (SAML assertion
	// namespace required), or right after the root start tag.
	for _, child := range root.Children {
		if child.Kind == XMLNodeElement && child.Namespace == NSSAML && child.Local == "Issuer" {
			offset := child.EndOffset
			return rawXML[:offset] + signatureBlock + rawXML[offset:], nil
		}
	}

	relEnd, selfClosing, err := scanStartTagEnd(rawXML[root.StartOffset:root.EndOffset])
	if err != nil {
		return "", newError(ErrSigningFailed, "malformed root element opening tag")
	}
	tagEnd := root.StartOffset + relEnd
	if selfClosing {
		beforeClose := strings.TrimRight(rawXML[:tagEnd-1], " \t\r\n")
		slash := len(beforeClose) - 1
		return rawXML[:slash] + ">" + signatureBlock + "</" + root.QName() + ">" + rawXML[tagEnd:], nil
	}
	return rawXML[:tagEnd] + signatureBlock + rawXML[tagEnd:], nil
}

func extractInclusivePrefixList(node *XMLNode) ([]string, error) {
	children, err := strictDSContainerChildren(node, node.QName())
	if err != nil {
		return nil, err
	}
	if len(children) == 0 {
		return nil, nil
	}
	if len(children) != 1 || children[0].Namespace != NSExcC14N || children[0].Local != "InclusiveNamespaces" {
		return nil, newError(ErrSignatureStructure, "a canonicalization method may only carry one <ec:InclusiveNamespaces> parameter")
	}
	inc := children[0]
	if err := checkAllowedAttrs(inc, "ec:InclusiveNamespaces", "PrefixList"); err != nil {
		return nil, err
	}
	if incChildren, err := strictDSContainerChildren(inc, "ec:InclusiveNamespaces"); err != nil {
		return nil, err
	} else if len(incChildren) != 0 {
		return nil, newError(ErrSignatureStructure, "<ec:InclusiveNamespaces> must be empty")
	}
	rawPrefixList, hasPrefixList := inc.Attr("PrefixList")
	if !hasPrefixList {
		return nil, newError(ErrSignatureStructure, "<ec:InclusiveNamespaces> is missing required PrefixList attribute")
	}
	prefixes := ParsePrefixList(rawPrefixList)
	if len(prefixes) > MaxPrefixListEntries {
		return nil, newErrorf(ErrSignatureStructure, "<ec:InclusiveNamespaces> PrefixList has more than %d entries", MaxPrefixListEntries)
	}
	return prefixes, nil
}

func strictDSContainerChildren(node *XMLNode, label string) ([]*XMLNode, error) {
	var elems []*XMLNode
	for _, child := range node.Children {
		switch child.Kind {
		case XMLNodeElement:
			elems = append(elems, child)
		case XMLNodeText:
			if !isXMLWhitespaceOnly(child.Text) {
				return nil, newErrorf(ErrSignatureStructure, "unexpected character data inside <%s>", label)
			}
		case XMLNodeComment:
			// Comments are allowed by XML-DSig (e.g. inside SignedInfo with #WithComments) and handled by C14N.
		}
	}
	return elems, nil
}

func checkAllowedAttrs(node *XMLNode, label string, allowed ...string) error {
	for _, a := range node.Attrs {
		if a.Namespace != "" || !slices.Contains(allowed, a.Local) {
			return newErrorf(ErrSignatureStructure, "unexpected attribute %q on <%s>", a.QName(), label)
		}
	}
	return nil
}

func expectDS(node *XMLNode, localName string) error {
	if node != nil && node.Namespace == NSDS && node.Local == localName {
		return nil
	}
	got := "<nil>"
	if node != nil {
		got = node.Local
	}
	return newErrorf(ErrSignatureStructure, "expected <ds:%s>, found <%s>", localName, got)
}

func algorithmAttr(node *XMLNode, label string) (string, error) {
	v, ok := node.Attr("Algorithm")
	if !ok {
		return "", newErrorf(ErrSignatureStructure, "<%s> is missing Algorithm attribute", label)
	}
	return v, nil
}
