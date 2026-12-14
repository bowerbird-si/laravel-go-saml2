package saml2

import "time"

const (
	// NSSAML is the SAML 2.0 Assertion XML namespace.
	NSSAML = "urn:oasis:names:tc:SAML:2.0:assertion"
	// NSSAMLP is the SAML 2.0 Protocol XML namespace.
	NSSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	// NSMD is the SAML 2.0 Metadata XML namespace.
	NSMD = "urn:oasis:names:tc:SAML:2.0:metadata"
	// NSDS is the XML Signature XML namespace.
	NSDS = "http://www.w3.org/2000/09/xmldsig#"
	// NSExcC14N is the Exclusive XML Canonicalization 1.0 namespace.
	NSExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
	// NSXEnc is the XML Encryption namespace.
	NSXEnc = "http://www.w3.org/2001/04/xmlenc#"
	// NSXML is the standard XML namespace.
	NSXML = "http://www.w3.org/XML/1998/namespace"
	// NSXMLNS is the XMLNS namespace URI.
	NSXMLNS = "http://www.w3.org/2000/xmlns/"

	// C14NExclusive is the Exclusive XML Canonicalization 1.0 (without comments) URI.
	C14NExclusive = "http://www.w3.org/2001/10/xml-exc-c14n#"
	// C14NExclusiveWithComments is the Exclusive XML Canonicalization 1.0 (with comments) URI.
	C14NExclusiveWithComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
	// TransformEnvelopedSignature is the XML-DSig enveloped signature transform URI.
	TransformEnvelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

	// BindingHTTPPost is the SAML 2.0 HTTP-POST binding URI.
	BindingHTTPPost = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	// BindingHTTPRedirect is the SAML 2.0 HTTP-Redirect binding URI.
	BindingHTTPRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

	// StatusSuccess is the SAML 2.0 StatusCode Success URI.
	StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	// StatusRequester is the SAML 2.0 StatusCode Requester URI.
	StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
	// StatusResponder is the SAML 2.0 StatusCode Responder URI.
	StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"

	// CMBearer is the SAML 2.0 Bearer SubjectConfirmation method URI.
	CMBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

	// NameIDEmailAddress is the SAML 1.1 Email Address NameID format URI.
	NameIDEmailAddress = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	// NameIDUnspecified is the SAML 1.1 Unspecified NameID format URI.
	NameIDUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	// NameIDPersistent is the SAML 2.0 Persistent NameID format URI.
	NameIDPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	// NameIDTransient is the SAML 2.0 Transient NameID format URI.
	NameIDTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	// NameIDEntity is the SAML 2.0 Entity NameID format URI.
	NameIDEntity = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"

	// ACPasswordProtected is the default SAML 2.0 AuthnContextClassRef URI.
	ACPasswordProtected = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

	// AlgRSASHA256 is the XML-DSig RSA-SHA256 signature algorithm URI.
	AlgRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	// AlgRSASHA384 is the XML-DSig RSA-SHA384 signature algorithm URI.
	AlgRSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	// AlgRSASHA512 is the XML-DSig RSA-SHA512 signature algorithm URI.
	AlgRSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	// AlgECDSASHA256 is the XML-DSig ECDSA-SHA256 (P-256) signature algorithm URI.
	AlgECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	// AlgECDSASHA384 is the XML-DSig ECDSA-SHA384 (P-384) signature algorithm URI.
	AlgECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"

	// DigestSHA256 is the XML-DSig SHA-256 digest algorithm URI.
	DigestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	// DigestSHA384 is the XML-DSig SHA-384 digest algorithm URI.
	DigestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	// DigestSHA512 is the XML-DSig SHA-512 digest algorithm URI.
	DigestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"

	// DefaultMaxPayloadBytes is the default maximum encoded or raw XML payload size (256 KiB).
	DefaultMaxPayloadBytes = 256 * 1024
	// DefaultMaxInflatedBytes is the default maximum inflated XML size for HTTP-Redirect DEFLATE streams (512 KiB).
	DefaultMaxInflatedBytes = 512 * 1024
	// DefaultMaxXMLNodes is the maximum XML tree node count accepted by the strict XML parser.
	DefaultMaxXMLNodes = 50_000
	// MaxXMLDepth is the maximum element nesting depth accepted by the strict XML parser.
	MaxXMLDepth = 64
	// MaxXMLNamespaceCopies is the maximum number of in-scope namespace bindings budgeted across a document.
	MaxXMLNamespaceCopies = 262_144
	// MaxPrefixListEntries is the maximum number of tokens accepted in an InclusiveNamespaces/@PrefixList.
	MaxPrefixListEntries = 64
	// MinC14NOutputBudget is the minimum canonical-output budget in bytes for one Exclusive C14N run.
	MinC14NOutputBudget = 4 * 1024 * 1024

	// DefaultClockSkew is the default allowed clock skew (180 seconds, matching OneLogin\Saml2\Constants::ALLOWED_CLOCK_DRIFT).
	DefaultClockSkew = 180 * time.Second
	// MaxClockSkew is the hard upper bound on allowed clock skew (600 seconds / 10 minutes).
	MaxClockSkew = 600 * time.Second
	// DefaultMaxLogoutAge is the maximum accepted age of an incoming LogoutRequest or LogoutResponse IssueInstant.
	DefaultMaxLogoutAge = 15 * time.Minute

	// DefaultMetadataValidSeconds is the default SP metadata validUntil offset (2 days).
	DefaultMetadataValidSeconds int64 = 172_800
	// DefaultMetadataCacheSeconds is the default SP metadata cacheDuration (1 week).
	DefaultMetadataCacheSeconds uint64 = 604_800

	// MaxRelayStateBytes is the default maximum permitted byte length of a RelayState value (2048 bytes).
	MaxRelayStateBytes = 2048
	// MaxBindingRelayStateBytes is the strict SAML 2.0 Bindings §§3.4.3/3.5.3 maximum RelayState length (80 bytes).
	MaxBindingRelayStateBytes = 80
	// MaxRedirectSigAlgBytes is the maximum raw (percent-encoded) byte length of an HTTP-Redirect SigAlg parameter.
	MaxRedirectSigAlgBytes = 256
	// MaxRedirectSignatureBytes is the maximum raw (percent-encoded) byte length of an HTTP-Redirect Signature parameter.
	MaxRedirectSignatureBytes = 4200
)
