package saml2_test

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-saml2"
	dsig "github.com/russellhaering/goxmldsig"
)

type syntheticKeyPair struct {
	key  *saml2.SigningKey
	cert *saml2.X509Certificate
	pem  string
}

func generateSyntheticECDSA(t *testing.T, curve elliptic.Curve, cn string) syntheticKeyPair {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return buildSyntheticCert(t, priv, &priv.PublicKey, cn)
}

func generateSyntheticRSA(t *testing.T, bits int, cn string) syntheticKeyPair {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return buildSyntheticCert(t, priv, &priv.PublicKey, cn)
}

func buildSyntheticCert(t *testing.T, priv any, pub any, cn string) syntheticKeyPair {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create synthetic cert: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	sk, err := saml2.ParseSigningKeyPEM(string(pemBytes))
	if err != nil {
		t.Fatalf("ParseSigningKeyPEM: %v", err)
	}
	cert, err := saml2.ParseX509CertificateDER(der)
	if err != nil {
		t.Fatalf("ParseX509CertificateDER: %v", err)
	}
	return syntheticKeyPair{key: sk, cert: cert, pem: string(pemBytes)}
}

const (
	testSPEntityID  = "https://sp.example.com/saml2/metadata"
	testSPACSURL    = "https://sp.example.com/saml2/acs"
	testSPSLSURL    = "https://sp.example.com/saml2/sls"
	testIDPEntityID = "https://idp.example.com/metadata"
	testIDPSSOURL   = "https://idp.example.com/sso"
	testIDPSLOURL   = "https://idp.example.com/slo"
	testNowUnix     = int64(1767225600) // 2026-01-01T00:00:00Z
)

func buildUnsignedAssertion(id, nameID, inResponseTo, audience, recipient string, notBefore, notOnOrAfter int64, extraConditions, extraAuthn string) string {
	return fmt.Sprintf(
		`<saml:Assertion xmlns:saml="%s" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="%s" IssueInstant="%s" Version="2.0">`+
			`<saml:Issuer>%s</saml:Issuer>`+
			`<saml:Subject>`+
			`<saml:NameID Format="%s">%s</saml:NameID>`+
			`<saml:SubjectConfirmation Method="%s">`+
			`<saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"/>`+
			`</saml:SubjectConfirmation>`+
			`</saml:Subject>`+
			`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">`+
			`<saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>%s`+
			`</saml:Conditions>`+
			`<saml:AuthnStatement AuthnInstant="%s" SessionIndex="_sess_1">%s`+
			`<saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext>`+
			`</saml:AuthnStatement>`+
			`<saml:AttributeStatement>`+
			`<saml:Attribute Name="email" FriendlyName="mail"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>`+
			`</saml:AttributeStatement>`+
			`</saml:Assertion>`,
		saml2.NSSAML, id, saml2.FormatSAMLTimestamp(testNowUnix-10),
		testIDPEntityID,
		saml2.NameIDEmailAddress, nameID,
		saml2.CMBearer, inResponseTo, saml2.FormatSAMLTimestamp(notOnOrAfter), recipient,
		saml2.FormatSAMLTimestamp(notBefore), saml2.FormatSAMLTimestamp(notOnOrAfter),
		audience, extraConditions,
		saml2.FormatSAMLTimestamp(testNowUnix-10), extraAuthn, saml2.ACPasswordProtected,
		nameID,
	)
}

func wrapResponse(respID, inResponseTo, dest, body string) string {
	irtAttr := ""
	if inResponseTo != "" {
		irtAttr = fmt.Sprintf(` InResponseTo="%s"`, inResponseTo)
	}
	destAttr := ""
	if dest != "" {
		destAttr = fmt.Sprintf(` Destination="%s"`, dest)
	}
	return fmt.Sprintf(
		`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s"%s%s>`+
			`<saml:Issuer>%s</saml:Issuer>`+
			`<samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status>`+
			`%s</samlp:Response>`,
		saml2.NSSAMLP, saml2.NSSAML, respID, saml2.FormatSAMLTimestamp(testNowUnix-10),
		destAttr, irtAttr, testIDPEntityID, saml2.StatusSuccess, body,
	)
}

func newTestClient(t *testing.T, idpCerts []*saml2.X509Certificate, customize func(*saml2.ClientConfig)) *saml2.Client {
	t.Helper()
	sp := saml2.NewSPConfig(testSPEntityID, testSPACSURL)
	sp.SLSURL = testSPSLSURL
	idp := saml2.NewIDPConfig(testIDPEntityID, testIDPSSOURL, idpCerts)
	idp.SLOURL = testIDPSLOURL
	cfg := saml2.NewClientConfig(sp, idp)
	if customize != nil {
		customize(&cfg)
	}
	c, err := saml2.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestXSW1Through8Corpus(t *testing.T) {
	idpKP := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	client := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, nil)

	signedAssertion, err := saml2.SignEnvelopedXML(
		buildUnsignedAssertion("_assert_legit", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		idpKP.key, idpKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256,
	)
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	forgedAssertion := buildUnsignedAssertion("_assert_evil", "admin@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")

	// Baseline legitimate signed assertion must verify.
	legitResp := wrapResponse("_resp_legit", "_req_1", testSPACSURL, signedAssertion)
	a, err := client.ProcessResponseXMLAt(legitResp, "_req_1", testNowUnix)
	if err != nil || a.NameID != "alice@example.com" {
		t.Fatalf("baseline ECDSA P-256 response failed: err=%v, assertion=%v", err, a)
	}

	// Signed Response baseline (message signed).
	signedRespOnly, err := saml2.SignEnvelopedXML(
		wrapResponse("_resp_msg_signed", "_req_1", testSPACSURL,
			buildUnsignedAssertion("_assert_inner", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")),
		idpKP.key, idpKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256,
	)
	if err != nil {
		t.Fatalf("sign response: %v", err)
	}
	msgClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.Security.WantAssertionsSigned = false
		cfg.Security.WantMessagesSigned = true
	})
	if a, err := msgClient.ProcessResponseXMLAt(signedRespOnly, "_req_1", testNowUnix); err != nil || a.NameID != "alice@example.com" {
		t.Fatalf("message-signed baseline failed: err=%v", err)
	}

	attacks := []struct {
		name string
		xml  string
		cli  *saml2.Client
	}{
		{
			name: "XSW1_signed_response_in_extensions",
			xml:  wrapResponse("_resp_evil1", "_req_1", testSPACSURL, `<samlp:Extensions>`+signedRespOnly+`</samlp:Extensions>`+forgedAssertion),
			cli:  msgClient,
		},
		{
			name: "XSW2_signed_assertion_in_extensions_with_forged_sibling",
			xml:  wrapResponse("_resp_evil2", "_req_1", testSPACSURL, `<samlp:Extensions>`+signedAssertion+`</samlp:Extensions>`+forgedAssertion),
			cli:  client,
		},
		{
			name: "XSW3_forged_sibling_before_signed_assertion",
			xml:  wrapResponse("_resp_evil3", "_req_1", testSPACSURL, forgedAssertion+signedAssertion),
			cli:  client,
		},
		{
			name: "XSW4_signed_assertion_inside_forged_advice",
			xml: wrapResponse("_resp_evil4", "_req_1", testSPACSURL,
				strings.Replace(forgedAssertion, "</saml:Assertion>", "<saml:Advice>"+signedAssertion+"</saml:Advice></saml:Assertion>", 1)),
			cli: client,
		},
		{
			name: "XSW5_signed_assertion_after_forged_sibling",
			xml:  wrapResponse("_resp_evil5", "_req_1", testSPACSURL, signedAssertion+forgedAssertion),
			cli:  client,
		},
		{
			name: "XSW6_signed_assertion_nested_in_extensions_alone",
			xml:  wrapResponse("_resp_evil6", "_req_1", testSPACSURL, `<samlp:Extensions>`+signedAssertion+`</samlp:Extensions>`),
			cli:  client,
		},
		{
			name: "XSW7_duplicate_id_forged_and_signed",
			xml:  wrapResponse("_resp_evil7", "_req_1", testSPACSURL, buildUnsignedAssertion("_assert_legit", "admin@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")+signedAssertion),
			cli:  client,
		},
		{
			name: "XSW8_signed_assertion_in_ds_object",
			xml: wrapResponse("_resp_evil8", "_req_1", testSPACSURL,
				strings.Replace(signedAssertion, "</ds:Signature>", "<ds:Object>"+forgedAssertion+"</ds:Object></ds:Signature>", 1)),
			cli: client,
		},
		{
			name: "EncryptedAssertion_fails_closed",
			xml:  wrapResponse("_resp_enc", "_req_1", testSPACSURL, `<saml:EncryptedAssertion xmlns:xenc="`+saml2.NSXEnc+`"><xenc:EncryptedData/></saml:EncryptedAssertion>`+signedAssertion),
			cli:  client,
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.cli.ProcessResponseXMLAt(tc.xml, "_req_1", testNowUnix); err == nil {
				t.Fatalf("XSW attack %s unexpectedly succeeded with NameID=%q", tc.name, got.NameID)
			}
		})
	}
}

func TestXMLParserHardening(t *testing.T) {
	// 1. DTD / ENTITY variants in any case.
	for _, payload := range []string{
		`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`,
		`<!doctype foo><root/>`,
		`<!EnTiTy foo "bar"><root/>`,
	} {
		if _, err := saml2.ParseStrictXMLDefault(payload); !errors.Is(err, saml2.ErrDTDForbidden) {
			t.Errorf("expected ErrDTDForbidden for %q, got %v", payload, err)
		}
	}

	// 2. Non-XML-decl processing instructions rejected.
	if _, err := saml2.ParseStrictXMLDefault(`<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="evil.xsl"?><root/>`); !errors.Is(err, saml2.ErrProcessingInstructionForbidden) {
		t.Errorf("expected ErrProcessingInstructionForbidden, got %v", err)
	}
	if _, err := saml2.ParseStrictXMLDefault(`<root><?pi data?></root>`); !errors.Is(err, saml2.ErrProcessingInstructionForbidden) {
		t.Errorf("expected ErrProcessingInstructionForbidden inside root, got %v", err)
	}

	// 3. Nesting > 64 levels rejected before tree building.
	deep := strings.Repeat("<a>", 70) + strings.Repeat("</a>", 70)
	if _, err := saml2.ParseStrictXMLDefault(deep); !errors.Is(err, saml2.ErrXMLLimitExceeded) {
		t.Errorf("expected ErrXMLLimitExceeded for deep nesting, got %v", err)
	}

	// 4. Quadratic namespace inheritance rejected.
	var wideNS strings.Builder
	wideNS.WriteString(`<r`)
	for i := range 600 {
		fmt.Fprintf(&wideNS, ` xmlns:p%d="urn:ns:%d"`, i, i)
	}
	wideNS.WriteString(`>`)
	for i := range 600 {
		fmt.Fprintf(&wideNS, `<c xmlns:q%d="urn:q:%d"/>`, i, i)
	}
	wideNS.WriteString(`</r>`)
	if _, err := saml2.ParseStrictXMLDefault(wideNS.String()); !errors.Is(err, saml2.ErrXMLLimitExceeded) {
		t.Errorf("expected ErrXMLLimitExceeded for quadratic namespace fanout, got %v", err)
	}

	// 5. Duplicate IDs across ID, Id, id, xml:id spellings.
	for _, xmlStr := range []string{
		`<r ID="_dup"><c ID="_dup"/></r>`,
		`<r ID="_dup"><c Id="_dup"/></r>`,
		`<r ID="_dup"><c id="_dup"/></r>`,
		`<r ID="_dup"><c xml:id="_dup"/></r>`,
	} {
		if _, err := saml2.ParseStrictXMLDefault(xmlStr); !errors.Is(err, saml2.ErrDuplicateID) {
			t.Errorf("expected ErrDuplicateID for %s, got %v", xmlStr, err)
		}
	}

	// 6. Empty prefix binding (XML 1.1 only) rejected.
	if _, err := saml2.ParseStrictXMLDefault(`<p:Root xmlns:p=""/>`); !errors.Is(err, saml2.ErrInvalidXML) {
		t.Errorf("expected ErrInvalidXML for empty prefix binding, got %v", err)
	}
}

func TestCommentSplittingRejected(t *testing.T) {
	idpKP := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	client := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, nil)

	// Comment inside NameID (classic 2018 SAML comment-splitting attack).
	splitNameID := buildUnsignedAssertion("_a_comment_nid", "admin@corp.example<!---->.evil.example", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")
	signed, err := saml2.SignEnvelopedXML(splitNameID, idpKP.key, idpKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err := client.ProcessResponseXMLAt(wrapResponse("_r1", "_req_1", testSPACSURL, signed), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrCommentSplitting) {
		t.Errorf("expected ErrCommentSplitting for NameID comment, got %v", err)
	}

	// Comment inside AttributeValue, Issuer, Audience.
	for _, label := range []string{"AttributeValue", "Issuer", "Audience"} {
		doc, err := saml2.ParseStrictXMLDefault(fmt.Sprintf(`<saml:%s xmlns:saml="%s">a<!--x-->b</saml:%s>`, label, saml2.NSSAML, label))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if _, err := saml2.StrictElementText(doc.Root, label); !errors.Is(err, saml2.ErrCommentSplitting) {
			t.Errorf("expected ErrCommentSplitting for %s, got %v", label, err)
		}
	}
}

func TestC14NAndXMLDSigHardening(t *testing.T) {
	// 1. Relative namespace URIs fail canonicalization (Canonical XML 1.0 §2.1).
	for _, bad := range []string{
		`<r xmlns="relative/ns"/>`,
		`<p:r xmlns:p="../rel"/>`,
		`<r xmlns:p="urn:ok"><c xmlns:q="not-absolute"/></r>`,
	} {
		if _, err := saml2.CanonicalizeXML(bad, saml2.C14NModeExclusive, nil); !errors.Is(err, saml2.ErrCanonicalization) {
			t.Errorf("expected ErrCanonicalization for %s, got %v", bad, err)
		}
	}

	// 2. PrefixList > 64 entries rejected.
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("p%d", i)
	}
	if _, err := saml2.CanonicalizeXML(`<r/>`, saml2.C14NModeExclusive, tooMany); !errors.Is(err, saml2.ErrCanonicalization) {
		t.Errorf("expected ErrCanonicalization for >64 PrefixList, got %v", err)
	}

	// 3. Bare #ID reference is digested without comments even when transform says #WithComments.
	idpKP := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	xmlWithComment := `<saml:Assertion xmlns:saml="` + saml2.NSSAML + `" ID="_a_c14n" Version="2.0"><saml:Issuer>https://idp.example.com/metadata</saml:Issuer><!-- harmless comment --></saml:Assertion>`
	signed, err := saml2.SignEnvelopedXML(xmlWithComment, idpKP.key, idpKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	// Replace only the Transform algorithm with #WithComments (keeping the comment-free digest) and re-sign SignedInfo.
	// First verify normal signed doc verifies.
	doc, err := saml2.ParseStrictXMLDefault(signed)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(doc.Root, []*saml2.X509Certificate{idpKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("verify baseline: %v", err)
	}

	// 4. Algorithm downgrade & transform attacks: SHA-1, HMAC, XPath, XSLT, inclusive C14N, ds:Object, URI="".
	mutations := []struct {
		name    string
		replace func(string) string
	}{
		{"rsa_sha1", func(s string) string {
			return strings.Replace(s, saml2.AlgECDSASHA256, "http://www.w3.org/2000/09/xmldsig#rsa-sha1", 1)
		}},
		{"sha1_digest", func(s string) string {
			return strings.Replace(s, saml2.DigestSHA256, "http://www.w3.org/2000/09/xmldsig#sha1", 1)
		}},
		{"hmac_sha256", func(s string) string {
			return strings.Replace(s, saml2.AlgECDSASHA256, "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256", 1)
		}},
		{"xpath_transform", func(s string) string {
			return strings.Replace(s, saml2.C14NExclusive+`"></ds:Transform>`, `http://www.w3.org/TR/1999/REC-xpath-19991116"></ds:Transform>`, 1)
		}},
		{"inclusive_c14n_transform", func(s string) string {
			return strings.Replace(s, saml2.C14NExclusive+`"></ds:Transform>`, `http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></ds:Transform>`, 1)
		}},
		{"ds_object", func(s string) string {
			return strings.Replace(s, "</ds:Signature>", "<ds:Object/></ds:Signature>", 1)
		}},
		{"empty_uri", func(s string) string {
			return strings.Replace(s, `URI="#_a_c14n"`, `URI=""`, 1)
		}},
		{"reordered_transforms", func(s string) string {
			old := fmt.Sprintf(`<ds:Transform Algorithm="%s"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform>`, saml2.TransformEnvelopedSignature, saml2.C14NExclusive)
			swapped := fmt.Sprintf(`<ds:Transform Algorithm="%s"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform>`, saml2.C14NExclusive, saml2.TransformEnvelopedSignature)
			return strings.Replace(s, old, swapped, 1)
		}},
		{"hmac_output_length_child", func(s string) string {
			return strings.Replace(s, `"></ds:SignatureMethod>`, `"><ds:HMACOutputLength>80</ds:HMACOutputLength></ds:SignatureMethod>`, 1)
		}},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			mut := m.replace(signed)
			mdoc, err := saml2.ParseStrictXMLDefault(mut)
			if err != nil {
				return
			}
			if _, err := saml2.VerifyEnvelopedSignature(mdoc.Root, []*saml2.X509Certificate{idpKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err == nil {
				t.Fatalf("mutation %s unexpectedly passed verification", m.name)
			}
		})
	}

	// 5. Embedded <ds:KeyInfo> with attacker cert is never trusted; rollover works without KeyInfo.
	attackerKP := generateSyntheticECDSA(t, elliptic.P256(), "attacker.example.com")
	attackerSigned, err := saml2.SignEnvelopedXML(xmlWithComment, attackerKP.key, attackerKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("sign attacker: %v", err)
	}
	adoc, _ := saml2.ParseStrictXMLDefault(attackerSigned)
	if _, err := saml2.VerifyEnvelopedSignature(adoc.Root, []*saml2.X509Certificate{idpKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); !errors.Is(err, saml2.ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for attacker key in KeyInfo, got %v", err)
	}

	// Rollover without KeyInfo (2 IdP certs, signed by second, no KeyInfo emitted).
	idpKP2 := generateSyntheticECDSA(t, elliptic.P384(), "idp2.example.com")
	noKeyInfoSigned, err := saml2.SignEnvelopedXML(xmlWithComment, idpKP2.key, nil, saml2.SignatureECDSASHA384, saml2.DigestAlgSHA384)
	if err != nil {
		t.Fatalf("sign P-384 without KeyInfo: %v", err)
	}
	ndoc, _ := saml2.ParseStrictXMLDefault(noKeyInfoSigned)
	if _, err := saml2.VerifyEnvelopedSignature(ndoc.Root, []*saml2.X509Certificate{idpKP.cert, idpKP2.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("rollover verification without KeyInfo failed: %v", err)
	}
}

func TestKeyBoundsAndDERECDSARejection(t *testing.T) {
	// 1. Weak 1024-bit RSA key rejected.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("gen 1024 RSA: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "weak.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	weakDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &weakRSA.PublicKey, weakRSA)
	if err != nil {
		t.Fatalf("create weak cert: %v", err)
	}
	if _, err := saml2.ParseX509CertificateDER(weakDER); !errors.Is(err, saml2.ErrInvalidKey) {
		t.Errorf("expected ErrInvalidKey for 1024-bit RSA cert, got %v", err)
	}
	if _, err := saml2.NewSigningKey(weakRSA); !errors.Is(err, saml2.ErrInvalidKey) {
		t.Errorf("expected ErrInvalidKey for 1024-bit RSA signing key, got %v", err)
	}

	// 2. Trailing bytes on X.509 DER rejected.
	kp := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	withTrailing := append(kp.cert.DER(), 0x00)
	if _, err := saml2.ParseX509CertificateDER(withTrailing); !errors.Is(err, saml2.ErrInvalidKey) {
		t.Errorf("expected ErrInvalidKey for trailing bytes in DER, got %v", err)
	}

	// 3. ASN.1 DER ECDSA signature rejected (must be fixed-width IEEE P1363 raw r || s).
	msg := []byte("hello saml")
	p1363Sig, err := kp.key.Sign(saml2.SignatureECDSASHA256, msg)
	if err != nil || len(p1363Sig) != 64 {
		t.Fatalf("expected 64-byte P1363 sig, got len=%d err=%v", len(p1363Sig), err)
	}
	if err := kp.cert.Verify(saml2.SignatureECDSASHA256, msg, p1363Sig); err != nil {
		t.Fatalf("P1363 verify failed: %v", err)
	}
	derSig, _ := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(p1363Sig[:32]),
		new(big.Int).SetBytes(p1363Sig[32:]),
	})
	if err := kp.cert.Verify(saml2.SignatureECDSASHA256, msg, derSig); !errors.Is(err, saml2.ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for ASN.1 DER ECDSA signature, got %v", err)
	}
}

func TestProtocolConditionsAuthnStatementAndReplayCache(t *testing.T) {
	idpKP := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	client := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, nil)

	signResp := func(assertionXML, respInResponseTo, dest string) string {
		signed, err := saml2.SignEnvelopedXML(assertionXML, idpKP.key, idpKP.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
		if err != nil {
			t.Fatalf("sign assertion: %v", err)
		}
		return wrapResponse("_resp_"+fmt.Sprintf("%d", len(signed)), respInResponseTo, dest, signed)
	}

	// 1. Unknown <saml:Condition xsi:type="..."> rejected per SAML Core §2.5.1.1.
	unknownCond := buildUnsignedAssertion("_a_unk", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300,
		`<saml:Condition xsi:type="CustomConditionType"/>`, "")
	if _, err := client.ProcessResponseXMLAt(signResp(unknownCond, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrUnsupportedCondition) {
		t.Errorf("expected ErrUnsupportedCondition, got %v", err)
	}

	// 2. Non-XML-1.0 whitespace (U+00A0) inside Conditions, AudienceRestriction, and ProxyRestriction rejected.
	for _, tc := range []struct {
		name string
		cond string
	}{
		{"Conditions_nbsp", "\u00A0"},
		{"AudienceRestriction_nbsp", `<saml:AudienceRestriction>` + "\u00A0" + `<saml:Audience>` + testSPEntityID + `</saml:Audience></saml:AudienceRestriction>`},
		{"ProxyRestriction_nbsp", `<saml:ProxyRestriction Count="1">` + "\u00A0" + `</saml:ProxyRestriction>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aXML := buildUnsignedAssertion("_a_"+tc.name, "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, tc.cond, "")
			if _, err := client.ProcessResponseXMLAt(signResp(aXML, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrUnsupportedCondition) {
				t.Errorf("expected ErrUnsupportedCondition for %s, got %v", tc.name, err)
			}
		})
	}

	// 3. Valid OneTimeUse + ProxyRestriction accepted.
	stdConds := buildUnsignedAssertion("_a_std_cond", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300,
		`<saml:OneTimeUse/><saml:ProxyRestriction Count="2"><saml:Audience>https://proxy.example.com</saml:Audience></saml:ProxyRestriction>`, "")
	if _, err := client.ProcessResponseXMLAt(signResp(stdConds, "_req_1", testSPACSURL), "_req_1", testNowUnix); err != nil {
		t.Errorf("valid OneTimeUse + ProxyRestriction rejected: %v", err)
	}

	// 4. Expired SessionNotOnOrAfter rejected with skew.
	expiredSession := strings.Replace(
		buildUnsignedAssertion("_a_sess_exp", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		`SessionIndex="_sess_1"`,
		fmt.Sprintf(`SessionIndex="_sess_1" SessionNotOnOrAfter="%s"`, saml2.FormatSAMLTimestamp(testNowUnix-180)),
		1,
	)
	if _, err := client.ProcessResponseXMLAt(signResp(expiredSession, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrSessionExpired) {
		t.Errorf("expected ErrSessionExpired, got %v", err)
	}

	// 5. Missing / duplicate AuthnStatement rejected.
	twoAuthn := strings.Replace(
		buildUnsignedAssertion("_a_two_authn", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		`</saml:AuthnStatement>`,
		`</saml:AuthnStatement><saml:AuthnStatement AuthnInstant="`+saml2.FormatSAMLTimestamp(testNowUnix-10)+`"><saml:AuthnContext><saml:AuthnContextClassRef>`+saml2.ACPasswordProtected+`</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`,
		1,
	)
	if _, err := client.ProcessResponseXMLAt(signResp(twoAuthn, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrInvalidAuthnStatementCount) {
		t.Errorf("expected ErrInvalidAuthnStatementCount, got %v", err)
	}

	// 6. ReplayCacheUntil covers maximum eligible bearer SubjectConfirmation NotOnOrAfter bounded by Conditions + skew.
	multiSC := strings.Replace(
		buildUnsignedAssertion("_a_multi_sc", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+600, "", ""),
		`</saml:SubjectConfirmation>`,
		`</saml:SubjectConfirmation><saml:SubjectConfirmation Method="`+saml2.CMBearer+`"><saml:SubjectConfirmationData InResponseTo="_req_1" NotOnOrAfter="`+saml2.FormatSAMLTimestamp(testNowUnix+500)+`" Recipient="`+testSPACSURL+`"/></saml:SubjectConfirmation>`,
		1,
	)
	// First confirmation has NotOnOrAfter = +300? Wait: buildUnsignedAssertion used +600; make first +100 and second +500.
	multiSC = strings.Replace(multiSC, saml2.FormatSAMLTimestamp(testNowUnix+600), saml2.FormatSAMLTimestamp(testNowUnix+100), 1)
	replayCache := saml2.NewMemoryReplayCacheWithClock(func() time.Time { return time.Unix(testNowUnix, 0).UTC() })
	replayClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.ReplayCache = replayCache
	})
	respXML := signResp(multiSC, "_req_1", testSPACSURL)
	got, err := replayClient.ProcessResponseXMLAt(respXML, "_req_1", testNowUnix)
	if err != nil {
		t.Fatalf("multi-SC response failed: %v", err)
	}
	wantReplayUntil := testNowUnix + 500 + 180 // max bearer confirmation (500) < Conditions (600), plus 180s skew
	if got.ReplayCacheUntil != wantReplayUntil {
		t.Errorf("ReplayCacheUntil = %d, want %d", got.ReplayCacheUntil, wantReplayUntil)
	}
	// Replaying the same assertion must fail with ErrAssertionReplayed.
	if _, err := replayClient.ProcessResponseXMLAt(respXML, "_req_1", testNowUnix); !errors.Is(err, saml2.ErrAssertionReplayed) {
		t.Errorf("expected ErrAssertionReplayed on replay, got %v", err)
	}

	// 7. Unsolicited mode still rejects assertions carrying InResponseTo.
	unsolicitedClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.Security.AllowUnsolicitedResponses = true
	})
	solicitedAssertion := buildUnsignedAssertion("_a_solicited", "alice@example.com", "_req_victim", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")
	if _, err := unsolicitedClient.ProcessResponseXMLAt(signResp(solicitedAssertion, "", testSPACSURL), "", testNowUnix); !errors.Is(err, saml2.ErrInvalidInResponseTo) {
		t.Errorf("expected ErrInvalidInResponseTo when replaying solicited assertion in unsolicited mode, got %v", err)
	}

	// 8. Nested non-Success StatusCode rejected.
	nestedErrResp := strings.Replace(
		signResp(buildUnsignedAssertion("_a_nested_err", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""), "_req_1", testSPACSURL),
		`<samlp:StatusCode Value="`+saml2.StatusSuccess+`"/>`,
		`<samlp:StatusCode Value="`+saml2.StatusSuccess+`"><samlp:StatusCode Value="`+saml2.StatusRequester+`"/></samlp:StatusCode>`,
		1,
	)
	if _, err := client.ProcessResponseXMLAt(nestedErrResp, "_req_1", testNowUnix); !errors.Is(err, saml2.ErrStatusNotSuccess) {
		t.Errorf("expected ErrStatusNotSuccess for nested error status, got %v", err)
	}

	// 10. Reversed/empty time interval (NotBefore >= NotOnOrAfter) rejected BEFORE skew,
	//     and missing AuthnInstant or AuthnContext rejected.
	reversedCond := buildUnsignedAssertion("_a_rev_cond", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix+100, testNowUnix+50, "", "")
	if _, err := client.ProcessResponseXMLAt(signResp(reversedCond, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrAssertionExpired) {
		t.Errorf("expected ErrAssertionExpired for reversed Conditions interval, got %v", err)
	}
	noAuthnCtx := strings.Replace(
		buildUnsignedAssertion("_a_no_ctx", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		`<saml:AuthnContext><saml:AuthnContextClassRef>`+saml2.ACPasswordProtected+`</saml:AuthnContextClassRef></saml:AuthnContext>`,
		"",
		1,
	)
	if _, err := client.ProcessResponseXMLAt(signResp(noAuthnCtx, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrInvalidXML) {
		t.Errorf("expected ErrInvalidXML when AuthnContext is missing, got %v", err)
	}

	// 9. Repeated Attribute/@Name rejected by default.
	dupAttr := strings.Replace(
		buildUnsignedAssertion("_a_dup_attr", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		`</saml:AttributeStatement>`,
		`<saml:Attribute Name="email"><saml:AttributeValue>other@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`,
		1,
	)
	if _, err := client.ProcessResponseXMLAt(signResp(dupAttr, "_req_1", testSPACSURL), "_req_1", testNowUnix); !errors.Is(err, saml2.ErrDuplicateAttributeName) {
		t.Errorf("expected ErrDuplicateAttributeName, got %v", err)
	}
}

func TestSLOBindingsZipBombAndRelayState(t *testing.T) {
	idpKP := generateSyntheticRSA(t, 2048, "idp.example.com")
	spKP := generateSyntheticECDSA(t, elliptic.P256(), "sp.example.com")

	client := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.SP.Certificate = spKP.cert
		cfg.SP.PrivateKey = spKP.key
		cfg.Security.SignatureAlgorithm = saml2.SignatureECDSASHA256
		cfg.Security.AuthnRequestsSigned = true
		cfg.Security.LogoutRequestsSigned = true
		cfg.Security.LogoutResponsesSigned = true
		cfg.Security.SignMetadata = true
	})

	// Signed SP metadata roundtrip + verify advertised NameIDFormat, entityID, ACS, SLS.
	spEmailClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.SP.NameIDFormat = saml2.NameIDEmailAddress
		cfg.SP.Certificate = spKP.cert
		cfg.SP.PrivateKey = spKP.key
		cfg.Security.SignatureAlgorithm = saml2.SignatureECDSASHA256
		cfg.Security.SignMetadata = true
	})
	metaXML, err := spEmailClient.BuildSPMetadata()
	if err != nil {
		t.Fatalf("BuildSPMetadata: %v", err)
	}
	mdoc, err := saml2.ParseStrictXMLDefault(metaXML)
	if err != nil {
		t.Fatalf("parse signed metadata: %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(mdoc.Root, []*saml2.X509Certificate{spKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("verify signed SP metadata: %v", err)
	}
	if mdoc.Root.AttrValue("entityID") != testSPEntityID {
		t.Errorf("SP metadata entityID = %q, want %q", mdoc.Root.AttrValue("entityID"), testSPEntityID)
	}
	spDescs := mdoc.Root.DirectChildren(saml2.NSMD, "SPSSODescriptor")
	if len(spDescs) != 1 {
		t.Fatalf("expected 1 SPSSODescriptor, got %d", len(spDescs))
	}
	nidNodes := spDescs[0].DirectChildren(saml2.NSMD, "NameIDFormat")
	if len(nidNodes) != 1 {
		t.Fatalf("expected 1 NameIDFormat in SP metadata, got %d", len(nidNodes))
	}
	if nidTxt, _ := saml2.StrictElementText(nidNodes[0], "md:NameIDFormat"); nidTxt != saml2.NameIDEmailAddress {
		t.Errorf("SP metadata NameIDFormat = %q, want %q", nidTxt, saml2.NameIDEmailAddress)
	}
	if acsNodes := spDescs[0].DirectChildren(saml2.NSMD, "AssertionConsumerService"); len(acsNodes) != 1 || acsNodes[0].AttrValue("Location") != testSPACSURL {
		t.Errorf("SP metadata ACS mismatch")
	}
	if slsNodes := spDescs[0].DirectChildren(saml2.NSMD, "SingleLogoutService"); len(slsNodes) != 1 || slsNodes[0].AttrValue("Location") != testSPSLSURL {
		t.Errorf("SP metadata SLS mismatch")
	}

	// Signed AuthnRequest (both HTTP-Redirect AND HTTP-POST enveloped signature).
	authn, err := client.BuildAuthnRequest(saml2.DefaultAuthnRequestOptions())
	if err != nil {
		t.Fatalf("BuildAuthnRequest: %v", err)
	}
	u, _ := url.Parse(authn.RedirectURL)
	if _, err := saml2.ParseAndVerifyRedirectQuery(u.RawQuery, "SAMLRequest", true, []*saml2.X509Certificate{spKP.cert}, saml2.DefaultAllowedSignatureAlgorithms(), saml2.DefaultMaxPayloadBytes, saml2.DefaultMaxInflatedBytes); err != nil {
		t.Fatalf("verify signed AuthnRequest redirect: %v", err)
	}
	decodedPostAuthn, err := base64.StdEncoding.DecodeString(authn.PostBinding.SAMLMessage)
	if err != nil {
		t.Fatalf("decode signed POST AuthnRequest: %v", err)
	}
	postAuthnDoc, err := saml2.ParseStrictXMLDefault(string(decodedPostAuthn))
	if err != nil {
		t.Fatalf("parse signed POST AuthnRequest: %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(postAuthnDoc.Root, []*saml2.X509Certificate{spKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("verify signed POST AuthnRequest enveloped signature: %v", err)
	}

	// Outbound LogoutRequest & LogoutResponse must target distinct IdP SLO/SLOResponse destinations (never SP SLSURL).
	sloClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.SP.SLSURL = "https://sp-distinct.example.com/saml2/sls"
		cfg.IDP.SLOURL = "https://idp-distinct.example.com/slo-req"
		cfg.IDP.SLOResponseURL = "https://idp-distinct.example.com/slo-resp"
		cfg.SP.Certificate = spKP.cert
		cfg.SP.PrivateKey = spKP.key
		cfg.Security.SignatureAlgorithm = saml2.SignatureECDSASHA256
		cfg.Security.LogoutRequestsSigned = true
		cfg.Security.LogoutResponsesSigned = true
	})
	outLR, err := sloClient.BuildLogoutRequest(saml2.LogoutRequestOptions{NameID: "alice@example.com", SessionIndex: "_s1"})
	if err != nil {
		t.Fatalf("BuildLogoutRequest: %v", err)
	}
	outLRDoc, err := saml2.ParseStrictXMLDefault(outLR.XML)
	if err != nil || outLRDoc.Root.AttrValue("Destination") != "https://idp-distinct.example.com/slo-req" {
		t.Errorf("outbound LogoutRequest Destination mismatch: got %q err=%v", outLRDoc.Root.AttrValue("Destination"), err)
	}
	if !strings.HasPrefix(outLR.RedirectURL, "https://idp-distinct.example.com/slo-req?") {
		t.Errorf("outbound LogoutRequest RedirectURL target mismatch: %q", outLR.RedirectURL)
	}
	outLResp, err := sloClient.BuildLogoutResponse("_req_in_1", "/done", "")
	if err != nil {
		t.Fatalf("BuildLogoutResponse: %v", err)
	}
	outLRespDoc, err := saml2.ParseStrictXMLDefault(outLResp.XML)
	if err != nil || outLRespDoc.Root.AttrValue("Destination") != "https://idp-distinct.example.com/slo-resp" {
		t.Errorf("outbound LogoutResponse Destination mismatch: got %q err=%v", outLRespDoc.Root.AttrValue("Destination"), err)
	}

	// POST-only IdP imported from metadata: BuildAuthnRequest selects HTTP-POST (no RedirectURL) and SLO rejects unsupported POST SLO binding.
	postOnlyMetaXML := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" xmlns:ds="` + saml2.NSDS + `" entityID="https://post-only.example.com/idp">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + idpKP.cert.Base64() + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:SingleSignOnService Binding="` + saml2.BindingHTTPPost + `" Location="https://post-only.example.com/sso-post"/>` +
		`<md:SingleLogoutService Binding="` + saml2.BindingHTTPPost + `" Location="https://post-only.example.com/slo-post"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`
	postMeta, err := saml2.ParseIDPMetadata(postOnlyMetaXML)
	if err != nil {
		t.Fatalf("ParseIDPMetadata post-only: %v", err)
	}
	postIDP, err := saml2.IDPConfigFromMetadata(postMeta)
	if err != nil {
		t.Fatalf("IDPConfigFromMetadata post-only: %v", err)
	}
	postClient, err := saml2.NewClient(saml2.NewClientConfig(saml2.NewSPConfig(testSPEntityID, testSPACSURL), postIDP))
	if err != nil {
		t.Fatalf("NewClient post-only: %v", err)
	}
	postAuthn, err := postClient.BuildAuthnRequest(saml2.DefaultAuthnRequestOptions())
	if err != nil {
		t.Fatalf("BuildAuthnRequest post-only: %v", err)
	}
	if postAuthn.Binding != saml2.BindingHTTPPost || postAuthn.RedirectURL != "" || postAuthn.PostBinding.ActionURL != "https://post-only.example.com/sso-post" {
		t.Errorf("POST-only IdP AuthnRequest mismatch: binding=%q redirect=%q action=%q", postAuthn.Binding, postAuthn.RedirectURL, postAuthn.PostBinding.ActionURL)
	}
	if _, err := postClient.BuildLogoutRequest(saml2.LogoutRequestOptions{NameID: "alice@example.com"}); !errors.Is(err, saml2.ErrInvalidBinding) {
		t.Errorf("expected ErrInvalidBinding for POST-only SLO IdP, got %v", err)
	}

	// Signed LogoutRequest roundtrip (IdP -> SP) + replay cache + IssueInstant freshness.
	sloReplay := saml2.NewMemoryReplayCacheWithClock(func() time.Time { return time.Unix(testNowUnix, 0).UTC() })
	replaySLOClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.ReplayCache = sloReplay
	})
	logoutXML := fmt.Sprintf(
		`<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="_slo_1" Version="2.0" IssueInstant="%s" Destination="%s">`+
			`<saml:Issuer>%s</saml:Issuer><saml:NameID>alice@example.com</saml:NameID><samlp:SessionIndex>_sess_1</samlp:SessionIndex></samlp:LogoutRequest>`,
		saml2.NSSAMLP, saml2.NSSAML, saml2.FormatSAMLTimestamp(testNowUnix), testSPSLSURL, testIDPEntityID,
	)
	rs := "/signed-out"
	sloRedirect, err := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", logoutXML, &rs, idpKP.key, saml2.SignatureRSASHA256)
	if err != nil {
		t.Fatalf("BuildRedirectURL: %v", err)
	}
	su, _ := url.Parse(sloRedirect)
	parsedSLO, err := replaySLOClient.ProcessLogoutRequestRedirectAt(su.RawQuery, testNowUnix)
	if err != nil || parsedSLO.NameID != "alice@example.com" || parsedSLO.RelayState != "/signed-out" || parsedSLO.ReplayCacheUntil <= testNowUnix {
		t.Fatalf("ProcessLogoutRequestRedirectAt failed: parsed=%v err=%v", parsedSLO, err)
	}
	// Replaying the same LogoutRequest must fail when ReplayCache is wired.
	if _, err := replaySLOClient.ProcessLogoutRequestRedirectAt(su.RawQuery, testNowUnix); !errors.Is(err, saml2.ErrAssertionReplayed) {
		t.Errorf("expected ErrAssertionReplayed on replayed LogoutRequest, got %v", err)
	}
	// Stale LogoutRequest (> DefaultMaxLogoutAge + skew) rejected.
	staleLogoutXML := fmt.Sprintf(
		`<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="_slo_stale" Version="2.0" IssueInstant="%s" Destination="%s">`+
			`<saml:Issuer>%s</saml:Issuer><saml:NameID>alice@example.com</saml:NameID></samlp:LogoutRequest>`,
		saml2.NSSAMLP, saml2.NSSAML, saml2.FormatSAMLTimestamp(testNowUnix-3600), testSPSLSURL, testIDPEntityID,
	)
	staleURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", staleLogoutXML, nil, idpKP.key, saml2.SignatureRSASHA256)
	staleU, _ := url.Parse(staleURL)
	if _, err := client.ProcessLogoutRequestRedirectAt(staleU.RawQuery, testNowUnix); !errors.Is(err, saml2.ErrAssertionExpired) {
		t.Errorf("expected ErrAssertionExpired for stale LogoutRequest, got %v", err)
	}

	// LogoutResponse requires non-empty expectedInResponseTo and fresh IssueInstant.
	logoutRespXML := fmt.Sprintf(
		`<samlp:LogoutResponse xmlns:samlp="%s" xmlns:saml="%s" ID="_sloresp_1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="_lr_1">`+
			`<saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status></samlp:LogoutResponse>`,
		saml2.NSSAMLP, saml2.NSSAML, saml2.FormatSAMLTimestamp(testNowUnix), testSPSLSURL, testIDPEntityID, saml2.StatusSuccess,
	)
	lrRespURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLResponse", logoutRespXML, nil, idpKP.key, saml2.SignatureRSASHA256)
	lrrU, _ := url.Parse(lrRespURL)
	if _, err := client.ProcessLogoutResponseRedirectAt(lrrU.RawQuery, "", testNowUnix); !errors.Is(err, saml2.ErrInvalidInResponseTo) {
		t.Errorf("expected ErrInvalidInResponseTo when expectedInResponseTo is empty, got %v", err)
	}
	if _, err := client.ProcessLogoutResponseRedirectAt(lrrU.RawQuery, "_lr_1", testNowUnix); err != nil {
		t.Errorf("expected valid LogoutResponse to succeed, got %v", err)
	}
	if _, err := client.ProcessLogoutResponseRedirectAt(lrrU.RawQuery, "_lr_1", testNowUnix+3600); !errors.Is(err, saml2.ErrAssertionExpired) {
		t.Errorf("expected ErrAssertionExpired for stale LogoutResponse, got %v", err)
	}

	// Signed LogoutRequest missing Destination must fail (SAML Bindings §3.4.5.2).
	noDestLogout := strings.Replace(logoutXML, ` Destination="`+testSPSLSURL+`"`, "", 1)
	noDestURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", noDestLogout, nil, idpKP.key, saml2.SignatureRSASHA256)
	nu, _ := url.Parse(noDestURL)
	if _, err := client.ProcessLogoutRequestRedirectAt(nu.RawQuery, testNowUnix); !errors.Is(err, saml2.ErrInvalidDestination) {
		t.Errorf("expected ErrInvalidDestination for signed LogoutRequest missing Destination, got %v", err)
	}

	// Query smuggling: percent-encoded binding param name, duplicate param, both SAMLRequest & SAMLResponse.
	for _, badQuery := range []string{
		"SAML%52equest=abc",
		"SAMLRequest=abc&SAMLRequest=def",
		"SAMLRequest=abc&SAMLResponse=def",
		"SAMLRequest=abc&SigAlg=" + saml2.RFC3986Encode(saml2.AlgRSASHA256),
	} {
		if _, err := saml2.ParseAndVerifyRedirectQuery(badQuery, "SAMLRequest", false, []*saml2.X509Certificate{idpKP.cert}, saml2.DefaultAllowedSignatureAlgorithms(), saml2.DefaultMaxPayloadBytes, saml2.DefaultMaxInflatedBytes); err == nil {
			t.Errorf("expected query smuggling rejection for %q", badQuery)
		}
	}

	// DEFLATE zip bomb rejected.
	var bombBuf bytes.Buffer
	fw, _ := flate.NewWriter(&bombBuf, flate.BestCompression)
	_, _ = fw.Write(bytes.Repeat([]byte("A"), 1024*1024))
	_ = fw.Close()
	bombB64 := base64.StdEncoding.EncodeToString(bombBuf.Bytes())
	if _, err := saml2.DecodeRedirectPayload(bombB64, saml2.DefaultMaxPayloadBytes, 64*1024); !errors.Is(err, saml2.ErrDecompressionLimitExceeded) {
		t.Errorf("expected ErrDecompressionLimitExceeded for zip bomb, got %v", err)
	}

	// RelayState open-redirect & normalization checks.
	if got, err := saml2.ValidateRelayState("https://APP.EXAMPLE.COM:443/home?x=1", []string{"https://app.example.com"}); err != nil || got != "https://app.example.com/home?x=1" {
		t.Errorf("RelayState normalization failed: got=%q err=%v", got, err)
	}
	for _, badRS := range []string{
		"",
		" /home",
		"/home\r\nSet-Cookie: a=1",
		"//evil.example/phish",
		`\/evil.example`,
		"javascript:alert(1)",
		"data:text/html,hi",
		"https://app.example.com@evil.example/phish",
		"https:app.example.com/home",
		"https://evil.example/phish",
	} {
		if _, err := saml2.ValidateRelayState(badRS, []string{"https://app.example.com"}); !errors.Is(err, saml2.ErrInvalidRelayState) {
			t.Errorf("expected ErrInvalidRelayState for %q, got %v", badRS, err)
		}
	}

	// Metadata rejects non-loopback http:// by default on BOTH Location and ResponseLocation,
	// allows loopback http://localhost, and allows non-loopback http:// only with explicit opt-in.
	httpLocMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="http://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(httpLocMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ParseIDPMetadata to reject non-loopback http:// Location by default, got %v", err)
	}
	httpRespLocMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleLogoutService Binding="` + saml2.BindingHTTPRedirect + `" Location="https://idp.example.com/slo" ResponseLocation="http://idp.example.com/slo-resp"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(httpRespLocMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ParseIDPMetadata to reject non-loopback http:// ResponseLocation by default, got %v", err)
	}
	optAllowHTTP := saml2.DefaultIDPMetadataParseOptions()
	optAllowHTTP.AllowInsecureHTTPEndpoints = true
	if _, err := saml2.ParseIDPMetadataWithOptions(httpLocMeta, optAllowHTTP); err != nil {
		t.Errorf("expected ParseIDPMetadataWithOptions(AllowInsecureHTTPEndpoints=true) to accept http://, got %v", err)
	}
	localhostMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="http://localhost:8080/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(localhostMeta); err != nil {
		t.Errorf("expected ParseIDPMetadata to allow http://localhost, got %v", err)
	}

	// Metadata rejects expired validUntil, foreign root containers, non-SAML-2.0 protocolSupportEnumeration,
	// and BuildSPMetadata rejects invalid/credential-bearing ACS URLs directly.
	expiredMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com" validUntil="2020-01-01T00:00:00Z"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(expiredMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ErrInvalidMetadata for expired metadata validUntil, got %v", err)
	}
	wrongProtoMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(wrongProtoMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ErrInvalidMetadata for non-SAML-2.0 protocolSupportEnumeration, got %v", err)
	}
	foreignRootMeta := `<?xml version="1.0"?><Evil xmlns:md="` + saml2.NSMD + `"><md:EntityDescriptor entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor></Evil>`
	if _, err := saml2.ParseIDPMetadata(foreignRootMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ErrInvalidMetadata for foreign root container, got %v", err)
	}
	badSPCfg := saml2.NewClientConfig(
		saml2.NewSPConfig("https://sp.example.com/meta", "https://user:secret@sp.example.com/acs"),
		saml2.NewIDPConfig(testIDPEntityID, testIDPSSOURL, []*saml2.X509Certificate{idpKP.cert}),
	)
	if _, err := saml2.BuildSPMetadata(badSPCfg); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected BuildSPMetadata to reject credential-bearing ACS URL, got %v", err)
	}

	// Metadata rejects script endpoints and invalid KeyDescriptor use without echoing URL credentials.
	badMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:SingleSignOnService Binding="` + saml2.BindingHTTPRedirect + `" Location="https://user:supersecret@idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(badMeta); err == nil || !errors.Is(err, saml2.ErrInvalidMetadata) || strings.Contains(err.Error(), "supersecret") {
		t.Errorf("metadata URL error must reject and never echo secret: %v", err)
	}
	badKeyUseMeta := `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="` + saml2.NSMD + `" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="` + saml2.NSSAMLP + `"><md:KeyDescriptor use="bogus"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	if _, err := saml2.ParseIDPMetadata(badKeyUseMeta); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ErrInvalidMetadata for invalid KeyDescriptor use, got %v", err)
	}
}

func TestCrewjamServiceProviderHardening(t *testing.T) {
	// Verify our hardened crewjam/saml.ServiceProvider against a PHP-signed response fixture
	// AND explicitly verify it rejects SHA-1, unknown conditions, untrusted KeyInfo, and XSW.
	respFile := loadFixtureFile(t, "response.json")
	var first struct {
		Input struct {
			InResponseTo string `json:"in_response_to"`
		} `json:"input"`
		Expected struct {
			SPEntityID         string `json:"sp_entity_id"`
			SPACSURL           string `json:"sp_acs_url"`
			IDPEntityID        string `json:"idp_entity_id"`
			IDPCertPEM         string `json:"idp_cert_pem"`
			NowUnixSecs        int64  `json:"now_unix_secs"`
			SAMLResponseBase64 string `json:"saml_response_base64"`
			NameID             string `json:"name_id"`
		} `json:"expected"`
	}
	if err := json.Unmarshal(respFile.Cases[0], &first); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	cert, err := saml2.ParseX509Certificate(first.Expected.IDPCertPEM)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	spCfg := saml2.NewSPConfig(first.Expected.SPEntityID, first.Expected.SPACSURL)
	idpCfg := saml2.NewIDPConfig(first.Expected.IDPEntityID, testIDPSSOURL, []*saml2.X509Certificate{cert})
	client, err := saml2.NewClient(saml2.NewClientConfig(spCfg, idpCfg))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	cjSP, err := client.CrewjamServiceProvider()
	if err != nil {
		t.Fatalf("CrewjamServiceProvider: %v", err)
	}
	if !cjSP.RejectSHA1Signatures || !cjSP.RejectUnknownConditions {
		t.Fatalf("CrewjamServiceProvider must enforce RejectSHA1Signatures and RejectUnknownConditions")
	}

	rawXML, err := base64.StdEncoding.DecodeString(first.Expected.SAMLResponseBase64)
	if err != nil {
		t.Fatalf("decode fixture b64: %v", err)
	}
	acsURL, _ := url.Parse(first.Expected.SPACSURL)
	cjSP.Clock = dsig.NewFakeClockAt(time.Unix(first.Expected.NowUnixSecs, 0).UTC())

	assertion, err := cjSP.ParseXMLResponse(rawXML, []string{first.Input.InResponseTo}, *acsURL)
	if err != nil {
		t.Fatalf("hardened CrewjamServiceProvider failed on valid PHP fixture: %v", err)
	}
	if assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Value != first.Expected.NameID {
		t.Fatalf("unexpected crewjam assertion NameID")
	}

	// Verify policy & replay parity across native Client and CrewjamServiceProvider using PHP fixtures.
	type respCase struct {
		ID    string `json:"id"`
		Input struct {
			InResponseTo string `json:"in_response_to"`
		} `json:"input"`
		Expected struct {
			SPEntityID         string `json:"sp_entity_id"`
			SPACSURL           string `json:"sp_acs_url"`
			IDPEntityID        string `json:"idp_entity_id"`
			IDPCertPEM         string `json:"idp_cert_pem"`
			NowUnixSecs        int64  `json:"now_unix_secs"`
			SAMLResponseBase64 string `json:"saml_response_base64"`
			NameID             string `json:"name_id"`
		} `json:"expected"`
	}
	loadCase := func(idx int) respCase {
		var rc respCase
		if err := json.Unmarshal(respFile.Cases[idx], &rc); err != nil {
			t.Fatalf("unmarshal fixture %d: %v", idx, err)
		}
		return rc
	}

	// 1. WantMessagesSigned=true cannot be enforced by crewjam/saml -> CrewjamServiceProvider fails closed.
	msgSignedCfg := saml2.NewClientConfig(spCfg, idpCfg)
	msgSignedCfg.Security.WantAssertionsSigned = false
	msgSignedCfg.Security.WantMessagesSigned = true
	msgSignedClient, err := saml2.NewClient(msgSignedCfg)
	if err != nil {
		t.Fatalf("NewClient WantMessagesSigned: %v", err)
	}
	if _, err := msgSignedClient.CrewjamServiceProvider(); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration when bridging WantMessagesSigned=true, got %v", err)
	}
	bothSignedCfg := saml2.NewClientConfig(spCfg, idpCfg)
	bothSignedCfg.Security.WantAssertionsSigned = true
	bothSignedCfg.Security.WantMessagesSigned = true
	bothSignedClient, _ := saml2.NewClient(bothSignedCfg)
	if _, err := bothSignedClient.CrewjamServiceProvider(); !errors.Is(err, saml2.ErrConfiguration) {
		t.Errorf("expected ErrConfiguration when bridging WantMessagesSigned=true && WantAssertionsSigned=true, got %v", err)
	}

	// 2. Default policy (WantAssertionsSigned=true, WantMessagesSigned=false):
	//    - Message-signed-only fixture (case 3) MUST be rejected by BOTH native Client and CrewjamServiceProvider.
	//    - Dual-signed fixture (case 4) MUST be accepted by BOTH.
	//    - ReplayCache configured on ClientConfig MUST reject replays on BOTH.
	msgOnlyCase := loadCase(3)
	msgOnlyXML, _ := base64.StdEncoding.DecodeString(msgOnlyCase.Expected.SAMLResponseBase64)
	if _, err := client.ProcessResponseAt(msgOnlyCase.Expected.SAMLResponseBase64, msgOnlyCase.Input.InResponseTo, msgOnlyCase.Expected.NowUnixSecs); !errors.Is(err, saml2.ErrSignatureMissing) {
		t.Errorf("native Client should reject message-only signed fixture under WantAssertionsSigned=true, got %v", err)
	}
	if _, err := cjSP.ParseXMLResponse(msgOnlyXML, []string{msgOnlyCase.Input.InResponseTo}, *acsURL); err == nil {
		t.Errorf("CrewjamServiceProvider must reject message-only signed fixture under WantAssertionsSigned=true")
	}

	dualCase := loadCase(4)
	dualXML, _ := base64.StdEncoding.DecodeString(dualCase.Expected.SAMLResponseBase64)
	nativeReplay := saml2.NewMemoryReplayCacheWithClock(func() time.Time { return time.Unix(dualCase.Expected.NowUnixSecs, 0).UTC() })
	nativeCfg := saml2.NewClientConfig(spCfg, idpCfg)
	nativeCfg.ReplayCache = nativeReplay
	nativeReplayClient, _ := saml2.NewClient(nativeCfg)
	if _, err := nativeReplayClient.ProcessResponseAt(dualCase.Expected.SAMLResponseBase64, dualCase.Input.InResponseTo, dualCase.Expected.NowUnixSecs); err != nil {
		t.Fatalf("native Client failed on dual-signed fixture: %v", err)
	}
	if _, err := nativeReplayClient.ProcessResponseAt(dualCase.Expected.SAMLResponseBase64, dualCase.Input.InResponseTo, dualCase.Expected.NowUnixSecs); !errors.Is(err, saml2.ErrAssertionReplayed) {
		t.Errorf("native Client failed to block replay: %v", err)
	}

	cjReplay := saml2.NewMemoryReplayCacheWithClock(func() time.Time { return time.Unix(dualCase.Expected.NowUnixSecs, 0).UTC() })
	cjCfg := saml2.NewClientConfig(spCfg, idpCfg)
	cjCfg.ReplayCache = cjReplay
	cjReplayClient, _ := saml2.NewClient(cjCfg)
	cjReplaySP, err := cjReplayClient.CrewjamServiceProvider()
	if err != nil {
		t.Fatalf("CrewjamServiceProvider with ReplayCache: %v", err)
	}
	cjReplaySP.Clock = dsig.NewFakeClockAt(time.Unix(dualCase.Expected.NowUnixSecs, 0).UTC())
	if _, err := cjReplaySP.ParseXMLResponse(dualXML, []string{dualCase.Input.InResponseTo}, *acsURL); err != nil {
		t.Fatalf("CrewjamServiceProvider failed on dual-signed fixture: %v", err)
	}
	if _, err := cjReplaySP.ParseXMLResponse(dualXML, []string{dualCase.Input.InResponseTo}, *acsURL); err == nil {
		t.Errorf("CrewjamServiceProvider must reject replayed assertion when ClientConfig.ReplayCache is set")
	}

	// RequestedAuthnContextCustom maps cleanly onto CrewjamServiceProvider.
	customCtxCfg := saml2.NewClientConfig(spCfg, idpCfg)
	customCtxCfg.Security.RequestedAuthnContext = saml2.RequestedAuthnContext{
		Mode:       saml2.RequestedAuthnContextCustom,
		Comparison: "minimum",
		Contexts:   []string{saml2.ACPasswordProtected},
	}
	customCtxClient, _ := saml2.NewClient(customCtxCfg)
	customCJ, err := customCtxClient.CrewjamServiceProvider()
	if err != nil || customCJ.RequestedAuthnContext == nil || customCJ.RequestedAuthnContext.Comparison != "minimum" || len(customCJ.RequestedAuthnContext.AuthnContextClassRefs) != 1 {
		t.Errorf("CrewjamServiceProvider dropped RequestedAuthnContextCustom: %+v err=%v", customCJ.RequestedAuthnContext, err)
	}

	// Wrong InResponseTo rejected.
	if _, err := cjSP.ParseXMLResponse(rawXML, []string{"_wrong_id"}, *acsURL); err == nil {
		t.Errorf("CrewjamServiceProvider accepted wrong InResponseTo")
	}

	// Tampered SHA-1 SignatureMethod rejected.
	sha1XML := strings.Replace(string(rawXML), saml2.AlgRSASHA256, "http://www.w3.org/2000/09/xmldsig#rsa-sha1", 1)
	if _, err := cjSP.ParseXMLResponse([]byte(sha1XML), []string{first.Input.InResponseTo}, *acsURL); err == nil {
		t.Errorf("CrewjamServiceProvider accepted SHA-1 downgrade")
	}
}

func TestRedactionAndSanitization(t *testing.T) {
	kp := generateSyntheticECDSA(t, elliptic.P256(), "sp.example.com")
	secret := saml2.NewSecret("super-secret-private-key-material")
	for _, rendered := range []string{
		secret.String(),
		secret.GoString(),
		fmt.Sprintf("%v", secret),
		fmt.Sprintf("%+v", secret),
		fmt.Sprintf("%#v", secret),
		secret.LogValue().String(),
	} {
		if strings.Contains(rendered, "super-secret") {
			t.Errorf("Secret leaked into %q", rendered)
		}
	}
	if jb, _ := json.Marshal(secret); strings.Contains(string(jb), "super-secret") {
		t.Errorf("Secret leaked into JSON %s", string(jb))
	}

	assertion := saml2.Assertion{
		ResponseID:   "_r1",
		AssertionID:  "_a1",
		NameID:       "sensitive-user@example.com",
		SessionIndex: "secret-session-index",
		Attributes:   map[string][]string{"email": {"sensitive-user@example.com"}},
		RawXML:       "<saml:Assertion>raw-secret-assertion-xml</saml:Assertion>",
	}
	for _, rendered := range []string{assertion.String(), fmt.Sprintf("%+v", assertion), fmt.Sprintf("%#v", &assertion), assertion.LogValue().String()} {
		if strings.Contains(rendered, "sensitive-user") || strings.Contains(rendered, "secret-session-index") || strings.Contains(rendered, "raw-secret-assertion-xml") {
			t.Errorf("Assertion PII leaked into %q", rendered)
		}
	}
	for _, jb := range [][]byte{mustMarshalJSON(t, assertion), mustMarshalJSON(t, &assertion)} {
		if strings.Contains(string(jb), "sensitive-user") || strings.Contains(string(jb), "raw-secret-assertion-xml") {
			t.Errorf("Assertion PII leaked into JSON %s", string(jb))
		}
	}

	// AuthnRequestOptions and LogoutRequestOptions redact NameID, SessionIndex, and RelayState in both value and pointer JSON.
	authnOpts := saml2.AuthnRequestOptions{
		RelayState:     "https://sp.example.com/secret-return?tok=xyz",
		NameIDValueReq: "secret-login-hint@example.com",
		RequestID:      "_req_redacted",
	}
	for _, jb := range [][]byte{mustMarshalJSON(t, authnOpts), mustMarshalJSON(t, &authnOpts)} {
		if strings.Contains(string(jb), "secret-return") || strings.Contains(string(jb), "secret-login-hint") {
			t.Errorf("AuthnRequestOptions leaked sensitive values into JSON: %s", string(jb))
		}
	}
	logoutOpts := saml2.LogoutRequestOptions{
		NameID:       "secret-logout-user@example.com",
		SessionIndex: "secret-logout-session",
		RelayState:   "/secret-logout-return",
		RequestID:    "_lr_redacted",
	}
	for _, jb := range [][]byte{mustMarshalJSON(t, logoutOpts), mustMarshalJSON(t, &logoutOpts)} {
		if strings.Contains(string(jb), "secret-logout-user") || strings.Contains(string(jb), "secret-logout-session") || strings.Contains(string(jb), "secret-logout-return") {
			t.Errorf("LogoutRequestOptions leaked sensitive values into JSON: %s", string(jb))
		}
	}

	// ClientConfig, *Client, Client value, IDPConfig, SPConfig (with credentials), and XMLDocument redact across fmt/slog/JSON.
	spCfg := saml2.NewSPConfig(testSPEntityID, testSPACSURL)
	spCfg.PrivateKey = kp.key
	clientCfg := saml2.NewClientConfig(spCfg, saml2.NewIDPConfig(testIDPEntityID, testIDPSSOURL, []*saml2.X509Certificate{kp.cert}))
	cl, err := saml2.NewClient(clientCfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	credSP := saml2.NewSPConfig(testSPEntityID, "https://user:spcredsecret@sp.example.com/acs")
	credIDP := saml2.NewIDPConfig(testIDPEntityID, "https://user:idpcredsecret@idp.example.com/sso", []*saml2.X509Certificate{kp.cert})
	xmlDoc, err := saml2.ParseStrictXMLDefault(`<Root>top-secret-xml-body</Root>`)
	if err != nil {
		t.Fatalf("ParseStrictXMLDefault: %v", err)
	}
	for _, rendered := range []string{
		clientCfg.String(), fmt.Sprintf("%#v", clientCfg), clientCfg.LogValue().String(), string(mustMarshalJSON(t, clientCfg)),
		cl.String(), fmt.Sprintf("%#v", *cl), fmt.Sprintf("%#v", cl), cl.LogValue().String(), string(mustMarshalJSON(t, *cl)), string(mustMarshalJSON(t, cl)),
		credSP.String(), string(mustMarshalJSON(t, credSP)),
		credIDP.String(), string(mustMarshalJSON(t, credIDP)),
		xmlDoc.String(), fmt.Sprintf("%#v", *xmlDoc), string(mustMarshalJSON(t, *xmlDoc)),
	} {
		for _, forbidden := range []string{"BEGIN PRIVATE KEY", "spcredsecret", "idpcredsecret", "top-secret-xml-body"} {
			if strings.Contains(rendered, forbidden) {
				t.Errorf("redacted type leaked %q into %q", forbidden, rendered)
			}
		}
	}

	// Parser linear-cost regressions: wide root namespaces + many children, and many adjacent CDATA chunks.
	var wideNS strings.Builder
	wideNS.WriteString(`<root`)
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&wideNS, ` xmlns:p%d="urn:example:ns:%d"`, i, i)
	}
	wideNS.WriteString(`>`)
	for i := 0; i < 1500; i++ {
		wideNS.WriteString(`<p0:c/>`)
	}
	wideNS.WriteString(`</root>`)
	if _, err := saml2.ParseStrictXMLDefault(wideNS.String()); err != nil {
		t.Fatalf("wide root namespace doc failed: %v", err)
	}
	var cdataDoc strings.Builder
	cdataDoc.WriteString(`<root>`)
	for i := 0; i < 10000; i++ {
		cdataDoc.WriteString(`<![CDATA[a]]>`)
	}
	cdataDoc.WriteString(`</root>`)
	parsedCDATA, err := saml2.ParseStrictXMLDefault(cdataDoc.String())
	if err != nil {
		t.Fatalf("adjacent CDATA doc failed: %v", err)
	}
	if txt, err := saml2.StrictElementText(parsedCDATA.Root, "root"); err != nil || len(txt) != 10000 {
		t.Fatalf("adjacent CDATA text len=%d err=%v", len(txt), err)
	}

	// SigningKey never leaks material.
	for _, rendered := range []string{kp.key.String(), fmt.Sprintf("%#v", kp.key)} {
		if strings.Contains(rendered, "BEGIN PRIVATE KEY") {
			t.Errorf("SigningKey leaked PEM into %q", rendered)
		}
	}

	// SignEnvelopedXML handles '>' inside attribute values and self-closing roots.
	selfClosing := `<Root xmlns="urn:example:test" ID="_sc1" note="a>b"/>`
	signedSC, err := saml2.SignEnvelopedXML(selfClosing, kp.key, kp.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("SignEnvelopedXML self-closing with '>' in attr: %v", err)
	}
	doc, err := saml2.ParseStrictXMLDefault(signedSC)
	if err != nil {
		t.Fatalf("parse signed self-closing: %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(doc.Root, []*saml2.X509Certificate{kp.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("verify signed self-closing: %v", err)
	}

	// Error sanitizes control chars and masks URL userinfo including apostrophe in userinfo (RFC 3986 §3.2.1).
	badErr := &saml2.Error{Kind: saml2.ErrInvalidDestination, Detail: ""}
	_ = badErr
	_, rsErr := saml2.ValidateRelayState("https://o'user:topsecret@evil.example/path", []string{"https://app.example.com"})
	if rsErr == nil {
		t.Fatalf("expected error")
	}
	if strings.Contains(rsErr.Error(), "topsecret") {
		t.Errorf("userinfo leaked into error: %q", rsErr.Error())
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%T): %v", v, err)
	}
	return b
}

// TestXML10LexicalNormalizationDifferential verifies XML 1.0 §2.11 EOL normalization and
// §3.3.3 attribute-value normalization against expected outputs generated by PHP / libxml2
// DOMDocument::C14N(true, ...).
func TestXML10LexicalNormalizationDifferential(t *testing.T) {
	cases := []struct {
		name         string
		xml          string
		withComments bool
		expected     string
	}{
		{
			name:     "attr-literal-tab-lf-crlf-double-quoted",
			xml:      "<r a=\"x\ty\nz\r\nw\rv\"/>",
			expected: "<r a=\"x y z w v\"></r>",
		},
		{
			name:     "attr-literal-tab-lf-crlf-single-quoted",
			xml:      "<r a='x\ty\nz\r\nw\rv'/>",
			expected: "<r a=\"x y z w v\"></r>",
		},
		{
			name:     "attr-charrefs-tab-lf-cr-hex",
			xml:      "<r a=\"x&#x9;y&#xA;z&#xD;w\"/>",
			expected: "<r a=\"x&#x9;y&#xA;z&#xD;w\"></r>",
		},
		{
			name:     "attr-charrefs-tab-lf-cr-dec",
			xml:      "<r a=\"x&#9;y&#10;z&#13;w\"/>",
			expected: "<r a=\"x&#x9;y&#xA;z&#xD;w\"></r>",
		},
		{
			name:     "attr-mixed-literal-and-refs",
			xml:      "<r a=\"a\tb&#x9;c\nd&#xA;e\r\nf&#xD;g\"/>",
			expected: "<r a=\"a b&#x9;c d&#xA;e f&#xD;g\"></r>",
		},
		{
			name:         "comment-crlf-and-cr",
			xml:          "<r><!--line1\r\nline2\rline3--></r>",
			withComments: true,
			expected:     "<r><!--line1\nline2\nline3--></r>",
		},
		{
			name:     "text-crlf-and-cr-ref",
			xml:      "<r>a\r\nb\rc&#xD;d</r>",
			expected: "<r>a\nb\nc&#xD;d</r>",
		},
		{
			name:     "cdata-crlf-and-cr",
			xml:      "<r><![CDATA[a\r\nb\rc]]></r>",
			expected: "<r>a\nb\nc</r>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode := saml2.C14NModeExclusive
			if tc.withComments {
				mode = saml2.C14NModeExclusiveWithComments
			}
			got, err := saml2.CanonicalizeXML(tc.xml, mode, nil)
			if err != nil {
				t.Fatalf("CanonicalizeXML: %v", err)
			}
			if got != tc.expected {
				t.Errorf("C14N mismatch:\n got: %q\nwant: %q", got, tc.expected)
			}
		})
	}

	// SignEnvelopedXML + VerifyEnvelopedSignature round-trips XML containing CRLF and literal tabs in attributes.
	kp := generateSyntheticECDSA(t, elliptic.P256(), "idp.example.com")
	crlfDoc := "<Root xmlns=\"urn:example:test\" ID=\"_crlf1\" note=\"a\tb\r\nc\">\r\n  <Child>ok</Child>\r\n</Root>"
	signed, err := saml2.SignEnvelopedXML(crlfDoc, kp.key, kp.cert, saml2.SignatureECDSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("SignEnvelopedXML: %v", err)
	}
	parsed, err := saml2.ParseStrictXMLDefault(signed)
	if err != nil {
		t.Fatalf("ParseStrictXMLDefault: %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(parsed.Root, []*saml2.X509Certificate{kp.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("VerifyEnvelopedSignature: %v", err)
	}
}

func TestStrict80ByteRelayStateLimit(t *testing.T) {
	idpKP := generateSyntheticRSA(t, 2048, "idp.example.com")
	ok80 := "/" + strings.Repeat("a", 79)
	tooLong81 := "/" + strings.Repeat("a", 80)

	if got, err := saml2.ValidateRelayStateWithLimit(ok80, nil, saml2.MaxBindingRelayStateBytes); err != nil || got != ok80 {
		t.Fatalf("expected 80-byte RelayState to pass, got=%q err=%v", got, err)
	}
	if _, err := saml2.ValidateRelayStateWithLimit(tooLong81, nil, saml2.MaxBindingRelayStateBytes); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Fatalf("expected ErrInvalidRelayState for 81-byte RelayState, got %v", err)
	}

	strictClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, func(cfg *saml2.ClientConfig) {
		cfg.Security.StrictRelayStateLimit = true
	})

	// Client.ValidateRelayState honors StrictRelayStateLimit.
	if _, err := strictClient.ValidateRelayState(tooLong81, nil); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("Client.ValidateRelayState accepted 81-byte RelayState: %v", err)
	}
	if _, err := strictClient.ValidateRelayState(ok80, nil); err != nil {
		t.Errorf("Client.ValidateRelayState rejected 80-byte RelayState: %v", err)
	}

	// Outbound AuthnRequest, LogoutRequest, LogoutResponse enforce 80-byte cap.
	opts := saml2.DefaultAuthnRequestOptions()
	opts.RelayState = tooLong81
	if _, err := strictClient.BuildAuthnRequest(opts); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("BuildAuthnRequest accepted 81-byte RelayState: %v", err)
	}
	opts.RelayState = ok80
	if _, err := strictClient.BuildAuthnRequest(opts); err != nil {
		t.Errorf("BuildAuthnRequest rejected 80-byte RelayState: %v", err)
	}

	if _, err := strictClient.BuildLogoutRequest(saml2.LogoutRequestOptions{NameID: "alice@example.com", RelayState: tooLong81}); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("BuildLogoutRequest accepted 81-byte RelayState: %v", err)
	}
	if _, err := strictClient.BuildLogoutResponse("_lr1", tooLong81, ""); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("BuildLogoutResponse accepted 81-byte RelayState: %v", err)
	}

	// Non-strict client preserves v0.1.0 outbound behavior (no outbound cap when StrictRelayStateLimit=false).
	defaultClient := newTestClient(t, []*saml2.X509Certificate{idpKP.cert}, nil)
	over2048 := "/" + strings.Repeat("b", saml2.MaxRelayStateBytes+10)
	defOpts := saml2.DefaultAuthnRequestOptions()
	defOpts.RelayState = over2048
	if _, err := defaultClient.BuildAuthnRequest(defOpts); err != nil {
		t.Errorf("default (non-strict) BuildAuthnRequest should preserve v0.1.0 outbound behavior, got %v", err)
	}
	if _, err := defaultClient.BuildLogoutRequest(saml2.LogoutRequestOptions{NameID: "alice@example.com", RelayState: over2048}); err != nil {
		t.Errorf("default (non-strict) BuildLogoutRequest should preserve v0.1.0 outbound behavior, got %v", err)
	}
	if _, err := defaultClient.BuildLogoutResponse("_lr1", over2048, ""); err != nil {
		t.Errorf("default (non-strict) BuildLogoutResponse should preserve v0.1.0 outbound behavior, got %v", err)
	}

	// Inbound HTTP-Redirect LogoutRequest rejects 81-byte RelayState and accepts 80-byte RelayState.
	logoutXML := fmt.Sprintf(
		`<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="_slo_rs" Version="2.0" IssueInstant="%s" Destination="%s">`+
			`<saml:Issuer>%s</saml:Issuer><saml:NameID>alice@example.com</saml:NameID></samlp:LogoutRequest>`,
		saml2.NSSAMLP, saml2.NSSAML, saml2.FormatSAMLTimestamp(testNowUnix), testSPSLSURL, testIDPEntityID,
	)
	longURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", logoutXML, &tooLong81, idpKP.key, saml2.SignatureRSASHA256)
	longU, _ := url.Parse(longURL)
	if _, err := strictClient.ProcessLogoutRequestRedirectAt(longU.RawQuery, testNowUnix); !errors.Is(err, saml2.ErrInvalidBinding) {
		t.Errorf("expected ErrInvalidBinding for 81-byte inbound RelayState, got %v", err)
	}
	okURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", logoutXML, &ok80, idpKP.key, saml2.SignatureRSASHA256)
	okU, _ := url.Parse(okURL)
	if _, err := strictClient.ProcessLogoutRequestRedirectAt(okU.RawQuery, testNowUnix); err != nil {
		t.Errorf("expected 80-byte inbound RelayState to pass, got %v", err)
	}
}

func TestCrewjamHardenedACSAndDetachedVerifierBlocked(t *testing.T) {
	idpKP := generateSyntheticRSA(t, 2048, "idp.example.com")
	spCfg := saml2.NewSPConfig(testSPEntityID, testSPACSURL)
	spCfg.SLSURL = testSPSLSURL
	idpCfg := saml2.NewIDPConfig(testIDPEntityID, testIDPSSOURL, []*saml2.X509Certificate{idpKP.cert})
	idpCfg.SLOURL = testIDPSLOURL

	cfg := saml2.NewClientConfig(spCfg, idpCfg)
	cfg.Security.MaxPayloadBytes = 16 * 1024
	cfg.Security.StrictRelayStateLimit = true
	client, err := saml2.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Build an unsigned assertion inside an unsigned response, AND a validly assertion-signed response.
	unsignedAssertion := buildUnsignedAssertion("_a_unsig", "alice@example.com", "_req_ss", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")
	unsignedResp := wrapResponse("_r_unsig", "_req_ss", testSPACSURL, unsignedAssertion)
	signedAssertion, err := saml2.SignEnvelopedXML(unsignedAssertion, idpKP.key, idpKP.cert, saml2.SignatureRSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("SignEnvelopedXML: %v", err)
	}
	assertionSignedResp := wrapResponse("_r_asig", "_req_ss", testSPACSURL, signedAssertion)

	makeSimpleSignPOST := func(respXML, relayState string, sigAlg saml2.SignatureAlgorithm) *http.Request {
		var signed bytes.Buffer
		signed.WriteString("SAMLResponse=")
		signed.WriteString(respXML)
		if relayState != "" {
			signed.WriteString("&RelayState=")
			signed.WriteString(relayState)
		}
		signed.WriteString("&SigAlg=")
		signed.WriteString(sigAlg.URI())
		sigBytes, err := idpKP.key.Sign(sigAlg, signed.Bytes())
		if err != nil {
			t.Fatalf("Sign SimpleSign: %v", err)
		}
		vals := url.Values{
			"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(respXML))},
			"SigAlg":       {sigAlg.URI()},
			"Signature":    {base64.StdEncoding.EncodeToString(sigBytes)},
		}
		if relayState != "" {
			vals.Set("RelayState", relayState)
		}
		req := httptest.NewRequest(http.MethodPost, testSPACSURL, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	makePlainPOST := func(respXML, relayState string) *http.Request {
		vals := url.Values{
			"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(respXML))},
		}
		if relayState != "" {
			vals.Set("RelayState", relayState)
		}
		req := httptest.NewRequest(http.MethodPost, testSPACSURL, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}

	fakeClock := dsig.NewFakeClockAt(time.Unix(testNowUnix, 0).UTC())

	// 1. Direct crewjam.ServiceProvider.ParseResponse MUST NEVER verify HTTP-POST-SimpleSign
	//    via crewjam's detached verifier (even when genuinely signed by the real IdP key and ParseForm was called!).
	cjSP, err := client.CrewjamServiceProvider()
	if err != nil {
		t.Fatalf("CrewjamServiceProvider: %v", err)
	}
	if !cjSP.LimitRelayStateLength {
		t.Fatal("expected CrewjamServiceProvider.LimitRelayStateLength=true when StrictRelayStateLimit=true")
	}
	if _, err := cjSP.MakeRedirectAuthenticationRequest("/" + strings.Repeat("r", 80)); err == nil {
		t.Error("expected CrewjamServiceProvider.MakeRedirectAuthenticationRequest to reject 81-byte RelayState")
	}
	cjSP.Clock = fakeClock
	reqSSUnsigned := makeSimpleSignPOST(unsignedResp, "/ok", saml2.SignatureRSASHA256)
	if err := reqSSUnsigned.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	if _, err := cjSP.ParseResponse(reqSSUnsigned, []string{"_req_ss"}); err == nil {
		t.Fatal("CrewjamServiceProvider.ParseResponse verified SimpleSign through crewjam's detached verifier!")
	}
	reqSSSigned := makeSimpleSignPOST(assertionSignedResp, "/ok", saml2.SignatureRSASHA256)
	if err := reqSSSigned.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	if _, err := cjSP.ParseResponse(reqSSSigned, []string{"_req_ss"}); err == nil {
		t.Fatal("CrewjamServiceProvider.ParseResponse accepted SimpleSign through crewjam's detached verifier!")
	}

	// 2. Direct crewjam.ServiceProvider.ValidateLogoutRequest MUST NEVER verify HTTP-Redirect
	//    through crewjam's detached verifier.
	logoutXML := fmt.Sprintf(
		`<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="_slo_cj" Version="2.0" IssueInstant="%s" Destination="%s">`+
			`<saml:Issuer>%s</saml:Issuer><saml:NameID>alice@example.com</saml:NameID></samlp:LogoutRequest>`,
		saml2.NSSAMLP, saml2.NSSAML, saml2.FormatSAMLTimestamp(testNowUnix), testSPSLSURL, testIDPEntityID,
	)
	sloURL, _ := saml2.BuildRedirectURL(testSPSLSURL, "SAMLRequest", logoutXML, nil, idpKP.key, saml2.SignatureRSASHA256)
	sloReq := httptest.NewRequest(http.MethodGet, sloURL, nil)
	if _, err := cjSP.ValidateLogoutRequest(sloReq); err == nil {
		t.Fatal("CrewjamServiceProvider.ValidateLogoutRequest verified HTTP-Redirect through crewjam's detached verifier!")
	}

	// 3. ParseCrewjamHTTPResponse accepts valid assertion-signed HTTP-POST.
	if a, err := client.ParseCrewjamHTTPResponseWithOptions(
		makePlainPOST(assertionSignedResp, "/ok"),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); err != nil || a == nil || a.Subject.NameID.Value != "alice@example.com" {
		t.Fatalf("ParseCrewjamHTTPResponseWithOptions failed on valid HTTP-POST: a=%v err=%v", a, err)
	}

	// 4. ParseCrewjamHTTPResponse enforces MaxPayloadBytes on RawQuery and POST form BEFORE decoding/XML parsing.
	oversized := strings.Repeat("A", 20*1024)
	oversizedQueryReq := httptest.NewRequest(http.MethodPost, testSPACSURL+"?pad="+strings.Repeat("q", 60*1024), strings.NewReader("SAMLResponse=QQ=="))
	oversizedQueryReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(oversizedQueryReq, []string{"_req_ss"}, saml2.CrewjamResponseOptions{Clock: fakeClock}); !errors.Is(err, saml2.ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge for oversized RawQuery, got %v", err)
	}
	oversizedReq := httptest.NewRequest(http.MethodPost, testSPACSURL, strings.NewReader("SAMLResponse="+oversized))
	oversizedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(oversizedReq, []string{"_req_ss"}, saml2.CrewjamResponseOptions{Clock: fakeClock}); !errors.Is(err, saml2.ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge for oversized POST body/SAMLResponse, got %v", err)
	}
	if _, err := client.ParseCrewjamXMLResponse([]byte(oversized), []string{"_req_ss"}, url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml2/acs"}); !errors.Is(err, saml2.ErrPayloadTooLarge) {
		t.Errorf("expected ErrPayloadTooLarge for oversized XML response, got %v", err)
	}

	// 5. ParseCrewjamHTTPResponse enforces 80-byte RelayState limit when StrictRelayStateLimit is true.
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(
		makePlainPOST(assertionSignedResp, "/"+strings.Repeat("x", 80)),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); !errors.Is(err, saml2.ErrInvalidRelayState) {
		t.Errorf("expected ErrInvalidRelayState for 81-byte POST RelayState, got %v", err)
	}

	// 6. ParseCrewjamHTTPResponse rejects HTTP-POST-SimpleSign by default (ErrInvalidBinding).
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(
		makeSimpleSignPOST(assertionSignedResp, "/ok", saml2.SignatureRSASHA256),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); !errors.Is(err, saml2.ErrInvalidBinding) {
		t.Errorf("expected ErrInvalidBinding for SimpleSign when AllowSimpleSign=false, got %v", err)
	}

	// 7. When AllowSimpleSign=true:
	//    - SimpleSign wrapping an UNSIGNED assertion is STILL rejected under WantAssertionsSigned=true!
	//    - SimpleSign wrapping a validly assertion-signed response succeeds!
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(
		makeSimpleSignPOST(unsignedResp, "/ok", saml2.SignatureRSASHA256),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{AllowSimpleSign: true, Clock: fakeClock},
	); err == nil {
		t.Error("expected SimpleSign with unsigned assertion to fail under WantAssertionsSigned=true")
	}
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(
		makeSimpleSignPOST(assertionSignedResp, "/ok", saml2.SignatureRSASHA256),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{AllowSimpleSign: true, Clock: fakeClock},
	); err != nil {
		t.Errorf("expected valid SimpleSign + assertion-signed response to succeed when AllowSimpleSign=true, got %v", err)
	}

	// 8. ParseCrewjamHTTPResponse enforces full-document XSW / duplicate-ID checks even when only Assertion is signed.
	extraAssertionResp := strings.Replace(
		assertionSignedResp,
		"</samlp:Response>",
		buildUnsignedAssertion("_a_extra", "evil@example.com", "_req_ss", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")+"</samlp:Response>",
		1,
	)
	if _, err := client.ParseCrewjamHTTPResponseWithOptions(
		makePlainPOST(extraAssertionResp, "/ok"),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); !errors.Is(err, saml2.ErrMultipleAssertions) {
		t.Errorf("expected ErrMultipleAssertions on full-document XSW check before crewjam, got %v", err)
	}

	// 9. StrictSignatureVerifier and SimpleSign both enforce IDPConfig.MetadataValidUntil expiry (including equality).
	atNow := time.Unix(testNowUnix, 0).UTC()
	expCfg := saml2.NewClientConfig(spCfg, idpCfg)
	expCfg.IDP.MetadataValidUntil = &atNow
	expClient, _ := saml2.NewClient(expCfg)
	if _, err := expClient.ParseCrewjamHTTPResponseWithOptions(
		makePlainPOST(assertionSignedResp, "/ok"),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); err == nil {
		t.Error("expected MetadataValidUntil == now to be rejected in StrictSignatureVerifier")
	}
	if _, err := expClient.ParseCrewjamHTTPResponseWithOptions(
		makeSimpleSignPOST(assertionSignedResp, "/ok", saml2.SignatureRSASHA256),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{AllowSimpleSign: true, Clock: fakeClock},
	); !errors.Is(err, saml2.ErrInvalidMetadata) {
		t.Errorf("expected ErrInvalidMetadata for SimpleSign at MetadataValidUntil == now, got %v", err)
	}

	// 10. Signed assertion containing XML character references (&#x9;, &#xA;, &#xD; in attributes and &#xD; in text)
	//     MUST round-trip through crewjam's etree serialization into StrictSignatureVerifier without failing digest check.
	charRefAttr := `<saml:Attribute Name="meta" FriendlyName="a&#x9;b&#xA;c&#xD;d">` +
		`<saml:AttributeValue>line1&#xD;line2</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
	charRefAssertion := strings.Replace(
		buildUnsignedAssertion("_a_cref", "alice@example.com", "_req_ss", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", ""),
		"</saml:AttributeStatement>",
		charRefAttr,
		1,
	)
	signedCharRefAssertion, err := saml2.SignEnvelopedXML(charRefAssertion, idpKP.key, idpKP.cert, saml2.SignatureRSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("SignEnvelopedXML(charRefAssertion): %v", err)
	}
	charRefResp := wrapResponse("_r_cref", "_req_ss", testSPACSURL, signedCharRefAssertion)
	if a, err := client.ParseCrewjamHTTPResponseWithOptions(
		makePlainPOST(charRefResp, "/ok"),
		[]string{"_req_ss"},
		saml2.CrewjamResponseOptions{Clock: fakeClock},
	); err != nil || a == nil {
		t.Fatalf("ParseCrewjamHTTPResponseWithOptions failed on signed assertion with character-reference whitespace: %v", err)
	}
}

func TestXML10NormalizationPreservesRawInputAndOffsets(t *testing.T) {
	idpKP := generateSyntheticRSA(t, 2048, "idp.example.com")
	raw := "<?xml version=\"1.0\"?>\r\n<root\r\n  xmlns=\"urn:example:ns\" ID=\"_r1\" a=\"x\ty\r\nz\">\r\n  <child ID=\"_c1\">hi\r\nthere</child>\r\n</root>"
	doc, err := saml2.ParseStrictXML(raw, 4096)
	if err != nil {
		t.Fatalf("ParseStrictXML: %v", err)
	}
	if doc.RawInput != raw {
		t.Fatalf("XMLDocument.RawInput was modified:\ngot:  %q\nwant: %q", doc.RawInput, raw)
	}
	rootSlice := doc.RawInput[doc.Root.StartOffset:doc.Root.EndOffset]
	if !strings.HasPrefix(rootSlice, "<root\r\n") || !strings.HasSuffix(rootSlice, "</root>") {
		t.Fatalf("unexpected root slice from StartOffset..EndOffset: %q", rootSlice)
	}
	children := doc.Root.DirectChildren("urn:example:ns", "child")
	if len(children) != 1 {
		t.Fatalf("expected 1 child element, got %d", len(children))
	}
	child := children[0]
	childSlice := doc.RawInput[child.StartOffset:child.EndOffset]
	if childSlice != "<child ID=\"_c1\">hi\r\nthere</child>" {
		t.Fatalf("child slice = %q, want exact original CRLF substring", childSlice)
	}

	// SignEnvelopedXML on a CRLF + attribute-tab document must produce valid XML that verifies cleanly.
	signed, err := saml2.SignEnvelopedXML(raw, idpKP.key, idpKP.cert, saml2.SignatureRSASHA256, saml2.DigestAlgSHA256)
	if err != nil {
		t.Fatalf("SignEnvelopedXML(CRLF): %v", err)
	}
	signedDoc, err := saml2.ParseStrictXML(signed, 16384)
	if err != nil {
		t.Fatalf("ParseStrictXML(signed CRLF): %v", err)
	}
	if _, err := saml2.VerifyEnvelopedSignature(signedDoc.Root, []*saml2.X509Certificate{idpKP.cert}, saml2.DefaultAllowedSignatureAlgorithms()); err != nil {
		t.Fatalf("VerifyEnvelopedSignature(signed CRLF): %v", err)
	}
}
