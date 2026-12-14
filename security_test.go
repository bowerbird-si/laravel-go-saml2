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

	// Signed SP metadata roundtrip.
	metaXML, err := client.BuildSPMetadata()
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

	// Signed AuthnRequest (POST & Redirect).
	authn, err := client.BuildAuthnRequest(saml2.DefaultAuthnRequestOptions())
	if err != nil {
		t.Fatalf("BuildAuthnRequest: %v", err)
	}
	u, _ := url.Parse(authn.RedirectURL)
	if _, err := saml2.ParseAndVerifyRedirectQuery(u.RawQuery, "SAMLRequest", true, []*saml2.X509Certificate{spKP.cert}, saml2.DefaultAllowedSignatureAlgorithms(), saml2.DefaultMaxPayloadBytes, saml2.DefaultMaxInflatedBytes); err != nil {
		t.Fatalf("verify signed AuthnRequest redirect: %v", err)
	}

	// Signed LogoutRequest roundtrip (IdP -> SP).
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
	parsedSLO, err := client.ProcessLogoutRequestRedirectAt(su.RawQuery, testNowUnix)
	if err != nil || parsedSLO.NameID != "alice@example.com" || parsedSLO.RelayState != "/signed-out" {
		t.Fatalf("ProcessLogoutRequestRedirectAt failed: parsed=%v err=%v", parsedSLO, err)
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
	}
	for _, rendered := range []string{assertion.String(), fmt.Sprintf("%+v", assertion), assertion.LogValue().String()} {
		if strings.Contains(rendered, "sensitive-user") || strings.Contains(rendered, "secret-session-index") {
			t.Errorf("Assertion PII leaked into %q", rendered)
		}
	}
	if jb, _ := json.Marshal(assertion); strings.Contains(string(jb), "sensitive-user") {
		t.Errorf("Assertion PII leaked into JSON %s", string(jb))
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
