package saml2_test

import (
	"crypto/elliptic"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-saml2"
)

func FuzzStrictXMLAndC14N(f *testing.F) {
	f.Add(`<Root xmlns="urn:example:default"><Child>hello</Child></Root>`)
	f.Add(`<b:Root xmlns:a="urn:a" xmlns:b="urn:b" z="1" a="2"/>`)
	f.Add(`<!DOCTYPE foo [<!ENTITY xxe "bar">]><root>&xxe;</root>`)
	f.Add(`<?xml-stylesheet type="text/xsl"?><root/>`)
	f.Add(`<p:Root xmlns:p=""/>`)
	f.Add(`<r ID="_1"><c xml:id="_1"/></r>`)
	f.Add(`<r xmlns="relative/ns"/>`)

	f.Fuzz(func(t *testing.T, input string) {
		doc, err := saml2.ParseStrictXML(input, 32*1024)
		if err != nil {
			return
		}
		// Invariant: accepted documents never contain DTD or non-decl PI.
		lower := strings.ToLower(input)
		if strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<!entity") {
			t.Fatalf("accepted document containing DTD/ENTITY")
		}
		// Invariant: if Exclusive C14N succeeds, canonical output is well-formed and a fixed point.
		c1, err := saml2.CanonicalizeNode(doc.Root, saml2.C14NModeExclusive, nil, nil)
		if err != nil {
			return
		}
		doc2, err := saml2.ParseStrictXML(string(c1), 128*1024)
		if err != nil {
			t.Fatalf("C14N output failed strict re-parse: %v", err)
		}
		c2, err := saml2.CanonicalizeNode(doc2.Root, saml2.C14NModeExclusive, nil, nil)
		if err != nil {
			t.Fatalf("second C14N failed: %v", err)
		}
		if string(c1) != string(c2) {
			t.Fatalf("C14N is not idempotent")
		}
	})
}

func FuzzProcessResponseXML(f *testing.F) {
	idpKP := generateSyntheticECDSA(&testing.T{}, elliptic.P256(), "fuzz-idp.example.com")
	sp := saml2.NewSPConfig(testSPEntityID, testSPACSURL)
	idp := saml2.NewIDPConfig(testIDPEntityID, testIDPSSOURL, []*saml2.X509Certificate{idpKP.cert})
	cfg := saml2.NewClientConfig(sp, idp)
	client, err := saml2.NewClient(cfg)
	if err != nil {
		f.Fatalf("NewClient: %v", err)
	}

	f.Add(wrapResponse("_r1", "_req_1", testSPACSURL, buildUnsignedAssertion("_a1", "alice@example.com", "_req_1", testSPEntityID, testSPACSURL, testNowUnix-60, testNowUnix+300, "", "")))
	f.Add(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r" Version="2.0"/>`)

	// Oracle: no signature was ever produced by idpKP.key in this fuzz test, so NO input
	// may ever be accepted by ProcessResponseXMLAt.
	f.Fuzz(func(t *testing.T, rawXML string) {
		if a, err := client.ProcessResponseXMLAt(rawXML, "_req_1", testNowUnix); err == nil {
			t.Fatalf("forged or unsigned SAML response was accepted: assertion_id=%s", a.AssertionID)
		}
	})
}

func FuzzParseIDPMetadata(f *testing.F) {
	f.Add(`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`)
	f.Add(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><md:IDPSSODescriptor><md:SingleSignOnService Binding="urn:b" Location="javascript:alert(1)"/></md:IDPSSODescriptor></md:EntityDescriptor>`)

	f.Fuzz(func(t *testing.T, rawXML string) {
		meta, err := saml2.ParseIDPMetadata(rawXML)
		if err != nil {
			return
		}
		for _, ep := range meta.SSOServices {
			lower := strings.ToLower(ep.Location)
			if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
				t.Fatalf("accepted unsafe SSO Location scheme")
			}
		}
		for _, ep := range meta.SLOServices {
			lower := strings.ToLower(ep.Location)
			if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
				t.Fatalf("accepted unsafe SLO Location scheme")
			}
		}
	})
}

func FuzzParseAndVerifyRedirectQuery(f *testing.F) {
	idpKP := generateSyntheticECDSA(&testing.T{}, elliptic.P256(), "fuzz-idp.example.com")
	certs := []*saml2.X509Certificate{idpKP.cert}
	algs := saml2.DefaultAllowedSignatureAlgorithms()

	f.Add("SAMLRequest=abc&RelayState=%2Fhome")
	f.Add("SAML%52equest=abc&SigAlg=http%3A%2F%2Fwww.w3.org%2F2000%2F09%2Fxmldsig%23rsa-sha1&Signature=AAAA")

	f.Fuzz(func(t *testing.T, rawQuery string) {
		// With requireSignature=true and a key that never signed anything, nothing may pass.
		if _, err := saml2.ParseAndVerifyRedirectQuery(rawQuery, "SAMLRequest", true, certs, algs, 32*1024, 64*1024); err == nil {
			t.Fatalf("forged HTTP-Redirect signature was accepted")
		}
	})
}

func FuzzValidateRelayState(f *testing.F) {
	f.Add("/dashboard?tab=1")
	f.Add("https://app.example.com/books")
	f.Add("//evil.example/phish")
	f.Add("javascript:alert(1)")
	f.Add("https://app.example.com@evil.example")
	f.Add("https:app.example.com/x")

	allowed := []string{"https://app.example.com"}
	f.Fuzz(func(t *testing.T, raw string) {
		out, err := saml2.ValidateRelayState(raw, allowed)
		if err != nil {
			return
		}
		if strings.ContainsAny(out, "\r\n\\") {
			t.Fatalf("accepted RelayState containing CR/LF/backslash: %q", out)
		}
		if strings.HasPrefix(out, "//") {
			t.Fatalf("accepted protocol-relative RelayState: %q", out)
		}
		if !strings.HasPrefix(out, "/") && !strings.HasPrefix(out, "https://app.example.com") {
			t.Fatalf("accepted RelayState outside allowlist: %q", out)
		}
	})
}
