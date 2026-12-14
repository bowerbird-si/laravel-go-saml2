package saml2_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bowerbird-si/laravel-go-saml2"
)

const expectedTotalFixtures = 34

type fixtureFile struct {
	Cases []json.RawMessage `json:"cases"`
}

func loadFixtureFile(t *testing.T, name string) fixtureFile {
	t.Helper()
	path := filepath.Join("testdata", "conformance", "fixtures", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	var f fixtureFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse fixture %s: %v", path, err)
	}
	return f
}

func TestConformanceTotalFixtureCount(t *testing.T) {
	files := []string{"c14n.json", "response.json", "metadata.json", "authn_request.json"}
	total := 0
	for _, name := range files {
		total += len(loadFixtureFile(t, name).Cases)
	}
	if total != expectedTotalFixtures {
		t.Fatalf("expected %d total PHP fixtures, got %d", expectedTotalFixtures, total)
	}
}

func TestConformanceC14N(t *testing.T) {
	f := loadFixtureFile(t, "c14n.json")
	if len(f.Cases) != 18 {
		t.Fatalf("expected 18 C14N fixtures, got %d", len(f.Cases))
	}

	type c14nCase struct {
		ID    string `json:"id"`
		Input struct {
			XML               string   `json:"xml"`
			WithComments      bool     `json:"with_comments"`
			InclusivePrefixes []string `json:"inclusive_prefixes"`
			TargetID          *string  `json:"target_id"`
		} `json:"input"`
		Expected struct {
			Canonical string `json:"canonical"`
		} `json:"expected"`
	}

	for _, raw := range f.Cases {
		var c c14nCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal c14n case: %v", err)
		}
		t.Run(c.ID, func(t *testing.T) {
			mode := saml2.C14NModeExclusive
			if c.Input.WithComments {
				mode = saml2.C14NModeExclusiveWithComments
			}
			var (
				actual string
				err    error
			)
			if c.Input.TargetID != nil {
				actual, err = saml2.CanonicalizeElementByID(c.Input.XML, *c.Input.TargetID, mode, c.Input.InclusivePrefixes)
			} else {
				actual, err = saml2.CanonicalizeXML(c.Input.XML, mode, c.Input.InclusivePrefixes)
			}
			if err != nil {
				t.Fatalf("C14N failed for %s: %v", c.ID, err)
			}
			if actual != c.Expected.Canonical {
				t.Fatalf("Exclusive C14N mismatch for %s:\n  got:  %s\n  want: %s", c.ID, actual, c.Expected.Canonical)
			}
		})
	}
}

func TestConformanceResponse(t *testing.T) {
	f := loadFixtureFile(t, "response.json")
	if len(f.Cases) != 6 {
		t.Fatalf("expected 6 response fixtures, got %d", len(f.Cases))
	}

	type responseCase struct {
		ID    string `json:"id"`
		Input struct {
			SignResponse  bool   `json:"sign_response"`
			SignAssertion bool   `json:"sign_assertion"`
			InResponseTo  string `json:"in_response_to"`
		} `json:"input"`
		Expected struct {
			SPEntityID         string          `json:"sp_entity_id"`
			SPACSURL           string          `json:"sp_acs_url"`
			IDPEntityID        string          `json:"idp_entity_id"`
			IDPCertPEM         string          `json:"idp_cert_pem"`
			NowUnixSecs        int64           `json:"now_unix_secs"`
			SAMLResponseBase64 string          `json:"saml_response_base64"`
			ResponseID         string          `json:"response_id"`
			AssertionID        string          `json:"assertion_id"`
			NameID             string          `json:"name_id"`
			NameIDFormat       string          `json:"name_id_format"`
			SessionIndex       string          `json:"session_index"`
			Attributes         json.RawMessage `json:"attributes"`
			FriendlyAttributes json.RawMessage `json:"friendly_attributes"`
		} `json:"expected"`
	}

	parseAttrMap := func(t *testing.T, raw json.RawMessage) map[string][]string {
		t.Helper()
		var m map[string][]string
		if err := json.Unmarshal(raw, &m); err == nil {
			return m
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err == nil && len(arr) == 0 {
			return map[string][]string{}
		}
		t.Fatalf("unexpected attribute JSON: %s", string(raw))
		return nil
	}

	for _, raw := range f.Cases {
		var c responseCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal response case: %v", err)
		}
		t.Run(c.ID, func(t *testing.T) {
			cert, err := saml2.ParseX509Certificate(c.Expected.IDPCertPEM)
			if err != nil {
				t.Fatalf("parse IdP cert: %v", err)
			}
			sp := saml2.NewSPConfig(c.Expected.SPEntityID, c.Expected.SPACSURL)
			idp := saml2.NewIDPConfig(c.Expected.IDPEntityID, "https://idp.example.com/sso", []*saml2.X509Certificate{cert})
			cfg := saml2.NewClientConfig(sp, idp)
			cfg.Security.WantMessagesSigned = c.Input.SignResponse
			cfg.Security.WantAssertionsSigned = c.Input.SignAssertion

			client, err := saml2.NewClient(cfg)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			assertion, err := client.ProcessResponseAt(c.Expected.SAMLResponseBase64, c.Input.InResponseTo, c.Expected.NowUnixSecs)
			if err != nil {
				t.Fatalf("ProcessResponseAt failed for %s: %v", c.ID, err)
			}

			if assertion.ResponseID != c.Expected.ResponseID {
				t.Errorf("ResponseID = %q, want %q", assertion.ResponseID, c.Expected.ResponseID)
			}
			if assertion.AssertionID != c.Expected.AssertionID {
				t.Errorf("AssertionID = %q, want %q", assertion.AssertionID, c.Expected.AssertionID)
			}
			if assertion.Issuer != c.Expected.IDPEntityID {
				t.Errorf("Issuer = %q, want %q", assertion.Issuer, c.Expected.IDPEntityID)
			}
			if assertion.NameID != c.Expected.NameID {
				t.Errorf("NameID = %q, want %q", assertion.NameID, c.Expected.NameID)
			}
			if assertion.NameIDFormat != c.Expected.NameIDFormat {
				t.Errorf("NameIDFormat = %q, want %q", assertion.NameIDFormat, c.Expected.NameIDFormat)
			}
			if assertion.SessionIndex != c.Expected.SessionIndex {
				t.Errorf("SessionIndex = %q, want %q", assertion.SessionIndex, c.Expected.SessionIndex)
			}
			if assertion.ResponseSigned != c.Input.SignResponse {
				t.Errorf("ResponseSigned = %t, want %t", assertion.ResponseSigned, c.Input.SignResponse)
			}
			if assertion.AssertionSigned != c.Input.SignAssertion {
				t.Errorf("AssertionSigned = %t, want %t", assertion.AssertionSigned, c.Input.SignAssertion)
			}
			expectedAttrs := parseAttrMap(t, c.Expected.Attributes)
			if !mapsEqual(assertion.Attributes, expectedAttrs) {
				t.Errorf("Attributes = %#v, want %#v", assertion.Attributes, expectedAttrs)
			}
			expectedFriendly := parseAttrMap(t, c.Expected.FriendlyAttributes)
			if !mapsEqual(assertion.FriendlyAttributes, expectedFriendly) {
				t.Errorf("FriendlyAttributes = %#v, want %#v", assertion.FriendlyAttributes, expectedFriendly)
			}
		})
	}
}

func TestConformanceMetadata(t *testing.T) {
	f := loadFixtureFile(t, "metadata.json")
	if len(f.Cases) != 5 {
		t.Fatalf("expected 5 metadata fixtures, got %d", len(f.Cases))
	}

	type metadataCase struct {
		ID    string `json:"id"`
		Input struct {
			EntityID            *string `json:"entity_id"`
			DesiredNameIDFormat *string `json:"desired_name_id_format"`
			DesiredSSOBinding   string  `json:"desired_sso_binding"`
			DesiredSLOBinding   string  `json:"desired_slo_binding"`
			XML                 string  `json:"xml"`
		} `json:"input"`
		Expected struct {
			EntityID        string   `json:"entity_id"`
			SSOURL          *string  `json:"sso_url"`
			SSOBinding      *string  `json:"sso_binding"`
			SLOURL          *string  `json:"slo_url"`
			SLOResponseURL  *string  `json:"slo_response_url"`
			SLOBinding      *string  `json:"slo_binding"`
			NameIDFormat    *string  `json:"name_id_format"`
			SigningCerts    []string `json:"signing_certs"`
			EncryptionCerts []string `json:"encryption_certs"`
		} `json:"expected"`
	}

	for _, raw := range f.Cases {
		var c metadataCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal metadata case: %v", err)
		}
		t.Run(c.ID, func(t *testing.T) {
			opts := saml2.DefaultIDPMetadataParseOptions()
			if c.Input.EntityID != nil {
				opts.EntityID = *c.Input.EntityID
			}
			if c.Input.DesiredNameIDFormat != nil {
				opts.DesiredNameIDFormat = *c.Input.DesiredNameIDFormat
			}
			opts.DesiredSSOBinding = c.Input.DesiredSSOBinding
			opts.DesiredSLOBinding = c.Input.DesiredSLOBinding

			parsed, err := saml2.ParseIDPMetadataWithOptions(c.Input.XML, opts)
			if err != nil {
				t.Fatalf("ParseIDPMetadataWithOptions failed for %s: %v", c.ID, err)
			}

			if parsed.EntityID != c.Expected.EntityID {
				t.Errorf("EntityID = %q, want %q", parsed.EntityID, c.Expected.EntityID)
			}
			assertOptStr(t, "SSOURL", endpointField(parsed.SSOService, func(e *saml2.MetadataEndpoint) string { return e.Location }), c.Expected.SSOURL)
			assertOptStr(t, "SSOBinding", endpointField(parsed.SSOService, func(e *saml2.MetadataEndpoint) string { return e.Binding }), c.Expected.SSOBinding)
			assertOptStr(t, "SLOURL", endpointField(parsed.SLOService, func(e *saml2.MetadataEndpoint) string { return e.Location }), c.Expected.SLOURL)
			assertOptStr(t, "SLOResponseURL", endpointField(parsed.SLOService, func(e *saml2.MetadataEndpoint) string { return e.ResponseLocation }), c.Expected.SLOResponseURL)
			assertOptStr(t, "SLOBinding", endpointField(parsed.SLOService, func(e *saml2.MetadataEndpoint) string { return e.Binding }), c.Expected.SLOBinding)
			assertOptStr(t, "NameIDFormat", parsed.NameIDFormat, c.Expected.NameIDFormat)

			actualSigning := make([]string, 0, len(parsed.SigningCertificates))
			for _, cert := range parsed.SigningCertificates {
				actualSigning = append(actualSigning, cert.Base64())
			}
			if !slicesEqual(actualSigning, c.Expected.SigningCerts) {
				t.Errorf("SigningCerts mismatch: got %d certs, want %d", len(actualSigning), len(c.Expected.SigningCerts))
			}

			actualEnc := make([]string, 0, len(parsed.EncryptionCertificates))
			for _, cert := range parsed.EncryptionCertificates {
				actualEnc = append(actualEnc, cert.Base64())
			}
			if !slicesEqual(actualEnc, c.Expected.EncryptionCerts) {
				t.Errorf("EncryptionCerts mismatch: got %d certs, want %d", len(actualEnc), len(c.Expected.EncryptionCerts))
			}
		})
	}
}

func TestConformanceAuthnRequest(t *testing.T) {
	f := loadFixtureFile(t, "authn_request.json")
	if len(f.Cases) != 5 {
		t.Fatalf("expected 5 authn_request fixtures, got %d", len(f.Cases))
	}

	// Pull a valid public cert from response fixtures for constructing Client.
	respFile := loadFixtureFile(t, "response.json")
	var firstResp struct {
		Expected struct {
			IDPCertPEM string `json:"idp_cert_pem"`
		} `json:"expected"`
	}
	if err := json.Unmarshal(respFile.Cases[0], &firstResp); err != nil {
		t.Fatalf("unmarshal response fixture 0: %v", err)
	}
	idpCert, err := saml2.ParseX509Certificate(firstResp.Expected.IDPCertPEM)
	if err != nil {
		t.Fatalf("parse fixture cert: %v", err)
	}

	type authnCase struct {
		ID    string `json:"id"`
		Input struct {
			ForceAuthn            bool            `json:"force_authn"`
			IsPassive             bool            `json:"is_passive"`
			SetNameIDPolicy       bool            `json:"set_name_id_policy"`
			RequestedAuthnContext json.RawMessage `json:"requested_authn_context"`
			RelayState            *string         `json:"relay_state"`
			IDPSSOURL             string          `json:"idp_sso_url"`
		} `json:"input"`
		Expected struct {
			XML            string `json:"xml"`
			DeflatedBase64 string `json:"deflated_base64"`
			RedirectURL    string `json:"redirect_url"`
		} `json:"expected"`
	}

	for _, raw := range f.Cases {
		var c authnCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal authn_request case: %v", err)
		}
		t.Run(c.ID, func(t *testing.T) {
			// 1. Inflate PHP's deflated+Base64 AuthnRequest back to exact PHP XML.
			inflated, err := saml2.DecodeRedirectPayload(c.Expected.DeflatedBase64, 256*1024, 512*1024)
			if err != nil {
				t.Fatalf("DecodeRedirectPayload failed: %v", err)
			}
			if inflated != c.Expected.XML {
				t.Fatalf("inflated XML mismatch")
			}

			// 2. Roundtrip redirect encoding and compare URL/query structure with PHP.
			goB64, err := saml2.EncodeRedirectPayload(c.Expected.XML)
			if err != nil {
				t.Fatalf("EncodeRedirectPayload: %v", err)
			}
			goInflated, err := saml2.DecodeRedirectPayload(goB64, 256*1024, 512*1024)
			if err != nil || goInflated != c.Expected.XML {
				t.Fatalf("roundtrip mismatch: err=%v", err)
			}

			goRedirect, err := saml2.BuildRedirectURL(c.Input.IDPSSOURL, "SAMLRequest", c.Expected.XML, c.Input.RelayState, nil, "")
			if err != nil {
				t.Fatalf("BuildRedirectURL: %v", err)
			}
			phpURL, err := url.Parse(c.Expected.RedirectURL)
			if err != nil {
				t.Fatalf("parse php url: %v", err)
			}
			goURL, err := url.Parse(goRedirect)
			if err != nil {
				t.Fatalf("parse go url: %v", err)
			}
			if phpURL.Scheme != goURL.Scheme || phpURL.Host != goURL.Host || phpURL.Path != goURL.Path {
				t.Errorf("URL base mismatch: got %s://%s%s, want %s://%s%s", goURL.Scheme, goURL.Host, goURL.Path, phpURL.Scheme, phpURL.Host, phpURL.Path)
			}
			phpQ, goQ := phpURL.Query(), goURL.Query()
			if phpQ.Get("RelayState") != goQ.Get("RelayState") {
				t.Errorf("RelayState mismatch: got %q, want %q", goQ.Get("RelayState"), phpQ.Get("RelayState"))
			}
			if phpQ.Get("tenant") != goQ.Get("tenant") {
				t.Errorf("tenant query param mismatch: got %q, want %q", goQ.Get("tenant"), phpQ.Get("tenant"))
			}
			inflatedParam, err := saml2.DecodeRedirectPayload(goQ.Get("SAMLRequest"), 256*1024, 512*1024)
			if err != nil || inflatedParam != c.Expected.XML {
				t.Fatalf("SAMLRequest param inflate mismatch: err=%v", err)
			}

			// 3. Build an AuthnRequest via Client with identical options and compare XML structure.
			sp := saml2.NewSPConfig("https://sp.example.com/saml2/metadata", "https://sp.example.com/saml2/acs")
			idp := saml2.NewIDPConfig("https://idp.example.com/metadata", c.Input.IDPSSOURL, []*saml2.X509Certificate{idpCert})
			cfg := saml2.NewClientConfig(sp, idp)

			var boolVal bool
			var arrVal []string
			if err := json.Unmarshal(c.Input.RequestedAuthnContext, &boolVal); err == nil {
				if boolVal {
					cfg.Security.RequestedAuthnContext = saml2.RequestedAuthnContext{Mode: saml2.RequestedAuthnContextDefault}
				} else {
					cfg.Security.RequestedAuthnContext = saml2.RequestedAuthnContext{Mode: saml2.RequestedAuthnContextDisabled}
				}
			} else if err := json.Unmarshal(c.Input.RequestedAuthnContext, &arrVal); err == nil {
				cfg.Security.RequestedAuthnContext = saml2.RequestedAuthnContext{
					Mode:     saml2.RequestedAuthnContextExact,
					Contexts: arrVal,
				}
			} else {
				t.Fatalf("unexpected requested_authn_context JSON: %s", string(c.Input.RequestedAuthnContext))
			}

			client, err := saml2.NewClient(cfg)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			opts := saml2.DefaultAuthnRequestOptions()
			opts.ForceAuthn = c.Input.ForceAuthn
			opts.IsPassive = c.Input.IsPassive
			opts.SetNameIDPolicy = c.Input.SetNameIDPolicy
			if c.Input.RelayState != nil {
				opts.RelayState = *c.Input.RelayState
			}

			built, err := client.BuildAuthnRequest(opts)
			if err != nil {
				t.Fatalf("BuildAuthnRequest: %v", err)
			}
			goDoc, err := saml2.ParseStrictXMLDefault(built.XML)
			if err != nil {
				t.Fatalf("parse Go AuthnRequest XML: %v", err)
			}
			phpDoc, err := saml2.ParseStrictXMLDefault(c.Expected.XML)
			if err != nil {
				t.Fatalf("parse PHP AuthnRequest XML: %v", err)
			}

			for _, attr := range []string{"Version", "Destination", "ProtocolBinding", "AssertionConsumerServiceURL", "ForceAuthn", "IsPassive"} {
				if goDoc.Root.AttrValue(attr) != phpDoc.Root.AttrValue(attr) {
					t.Errorf("attr %s mismatch: got %q, want %q", attr, goDoc.Root.AttrValue(attr), phpDoc.Root.AttrValue(attr))
				}
			}
			goIssuers := goDoc.Root.DirectChildren(saml2.NSSAML, "Issuer")
			phpIssuers := phpDoc.Root.DirectChildren(saml2.NSSAML, "Issuer")
			if len(goIssuers) != 1 || len(phpIssuers) != 1 {
				t.Fatalf("expected 1 Issuer in both Go (%d) and PHP (%d)", len(goIssuers), len(phpIssuers))
			}
			goIssuerText, _ := saml2.StrictElementText(goIssuers[0], "saml:Issuer")
			phpIssuerText, _ := saml2.StrictElementText(phpIssuers[0], "saml:Issuer")
			if goIssuerText != phpIssuerText {
				t.Errorf("Issuer mismatch: got %q, want %q", goIssuerText, phpIssuerText)
			}

			goNIDs := goDoc.Root.DirectChildren(saml2.NSSAMLP, "NameIDPolicy")
			phpNIDs := phpDoc.Root.DirectChildren(saml2.NSSAMLP, "NameIDPolicy")
			if len(goNIDs) != len(phpNIDs) {
				t.Errorf("NameIDPolicy presence mismatch: got %d, want %d", len(goNIDs), len(phpNIDs))
			} else if len(goNIDs) == 1 {
				for _, attr := range []string{"Format", "AllowCreate"} {
					if goNIDs[0].AttrValue(attr) != phpNIDs[0].AttrValue(attr) {
						t.Errorf("NameIDPolicy/@%s mismatch: got %q, want %q", attr, goNIDs[0].AttrValue(attr), phpNIDs[0].AttrValue(attr))
					}
				}
			}

			if built.Binding != saml2.BindingHTTPRedirect {
				t.Errorf("Binding = %q, want %q", built.Binding, saml2.BindingHTTPRedirect)
			}
			decodedPost, err := base64.StdEncoding.DecodeString(built.PostBinding.SAMLMessage)
			if err != nil {
				t.Fatalf("decode PostBinding.SAMLMessage: %v", err)
			}
			if string(decodedPost) != built.XML {
				t.Errorf("decoded PostBinding XML differs from built.XML")
			}

			var goCtxs, phpCtxs []string
			goDoc.Root.WalkElements(func(n *saml2.XMLNode) bool {
				if n.Local == "AuthnContextClassRef" {
					txt, _ := saml2.StrictElementText(n, "AuthnContextClassRef")
					goCtxs = append(goCtxs, txt)
				}
				return true
			})
			phpDoc.Root.WalkElements(func(n *saml2.XMLNode) bool {
				if n.Local == "AuthnContextClassRef" {
					txt, _ := saml2.StrictElementText(n, "AuthnContextClassRef")
					phpCtxs = append(phpCtxs, txt)
				}
				return true
			})
			if !slicesEqual(goCtxs, phpCtxs) {
				t.Errorf("AuthnContextClassRef mismatch: got %v, want %v", goCtxs, phpCtxs)
			}
		})
	}
}

func endpointField(ep *saml2.MetadataEndpoint, fn func(*saml2.MetadataEndpoint) string) string {
	if ep == nil {
		return ""
	}
	return fn(ep)
}

func assertOptStr(t *testing.T, name, actual string, expected *string) {
	t.Helper()
	want := ""
	if expected != nil {
		want = *expected
	}
	if actual != want {
		t.Errorf("%s = %q, want %q", name, actual, want)
	}
}

func mapsEqual(a, b map[string][]string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func slicesEqual(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}
