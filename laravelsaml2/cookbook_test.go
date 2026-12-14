package laravelsaml2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crewjamsaml "github.com/crewjam/saml"

	"github.com/bowerbird-si/laravel-go-saml2"
	"github.com/bowerbird-si/laravel-go-saml2/laravelsaml2"
)

// Cookbook Recipe 1: Complete SP-initiated login and ACS handler with atomic replay cache.
func beginSSO(
	auth *laravelsaml2.Auth,
	requestedReturnPath string,
	saveRequestID func(string),
) (saml2.AuthnRequestResult, error) {
	safeRelay, err := saml2.ValidateRelayState(requestedReturnPath, []string{"https://sp.example.com"})
	if err != nil {
		return saml2.AuthnRequestResult{}, err
	}
	opts := saml2.DefaultAuthnRequestOptions()
	opts.RelayState = safeRelay

	login, err := auth.Login(opts)
	if err != nil {
		return saml2.AuthnRequestResult{}, err
	}
	saveRequestID(login.ID)
	return login, nil
}

func completeACSAt(
	auth *laravelsaml2.Auth,
	samlResponseB64 string,
	relayState string,
	nowUnixSecs int64,
	takeRequestID func() string,
	replayCache saml2.ReplayCache,
) (*laravelsaml2.User, string, error) {
	expectedID := takeRequestID()
	if expectedID == "" {
		return nil, "", &saml2.Error{Kind: saml2.ErrInvalidInResponseTo, Detail: "missing stored AuthnRequest ID"}
	}

	user, err := auth.ACSAt(samlResponseB64, expectedID, nowUnixSecs)
	if err != nil {
		return nil, "", err
	}
	assertion := user.Assertion()

	until := time.Unix(assertion.ReplayCacheUntil, 0).UTC()
	if err := replayCache.Consume(assertion.AssertionID, until); err != nil {
		return nil, "", err
	}

	redirectTo, err := laravelsaml2.IntendedURL(relayState, []string{"https://sp.example.com"})
	if err != nil {
		return nil, "", err
	}
	if redirectTo == "" {
		redirectTo = "/"
	}
	return user, redirectTo, nil
}

// Cookbook Recipe 2: Extract mapped user details and groups.
func mapUser(service *laravelsaml2.Service, user *laravelsaml2.User) laravelsaml2.UserDetails {
	details := service.ExtractUserDetails(user.Assertion())
	_ = user.ParseAttributes([][2]string{
		{"email", "urn:oid:0.9.2342.19200300.100.1.3"},
		{"department", "department"},
	})
	return details
}

// Cookbook Recipe 3: Bootstrap Auth from IdP metadata XML.
func authFromIDPMetadata(idpMetadataXML string) (*laravelsaml2.Auth, error) {
	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	parsed, err := saml2.ParseIDPMetadata(idpMetadataXML)
	if err != nil {
		return nil, err
	}
	idp, err := saml2.IDPConfigFromMetadata(parsed)
	if err != nil {
		return nil, err
	}
	return laravelsaml2.NewAuthFromConfig(saml2.NewClientConfig(sp, idp))
}

// Cookbook Recipe 4: SP-initiated and IdP-initiated Single Logout (SLO).
func startSPLogout(
	auth *laravelsaml2.Auth,
	nameID string,
	sessionIndex string,
	saveLogoutID func(string),
) (string, error) {
	result, err := auth.Logout(saml2.LogoutRequestOptions{
		NameID:       nameID,
		SessionIndex: sessionIndex,
		RelayState:   "/signed-out",
	})
	if err != nil {
		return "", err
	}
	saveLogoutID(result.ID)
	return result.RedirectURL, nil
}

func finishSPLogout(auth *laravelsaml2.Auth, rawHTTPQuery, expectedLogoutID string) error {
	_, err := auth.SLSResponse(rawHTTPQuery, expectedLogoutID)
	return err
}

func handleIDPLogout(auth *laravelsaml2.Auth, rawHTTPQuery string, replayCache saml2.ReplayCache) (string, error) {
	req, err := auth.SLSRequest(rawHTTPQuery)
	if err != nil {
		return "", err
	}
	if auth.Client().Config().ReplayCache == nil && replayCache != nil {
		if err := replayCache.Consume("LogoutRequest:"+req.ID, time.Unix(req.ReplayCacheUntil, 0).UTC()); err != nil {
			return "", err
		}
	}
	resp, err := auth.LogoutResponse(req.ID, req.RelayState, "")
	if err != nil {
		return "", err
	}
	return resp.RedirectURL, nil
}

// Cookbook Recipe 5: Sign outgoing AuthnRequest, SLO, and SP metadata with an SP key.
func buildSignedSP(spCertPEM, spKeyPEM, idpCertPEM string) (*laravelsaml2.Auth, error) {
	spCert, err := saml2.ParseX509Certificate(spCertPEM)
	if err != nil {
		return nil, err
	}
	key, err := saml2.ParseSigningKeyPEM(spKeyPEM)
	if err != nil {
		return nil, err
	}
	idpCert, err := saml2.ParseX509Certificate(idpCertPEM)
	if err != nil {
		return nil, err
	}

	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	sp.SLSURL = "https://sp.example.com/saml2/sls"
	sp.Certificate = spCert
	sp.PrivateKey = key

	idp := saml2.NewIDPConfig(
		"https://idp.example.com/metadata",
		"https://idp.example.com/sso",
		[]*saml2.X509Certificate{idpCert},
	)
	idp.SLOURL = "https://idp.example.com/slo"

	cfg := saml2.NewClientConfig(sp, idp)
	cfg.Security.SignatureAlgorithm = key.DefaultAlgorithm()
	cfg.Security.AuthnRequestsSigned = true
	cfg.Security.LogoutRequestsSigned = true
	cfg.Security.LogoutResponsesSigned = true
	cfg.Security.SignMetadata = true

	return laravelsaml2.NewAuthFromConfig(cfg)
}

// Cookbook Recipe 6: Multi-tenant verification and hardened crewjam/saml interop.
func verifyTenantResponseAt(
	tenantConfig saml2.ClientConfig,
	samlResponseB64 string,
	expectedRequestID string,
	fixedUnixSecs int64,
) (*laravelsaml2.User, error) {
	auth, err := laravelsaml2.NewAuthFromConfig(tenantConfig)
	if err != nil {
		return nil, err
	}
	return auth.ACSAt(samlResponseB64, expectedRequestID, fixedUnixSecs)
}

func hardenedCrewjamSP(client *saml2.Client) (*crewjamsaml.ServiceProvider, error) {
	return client.CrewjamServiceProvider()
}

func generateCookbookECDSAKeyAndCert(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	return certPEM, keyPEM
}

func TestCookbookRecipes(t *testing.T) {
	f := loadFirstResponseFixture(t)
	c := f.Cases[0]
	idpCert, err := saml2.ParseX509Certificate(c.Expected.IDPCertPEM)
	if err != nil {
		t.Fatalf("ParseX509Certificate: %v", err)
	}
	clientCfg := saml2.NewClientConfig(
		saml2.NewSPConfig(c.Expected.SPEntityID, c.Expected.SPACSURL),
		saml2.NewIDPConfig(c.Expected.IDPEntityID, "https://idp.example.com/sso", []*saml2.X509Certificate{idpCert}),
	)
	auth, err := laravelsaml2.NewAuthFromConfig(clientCfg)
	if err != nil {
		t.Fatalf("NewAuthFromConfig: %v", err)
	}

	// Recipe 1: Login + ACS + ReplayCache + RelayState.
	var storedID string
	loginRes, err := beginSSO(auth, "/projects", func(id string) { storedID = id })
	if err != nil || storedID == "" || !strings.HasPrefix(loginRes.RedirectURL, "https://idp.example.com/sso") {
		t.Fatalf("beginSSO failed: res=%v id=%q err=%v", loginRes, storedID, err)
	}
	replayCache := saml2.NewMemoryReplayCacheWithClock(func() time.Time {
		return time.Unix(c.Expected.NowUnixSecs, 0).UTC()
	})
	user, nextURL, err := completeACSAt(
		auth,
		c.Expected.SAMLResponseBase64,
		"/projects",
		c.Expected.NowUnixSecs,
		func() string { return c.Input.InResponseTo },
		replayCache,
	)
	if err != nil || nextURL != "/projects" {
		t.Fatalf("completeACSAt failed: next=%q err=%v", nextURL, err)
	}
	// Replaying the same assertion must fail.
	if _, _, err := completeACSAt(
		auth,
		c.Expected.SAMLResponseBase64,
		"/projects",
		c.Expected.NowUnixSecs,
		func() string { return c.Input.InResponseTo },
		replayCache,
	); err == nil {
		t.Fatal("expected replay cache to reject duplicate assertion")
	}

	// Recipe 2: Extract mapped user details.
	svc := laravelsaml2.NewService(laravelsaml2.DefaultConfig())
	details := mapUser(svc, user)
	if details.ExternalID == "" {
		t.Fatal("expected non-empty ExternalID")
	}

	// Recipe 3: Bootstrap Auth from IdP metadata XML fixture.
	metaRaw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", "fixtures", "metadata.json"))
	if err != nil {
		t.Fatalf("read metadata.json: %v", err)
	}
	var metaFixture struct {
		Cases []struct {
			Input struct {
				XML string `json:"xml"`
			} `json:"input"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(metaRaw, &metaFixture); err != nil {
		t.Fatalf("unmarshal metadata.json: %v", err)
	}
	if _, err := authFromIDPMetadata(metaFixture.Cases[0].Input.XML); err != nil {
		t.Fatalf("authFromIDPMetadata: %v", err)
	}

	// Recipes 4 & 5: Signed SP + SLO request/response generation + metadata.
	spCertPEM, spKeyPEM := generateCookbookECDSAKeyAndCert(t, "sp.example.com")
	signedAuth, err := buildSignedSP(spCertPEM, spKeyPEM, c.Expected.IDPCertPEM)
	if err != nil {
		t.Fatalf("buildSignedSP: %v", err)
	}
	metaXML, err := signedAuth.Metadata()
	if err != nil || !strings.Contains(metaXML, "ds:Signature") {
		t.Fatalf("expected signed SP metadata, err=%v", err)
	}
	var logoutID string
	sloURL, err := startSPLogout(signedAuth, "alice@example.com", "_sess_1", func(id string) { logoutID = id })
	if err != nil || logoutID == "" || !strings.Contains(sloURL, "Signature=") {
		t.Fatalf("startSPLogout failed: url=%q id=%q err=%v", sloURL, logoutID, err)
	}
	_ = finishSPLogout
	_ = handleIDPLogout

	// Recipe 6: Multi-tenant verification + crewjam/saml interop.
	tenantUser, err := verifyTenantResponseAt(clientCfg, c.Expected.SAMLResponseBase64, c.Input.InResponseTo, c.Expected.NowUnixSecs)
	if err != nil || tenantUser.UserID() != user.UserID() {
		t.Fatalf("verifyTenantResponseAt failed: err=%v", err)
	}
	crewjamSP, err := hardenedCrewjamSP(auth.Client())
	if err != nil || !crewjamSP.RejectSHA1Signatures || !crewjamSP.RejectUnknownConditions {
		t.Fatalf("hardenedCrewjamSP failed: err=%v", err)
	}
}
