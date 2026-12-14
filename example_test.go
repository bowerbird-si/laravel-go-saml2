package saml2_test

import (
	"fmt"
	"strings"

	"github.com/bowerbird-si/laravel-go-saml2"
)

// Public-only synthetic self-signed X.509 test certificate for idp-test-1.example.com (no private key).
const exampleIDPCertBase64 = "MIIDmjCCAoKgAwIBAgIBADANBgkqhkiG9w0BAQsFADBmMR8wHQYDVQQDDBZpZHAt" +
	"dGVzdC0xLmV4YW1wbGUuY29tMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1T" +
	"dGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMB4XDTI2MTIw" +
	"NzExMTA1N1oXDTM2MTIwNDExMTA1N1owZjEfMB0GA1UEAwwWaWRwLXRlc3QtMS5l" +
	"eGFtcGxlLmNvbTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAf" +
	"BgNVBAoMGEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDCCASIwDQYJKoZIhvcNAQEB" +
	"BQADggEPADCCAQoCggEBAJzFTvFQsN2p7XTGeXUImdY0KNHMCZszJQ3M9McHZKs9" +
	"R77b8HSFmm1+kA5oANw6kPfuXK0oU/6W/JfsgRpfiQubPnePFNaP5zCrhErf4TeW" +
	"p5NWqi/Ur7lLi7V0IcVCyXS3kkdzk9/lwspsGd35hcw2Jij/0v4tcutJPBkwVnbR" +
	"Y3+wQ5LEa/hbNSVPNrvQnUyWb9+NfC/Dzu5a8Nv23lptSrdAgxNh5TxNQvoDHudc" +
	"JyxJD3tuwEHxHoQgvmI9LlDU6Bdj63xQS7yT7CpJ6A+sOVaht4XO20LQjfu/4eUH" +
	"gvb9jayQq59gbr9HMLSROcRmzDoBX1e9TaaDEcQ6g7ECAwEAAaNTMFEwHQYDVR0O" +
	"BBYEFG3IObITV2L11VMAsyBTQ+kNnfRFMB8GA1UdIwQYMBaAFG3IObITV2L11VMA" +
	"syBTQ+kNnfRFMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADUU" +
	"wlMQ7N5tsjaGigTyQlOIgVbTUJQa2hzBoH9Kb1U1l/rDAf51g+uzJCdWcavDT6kz" +
	"vvAbNXZ2RYve2bpg0N1vBcUQDZfcdibzN+eiiVoH4iWOF8Zlye3qEnM0MJq+NUwT" +
	"p+WuSk+2/lj6AJyFmKzfG08DR2wGTsqebSVgFJ+mecMYjepRI27Ys/nQjxvD7/al" +
	"o6cfYb0odlBat+RENWQ3RQOsURXz3NrrpRWybszQRQdsrp03Lj8eKqcrkKIEAAe9" +
	"SEdmh92DsxzBZzUNWLb/DGUu6qzpSRx5w4QH1HW2ws+6S7f72LtlsBDy++6o3xWx" +
	"x+a14XRyfM++Dr/vIvU="

// Example configures a SAML 2.0 Service Provider, builds SP metadata, validates
// a post-login RelayState, and generates an HTTP-Redirect AuthnRequest URL.
func Example() {
	sp := saml2.NewSPConfig(
		"https://sp.example.com/saml2/metadata",
		"https://sp.example.com/saml2/acs",
	)
	idpCert, err := saml2.ParseX509Certificate(exampleIDPCertBase64)
	if err != nil {
		fmt.Println(err)
		return
	}
	idp := saml2.NewIDPConfig(
		"https://idp.example.com/metadata",
		"https://idp.example.com/sso",
		[]*saml2.X509Certificate{idpCert},
	)

	client, err := saml2.NewClient(saml2.NewClientConfig(sp, idp))
	if err != nil {
		fmt.Println(err)
		return
	}

	metadata, err := client.BuildSPMetadata()
	if err != nil {
		fmt.Println(err)
		return
	}

	relayState, err := saml2.ValidateRelayState("/dashboard", []string{"https://sp.example.com"})
	if err != nil {
		fmt.Println(err)
		return
	}
	opts := saml2.DefaultAuthnRequestOptions()
	opts.RelayState = relayState
	opts.RequestID = "_req_example_1"
	login, err := client.BuildAuthnRequest(opts)
	if err != nil {
		fmt.Println(err)
		return
	}

	target, _, _ := strings.Cut(login.RedirectURL, "?")
	fmt.Printf("metadata=%t id=%s target=%s\n", strings.Contains(metadata, "SPSSODescriptor"), login.ID, target)
	// Output: metadata=true id=_req_example_1 target=https://idp.example.com/sso
}
