package laravelsaml2_test

import (
	"fmt"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-saml2"
	"github.com/bowerbird-si/laravel-go-saml2/laravelsaml2"
)

func ExampleNew() {
	options := laravel.Options{
		Packages: []laravel.Package{
			laravelsaml2.New(func(cfg *laravelsaml2.Config) {
				cfg.SPEntityID = "https://sp.example.com/saml2/metadata"
				cfg.SPACSURL = "https://sp.example.com/saml2/acs"
			}),
		},
	}
	_ = options
}

func ExampleService_ExtractUserDetails() {
	cfg := laravelsaml2.DefaultConfig()
	cfg.DisplayNameAttributes = []string{"givenName", "sn"}
	cfg.UserToGroups = true

	svc := laravelsaml2.NewService(cfg)
	details := svc.ExtractUserDetails(&saml2.Assertion{
		NameID: "alice@example.com",
		Attributes: map[string][]string{
			"givenName": {"Alice"},
			"sn":        {"Example"},
			"group":     {"editors"},
		},
	})
	fmt.Printf("%s (%s) groups=%d\n", details.Name, details.Email, len(details.Groups))
	// Output: Alice Example (alice@example.com) groups=1
}
