package laravelsaml2

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-saml2"
)

// Package installs SAML 2.0 services (Client, Auth, Service, and Config) in a
// Laravel for Go application.
//
// PHP equivalent: Slides\Saml2\ServiceProvider in scaler-tech/laravel-saml2.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

// New returns a Laravel package that reads SAML2_* environment variables and then
// applies configure callbacks in order. Include it in laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// WithClientConfig returns a Laravel package initialized with an explicit saml2.ClientConfig.
func WithClientConfig(cfg saml2.ClientConfig) *Package {
	copyCfg := cfg
	return New(func(c *Config) {
		c.ClientConfigOverride = &copyCfg
	})
}

// Register loads SAML2_* settings, validates fail-closed security invariants eagerly when
// configured, and registers per-application SAML 2.0 services.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return &saml2.Error{Kind: saml2.ErrConfiguration, Detail: "laravelsaml2 package is nil"}
	}

	cfg := DefaultConfig()
	if err := cfg.readFrom(app.Env()); err != nil {
		return err
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	cfg = cfg.clone()

	var client *saml2.Client
	var auth *Auth
	if cfg.IsConfigured() {
		clientCfg, err := cfg.ToClientConfig()
		if err != nil {
			return err
		}
		client, err = saml2.NewClient(clientCfg)
		if err != nil {
			return err
		}
		auth = NewAuth(client)
	} else if !cfg.WantAssertionsSigned && !cfg.WantMessagesSigned {
		// Fail closed even before endpoints are configured if both signature checks were turned off.
		return &saml2.Error{
			Kind:   saml2.ErrConfiguration,
			Detail: "at least one of WantAssertionsSigned or WantMessagesSigned must be true",
		}
	}

	app.Services(&registeredService{
		config:  cfg,
		client:  client,
		auth:    auth,
		service: NewService(cfg),
	})
	return nil
}

type registeredService struct {
	config  Config
	client  *saml2.Client
	auth    *Auth
	service *Service
}

func (s registeredService) String() string {
	return fmt.Sprintf("laravelsaml2.registeredService{Config:%s, Configured:%t}", s.config.String(), s.client != nil)
}

func (s registeredService) GoString() string { return s.String() }

func (s registeredService) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, s.String()) }

func (s registeredService) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (s registeredService) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Config     Config `json:"config"`
		Configured bool   `json:"configured"`
	}{s.config, s.client != nil})
}

// ConfigFrom returns a copy of the application's SAML 2.0 Config.
func ConfigFrom(ctx context.Context) Config {
	return laravel.ServicesOf[*registeredService](ctx).config.clone()
}

// ClientFrom returns the application's *saml2.Client, or ErrConfiguration if SAML2_* settings
// were not configured.
func ClientFrom(ctx context.Context) (*saml2.Client, error) {
	svc := laravel.ServicesOf[*registeredService](ctx)
	if svc.client == nil {
		return nil, &saml2.Error{Kind: saml2.ErrConfiguration, Detail: "SAML2 client is not configured"}
	}
	return svc.client, nil
}

// AuthFrom returns the application's *Auth facade, or ErrConfiguration if SAML2_* settings
// were not configured.
func AuthFrom(ctx context.Context) (*Auth, error) {
	svc := laravel.ServicesOf[*registeredService](ctx)
	if svc.auth == nil {
		return nil, &saml2.Error{Kind: saml2.ErrConfiguration, Detail: "SAML2 auth is not configured"}
	}
	return svc.auth, nil
}

// ServiceFrom returns the application's attribute-mapping *Service.
func ServiceFrom(ctx context.Context) *Service {
	return laravel.ServicesOf[*registeredService](ctx).service
}
