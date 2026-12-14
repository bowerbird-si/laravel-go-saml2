// Package laravelsaml2 integrates github.com/bowerbird-si/laravel-go-saml2 with
// Laravel for Go (go.laravel.com v0.3.0). It provides the Laravel package registration,
// environment-backed SAML2_* configuration, Auth/User helpers mirroring
// scaler-tech/laravel-saml2, and BookStack-style user attribute mapping.
//
// Register [New] in laravel.Options.Packages, then resolve [AuthFrom], [ClientFrom],
// or [ServiceFrom] from an application or request context.
//
// Community package, not affiliated with Laravel.
package laravelsaml2
