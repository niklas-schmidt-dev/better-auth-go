package sso_test

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

func Example() {
	enterprise := sso.New(sso.Config{
		DomainVerification: sso.DomainVerification{Enabled: true},
		Organizations:      sso.OrganizationProvisioning{Role: "member"},
		SAML:               sso.SAMLOptions{SingleLogout: true, RequireSignedLogoutRequests: true},
	})
	_ = betterauth.Config{Plugins: []betterauth.Plugin{organization.New(organization.Config{}), enterprise}}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /settings/sso", func(w http.ResponseWriter, r *http.Request) {
		secret := r.PostFormValue("secret")
		p, err := enterprise.API.RegisterProvider.Call(r.Context(), sso.RegisterInput{
			ProviderID: "acme",
			Issuer:     "https://login.acme.com",
			Domain:     "acme.com",
			OIDC:       &sso.OIDCInput{ClientID: "client", OIDCSettings: sso.OIDCSettings{ClientSecret: &secret}},
		}, betterauth.WithRequest(r))
		if e, ok := errors.AsType[*betterauth.Error](err); ok {
			http.Error(w, e.Message, e.Status)
			return
		}
		if err != nil {
			http.Error(w, "Something went wrong", http.StatusInternalServerError)
			return
		}
		showDNSRecord(w, "_better-auth-token-"+p.ProviderID, p.DomainVerificationToken)
	})
}

// A user directory that already knows everybody decides who signs in as whom.
func ExampleConfig_resolveUser() {
	_ = sso.Config{ResolveUser: func(ctx context.Context, id sso.Identity) (sso.Resolution, error) {
		userID, err := findEmployee(ctx, id.ProviderID, id.Account.AccountID)
		if err != nil {
			return sso.Resolution{}, err
		}
		if userID == "" {
			return sso.Resolution{Refusal: &sso.Refusal{Code: "NOT_PROVISIONED", Message: "Ask your administrator for access"}}, nil
		}
		return sso.Resolution{UserID: userID}, nil
	}}
}

// A provider that sends no address needs help, since every user has one.
func ExampleConfig_mapProfile() {
	_ = sso.Config{MapProfile: func(_ context.Context, id *sso.Identity) (err error) {
		if name, _ := id.Claims["preferred_username"].(string); id.Profile.Name == "" {
			id.Profile.Name = name
		}
		if id.Profile.Email == "" {
			id.Profile.Email, err = netx.PlaceholderEmail(id.Account.AccountID, id.ProviderID)
		}
		return err
	}}
}

func showDNSRecord(http.ResponseWriter, string, string) {}

func findEmployee(context.Context, string, string) (string, error) { return "", nil }
