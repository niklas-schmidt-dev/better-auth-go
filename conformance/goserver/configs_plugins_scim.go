package main

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

const scimToken = "scim-token-0123456789abcdef0123456789abcdef"

func init() {
	register("scim", func(env *Environment) betterauth.Config {
		return withPlugins(env, scim.New(scim.Config{
			Projection: scim.Projection{Reconcile: func(_ context.Context, s scim.AccessState) error {
				env.Send("scim-projection", Message{"user": s.UserID, "active": s.Active, "sources": len(s.Sources), "grants": len(s.Grants)})
				return nil
			}},
			Connections: []scim.Connection{
				{ID: "directory", Credentials: []scim.Credential{
					{ID: "primary", Token: scimToken},
					{ID: "reader", Token: "reader-" + scimToken, Scopes: []scim.Scope{scim.UsersRead, scim.GroupsRead}},
				}},
				{ID: "other", Credentials: []scim.Credential{{ID: "primary", Token: "other-" + scimToken}}},
			},
		}))
	})
	register("scim-access", scimAccess)
	register("scim-managed", func(env *Environment) betterauth.Config {
		return withPlugins(env, scim.New(scim.Config{
			Managed: scim.ManagedConfig{Secret: "managed-secret-0123456789-0123456789", MaxActiveCredentials: 2},
		}))
	})
}

func scimAccess(env *Environment) betterauth.Config {
	client := func(v scim.Verification) *scim.Verification { v.CredentialID = "client"; return &v }
	read := []scim.Scope{scim.UsersRead}
	return withPlugins(env, scim.New(scim.Config{
		AcceptEntraGroupSchema: true,
		Connections: []scim.Connection{
			{ID: "okta", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "primary", Token: scimToken}}},
			{ID: "entra", ProvisioningDomainID: "acme", Credentials: []scim.Credential{{ID: "primary", Token: "entra-" + scimToken}}},
		},
		VerifyToken: func(_ context.Context, _ *betterauth.Request, token string) (*scim.Verification, error) {
			switch token {
			case "tenant-token":
				return client(scim.Verification{
					Connection: &scim.Connection{ID: "tenant", ProvisioningDomainID: "tenant-domain"},
					Scopes:     []scim.Scope{scim.UsersRead, scim.UsersWrite},
				}), nil
			case "okta-token":
				return client(scim.Verification{ConnectionID: "okta", Scopes: read}), nil
			case "foreign-token":
				return client(scim.Verification{Connection: &scim.Connection{ID: "okta", ProvisioningDomainID: "elsewhere"}, Scopes: read}), nil
			case "expired-token":
				return client(scim.Verification{ConnectionID: "okta", Scopes: read, ExpiresAt: time.UnixMilli(0)}), nil
			}
			return nil, nil
		},
		Identity: scim.Identity{
			Resolve: func(_ context.Context, in scim.ResolveInput) (*scim.Link, error) {
				profile, user, _ := strings.Cut(in.User.ExternalID, ":")
				if a := scim.ProfileAuthority(profile); user != "" && (a == scim.ManageProfile || a == scim.PreserveProfile) {
					return &scim.Link{UserID: user, Profile: a}, nil
				}
				return nil, nil
			},
			Reconcile: func(_ context.Context, s scim.LifecycleState) error {
				active := make([]bool, len(s.Sources))
				for i, source := range s.Sources {
					active[i] = source.Active
				}
				slices.SortFunc(active, func(a, b bool) int { return cmp.Compare(strconv.FormatBool(a), strconv.FormatBool(b)) })
				env.Send("scim-lifecycle", Message{"user": s.UserID, "active": s.Active, "managed": s.ProfileSourceID != "", "sources": active})
				return nil
			},
		},
		Projection: scim.Projection{
			MapRoles: func(_ context.Context, m scim.RoleMapping) ([]string, error) {
				if strings.HasPrefix(m.Group.DisplayName, "Admin") {
					return []string{"admin", " admin ", "ghost"}, nil
				}
				return []string{cmp.Or(m.Group.ExternalID, "member")}, nil
			},
			RoleExists: func(_ context.Context, q scim.RoleQuery) (bool, error) { return q.Role != "ghost", nil },
			Reconcile: func(_ context.Context, s scim.AccessState) error {
				grants := make([]string, len(s.Grants))
				for i, g := range s.Grants {
					grants[i] = g.Role + " of " + g.Group.DisplayName
				}
				slices.Sort(grants)
				env.Send("scim-projection", Message{"user": s.UserID, "domain": s.ProvisioningDomainID, "active": s.Active, "grants": grants})
				return nil
			},
		},
	}))
}
