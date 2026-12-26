package betterauth_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// caselessDriver compares like the default collations of MySQL and SQL Server.
type caselessDriver struct{ db.Driver }

func (d caselessDriver) Open(context.Context, db.OpenOptions) (db.Driver, error) { return d, nil }

func (d caselessDriver) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	c := *q
	c.Where = slices.Clone(q.Where)
	for i := range c.Where {
		if _, ok := c.Where[i].Value.(string); ok {
			c.Where[i].Fold = true
		}
	}
	return d.Driver.Select(ctx, &c)
}

// TestAccountKeyCase covers identities that only differ in case. They belong to
// different users, also if the database cannot tell them apart.
func TestAccountKeyCase(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	auth, err := betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: caselessDriver{srv.DB().Driver()},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := srv.Users.ByEmail(t.Context(), betterauthtest.TestUser.Email)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Subject", "SUBJECT"} {
		if err := srv.Accounts.Link(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: "github", AccountID: id}); err != nil {
			t.Fatal(err)
		}
	}
	for key, found := range map[betterauth.AccountKey]bool{
		{ProviderID: "github", AccountID: "Subject"}: true,
		{ProviderID: "github", AccountID: "SUBJECT"}: true,
		{ProviderID: "github", AccountID: "subject"}: false,
		{ProviderID: "GitHub", AccountID: "Subject"}: false,
	} {
		acc, err := auth.Accounts.ByKey(t.Context(), key)
		if found && (err != nil || acc.AccountID != key.AccountID) || !found && !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%+v: %+v, error %v", key, acc, err)
		}
	}
}
