package apikey_test

import (
	"context"
	"encoding/base32"
	"net/url"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// Endpoints of other plugins take a key instead of a session, but do not answer with
// session cookies. Those that change how the user signs in do not take it.
func TestSessionOnOtherPlugins(t *testing.T) {
	t.Parallel()
	var (
		sms     betterauthtest.Recorder[phonenumber.Message]
		mails   betterauthtest.Recorder[emailotp.Mail]
		factors = twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: func(context.Context, twofactor.Message) error { return nil }}})
	)
	s := newSite(t, apikey.Config{EnableSessions: true, RateLimit: betterauth.RateLimitRule{Max: -1}}, func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true}
		c.Plugins = append(c.Plugins, factors,
			phonenumber.New(phonenumber.Config{Send: sms.Record}), emailotp.New(emailotp.Config{Send: mails.Record}))
	})
	program := s.Client()
	program.SetHeader("X-API-Key", s.create(t, apikey.CreateInput{}).Secret)
	user := func() *betterauth.User {
		t.Helper()
		u, err := s.Users.Get(t.Context(), s.userID)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	sessions := func() int {
		t.Helper()
		list, err := s.Sessions.AllByUser(t.Context(), s.userID)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	before := sessions()

	s.Client().Post(t, "/email-otp/send-verification-otp", body{"email": betterauthtest.TestUser().Email, "type": "email-verification"}).Want(t, 200)
	r := program.Post(t, "/email-otp/verify-email", body{"email": betterauthtest.TestUser().Email, "otp": mails.Last(t).Code}).Want(t, 200)
	if len(r.Cookies()) != 0 || !user().EmailVerified {
		t.Errorf("cookies %v, user %+v", r.Cookies(), user())
	}

	s.Client().Post(t, "/phone-number/send-otp", body{"phoneNumber": "+15555550123"}).Want(t, 200)
	program.Post(t, "/phone-number/verify", body{"phoneNumber": "+15555550123", "code": sms.Last(t).Code, "updatePhoneNumber": true}).WantError(t, 401, betterauth.ErrUserNotFound)
	if n := user().Extra["phoneNumber"]; n != nil {
		t.Errorf("phone number %v", n)
	}

	password := body{"password": betterauthtest.TestUser().Password}
	program.Post(t, "/two-factor/enable", password).Want(t, 401)
	uri := s.user.Post(t, "/two-factor/enable", password).Want(t, 200).Decode[struct {
		URI string `json:"totpURI"`
	}](t).URI
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	code, err := factors.API.GenerateTOTP.Call(t.Context(), twofactor.GenerateTOTPInput{Secret: string(secret)})
	if err != nil {
		t.Fatal(err)
	}
	program.Post(t, "/two-factor/verify-totp", body{"code": code.Code}).WantError(t, 401, twofactor.ErrInvalidCookie)
	program.Post(t, "/two-factor/send-otp", body{}).WantError(t, 401, twofactor.ErrInvalidCookie)
	if user().Extra["twoFactorEnabled"] == true {
		t.Error("the second factor is on")
	}
	s.user.Post(t, "/two-factor/verify-totp", body{"code": code.Code}).Want(t, 200)

	program.Get(t, "/get-session").Want(t, 200)
	program.Post(t, "/two-factor/generate-backup-codes", password).Want(t, 401)
	program.Post(t, "/two-factor/disable", password).Want(t, 401)
	codes := s.user.Post(t, "/two-factor/generate-backup-codes", password).Want(t, 200).Decode[struct {
		Codes []string `json:"backupCodes"`
	}](t).Codes
	if len(codes) == 0 {
		t.Error("no backup codes")
	}
	if n := sessions(); n != before {
		t.Errorf("%d sessions, %d before", n, before)
	}
}
