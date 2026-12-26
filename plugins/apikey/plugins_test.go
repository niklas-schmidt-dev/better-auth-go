package apikey_test

import (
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

// Endpoints of other plugins take a key instead of a session. They must neither
// answer with session cookies nor replace the user's sessions.
func TestSessionOnOtherPlugins(t *testing.T) {
	t.Parallel()
	var (
		sms     betterauthtest.Recorder[phonenumber.Message]
		mails   betterauthtest.Recorder[emailotp.Mail]
		factors = twofactor.New(twofactor.Config{})
		tokens  = func(s *site) (list []string) {
			sessions, err := s.Sessions.AllByUser(t.Context(), s.userID)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range sessions {
				list = append(list, v.Token)
			}
			return list
		}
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
	quiet := func(r *betterauthtest.Reply) *betterauthtest.Reply {
		t.Helper()
		if r.Want(t, 200); len(r.Cookies()) != 0 {
			t.Errorf("cookies %v", r.Cookies())
		}
		return r
	}

	s.Client().Post(t, "/email-otp/send-verification-otp", body{"email": betterauthtest.TestUser().Email, "type": "email-verification"}).Want(t, 200)
	quiet(program.Post(t, "/email-otp/verify-email", body{"email": betterauthtest.TestUser().Email, "otp": mails.Last(t).Code}))
	if !user().EmailVerified {
		t.Error("the address is not verified")
	}

	s.Client().Post(t, "/phone-number/send-otp", body{"phoneNumber": "+15555550123"}).Want(t, 200)
	program.Post(t, "/phone-number/verify", body{"phoneNumber": "+15555550123", "code": sms.Last(t).Code, "updatePhoneNumber": true}).Want(t, 200)
	if n := user().Extra["phoneNumber"]; n != "+15555550123" {
		t.Errorf("phone number %v", n)
	}

	before := tokens(s)
	password := body{"password": betterauthtest.TestUser().Password}
	uri := program.Post(t, "/two-factor/enable", password).Want(t, 200).Decode[struct {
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
	quiet(program.Post(t, "/two-factor/verify-totp", body{"code": code.Code}))
	if user().Extra["twoFactorEnabled"] != true {
		t.Error("the second factor is not on")
	}
	if after := tokens(s); len(after) != len(before) || after[0] != before[0] {
		t.Errorf("sessions %v, before %v", after, before)
	}
	codes := program.Post(t, "/two-factor/generate-backup-codes", password).Want(t, 200).Decode[struct {
		Codes []string `json:"backupCodes"`
	}](t).Codes
	if len(codes) == 0 {
		t.Error("no backup codes")
	}
}
