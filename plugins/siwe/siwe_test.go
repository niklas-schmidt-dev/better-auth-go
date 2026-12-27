package siwe_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
)

const (
	wallet      = "0x000000000000000000000000000000000000dEaD"
	otherWallet = "0x000000000000000000000000000000000000bEEF"
	placeholder = "0x000000000000000000000000000000000000dead@siwe.placeholder.invalid"
)

func config() siwe.Config {
	return siwe.Config{
		Domain:        "example.com",
		VerifyMessage: func(_ context.Context, m siwe.SignedMessage) (bool, error) { return m.Signature == "valid", nil },
	}
}

func newServer(t *testing.T, c siwe.Config, more ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.Options{DisableTestUser: true}.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, siwe.New(c))
	}}, more...)...)
}

func newNonce(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	return c.Post(t, "/siwe/nonce", nil).Want(t, 200).Decode[siwe.NonceResult](t).Nonce
}

// text is a message for the wallet with a nonce. Changes replace lines by the
// name of their field.
func text(nonce string, changes ...string) string {
	lines := []string{
		"example.com wants you to sign in with your Ethereum account:", wallet, "", "Sign in: Nonce: x", "",
		"URI: https://example.com", "Version: 1", "Chain ID: 1", "Nonce: " + nonce, "Issued At: 2024-01-01T00:00:00.000Z",
	}
	for _, change := range changes {
		name, value, _ := strings.Cut(change, "=")
		switch name {
		case "domain":
			lines[0] = value + " wants you to sign in with your Ethereum account:"
		case "address":
			lines[1] = value
		default:
			found := false
			for i := range lines[4:] {
				if strings.HasPrefix(lines[4+i], name+": ") {
					lines[4+i], found = name+": "+value, true
				}
			}
			if !found {
				lines = append(lines, name+": "+value)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func post(t *testing.T, c *betterauthtest.Client, message, signature string, more map[string]any) *betterauthtest.Reply {
	t.Helper()
	body := map[string]any{"message": message, "signature": signature}
	maps.Copy(body, more)
	return c.Post(t, "/siwe/verify", body)
}

func signIn(t *testing.T, c *betterauthtest.Client, more map[string]any, changes ...string) siwe.VerifyResult {
	t.Helper()
	return post(t, c, text(newNonce(t, c), changes...), "valid", more).Want(t, 200).Decode[siwe.VerifyResult](t)
}

func wallets(t *testing.T, srv *betterauthtest.Instance) []siwe.WalletAddress {
	t.Helper()
	list, err := srv.DB().Find[siwe.WalletAddress](t.Context(), db.OrderBy("createdAt"))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func current(t *testing.T, c *betterauthtest.Client) betterauth.User {
	t.Helper()
	s := c.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t)
	if s == nil {
		t.Fatal("not signed in")
	}
	return s.User
}

func count[T db.Model](t *testing.T, srv *betterauthtest.Instance, where ...db.Query) int {
	t.Helper()
	n, err := srv.DB().Count[T](t.Context(), where...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNonce(t *testing.T) {
	t.Parallel()
	srv := newServer(t, config())
	c := srv.Client()
	first := newNonce(t, c)
	if len(first) != 17 || first == newNonce(t, c) {
		t.Errorf("nonce %q", first)
	}
	if n := c.Post(t, "/siwe/get-nonce", map[string]any{}).Want(t, 200).Decode[siwe.NonceResult](t).Nonce; len(n) != 17 {
		t.Errorf("nonce %q", n)
	}
	c.Post(t, "/siwe/nonce", map[string]any{"walletAddress": wallet, "chainId": 1}).WantError(t, 400, betterauth.ErrValidationError)

	for _, bad := range []string{"your-secure-random-nonce", "abc1234", strings.Repeat("a", 251), ""} {
		cfg := config()
		cfg.GenerateNonce = func(context.Context) (string, error) { return bad, nil }
		newServer(t, cfg).Client().Post(t, "/siwe/nonce", nil).WantError(t, 500, siwe.ErrInvalidNonce)
	}
}

// A nonce that a hook has kept from being stored could not be used.
func TestNonceNotStored(t *testing.T) {
	t.Parallel()
	srv := newServer(t, config(), func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
	})
	srv.Client().Post(t, "/siwe/nonce", nil).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	var got siwe.SignedMessage
	cfg := config()
	cfg.VerifyMessage = func(_ context.Context, m siwe.SignedMessage) (bool, error) { got = m; return true, nil }
	asked := 0
	srv := newServer(t, cfg, func(c *betterauth.Config) {
		c.User.Validate = func(ctx context.Context, src betterauth.Provisioning) error {
			if asked++; src.Action == betterauth.ActionCreateUser && db.InTransaction(ctx) {
				t.Error("the function keeps a transaction open")
			}
			return nil
		}
	})
	c := srv.Client()
	nonce := newNonce(t, c)
	message := text(nonce, "address="+strings.ToLower(wallet))
	res := post(t, c, message, "0xabc", nil).Want(t, 200).Decode[siwe.VerifyResult](t)
	if !res.Success || res.Token == "" || res.User.WalletAddress != wallet || res.User.ChainID != 1 {
		t.Errorf("result %+v", res)
	}
	if got.Message != message || got.Signature != "0xabc" || got.Address != wallet || got.ChainID != 1 || got.CACAO.Payload.Nonce != nonce {
		t.Errorf("VerifyMessage got %+v", got)
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
	u := current(t, c)
	if u.ID != res.User.ID || u.Email != placeholder || u.EmailVerified || u.Name != wallet || u.Image == nil || *u.Image != "" {
		t.Errorf("user %+v", u)
	}
	if list := wallets(t, srv); len(list) != 1 || list[0].Address != wallet || list[0].ChainID != 1 || !list[0].Primary || list[0].UserID != u.ID {
		t.Errorf("wallets %+v", list)
	}
	accounts, err := srv.Accounts.ByUser(t.Context(), u.ID)
	if err != nil || len(accounts) != 1 || accounts[0].ProviderID != "siwe" || accounts[0].AccountID != wallet+":1" {
		t.Errorf("accounts %+v, %v", accounts, err)
	}

	// The same wallet is the same user, however its address is written and on
	// every chain.
	for _, change := range []string{"address=0x" + strings.ToUpper(wallet[2:]), "domain=https://EXAMPLE.com/path"} {
		if again := signIn(t, srv.Client(), nil, change); again.User != res.User {
			t.Errorf("%s: user %+v", change, again.User)
		}
	}
	if len(wallets(t, srv)) != 1 {
		t.Error("the wallet was stored twice")
	}
	polygon := signIn(t, srv.Client(), nil, "Chain ID=137")
	if list := wallets(t, srv); polygon.User.ID != u.ID || polygon.User.ChainID != 137 || len(list) != 2 || list[1].Primary || list[1].UserID != u.ID {
		t.Errorf("result %+v, wallets %+v", polygon, list)
	}
	if n := count[betterauth.Account](t, srv); n != 2 {
		t.Errorf("%d accounts", n)
	}
	if other := signIn(t, srv.Client(), nil, "address="+otherWallet); other.User.ID == u.ID {
		t.Error("another wallet is the same user")
	}
}

func TestRefusedMessages(t *testing.T) {
	t.Parallel()
	mismatch, expired := siwe.ErrMessageMismatch, siwe.ErrMessageExpired
	early, nonce := siwe.ErrMessageTooEarly, siwe.ErrNonceExpired
	hour := func(n int) string { return time.Now().Add(time.Duration(n) * time.Hour).UTC().Format(time.RFC3339) }
	for name, test := range map[string]struct {
		change string
		want   *betterauth.Error // nil if the message is accepted
		used   bool              // the nonce is used up
	}{
		"valid":                    {"Resources=none", nil, true},
		"unknown nonce":            {"Nonce=SomeOtherNonce123", nonce, false},
		"short nonce":              {"Nonce=abc1234", mismatch, false},
		"nonce with other letters": {"Nonce=some-other-nonce", mismatch, false},
		"long nonce":               {"Nonce=" + strings.Repeat("A", 251), mismatch, false},
		"other domain":             {"domain=other.example.com", mismatch, true},
		"other port":               {"domain=example.com:8080", mismatch, true},
		"similar domain":           {"domain=example.com.evil.net", mismatch, true},
		"no address":               {"address=invalid", mismatch, true},
		"chain 0":                  {"Chain ID=0", mismatch, true},
		"negative chain":           {"Chain ID=-1", mismatch, true},
		"chain that is no number":  {"Chain ID=one", mismatch, true},
		"expired":                  {"Expiration Time=2020-01-01T00:00:00.000Z", expired, true},
		"not expired":              {"Expiration Time=" + hour(1), nil, true},
		"unreadable expiry":        {"Expiration Time=soon", mismatch, true},
		"not yet valid":            {"Not Before=" + hour(1), early, true},
		"already valid":            {"Not Before=" + hour(-1), nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, config())
			c := srv.Client()
			n := newNonce(t, c)
			r := post(t, c, text(n, test.change), "valid", nil)
			if test.want == nil {
				r.Want(t, 200)
			} else if r.WantError(t, 401, test.want); count[betterauth.Session](t, srv) != 0 {
				t.Error("a session was created")
			}
			if used := count[betterauth.Verification](t, srv, db.Eq("identifier", "siwe:"+n)) == 0; used != test.used {
				t.Errorf("the nonce is used up: %t", used)
			}
		})
	}
	t.Run("other texts", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, config())
		c := srv.Client()
		signIn(t, c, nil)
		before := count[betterauth.Session](t, srv)
		newNonce(t, c)
		for _, message := range []string{"invalid_message", "gm, please sign this to continue", "Approve transfer of 1 ETH"} {
			post(t, c, message, "valid", nil).WantError(t, 401, mismatch)
		}
		if count[betterauth.Session](t, srv) != before {
			t.Error("a session was created")
		}
	})
	t.Run("signature", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, config()).Client()
		if r := post(t, c, text(newNonce(t, c)), "invalid", nil).Want(t, 401); r.Message() != "Unauthorized: Invalid SIWE signature" || r.Code() != "" {
			t.Errorf("reply %s", r.Body)
		}
	})
	t.Run("nonce that was never issued", func(t *testing.T) {
		t.Parallel()
		post(t, newServer(t, config()).Client(), text("A1b2C3d4E5f6G7h8J"), "valid", nil).WantError(t, 401, nonce)
	})
	t.Run("other members", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, config()).Client()
		post(t, c, text(newNonce(t, c)), "valid", map[string]any{"walletAddress": wallet, "chainId": 1}).WantError(t, 400, betterauth.ErrValidationError)
	})
}

func TestNonceIsUsedOnce(t *testing.T) {
	t.Parallel()
	t.Run("again", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, config()).Client()
		message := text(newNonce(t, c))
		post(t, c, message, "valid", nil).Want(t, 200)
		post(t, c, message, "valid", nil).WantError(t, 401, siwe.ErrNonceExpired)
	})
	t.Run("at the same time", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, config())
		message := text(newNonce(t, srv.Client()))
		statuses := make([]int, 10)
		var wg sync.WaitGroup
		for i := range statuses {
			wg.Go(func() { statuses[i] = post(t, srv.Client(), message, "valid", nil).Status })
		}
		wg.Wait()
		signedIn := 0
		for _, status := range statuses {
			switch status {
			case 200:
				signedIn++
			case 401:
			default:
				t.Errorf("status %d", status)
			}
		}
		if n := count[betterauth.Session](t, srv); signedIn != 1 || n != 1 || len(wallets(t, srv)) != 1 {
			t.Errorf("%d sign-ins, %d sessions", signedIn, n)
		}
	})
	t.Run("too late", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := newServer(t, config())
			c := srv.Client()
			message := text(newNonce(t, c))
			time.Sleep(15*time.Minute + time.Second)
			post(t, c, message, "valid", nil).WantError(t, 401, siwe.ErrNonceExpired)
			if n := count[betterauth.Verification](t, srv); n != 0 {
				t.Error("the expired nonce is still stored")
			}
		})
	})
}

func TestEmail(t *testing.T) {
	t.Parallel()
	required := func() siwe.Config { c := config(); c.RequireEmail = true; return c }
	email := func(s string) map[string]any { return map[string]any{"email": s} }

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, required()).Client()
		for want, body := range map[string]map[string]any{
			"[body.email] Email is required when the anonymous plugin option is disabled.":                                     nil,
			"[body.email] Invalid email address":                                                                               email("not-an-email"),
			"[body.email] Invalid email address; [body.email] Email is required when the anonymous plugin option is disabled.": email(""),
		} {
			if r := post(t, c, text("A1b2C3d4E5f6G7h8J"), "valid", body).WantError(t, 400, betterauth.ErrValidationError); r.Message() != want {
				t.Errorf("message %q, want %q", r.Message(), want)
			}
		}
		optional := newServer(t, config()).Client()
		if r := post(t, optional, "x", "valid", email("")).Want(t, 400); r.Message() != "[body.email] Invalid email address" {
			t.Errorf("message %q", r.Message())
		}
	})
	t.Run("free", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, required())
		first, second := srv.Client(), srv.Client()
		signIn(t, first, email("Mixed@Case.com"))
		if u := current(t, first); u.Email != "mixed@case.com" || u.EmailVerified {
			t.Errorf("user %+v", u)
		}
		if n := count[betterauth.Verification](t, srv); n != 0 {
			t.Errorf("%d reservations are left", n)
		}
		// Another wallet does not get it, and is not told.
		signIn(t, second, email("mixed@case.com"), "address="+otherWallet)
		if got := current(t, second).Email; got != strings.ToLower(otherWallet)+"@siwe.placeholder.invalid" {
			t.Errorf("address %s", got)
		}
	})
	t.Run("not required", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, config()).Client()
		signIn(t, c, email("ada@example.com"))
		if got := current(t, c).Email; got != placeholder {
			t.Errorf("address %s", got)
		}
	})
	t.Run("own domain", func(t *testing.T) {
		t.Parallel()
		cfg := config()
		cfg.EmailDomain = "wallets.example.com"
		c := newServer(t, cfg).Client()
		signIn(t, c, nil)
		if got := current(t, c).Email; got != strings.ToLower(wallet)+"@wallets.example.com" {
			t.Errorf("address %s", got)
		}
	})
	t.Run("no reservations", func(t *testing.T) {
		t.Parallel()
		c := newServer(t, required(), func(c *betterauth.Config) { c.SecondaryStorage = noReservations{db.NewMemoryKV()} }).Client()
		signIn(t, c, email("ada@example.com"))
		if got := current(t, c).Email; got != placeholder {
			t.Errorf("address %s", got)
		}
	})
	t.Run("taken in the meantime", func(t *testing.T) {
		t.Parallel()
		cfg := required()
		var srv *betterauthtest.Instance
		cfg.LookupENS = func(ctx context.Context, _ string) (siwe.ENSProfile, error) {
			now := time.Now()
			return siwe.ENSProfile{}, srv.DB().Insert(ctx, &betterauth.User{Email: "ada@example.com", Name: "racer", CreatedAt: now, UpdatedAt: now})
		}
		srv = newServer(t, cfg)
		c := srv.Client()
		signIn(t, c, email("ada@example.com"))
		if got := current(t, c).Email; got != placeholder || count[betterauth.User](t, srv) != 2 {
			t.Errorf("address %s", got)
		}
	})
}

// noReservations is a store that cannot reserve addresses.
type noReservations struct{ *db.MemoryKV }

func (kv noReservations) Increment(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	if strings.Contains(key, "siwe-email-claim-") {
		return 0, errors.New("unavailable")
	}
	return kv.MemoryKV.Increment(ctx, key, ttl)
}

func TestENS(t *testing.T) {
	t.Parallel()
	cfg := config()
	cfg.LookupENS = func(_ context.Context, address string) (siwe.ENSProfile, error) {
		if address != wallet {
			return siwe.ENSProfile{}, errors.New("resolver at 10.0.0.1 is down")
		}
		return siwe.ENSProfile{Name: "dead.eth", Avatar: "https://images.test/dead.png"}, nil
	}
	c := newServer(t, cfg).Client()
	signIn(t, c, nil)
	if u := current(t, c); u.Name != "dead.eth" || *u.Image != "https://images.test/dead.png" {
		t.Errorf("user %+v", u)
	}
	r := post(t, c, text(newNonce(t, c), "address="+otherWallet), "valid", nil).Want(t, 401)
	if r.Message() != "Something went wrong. Please try again later." || strings.Contains(string(r.Body), "10.0.0.1") {
		t.Errorf("reply %s", r.Body)
	}
}

// A sign-up that fails leaves nothing behind, and says nothing about why.
// Whoever registers a user with the address of somebody else must not keep a way
// in when the owner takes over.
func TestClaimedAddress(t *testing.T) {
	t.Parallel()
	cfg := config()
	cfg.RequireEmail = true
	srv := newServer(t, cfg)
	c := srv.Client()
	signIn(t, c, map[string]any{"email": "ada@example.com"})
	user := current(t, c)
	if user.Email != "ada@example.com" || user.EmailVerified {
		t.Fatalf("user %+v", user)
	}
	if _, err := srv.Users.ClaimEmail(t.Context(), &user); err != nil {
		t.Fatal(err)
	}
	if left := wallets(t, srv); len(left) != 0 {
		t.Errorf("wallets %+v", left)
	}
	if res := signIn(t, srv.Client(), map[string]any{"email": "ada@example.com"}); res.User.ID == user.ID {
		t.Error("the wallet still belongs to the user")
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	internal := errors.New(`relation "account" does not exist`)
	required := config()
	required.RequireEmail = true
	for name, test := range map[string]struct {
		hooks betterauth.DatabaseHooks
		users int
	}{
		"before the account": {betterauth.DatabaseHooks{Account: betterauth.Hooks[betterauth.Account]{BeforeCreate: func(context.Context, *betterauth.Account) error { return internal }}}, 0},
		"after the account":  {betterauth.DatabaseHooks{Account: betterauth.Hooks[betterauth.Account]{AfterCreate: func(context.Context, *betterauth.Account) error { return internal }}}, 1},
		"before the session": {betterauth.DatabaseHooks{Session: betterauth.Hooks[betterauth.Session]{BeforeCreate: func(context.Context, *betterauth.Session) error { return internal }}}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, required, func(c *betterauth.Config) { c.DatabaseHooks = test.hooks })
			c := srv.Client()
			r := post(t, c, text(newNonce(t, c)), "valid", map[string]any{"email": "ada@example.com"}).Want(t, 401)
			if strings.Contains(string(r.Body), "does not exist") {
				t.Errorf("reply %s", r.Body)
			}
			if n := count[betterauth.User](t, srv); n != test.users || len(wallets(t, srv)) != test.users {
				t.Errorf("%d users, %d wallets, want %d", n, len(wallets(t, srv)), test.users)
			}
		})
	}
	t.Run("user is refused", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, required, func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				if src.Method != "siwe" {
					t.Errorf("method %q", src.Method)
				}
				return &betterauth.Rejection{Reason: "siwe_blocked", Description: "SIWE sign-up is not allowed"}
			}
		})
		c := srv.Client()
		r := post(t, c, text(newNonce(t, c)), "valid", map[string]any{"email": "ada@example.com"})
		if r.Code() != "siwe_blocked" || r.Message() != "SIWE sign-up is not allowed" {
			t.Errorf("status %d: %s", r.Status, r.Body)
		}
	})
}

func TestTableOptions(t *testing.T) {
	t.Parallel()
	cfg := config()
	cfg.Table = db.TableOptions{Name: "wallet_address", Columns: map[string]string{
		"userId": "user_id", "address": "wallet_address", "chainId": "chain_id", "isPrimary": "is_primary", "createdAt": "created_at",
	}}
	srv := newServer(t, cfg)
	res := signIn(t, srv.Client(), nil)
	if list := wallets(t, srv); len(list) != 1 || list[0].Address != wallet || !list[0].Primary || list[0].UserID != res.User.ID {
		t.Errorf("wallets %+v", list)
	}
	if table := srv.Schema().Table("walletAddress"); table.Name != "wallet_address" || table.Column("chainId").Physical() != "chain_id" {
		t.Errorf("table %+v", table)
	}
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]siwe.Config{
		"Domain is required": {VerifyMessage: config().VerifyMessage}, "VerifyMessage is required": {Domain: "example.com"},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: "https://example.com", Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{siwe.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}

// Examples of ERC-55.
func TestChecksumAddress(t *testing.T) {
	t.Parallel()
	for _, want := range []string{
		"0x52908400098527886E0F7030069857D2E4169EE7", "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
		"0xde709f2102306220921060314715629080e2fb77", "0x27b1fdb04752bbc536007a920d24acb045561c26",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	} {
		for _, in := range []string{want, strings.ToLower(want), "0x" + strings.ToUpper(want[2:])} {
			if got := siwe.ChecksumAddress(in); got != want {
				t.Errorf("ChecksumAddress(%s) = %s, want %s", in, got, want)
			}
		}
	}
}

func TestLineEndings(t *testing.T) {
	t.Parallel()
	c := newServer(t, config()).Client()
	post(t, c, strings.ReplaceAll(text(newNonce(t, c)), "\n", "\r\n"), "valid", nil).Want(t, 200)
}

func ExampleChecksumAddress() {
	fmt.Println(siwe.ChecksumAddress("0xd8da6bf26964af9d7eed9e03e53415d37aa96045"))
	// Output: 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045
}
