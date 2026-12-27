// Package siwe signs users in with an Ethereum wallet (ERC-4361).
//
//	betterauth.Config{
//		Plugins: []betterauth.Plugin{siwe.New(siwe.Config{
//			Domain: "example.com",
//			VerifyMessage: func(ctx context.Context, m siwe.SignedMessage) (bool, error) {
//				// Check the signature, for example with go-ethereum. Contract
//				// wallets need a call to the chain (ERC-1271).
//			},
//		})},
//		...
//	}
//
// The client asks for a nonce, lets the wallet sign a message with it and posts
// message and signature to /siwe/verify. The plugin checks the content of the
// message: domain, nonce, address, chain and times. Only the signature is left
// to the application.
package siwe

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin. Domain and VerifyMessage are required.
type Config struct {
	// Domain is the host, with its port if it is not the default one, that
	// messages have to be for.
	Domain string
	// VerifyMessage reports whether the signature of a message is that of its
	// address. The plugin has checked everything else.
	VerifyMessage func(ctx context.Context, m SignedMessage) (bool, error)
	// GenerateNonce returns a new nonce of 8 to 250 letters and digits. The default
	// is a random one.
	GenerateNonce func(ctx context.Context) (string, error)
	// LookupENS returns the name and picture of a new user. The name defaults to
	// the address.
	LookupENS func(ctx context.Context, address string) (ENSProfile, error)
	// RequireEmail demands an address from every user. It is stored if nobody
	// else has it, but as unverified: a wallet does not prove an address.
	RequireEmail bool
	// EmailDomain is that of the made-up addresses of users without one. The
	// default is a domain that cannot receive mail.
	EmailDomain string
	// Table renames the table walletAddress and its columns or adds some.
	Table db.TableOptions
}

// SignedMessage is a message with a signature to check.
type SignedMessage struct {
	Message   string `json:"message"`
	Signature string `json:"signature"`
	// Address is that in the message, with the checksum of ERC-55.
	Address string `json:"address"`
	ChainID int64  `json:"chainId"`
	// CACAO is the same as a CAIP-74 object, for libraries that expect one.
	CACAO CACAO `json:"cacao"`
}

// CACAO is a chain-agnostic object capability (CAIP-74).
type CACAO struct {
	Header struct {
		Type string `json:"t"`
	} `json:"h"`
	Payload struct {
		Domain   string `json:"domain"`
		Audience string `json:"aud"`
		Nonce    string `json:"nonce"`
		Issuer   string `json:"iss"`
		Version  string `json:"version"`
	} `json:"p"`
	Signature struct {
		Type      string `json:"t"`
		Signature string `json:"s"`
	} `json:"s"`
}

// ENSProfile is what the Ethereum Name Service knows about an address. Both fields
// may be empty.
type ENSProfile struct {
	Name   string
	Avatar string
}

// WalletAddress links an address on a chain to a user.
type WalletAddress struct {
	ID      string `db:"id" json:"id"`
	UserID  string `db:"userId,index,ref=user.id" json:"userId"`
	Address string `db:"address" json:"address"`
	ChainID int64  `db:"chainId" json:"chainId"`
	// Primary is true for the address the user has signed up with.
	Primary   bool      `db:"isPrimary,default=false" json:"isPrimary"`
	CreatedAt time.Time `db:"createdAt" json:"createdAt"`
}

// TableKey implements db.Model.
func (WalletAddress) TableKey() string { return "walletAddress" }

// Reasons for refusing a message.
var (
	ErrInvalidNonce    = betterauth.NewError("SIWE_INVALID_NONCE", "SIWE getNonce must return an ERC-4361 nonce: 8-250 alphanumeric characters.")
	ErrMessageMismatch = betterauth.NewError("UNAUTHORIZED_SIWE_MESSAGE_MISMATCH", "Unauthorized: SIWE message does not match the expected nonce, domain, address, or chain ID")
	ErrNonceExpired    = betterauth.NewError("UNAUTHORIZED_INVALID_OR_EXPIRED_NONCE", "Unauthorized: Invalid or expired nonce")
	ErrMessageExpired  = betterauth.NewError("UNAUTHORIZED_SIWE_MESSAGE_EXPIRED", "Unauthorized: SIWE message has expired")
	ErrMessageTooEarly = betterauth.NewError("UNAUTHORIZED_SIWE_MESSAGE_NOT_YET_VALID", "Unauthorized: SIWE message is not yet valid")
)

const (
	providerID   = "siwe"
	noncePrefix  = "siwe:"
	nonceTTL     = 15 * time.Minute
	emailClaim   = "siwe-email-claim-"
	claimTTL     = time.Minute
	failureText  = "Something went wrong. Please try again later."
	noEmailText  = "[body.email] Email is required when the anonymous plugin option is disabled."
	badEmailText = "[body.email] Invalid email address"
)

// The nonce is part of an indexed column with 255 characters.
var noncePattern = regexp.MustCompile(`^[a-zA-Z0-9]{8,250}$`)

// API holds the endpoints of the plugin.
type API struct {
	// Nonce returns a nonce for a message. NonceLegacy is the same under another
	// path.
	Nonce       *betterauth.Endpoint[NonceInput, NonceResult]
	NonceLegacy *betterauth.Endpoint[NonceInput, NonceResult]
	// Verify signs a user in.
	Verify *betterauth.Endpoint[VerifyInput, VerifyResult]
}

// Plugin is the siwe plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// New returns the plugin.
func New(c Config) *Plugin {
	if c.GenerateNonce == nil {
		c.GenerateNonce = func(context.Context) (string, error) { return secret.RandomStringFrom(17, secret.Alphanumeric), nil }
	}
	p := &Plugin{config: c}
	nonce := func(name, path string) *betterauth.Endpoint[NonceInput, NonceResult] {
		return betterauth.NewEndpoint(betterauth.Spec{Name: name, Methods: []string{http.MethodPost}, Path: path}, p.nonce)
	}
	p.API.Nonce, p.API.NonceLegacy = nonce("getSiweNonce", "/siwe/nonce"), nonce("getNonce", "/siwe/get-nonce")
	p.API.Verify = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifySiweMessage", Methods: []string{http.MethodPost}, Path: "/siwe/verify", NeedsRequest: true,
	}, p.verify)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "siwe" }

// NonceInput has no members. The nonce endpoints refuse a body with any.
type NonceInput struct {
	_ struct{} `check:"strict,optional"`
}

// NonceResult holds a nonce that is valid for 15 minutes and one sign-in.
type NonceResult struct {
	Nonce string `json:"nonce"`
}

// VerifyInput is a signed message.
type VerifyInput struct {
	_         struct{} `check:"strict"`
	Message   string   `json:"message" check:"nonempty"`
	Signature string   `json:"signature" check:"nonempty"`
	// Email is for new users. See Config.RequireEmail.
	Email *string `json:"email"`
}

// VerifyResult is the new session.
type VerifyResult struct {
	Token   string     `json:"token"`
	Success bool       `json:"success"`
	User    WalletUser `json:"user"`
}

// WalletUser is the user of a wallet.
type WalletUser struct {
	ID            string `json:"id"`
	WalletAddress string `json:"walletAddress"`
	ChainID       int64  `json:"chainId"`
}

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	switch {
	case p.config.Domain == "":
		return errors.New("Domain is required")
	case p.config.VerifyMessage == nil:
		return errors.New("VerifyMessage is required")
	}
	reg.Endpoints(&p.API)
	reg.Tables(db.TableOf[WalletAddress]())
	reg.Errors(ErrInvalidNonce, ErrMessageMismatch, ErrNonceExpired, ErrMessageExpired, ErrMessageTooEarly)
	reg.TableOptions(WalletAddress{}.TableKey(), p.config.Table)
	reg.OnClaim(p.forgetWallets)
	return nil
}

// forgetWallets removes the wallets of whoever has registered a user with the
// address of somebody else.
func (p *Plugin) forgetWallets(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	_, err = p.Auth().DB().Delete[WalletAddress](ctx, db.Eq("userId", user.ID))
	return err
}

// refuse returns an error whose body also has the status, as clients of this
// plugin know it.
func refuse(e *betterauth.Error, status int) error {
	return e.WithStatus(status).WithExtra("status", status)
}

func unauthorized(e *betterauth.Error) error { return refuse(e, http.StatusUnauthorized) }

func (p *Plugin) nonce(ctx context.Context, _ *betterauth.Request, _ *NonceInput) (NonceResult, error) {
	nonce, err := p.config.GenerateNonce(ctx)
	if err != nil {
		return NonceResult{}, err
	}
	if !noncePattern.MatchString(nonce) {
		return NonceResult{}, refuse(ErrInvalidNonce, http.StatusInternalServerError)
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: noncePrefix + nonce, Value: nonce, ExpiresAt: time.Now().Add(nonceTTL),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return NonceResult{}, betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	return NonceResult{Nonce: nonce}, err
}

func (p *Plugin) checkEmail(in *VerifyInput) error {
	text := ""
	if in.Email != nil && !netx.IsEmail(*in.Email) {
		text = badEmailText
	}
	if p.config.RequireEmail && (in.Email == nil || *in.Email == "") {
		if text != "" {
			text += "; "
		}
		text += noEmailText
	}
	if text == "" {
		return nil
	}
	return betterauth.ErrValidationError.WithStatus(http.StatusBadRequest).WithMessage(text)
}

func (p *Plugin) verify(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	if err := p.checkEmail(in); err != nil {
		return VerifyResult{}, err
	}
	res, err := p.signIn(ctx, r, in)
	if err == nil {
		return res, nil
	}
	if _, public := errors.AsType[*betterauth.Error](err); public {
		return VerifyResult{}, err
	}
	p.Auth().Logger().ErrorContext(ctx, "failed to verify a SIWE message", "error", err)
	return VerifyResult{}, refuse(&betterauth.Error{Message: failureText, Err: err}, http.StatusUnauthorized)
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	m, err := p.check(ctx, in)
	if err != nil {
		return VerifyResult{}, err
	}
	user, err := p.user(ctx, m, in.Email)
	if err != nil {
		return VerifyResult{}, err
	}
	s, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{UserID: user.ID, Method: betterauth.MethodSIWE})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return VerifyResult{}, refuse(&betterauth.Error{Message: "Internal Server Error"}, http.StatusInternalServerError)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if err := r.StartSession(ctx, &betterauth.SessionUser{Session: *s, User: *user}); err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{Token: s.Token, Success: true, User: WalletUser{user.ID, m.address, m.chainID}}, nil
}

// check verifies a message. Its nonce is used up, also if something else is
// wrong with it.
func (p *Plugin) check(ctx context.Context, in *VerifyInput) (*message, error) {
	m := parseMessage(in.Message)
	if !noncePattern.MatchString(m.nonce) {
		return nil, unauthorized(ErrMessageMismatch)
	}
	// Of concurrent requests with one nonce a single one gets past this.
	_, err := p.Auth().Verifications.Take(ctx, noncePrefix+m.nonce)
	if errors.Is(err, db.ErrNotFound) {
		return nil, unauthorized(ErrNonceExpired)
	}
	if err != nil {
		return nil, err
	}
	// A valid signature only proves that the wallet has signed this text once,
	// perhaps for another site.
	if m.address == "" || m.chainID <= 0 || m.domain == "" || normalizeDomain(m.domain) != normalizeDomain(p.config.Domain) {
		return nil, unauthorized(ErrMessageMismatch)
	}
	now := time.Now()
	if m.expirationTime != "" {
		if t, ok := parseTime(m.expirationTime); !ok {
			return nil, unauthorized(ErrMessageMismatch)
		} else if !now.Before(t) {
			return nil, unauthorized(ErrMessageExpired)
		}
	}
	if m.notBefore != "" {
		if t, ok := parseTime(m.notBefore); !ok {
			return nil, unauthorized(ErrMessageMismatch)
		} else if now.Before(t) {
			return nil, unauthorized(ErrMessageTooEarly)
		}
	}
	signed := SignedMessage{Message: in.Message, Signature: in.Signature, Address: m.address, ChainID: m.chainID}
	c, domain := &signed.CACAO, p.config.Domain
	c.Header.Type = "caip122"
	c.Payload.Domain, c.Payload.Audience, c.Payload.Issuer, c.Payload.Nonce, c.Payload.Version = domain, domain, domain, m.nonce, "1"
	c.Signature.Type, c.Signature.Signature = "eip191", in.Signature
	valid, err := p.config.VerifyMessage(ctx, signed)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, unauthorized(&betterauth.Error{Message: "Unauthorized: Invalid SIWE signature"})
	}
	return &m, nil
}

// user returns the user of the wallet and creates it if necessary. An address
// belongs to the same user on all chains.
func (p *Plugin) user(ctx context.Context, m *message, email *string) (*betterauth.User, error) {
	conn := p.Auth().DB()
	wallet, err := conn.First[WalletAddress](ctx, db.Eq("address", m.address), db.Eq("chainId", m.chainID))
	known := err == nil
	if errors.Is(err, db.ErrNotFound) {
		wallet, err = conn.First[WalletAddress](ctx, db.Eq("address", m.address))
	}
	if errors.Is(err, db.ErrNotFound) {
		return p.createUser(ctx, m, email)
	}
	if err != nil {
		return nil, err
	}
	user, err := p.Auth().Users.Get(ctx, wallet.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return p.createUser(ctx, m, email)
	}
	if err != nil || known {
		return user, err
	}
	return user, conn.InTx(ctx, func(ctx context.Context) error { return p.addWallet(ctx, user.ID, m, false) })
}

func (p *Plugin) addWallet(ctx context.Context, userID string, m *message, primary bool) error {
	now := js.Now()
	err := p.Auth().DB().Insert(ctx, &WalletAddress{UserID: userID, Address: m.address, ChainID: m.chainID, Primary: primary, CreatedAt: now})
	if err != nil {
		return err
	}
	err = p.Auth().Accounts.Create(ctx, &betterauth.Account{
		UserID: userID, ProviderID: providerID, AccountID: m.address + ":" + strconv.FormatInt(m.chainID, 10),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil
	}
	return err
}

func (p *Plugin) createUser(ctx context.Context, m *message, email *string) (*betterauth.User, error) {
	own, err := p.walletEmail(m)
	if err != nil {
		return nil, err
	}
	address := own
	if p.config.RequireEmail && email != nil {
		claimed, release := p.claimEmail(ctx, m, *email)
		defer release()
		if claimed {
			address = *email
		}
	}
	var profile ENSProfile
	if p.config.LookupENS != nil {
		if profile, err = p.config.LookupENS(ctx, m.address); err != nil {
			return nil, err
		}
	}
	create := func(email string) (*betterauth.User, error) {
		approved := betterauth.User{Name: cmp.Or(profile.Name, m.address), Email: email, Image: &profile.Avatar}
		src, err := p.Auth().Users.Approve(ctx, &approved, betterauth.ProvisioningSource{Method: betterauth.MethodSIWE})
		if err != nil {
			return nil, err
		}
		var user *betterauth.User
		err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
			user = new(approved)
			user.Extra = maps.Clone(approved.Extra)
			if err := p.Auth().Users.Create(ctx, user, src); err != nil {
				return err
			}
			return p.addWallet(ctx, user.ID, m, true)
		})
		return user, err
	}
	user, err := create(address)
	if err == nil || address == own {
		return user, err
	}
	// Somebody may have taken the address in the meantime.
	if _, taken := p.Auth().Users.ByEmail(ctx, address); taken != nil {
		return nil, err
	}
	if n, countErr := p.Auth().DB().Count[WalletAddress](ctx, db.Eq("address", m.address), db.Eq("chainId", m.chainID)); countErr != nil || n > 0 {
		return nil, err // it was this sign-up, and only a hook failed after it
	}
	return create(own)
}

func (p *Plugin) walletEmail(m *message) (string, error) {
	if p.config.EmailDomain != "" {
		return m.address + "@" + p.config.EmailDomain, nil
	}
	return netx.PlaceholderEmail(m.address, "siwe")
}

// claimEmail reports whether a new user may have the address. The client is not
// told if it may not, since that would show who has an account.
func (p *Plugin) claimEmail(ctx context.Context, m *message, email string) (ok bool, release func()) {
	store, log := p.Auth().Verifications, p.Auth().Logger()
	identifier := emailClaim + js.ToLower(email)
	reserved, err := store.Reserve(ctx, betterauth.Reservation{Identifier: identifier, Value: m.address, ExpiresAt: time.Now().Add(claimTTL)})
	if err != nil || !reserved {
		log.DebugContext(ctx, "the address of a new wallet user could not be reserved", "error", err)
		return false, func() {}
	}
	release = func() {
		if _, err := store.Take(context.WithoutCancel(ctx), identifier); err != nil && !errors.Is(err, db.ErrNotFound) {
			log.WarnContext(ctx, "failed to release a reserved address", "error", err)
		}
	}
	_, err = p.Auth().Users.ByEmail(ctx, email)
	return errors.Is(err, db.ErrNotFound), release
}
