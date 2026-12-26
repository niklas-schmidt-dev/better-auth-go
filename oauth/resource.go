package oauth

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Error codes of rejected resource requests (RFC 6750, RFC 9449).
const (
	CodeInvalidToken      = "invalid_token"
	CodeInsufficientScope = "insufficient_scope"
	CodeInvalidDPoPProof  = "invalid_dpop_proof"
	// CodeUseDPoPNonce asks for the same request with the nonce in the header
	// DPoP-Nonce.
	CodeUseDPoPNonce = "use_dpop_nonce"
)

// TokenError is a rejected access token or proof. Any other error of this file
// means that the token could not be checked.
type TokenError struct {
	// Status is 401, or 403 for insufficient scope.
	Status int
	// Code is empty for a request without credentials.
	Code        string
	Description string
	// Scopes are the missing scopes.
	Scopes []string

	cause error
}

func (e *TokenError) Error() string { return "oauth: " + e.Description }

// Unwrap returns the verification error, if there is one.
func (e *TokenError) Unwrap() error { return e.cause }

func invalidToken(description string, cause error) *TokenError {
	return &TokenError{Status: http.StatusUnauthorized, Code: CodeInvalidToken, Description: description, cause: cause}
}

// InsufficientScope returns the [*TokenError] for a valid token that lacks
// scopes. Handlers behind [AccessTokenVerifier.RequireToken] use it for scopes
// that only some operations need. An empty description names the scopes. Invalid
// scope names or descriptions yield an ordinary error, since they are bugs in
// the calling code.
func InsufficientScope(description string, scopes ...string) error {
	if len(scopes) == 0 {
		return errors.New("oauth: InsufficientScope needs at least one scope")
	}
	if err := checkScopes(scopes); err != nil {
		return err
	}
	if description == "" {
		description = "access token is missing required scope: " + strings.Join(scopes, " ")
	}
	if strings.ContainsFunc(description, func(r rune) bool { return !isDescriptionRune(r) }) {
		return fmt.Errorf("oauth: invalid error_description %q", description)
	}
	return &TokenError{
		Status:      http.StatusForbidden,
		Code:        CodeInsufficientScope,
		Description: description,
		Scopes:      unique(scopes),
	}
}

// isDescriptionRune reports whether RFC 6750 allows r in error_description. The
// same characters without the space make up scope names.
func isDescriptionRune(r rune) bool { return r >= ' ' && r <= '~' && r != '"' && r != '\\' }

func validScope(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r == ' ' || !isDescriptionRune(r) })
}

func checkScopes(scopes []string) error {
	for _, scope := range scopes {
		if !validScope(scope) {
			return fmt.Errorf("oauth: invalid required scope %q", scope)
		}
	}
	return nil
}

func unique(values []string) []string {
	var out []string
	for _, v := range values {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// Authorization schemes for access tokens.
const (
	SchemeBearer = "Bearer"
	SchemeDPoP   = "DPoP"
)

// Authorization is an Authorization header that carries an access token.
type Authorization struct {
	// Scheme is SchemeBearer, SchemeDPoP or empty for anything else.
	Scheme string
	// Token is the credential, or the whole value if Scheme is empty.
	Token string
}

// ParseAuthorization splits an Authorization header value.
func ParseAuthorization(header string) Authorization {
	header = strings.TrimSpace(header)
	if scheme, token, ok := cutSpace(header); ok {
		switch {
		case strings.EqualFold(scheme, SchemeBearer):
			return Authorization{SchemeBearer, token}
		case strings.EqualFold(scheme, SchemeDPoP):
			return Authorization{SchemeDPoP, token}
		}
	}
	return Authorization{Token: header}
}

func cutSpace(s string) (before, after string, found bool) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, "", false
	}
	return s[:i], strings.TrimSpace(s[i:]), true
}

// Introspection asks the authorization server whether a token is active
// (RFC 7662).
type Introspection struct {
	URL          string
	ClientID     string
	ClientSecret string
	// AllowMissingAudience accepts answers without an aud claim. Set it only
	// if the server binds tokens to this resource in another way: otherwise
	// tokens issued for other resources are accepted too.
	AllowMissingAudience bool
	HTTPClient           *http.Client
}

// AccessTokenConfig configures an [AccessTokenVerifier].
type AccessTokenConfig struct {
	// Keys verify JWT access tokens in this process, usually a
	// jose.RemoteKeySet with StaleIfError. Without Keys every token is
	// introspected.
	Keys jose.KeySource
	// Introspection checks opaque tokens. With Keys, it also checks JWTs again
	// so that revocation takes effect.
	Introspection *Introspection
	// Introspect returns what an introspection endpoint would answer. It is for an
	// API in the process of the authorization server, and replaces both of the
	// others.
	Introspect func(ctx context.Context, token string) (map[string]any, error)
	// Expect names the accepted issuers and audiences, both required, and
	// further checks. Type and Algorithms only apply to JWTs.
	Expect jose.Expect

	// Scopes are required for every request.
	Scopes []string
	// ScopeSatisfied decides whether the granted scopes cover a required one.
	// The default is exact membership.
	ScopeSatisfied func(required string, granted []string) bool

	// DPoP configures proofs of bound tokens. Replays defaults to a
	// [MemoryReplayStore].
	DPoP DPoPPolicy
	// PublicURL is the base URL clients send requests to, such as
	// "https://api.example.com". Proofs name the URL the client sees, so set
	// this behind a proxy, including a path prefix that the proxy strips. The
	// default is taken from the request.
	PublicURL string

	// ResourceMetadata are the URLs of RFC 9728 documents that challenges point
	// to.
	ResourceMetadata []string
	// ChallengeScopes are advertised to clients without a token. The default is
	// Scopes.
	ChallengeScopes []string
	// ErrorBody replaces the JSON body of refused requests, for protocols with an
	// error format of their own. The message says why a token was refused, or
	// "Internal Server Error" if it could not be checked.
	ErrorBody func(status int, message string) any
	// Logger receives failures that are not the client's fault. The default is
	// slog.Default.
	Logger *slog.Logger
}

// AccessTokenVerifier protects an API with OAuth access tokens. It is safe for
// concurrent use.
type AccessTokenVerifier struct {
	cfg AccessTokenConfig
}

// NewAccessTokenVerifier validates cfg.
func NewAccessTokenVerifier(cfg AccessTokenConfig) (*AccessTokenVerifier, error) {
	nonEmpty := func(s string) bool { return s != "" }
	switch {
	case cfg.Introspect != nil && (cfg.Keys != nil || cfg.Introspection != nil):
		return nil, errors.New("oauth: access token verification with Introspect uses neither Keys nor Introspection")
	case cfg.Keys == nil && cfg.Introspection == nil && cfg.Introspect == nil:
		return nil, errors.New("oauth: access token verification needs Keys, Introspection or Introspect")
	case !slices.ContainsFunc(cfg.Expect.Issuers, nonEmpty):
		return nil, errors.New("oauth: access token verification needs an issuer")
	case !slices.ContainsFunc(cfg.Expect.Audiences, nonEmpty):
		return nil, errors.New("oauth: access token verification needs an audience")
	}
	if err := checkScopes(slices.Concat(cfg.Scopes, cfg.ChallengeScopes)); err != nil {
		return nil, err
	}
	if cfg.ScopeSatisfied == nil {
		cfg.ScopeSatisfied = func(required string, granted []string) bool { return slices.Contains(granted, required) }
	}
	if cfg.DPoP.Replays == nil {
		cfg.DPoP.Replays = new(MemoryReplayStore)
	}
	if cfg.ChallengeScopes == nil {
		cfg.ChallengeScopes = cfg.Scopes
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &AccessTokenVerifier{cfg: cfg}, nil
}

// AccessToken is a verified access token.
type AccessToken struct {
	Subject   string
	ClientID  string
	Scopes    []string
	ExpiresAt time.Time
	// Claims are the JWT claims or the introspection response. JWTs get a
	// client_id from azp.
	Claims map[string]any
}

// ResourceRequest is a request to a protected resource.
type ResourceRequest struct {
	Authorization string
	// Proof is the DPoP header value, if any.
	Proof  string
	Method string
	URL    string
}

// VerifyBearer checks a bare token. Tokens bound to a DPoP key are rejected,
// because that needs the request: see [AccessTokenVerifier.VerifyRequest].
func (v *AccessTokenVerifier) VerifyBearer(ctx context.Context, token string) (*AccessToken, error) {
	verified, err := v.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if ConfirmationThumbprint(verified.Claims["cnf"]) != "" {
		return nil, invalidToken("DPoP-bound access token requires verification of the whole request", nil)
	}
	return verified, nil
}

// VerifyRequest checks the access token of a request and, for bound tokens, its
// DPoP proof.
func (v *AccessTokenVerifier) VerifyRequest(ctx context.Context, r ResourceRequest) (*AccessToken, error) {
	auth := ParseAuthorization(r.Authorization)
	if auth.Token == "" {
		return nil, &TokenError{Status: http.StatusUnauthorized, Description: "missing authorization header"}
	}
	if auth.Scheme == "" {
		// The same as no credentials (RFC 6750 §3.1).
		return nil, &TokenError{Status: http.StatusUnauthorized, Description: "authorization scheme must be Bearer or DPoP"}
	}
	verified, err := v.verify(ctx, auth.Token)
	if err != nil {
		return nil, err
	}
	check := DPoPCheck{Proof: r.Proof, Method: r.Method, URL: r.URL}
	if err := v.cfg.DPoP.EnforceBinding(ctx, verified.Claims, auth, check); err != nil {
		return nil, err
	}
	return verified, nil
}

func (v *AccessTokenVerifier) verify(ctx context.Context, token string) (*AccessToken, error) {
	var claims map[string]any
	if v.cfg.Keys != nil {
		verified, err := jose.Verify[map[string]any](ctx, token, v.cfg.Keys, v.cfg.Expect)
		switch {
		case err == nil:
			claims = verified.Claims
			if azp, _ := claims["azp"].(string); azp != "" {
				claims["client_id"] = azp
			}
		case errors.Is(err, jose.ErrMalformed): // probably an opaque token
		case errors.Is(err, jose.ErrExpired), errors.Is(err, jose.ErrInvalidClaim), errors.Is(err, jose.ErrSignature),
			errors.Is(err, jose.ErrAlgorithm), errors.Is(err, jose.ErrNoKey):
			return nil, claimsError(err)
		default:
			// The keys are unavailable or ambiguous. That is no reason to make
			// the client drop its token.
			return nil, fmt.Errorf("oauth: access token keys: %w", err)
		}
	}
	if v.cfg.Introspection != nil || v.cfg.Introspect != nil {
		var err error
		if claims, err = v.introspect(ctx, token); err != nil {
			return nil, err
		}
	}
	if claims == nil {
		return nil, invalidToken("no token payload", nil)
	}

	scopes, ok := grantedScopes(claims)
	if !ok {
		return nil, invalidToken("access token scope claim is invalid", nil)
	}
	var missing []string
	for _, required := range v.cfg.Scopes {
		if !v.cfg.ScopeSatisfied(required, scopes) {
			missing = append(missing, required)
		}
	}
	if len(missing) > 0 {
		return nil, InsufficientScope("", missing...)
	}
	verified := &AccessToken{Scopes: scopes, Claims: claims}
	verified.Subject, _ = claims["sub"].(string)
	verified.ClientID, _ = claims["client_id"].(string)
	if exp, ok := claims["exp"].(float64); ok {
		verified.ExpiresAt = time.Unix(int64(exp), 0)
	}
	return verified, nil
}

func claimsError(err error) error {
	if errors.Is(err, jose.ErrExpired) {
		return invalidToken("token expired", err)
	}
	return invalidToken("invalid access token", err)
}

func (v *AccessTokenVerifier) introspect(ctx context.Context, token string) (claims map[string]any, err error) {
	optionalAudience := false
	if in := v.cfg.Introspection; in != nil {
		claims, err = in.ask(ctx, token)
		optionalAudience = in.AllowMissingAudience
	} else {
		claims, err = v.cfg.Introspect(ctx, token)
	}
	if err != nil {
		return nil, err
	}
	if active, _ := claims["active"].(bool); !active {
		return nil, invalidToken("token inactive", nil)
	}
	expect := v.cfg.Expect
	expect.Type, expect.Algorithms = "", nil
	if claims["aud"] == nil && optionalAudience {
		expect.Audiences = nil
	}
	if err := expect.CheckClaims(claims); err != nil {
		return nil, claimsError(err)
	}
	return claims, nil
}

func (in *Introspection) ask(ctx context.Context, token string) (claims map[string]any, err error) {
	body := netx.Params("client_id", in.ClientID, "client_secret", in.ClientSecret,
		"token", token, "token_type_hint", "access_token")
	req, err := postForm(ctx, in.URL, body)
	if err != nil {
		return nil, fmt.Errorf("oauth: introspection endpoint: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if err := (Fetcher{Client: in.HTTPClient}).JSON(req, &claims); err != nil {
		return nil, fmt.Errorf("oauth: introspection failed: %w", err)
	}
	return claims, nil
}

func grantedScopes(claims map[string]any) (scopes []string, ok bool) {
	claim, present := claims["scope"]
	if !present {
		return []string{}, true
	}
	text, _ := claim.(string)
	scopes = strings.Split(text, " ")
	return unique(scopes), checkScopes(scopes) == nil
}

type accessTokenKey struct{}

// AccessTokenFrom returns the token that [AccessTokenVerifier.RequireToken]
// verified for the request.
func AccessTokenFrom(ctx context.Context) (*AccessToken, bool) {
	token, ok := ctx.Value(accessTokenKey{}).(*AccessToken)
	return token, ok
}

// RequireToken lets only requests with a valid access token reach next and
// answers all others with a WWW-Authenticate challenge. With DPoP.Nonces the
// answers to requests with a proof carry the next nonce, and nobody may cache them,
// whatever next says.
func (v *AccessTokenVerifier) RequireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := v.VerifyRequest(r.Context(), v.ResourceRequest(r))
		if err != nil {
			v.WriteError(w, r, err)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), accessTokenKey{}, token))
		if v.cfg.DPoP.Nonces == nil || ConfirmationThumbprint(token.Claims["cnf"]) == "" {
			next.ServeHTTP(w, r)
			return
		}
		n := &nonceWriter{ResponseWriter: w, nonces: v.cfg.DPoP.Nonces}
		next.ServeHTTP(n, r)
		n.begin()
	})
}

// nonceWriter adds the next nonce when the answer begins, after the handler has set its
// headers.
type nonceWriter struct {
	http.ResponseWriter
	nonces *DPoPNonces
	begun  bool
}

func (w *nonceWriter) begin() {
	if w.begun {
		return
	}
	w.begun = true
	h := w.Header()
	pragma := h["Pragma"]
	w.nonces.SetHeader(h)
	if h["Pragma"] = pragma; pragma == nil { // which the handler decides about, as in Better Auth
		delete(h, "Pragma")
	}
}

func (w *nonceWriter) WriteHeader(status int) {
	if status >= http.StatusOK || status == http.StatusSwitchingProtocols {
		w.begin()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *nonceWriter) Write(b []byte) (int, error) {
	w.begin()
	return w.ResponseWriter.Write(b)
}

// Flush implements http.Flusher, for handlers that stream.
func (w *nonceWriter) Flush() { _ = w.FlushError() }

// FlushError is for http.ResponseController, as Unwrap is for all that is not here.
func (w *nonceWriter) FlushError() error {
	w.begin()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *nonceWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ResourceRequest reads the parts of r that matter for access tokens.
func (v *AccessTokenVerifier) ResourceRequest(r *http.Request) ResourceRequest {
	origin := strings.TrimSuffix(v.cfg.PublicURL, "/")
	if origin == "" {
		origin = "http://" + r.Host
		if r.TLS != nil {
			origin = "https://" + r.Host
		}
	}
	return ResourceRequest{
		Authorization: r.Header.Get("Authorization"),
		// Several proofs are an error. Joined they fail to parse.
		Proof:  strings.Join(r.Header.Values("DPoP"), ", "),
		Method: r.Method,
		URL:    origin + r.URL.EscapedPath(),
	}
}

// WriteError answers a request that failed with err. A [*TokenError] becomes a
// challenge, everything else is logged and becomes a plain 500.
func (v *AccessTokenVerifier) WriteError(w http.ResponseWriter, r *http.Request, err error) {
	type body struct {
		Message     string `json:"message"`
		Error       string `json:"error,omitzero"`
		Description string `json:"error_description,omitzero"`
	}
	answer, status := body{Message: "Internal Server Error"}, http.StatusInternalServerError
	if e, ok := errors.AsType[*TokenError](err); ok {
		answer, status = body{Message: e.Description, Error: e.Code}, e.Status
		if e.Code != "" {
			answer.Description = e.Description
		}
		if e.Code == CodeUseDPoPNonce && v.cfg.DPoP.Nonces != nil {
			v.cfg.DPoP.Nonces.SetHeader(w.Header())
		}
		// A new token does not help with a refusal for other reasons.
		if e.Status != http.StatusForbidden || e.Code == CodeInsufficientScope {
			w.Header().Set("WWW-Authenticate", e.Challenge(r.Header.Get("Authorization"), ChallengeOptions{
				ResourceMetadata: v.cfg.ResourceMetadata,
				Scopes:           v.cfg.ChallengeScopes,
				DPoPAlgorithms:   v.cfg.DPoP.Algorithms,
			}))
			// Browsers hide the header from cross-origin callers otherwise.
			exposeHeaders(w.Header(), "WWW-Authenticate")
		}
	} else {
		v.cfg.Logger.ErrorContext(r.Context(), "access token could not be verified", "error", err)
	}
	var out any = answer
	if v.cfg.ErrorBody != nil {
		out = v.cfg.ErrorBody(status, answer.Message)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, out)
}

// ChallengeOptions are the parts of a challenge that describe the resource.
type ChallengeOptions struct {
	// ResourceMetadata are URLs of RFC 9728 documents, one per resource.
	ResourceMetadata []string
	// Scopes are advertised unless the error names missing ones.
	Scopes []string
	// DPoPAlgorithms default to those of [DPoPAlgorithms].
	DPoPAlgorithms []jose.Algorithm
}

// Challenge returns the WWW-Authenticate value that tells the client how to
// recover from e. The failed request's Authorization header decides between a
// Bearer and a DPoP challenge. A request without credentials gets both.
func (e *TokenError) Challenge(authorization string, opts ChallengeOptions) string {
	algorithms := opts.DPoPAlgorithms
	if len(algorithms) == 0 {
		algorithms = DPoPAlgorithms()
	}
	names := make([]string, len(algorithms))
	for i, alg := range algorithms {
		names[i] = string(alg)
	}
	algs := strings.Join(names, " ")
	metadata := opts.ResourceMetadata
	if len(metadata) == 0 {
		metadata = []string{""}
	}
	// One challenge for each resource. The order of the parameters has no meaning,
	// and is that of Better Auth.
	challenge := func(scheme string, params func(metadata string) []string) string {
		list := make([]string, len(metadata))
		for i, u := range metadata {
			list[i] = challengeValue(scheme, params(u)...)
		}
		return strings.Join(list, ", ")
	}
	insufficient := e.Code == CodeInsufficientScope
	scope, description := strings.Join(opts.Scopes, " "), describe(e.Description)
	if len(e.Scopes) > 0 {
		scope = strings.Join(e.Scopes, " ")
	}

	scheme := ParseAuthorization(authorization).Scheme
	needsDPoP := e.Code == CodeInvalidDPoPProof || e.Code == CodeUseDPoPNonce || e.Code == CodeInvalidToken && strings.Contains(e.Description, "DPoP")
	switch {
	case scheme == SchemeDPoP || scheme == SchemeBearer && needsDPoP:
		if !insufficient {
			scope = ""
		}
		return challenge(SchemeDPoP, func(u string) []string {
			return []string{"error", or(e.Code, CodeInvalidToken), "scope", scope, "error_description", description, "resource_metadata", u, "algs", algs}
		})
	case insufficient:
		return challenge(SchemeBearer, func(u string) []string {
			return []string{"error", e.Code, "scope", scope, "resource_metadata", u, "error_description", description}
		})
	case e.Code == CodeInvalidToken:
		return challenge(SchemeBearer, func(u string) []string {
			return []string{"error", e.Code, "error_description", description, "resource_metadata", u, "scope", scope}
		})
	}
	// Without credentials there is no error code (RFC 6750 §3.1), and the client
	// chooses the scheme it has a token for (RFC 9449 §7.1).
	return challenge(SchemeBearer, func(u string) []string { return []string{"resource_metadata", u, "scope", scope} }) + ", " +
		challenge(SchemeDPoP, func(u string) []string { return []string{"resource_metadata", u, "scope", scope, "algs", algs} })
}

func challengeValue(scheme string, params ...string) string {
	var parts []string
	for p := range slices.Chunk(params, 2) {
		if p[1] != "" {
			parts = append(parts, p[0]+`="`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(p[1])+`"`)
		}
	}
	return strings.TrimSpace(scheme + " " + strings.Join(parts, ", "))
}

// describe fits a message into the characters RFC 6750 allows.
func describe(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '"':
			return '\''
		case !isDescriptionRune(r):
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
