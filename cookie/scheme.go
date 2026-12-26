package cookie

import (
	"cmp"
	"net/http"
	"time"
)

// Scheme names the cookies of a server and gives them their default
// attributes: HttpOnly, SameSite=Lax and Path=/.
type Scheme struct {
	// Prefix defaults to "better-auth".
	Prefix string
	// Secure sets the attribute and prepends __Secure- to every name.
	Secure bool
	// Domain shares the cookies with subdomains. Empty means host-only.
	Domain string
	// Customize may change a cookie. The key is the name without any prefix,
	// such as "session_token". c.Name still lacks __Secure-.
	Customize func(key string, c *Cookie)
}

// New returns the cookie for key, without a value. A maxAge of zero makes it a
// session cookie.
func (s Scheme) New(key string, maxAge time.Duration) Cookie {
	c := Cookie{
		Name: cmp.Or(s.Prefix, "better-auth") + "." + key,
		Attributes: Attributes{
			Domain:   s.Domain,
			Path:     "/",
			MaxAge:   maxAge,
			HTTPOnly: true,
			Secure:   s.Secure,
			SameSite: http.SameSiteLaxMode,
		},
	}
	if s.Customize != nil {
		s.Customize(key, &c)
	}
	if s.Secure {
		c.Name = SecurePrefix + c.Name
	}
	return c
}
