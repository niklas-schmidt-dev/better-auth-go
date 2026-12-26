package passkey

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// rpID returns the domain of the passkeys.
func (p *Plugin) rpID(r *betterauth.Request) string {
	if p.config.RPID != "" {
		return p.config.RPID
	}
	if u, err := netx.ParseURL(r.BaseURL()); err == nil && u.Hostname != "" {
		return u.Hostname
	}
	return "localhost"
}

// origins returns the origins from which a response is accepted. They follow from
// the configuration and never from headers of the request, which would let the
// sender choose them. reported is the origin in the client data. It counts if
// TrustedOrigins lists it by name, so that a frontend on another origin works. A
// wildcard is not enough: it admits hosts whose pages can produce responses for
// the same RP ID.
//
// Without any the error is ErrOriginNotConfigured. No origins and no error mean
// that the reported one is not trusted.
func (p *Plugin) origins(r *betterauth.Request, reported string) ([]string, error) {
	if len(p.config.Origins) > 0 {
		return p.config.Origins, nil
	}
	trusted := reported != "" && r.ListsOrigin(reported)
	if !p.ownOrigins {
		if trusted {
			return []string{reported}, nil
		}
		return nil, nil
	}
	base := r.BaseURL()
	if p.Auth().BaseURL() == "" && p.Auth().Config().DynamicBaseURL == nil {
		base = r.URL() // which does not follow X-Forwarded-Host
	}
	var origins []string
	if u, err := netx.ParseURL(base); err == nil && u.Origin() != "" {
		origins = append(origins, u.Origin())
	}
	if trusted && !slices.Contains(origins, reported) {
		origins = append(origins, reported)
	}
	if len(origins) == 0 {
		p.Auth().Logger().Error("the passkey plugin needs Config.Origins, or a BaseURL of the server")
		return nil, ErrOriginNotConfigured.WithStatus(http.StatusInternalServerError)
	}
	return origins, nil
}

// reportedOrigin returns the origin in the client data of a response, or "".
func reportedOrigin(response map[string]any) string {
	inner, _ := response["response"].(map[string]any)
	encoded, _ := inner["clientDataJSON"].(string)
	raw, err := decodeBase64URL(encoded)
	if err != nil {
		return ""
	}
	v, err := jsonx.Decode(raw)
	if err != nil {
		return ""
	}
	data, _ := v.(map[string]any)
	origin, _ := data["origin"].(string)
	return origin
}

func decodeBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// covers reports whether a wildcard among the allowed hosts admits several hosts
// that share the RP ID.
func covers(d *betterauth.DynamicBaseURLConfig, rpID string) bool {
	if d == nil || rpID == "" {
		return false
	}
	return slices.ContainsFunc(d.AllowedHosts, func(pattern string) bool {
		if _, rest, ok := strings.Cut(pattern, "://"); ok {
			pattern = rest
		}
		host := pattern
		if end := strings.IndexAny(pattern, ":/"); end >= 0 {
			host = pattern[:end]
		}
		wildcard := strings.LastIndexAny(host, "*?")
		if wildcard < 0 {
			return false
		}
		suffix := strings.TrimPrefix(host[wildcard+1:], ".")
		return suffix == "" || suffix == rpID || strings.HasSuffix(suffix, "."+rpID) || strings.HasSuffix(rpID, "."+suffix)
	})
}
