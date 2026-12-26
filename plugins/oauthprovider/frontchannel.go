package oauthprovider

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// frontchannelKey holds the URIs to load after sessions have ended in a request.
type frontchannelKey struct{}

// plainHost leaves out hosts that URLs may have but that mean more in a
// Content-Security-Policy: a semicolon or comma would end the rule, and an asterisk
// stands for any host.
var plainHost = regexp.MustCompile(`^(?:[0-9a-z._-]+|\[[0-9a-f:]+\])(?::[0-9]+)?$`)

// logoutURI is the front-channel logout URI of a client for a session (OpenID Connect
// Front-Channel Logout 1.0 §2). Every client learns which session has ended, whether it
// has asked for it or not.
func (c *Client) logoutURI(issuer, sessionID string) (string, error) {
	u, err := netx.ParseURL(*c.FrontchannelLogoutURI)
	if err != nil {
		return "", err
	}
	if !plainHost.MatchString(u.Host()) {
		return "", errors.New("the page cannot allow frames of the host " + u.Host())
	}
	q := netx.ParseQuery(u.Query)
	q.Set("iss", issuer)
	q.Set("sid", sessionID)
	return u.WithQuery(q.String()).String(), nil
}

// frontchannelScript leaves the page when all frames are loaded, or after three seconds.
// It never changes, so that the policy of the page can allow it by its hash.
const frontchannelScript = `(function () {
	var status = document.querySelector("[data-oidc-logout-state]");
	var redirectUri = status.getAttribute("data-post-logout-redirect-uri");
	var frames = document.querySelectorAll("iframe");
	var pending = frames.length;
	var finished = false;
	function finish() {
		if (finished) return;
		finished = true;
		if (redirectUri) {
			window.location.replace(redirectUri);
			return;
		}
		status.setAttribute("data-oidc-logout-state", "logged-out");
		status.textContent = status.getAttribute("data-logged-out-message");
	}
	function settle() {
		pending -= 1;
		if (pending <= 0) finish();
	}
	for (var i = 0; i < frames.length; i++) {
		frames[i].addEventListener("load", settle);
		frames[i].addEventListener("error", settle);
	}
	setTimeout(finish, 3000);
})();`

var frontchannelPolicy = func() string {
	sum := sha256.Sum256([]byte(frontchannelScript))
	return "; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

// frontchannelPage loads the URIs in hidden frames and then goes to target, or shows
// the message without one. The session has ended already.
func frontchannelPage(uris []string, target, message string) *betterauth.Response {
	var frames, origins strings.Builder
	var seen []string
	for _, uri := range uris {
		frames.WriteString(`<iframe hidden src="` + escape(uri) + `"></iframe>`)
		u, err := netx.ParseURL(uri)
		if err != nil {
			continue
		}
		if origin := u.Origin(); !slices.Contains(seen, origin) {
			seen = append(seen, origin)
			origins.WriteString(" " + origin)
		}
	}
	head, redirect, noScript := "", "", "<p>"+escape(message)+"</p>"
	if target != "" {
		head = `<noscript><meta http-equiv="refresh" content="3;url=` + escape(target) + `"></noscript>`
		redirect = ` data-post-logout-redirect-uri="` + escape(target) + `"`
		noScript = `<a href="` + escape(target) + `">Continue</a>`
	}
	return logoutPage(http.StatusOK, "Signing out", page{
		head: head,
		main: `<p data-oidc-logout-state="pending" data-logged-out-message="` + escape(message) + `"` + redirect +
			`>Signing out of connected applications&hellip;</p><noscript>` + noScript + `</noscript>`,
		end:    frames.String() + "<script>" + frontchannelScript + "</script>",
		policy: strictPolicy + "; frame-src" + origins.String() + frontchannelPolicy,
	})
}
