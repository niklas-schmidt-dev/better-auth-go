package scim

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// location returns the URL of a resource.
func location(base string, r *resource, id string) string {
	return resourceURL(base, "/scim/v2"+r.typ.Endpoint+"/"+netx.EscapeComponent(id))
}

func resourceURL(base, path string) string { return strings.TrimSuffix(base, "/") + path }

// writeSelected writes the selected members of a resource, or all of them.
func writeSelected(enc *jsontext.Encoder, selected *jsonx.Object, all any) error {
	if selected != nil {
		return selected.MarshalJSONTo(enc)
	}
	return json.MarshalEncode(enc, all)
}

// readSelected fills a struct from the selected members.
func readSelected(selected *jsonx.Object, v any) error {
	text, err := jsonx.Stringify(selected)
	if err != nil {
		return err
	}
	return jsonx.Unmarshal(text, v)
}

// located sets the headers of a response with one resource.
func located(r *betterauth.Request, status int, location string) {
	h := r.ResponseHeader()
	h.Set("Location", location)
	if status == http.StatusCreated {
		h.Set("Content-Location", location)
		r.SetStatus(status)
	}
}
