package ciba

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const codeInvalidMetadata = "invalid_client_metadata"

// checkClient is a ClientMetadataExtension.Check.
func (p *Plugin) checkClient(_ context.Context, in oauthprovider.ClientMetadataInput) error {
	if v, given := in.Metadata[memberDetails]; given {
		types, ok := texts(v)
		if !ok || slices.ContainsFunc(types, func(t string) bool { return p.config.Details[t] == nil }) {
			return oauthprovider.Error(http.StatusBadRequest, codeInvalidMetadata, memberDetails+" must list types from authorization_details_types_supported")
		}
	}
	if !slices.Contains(in.Client.GrantTypes, GrantType) {
		return nil
	}
	_, err := p.endpointOf(in.Metadata)
	return err
}

// endpointOf returns where a client wants to be told, or "" if it polls. The error is about
// the metadata.
func (p *Plugin) endpointOf(metadata map[string]any) (string, error) {
	refuse := func(description string) error {
		return oauthprovider.Error(http.StatusBadRequest, codeInvalidMetadata, description)
	}
	text, _ := metadata[memberMode].(string)
	mode := Mode(text)
	if !slices.Contains(p.config.Modes, mode) {
		modes := make([]string, len(p.config.Modes))
		for i, m := range p.config.Modes {
			modes[i] = string(m)
		}
		return "", refuse(memberMode + " must be one of: " + strings.Join(modes, ", "))
	}
	if mode == Poll {
		return "", nil
	}
	endpoint, ok := metadata[memberEndpoint].(string)
	if !ok {
		return "", refuse(memberEndpoint + " is required for ping delivery")
	}
	return endpoint, oauthprovider.CheckDeliveryURI(memberEndpoint, endpoint)
}

// texts returns a list of strings, or false for anything else.
func texts(v any) ([]string, bool) {
	switch v := v.(type) {
	case []string:
		return v, true
	case []any:
		out := make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	}
	return nil, false
}
