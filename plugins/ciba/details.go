package ciba

import (
	"context"
	"errors"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const codeInvalidDetails = "invalid_authorization_details"

// maxDetails is the length of authorization_details in a URL, where the consent page gets
// them.
const maxDetails = 4096

func invalidDetails() error { return refuse(codeInvalidDetails, ErrInvalidDetails) }

// DetailsParam is an authorization_details parameter (RFC 9396 §2): JSON as text.
type DetailsParam string

// Validate implements bind.Validator.
func (d DetailsParam) Validate() error {
	if len(netx.EscapeComponent(string(d))) > maxDetails {
		return errors.New("Invalid input")
	}
	return nil
}

// parse returns the details, of which there has to be one.
func (d DetailsParam) parse() ([]oauthprovider.Detail, error) {
	tree, err := jsonx.Decode([]byte(d))
	if err != nil {
		return nil, invalidDetails()
	}
	details, ok := decodeDetails(tree)
	if !ok || len(details) == 0 {
		return nil, invalidDetails()
	}
	return details, nil
}

// decodeDetails checks the members that all types have in common.
func decodeDetails(tree any) ([]oauthprovider.Detail, bool) {
	list, ok := tree.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		for _, name := range []string{"type", "identifier"} {
			v, given := m[name]
			if _, ok := v.(string); given && !ok || !given && name == "type" {
				return nil, false
			}
		}
		for _, name := range []string{"locations", "actions", "datatypes", "privileges"} {
			if v, given := m[name]; given {
				if _, ok := texts(v); !ok {
					return nil, false
				}
			}
		}
	}
	b, err := jsonx.Marshal(list)
	if err != nil {
		return nil, false
	}
	details := []oauthprovider.Detail{}
	return details, jsonx.Unmarshal(b, &details) == nil
}

// checkDetails asks the functions of the configuration. allowed are the types the client
// may use here, or nil for all.
func (p *Plugin) checkDetails(ctx context.Context, c *oauthprovider.Client, details []oauthprovider.Detail, allowed []string) error {
	for _, d := range details {
		check := p.config.Details[d.Type]
		if check == nil || allowed != nil && !slices.Contains(allowed, d.Type) {
			return invalidDetails()
		}
		ok, err := check(ctx, DetailInput{Detail: d, Client: c})
		if err != nil {
			return err
		}
		if !ok {
			return invalidDetails()
		}
	}
	return nil
}

// encodeDetails returns the column of a request, or nil without any.
func encodeDetails(details []oauthprovider.Detail) (*string, error) {
	if len(details) == 0 {
		return nil, nil
	}
	b, err := jsonx.Marshal(details)
	text := string(b)
	return &text, err
}

// Details are those of a [Decision].
type Details []oauthprovider.Detail

// UnmarshalValue implements bind.Unmarshaler.
func (d *Details) UnmarshalValue(v any) error {
	details, ok := decodeDetails(v)
	if !ok {
		return errors.New("Invalid input")
	}
	*d = details
	return nil
}

// JSONSchema implements bind.Schemaer.
func (Details) JSONSchema() *bind.Schema {
	return &bind.Schema{Type: bind.Types{"array"}, Items: &bind.Schema{
		Type: bind.Types{"object"}, Properties: bind.Properties{{Name: "type", Schema: &bind.Schema{Type: bind.Types{"string"}}}},
		Required: []string{"type"}, AdditionalProperties: &bind.Schema{},
	}}
}
