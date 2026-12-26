package scim

import (
	"context"
	"net/http"
	"net/url"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// ServiceProviderConfig tells directories what the server can do, see RFC 7643,
// section 5.
type ServiceProviderConfig struct {
	Schemas               []string               `json:"schemas"`
	Patch                 Support                `json:"patch"`
	Bulk                  BulkSupport            `json:"bulk"`
	Filter                FilterSupport          `json:"filter"`
	ChangePassword        Support                `json:"changePassword"`
	Sort                  Support                `json:"sort"`
	ETag                  Support                `json:"etag"`
	AuthenticationSchemes []AuthenticationScheme `json:"authenticationSchemes"`
	Meta                  Meta                   `json:"meta"`
}

// Support says whether the server has a feature.
type Support struct {
	Supported bool `json:"supported"`
}

// BulkSupport describes bulk requests.
type BulkSupport struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

// FilterSupport describes filters.
type FilterSupport struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

// AuthenticationScheme is a way for directories to authenticate.
type AuthenticationScheme struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	SpecURI     string `json:"specUri"`
	Type        string `json:"type"`
	Primary     bool   `json:"primary"`
}

// DiscoveryAPI holds the endpoints that describe the server. They are public.
type DiscoveryAPI struct {
	ServiceProviderConfig *betterauth.Endpoint[betterauth.None, *ServiceProviderConfig]
	ListSchemas           *betterauth.Endpoint[betterauth.None, *List[*Schema]]
	GetSchema             *betterauth.Endpoint[SchemaInput, *Schema]
	ListResourceTypes     *betterauth.Endpoint[betterauth.None, *List[*ResourceType]]
	GetResourceType       *betterauth.Endpoint[ResourceTypeInput, *ResourceType]
}

// SchemaInput names a schema by its URI.
type SchemaInput struct {
	SchemaID string `path:"schemaId"`
}

// ResourceTypeInput names a resource type, "User" or "Group".
type ResourceTypeInput struct {
	ResourceTypeID string `path:"resourceTypeId"`
}

// spec returns what the endpoints for directories have in common.
func spec(name, method, path, description string, use ...betterauth.Middleware) betterauth.Spec {
	return betterauth.Spec{
		Name: name, Methods: []string{method}, Path: basePath[:len(basePath)-1] + path, Use: use,
		MediaTypes: []string{"application/json", mediaType},
		Doc:        betterauth.Doc{Description: description, Hidden: true},
	}
}

func newDiscoveryAPI() DiscoveryAPI {
	return DiscoveryAPI{
		ServiceProviderConfig: betterauth.NewEndpoint(
			spec("getSCIMServiceProviderConfig", http.MethodGet, "/ServiceProviderConfig", "Describes the SCIM protocol features supported by this service provider."),
			serviceProviderConfig),
		ListSchemas: betterauth.NewEndpoint(
			spec("getSCIMSchemas", http.MethodGet, "/Schemas", "Lists the resource schemas supported by this SCIM service provider."),
			listSchemas),
		GetSchema: betterauth.NewEndpoint(
			spec("getSCIMSchema", http.MethodGet, "/Schemas/{schemaId}", "Returns one resource schema supported by this SCIM service provider."),
			getSchema),
		ListResourceTypes: betterauth.NewEndpoint(
			spec("getSCIMResourceTypes", http.MethodGet, "/ResourceTypes", "Lists the resource types supported by this SCIM service provider."),
			listResourceTypes),
		GetResourceType: betterauth.NewEndpoint(
			spec("getSCIMResourceType", http.MethodGet, "/ResourceTypes/{resourceTypeId}", "Returns one resource type supported by this SCIM service provider."),
			getResourceType),
	}
}

func serviceProviderConfig(_ context.Context, r *betterauth.Request, _ *betterauth.None) (*ServiceProviderConfig, error) {
	return &ServiceProviderConfig{
		Schemas: []string{configSchema},
		Patch:   Support{Supported: true},
		Filter:  FilterSupport{Supported: true, MaxResults: maxPageSize},
		AuthenticationSchemes: []AuthenticationScheme{{
			Name: "OAuth Bearer Token", Description: "Authentication using a bearer token in the Authorization header.",
			SpecURI: "https://www.rfc-editor.org/info/rfc6750", Type: "oauthbearertoken", Primary: true,
		}},
		Meta: Meta{ResourceType: "ServiceProviderConfig", Location: "/scim/v2/ServiceProviderConfig"}.at(r),
	}, nil
}

// at returns the metadata with a location below the base URL of the request.
func (m Meta) at(r *betterauth.Request) Meta {
	m.Location = resourceURL(r.BaseURL(), m.Location)
	return m
}

func (s Schema) at(r *betterauth.Request) *Schema {
	s.Meta = s.Meta.at(r)
	return &s
}

func (t ResourceType) at(r *betterauth.Request) *ResourceType {
	t.Meta = t.Meta.at(r)
	return &t
}

func listSchemas(_ context.Context, r *betterauth.Request, _ *betterauth.None) (*List[*Schema], error) {
	list := make([]*Schema, len(schemas))
	for i, s := range schemas {
		list[i] = s.at(r)
	}
	return newList(list, len(list), 1), nil
}

func getSchema(_ context.Context, r *betterauth.Request, in *SchemaInput) (*Schema, error) {
	// Some clients escape the colons of the URI.
	id, err := url.PathUnescape(in.SchemaID)
	if err != nil {
		id = in.SchemaID
	}
	i := slices.IndexFunc(schemas, func(s *Schema) bool { return s.ID == id })
	if i < 0 {
		return nil, notFound("Schema not found")
	}
	return schemas[i].at(r), nil
}

func listResourceTypes(_ context.Context, r *betterauth.Request, _ *betterauth.None) (*List[*ResourceType], error) {
	list := make([]*ResourceType, len(resources))
	for i, res := range resources {
		list[i] = res.typ.at(r)
	}
	return newList(list, len(list), 1), nil
}

func getResourceType(_ context.Context, r *betterauth.Request, in *ResourceTypeInput) (*ResourceType, error) {
	i := slices.IndexFunc(resources, func(res *resource) bool { return res.typ.ID == in.ResourceTypeID })
	if i < 0 {
		return nil, notFound("Resource type not found")
	}
	return resources[i].typ.at(r), nil
}
