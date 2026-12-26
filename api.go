package betterauth

import "reflect"

// API holds the core endpoints, for calls from Go:
//
//	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{...})
//
// Each embedded group lives in the file with its handlers.
type API struct {
	pageAPI
}

func newAPI(a *Auth) *API {
	return &API{
		pageAPI: newPageAPI(a),
	}
}

// endpoints returns every *Endpoint field of v, a pointer to a struct,
// including those of embedded structs.
func endpointsOf(v reflect.Value) []AnyEndpoint {
	var out []AnyEndpoint
	for i := range v.NumField() {
		f, t := v.Field(i), v.Type().Field(i)
		if t.Anonymous && f.Kind() == reflect.Struct {
			out = append(out, endpointsOf(f)...)
			continue
		}
		if !t.IsExported() {
			continue
		}
		if e, ok := f.Interface().(AnyEndpoint); ok && !f.IsNil() {
			out = append(out, e)
		}
	}
	return out
}
