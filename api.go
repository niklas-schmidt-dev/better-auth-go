package betterauth

import "reflect"

// API holds the core endpoints, for calls from Go:
//
//	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{...})
//
// Each embedded group lives in the file with its handlers.
type API struct {
	pageAPI
	signUpAPI
	signInAPI
	socialAPI
	accountAPI
	passwordAPI
	emailVerificationAPI
	userAPI
	sessionAPI
	signOutAPI
}

func newAPI(a *Auth) *API {
	return &API{
		pageAPI:              newPageAPI(a),
		signUpAPI:            newSignUpAPI(a),
		signInAPI:            newSignInAPI(a),
		socialAPI:            newSocialAPI(a),
		accountAPI:           newAccountAPI(a),
		passwordAPI:          newPasswordAPI(a),
		emailVerificationAPI: newEmailVerificationAPI(a),
		userAPI:              newUserAPI(a),
		sessionAPI:           newSessionAPI(a),
		signOutAPI:           newSignOutAPI(a),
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
