package betterauth

import "context"

type pageAPI struct {
	OK *Endpoint[None, OKResult]
}

// OKResult is the output of the health check.
type OKResult struct {
	OK bool `json:"ok"`
}

func newPageAPI(*Auth) pageAPI {
	return pageAPI{
		OK: NewEndpoint(Spec{
			Name: "ok", Methods: []string{"GET"}, Path: "/ok",
			Doc: Doc{Description: "Check if the API is working", Hidden: true},
		}, func(context.Context, *Request, *None) (OKResult, error) { return OKResult{OK: true}, nil }),
	}
}
