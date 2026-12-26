package betterauth

import "context"

func (a *Auth) setupLimiter() error { return nil }

// rateLimit returns the response for a client that sent too many requests, or
// nil.
func (a *Auth) rateLimit(ctx context.Context, r *Request) (*Response, error) { return nil, nil }
