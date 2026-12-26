package cli

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
)

var secretCommand = command{
	name: "secret", summary: "Print a new secret for the server",
	about:   "Print a new secret for the environment of the server. It signs cookies and encrypts\nstored tokens, so keep it, and keep it to yourself.",
	example: "secret >> .env",
	setup: func(*flag.FlagSet) func(context.Context, *run) error {
		return func(_ context.Context, r *run) error {
			if err := r.noArguments(); err != nil {
				return err
			}
			var key [32]byte
			rand.Read(key[:]) // never fails
			r.notef("Add this line to the environment of the server, for example to its .env file:")
			fmt.Fprintf(r.Stdout, "BETTER_AUTH_SECRET=%x\n", key)
			return nil
		}
	},
}
