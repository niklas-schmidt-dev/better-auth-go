package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// LookupFunc returns the addresses of a host name.
type LookupFunc = func(ctx context.Context, host string) ([]netip.Addr, error)

// ErrUnresolved says that a host has no address or that its lookup has failed
// or not finished. An error that matches it also matches the reason.
var ErrUnresolved = errors.New("the host could not be resolved")

// NotPublicError says that a host is not one that everybody can reach.
type NotPublicError struct {
	Host string
	// Addr is the address that the host has. It is invalid if the host was
	// refused without a lookup.
	Addr netip.Addr
}

func (e *NotPublicError) Error() string {
	if e.Addr.IsValid() {
		return fmt.Sprintf("the host %q has an address that is not public (%s)", e.Host, e.Addr)
	}
	return fmt.Sprintf("the host %q is not public", e.Host)
}

// ResolvePublic returns the addresses of a host in the order of the resolver. It
// fails with a [NotPublicError] if any of them is not public, and with
// [ErrUnresolved] if there is none. An address needs no lookup, and a name like
// localhost is refused without one.
//
// The host is that of a URL. lookup is that of [net.DefaultResolver] if nil.
// ResolvePublic does not wait for it after the end of ctx.
//
// The result says nothing about a later lookup. Connect to one of the addresses,
// not to the name, as [PublicTransport] does.
func ResolvePublic(ctx context.Context, lookup LookupFunc, host string) ([]netip.Addr, error) {
	info := classifyHost(host)
	switch {
	case info.kind != hostPublic:
		return nil, &NotPublicError{Host: host}
	case info.addr.IsValid():
		return []netip.Addr{info.addr}, nil
	case ctx.Err() != nil:
		return nil, unresolved(context.Cause(ctx))
	}
	if lookup == nil {
		lookup = lookupHost
	}
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	done := make(chan answer, 1)
	go func() {
		addrs, err := lookup(ctx, host)
		done <- answer{addrs, err}
	}()
	var a answer
	select {
	case a = <-done:
	case <-ctx.Done():
	}
	switch {
	case ctx.Err() != nil:
		// Not the error of the lookup: it says nothing about the host, since the
		// lookup may have waited for those of others.
		return nil, unresolved(context.Cause(ctx))
	case a.err != nil:
		return nil, unresolved(a.err)
	case len(a.addrs) == 0:
		return nil, unresolved(errors.New("it has no address"))
	}
	for _, addr := range a.addrs {
		if !IsPublicAddr(addr) {
			return nil, &NotPublicError{Host: host, Addr: addr}
		}
	}
	return a.addrs, nil
}

func unresolved(reason error) error { return fmt.Errorf("%w: %w", ErrUnresolved, reason) }

func lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
