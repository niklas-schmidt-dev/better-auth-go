package cimd

import (
	"context"
	"net"
)

// SetConnect replaces how connections are made, after an address was chosen.
func (t *Transport) SetConnect(connect func(ctx context.Context, network, address string) (net.Conn, error)) {
	t.http.DialContext = connect
}
