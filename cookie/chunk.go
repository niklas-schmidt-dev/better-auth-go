package cookie

import (
	"errors"
	"slices"
	"strconv"
)

const (
	// maxSize keeps a whole cookie below the lowest browser limit, about 4093
	// bytes in Safari, with some room for proxies that add attributes.
	maxSize   = 4050
	maxChunks = 100
)

// ErrTooLarge reports a value that does not fit in 100 cookies.
var ErrTooLarge = errors.New("cookie: value is too large even after chunking")

// Split returns the cookies that store c. A value too large for one cookie is
// spread over name.0, name.1 and so on. The result also expires what the
// request still holds under these names and c no longer uses.
//
// The value must need no percent-encoding, like base64url or a JWT: sizes are
// those of the plain value.
//
// With [ErrTooLarge] the result is not empty but consists of the expirations,
// which should be sent, or the browser would keep an outdated value.
func (c Cookie) Split(request Jar) ([]Cookie, error) {
	cookies := c.ExpireChunks(request)

	// Sizing with the longest possible chunk name fits every chunk.
	probe := c
	probe.Name, probe.Value = c.Name+"."+strconv.Itoa(maxChunks-1), ""
	empty, err := probe.Encode()
	if err != nil {
		return nil, err
	}
	size := maxSize - len(empty)
	if size <= 0 || len(c.Value) > size*maxChunks {
		return cookies, ErrTooLarge
	}
	if len(c.Value) <= size {
		return replace(cookies, c), nil
	}
	for i, rest := 0, c.Value; rest != ""; i++ {
		chunk := c
		chunk.Name, chunk.Value = c.Name+"."+strconv.Itoa(i), rest[:min(size, len(rest))]
		cookies = replace(cookies, chunk)
		rest = rest[len(chunk.Value):]
	}
	return cookies, nil
}

// ExpireChunks returns the cookies that delete everything the request holds
// under c's name, chunks included.
func (c Cookie) ExpireChunks(request Jar) []Cookie {
	var cookies []Cookie
	for name := range request.All() {
		if name != c.Name {
			if base, _, _ := cutLast(name, "."); base != c.Name || chunkIndex(name) < 0 {
				continue
			}
		}
		expired := c.Expired()
		expired.Name = name
		cookies = append(cookies, expired)
	}
	return cookies
}

func replace(cookies []Cookie, c Cookie) []Cookie {
	if i := slices.IndexFunc(cookies, func(have Cookie) bool { return have.Name == c.Name }); i >= 0 {
		cookies[i] = c
		return cookies
	}
	return append(cookies, c)
}
