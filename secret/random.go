package secret

import "crypto/rand"

// Character sets for [RandomStringFrom].
const (
	Lower        = "abcdefghijklmnopqrstuvwxyz"
	Upper        = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Digits       = "0123456789"
	Alphanumeric = Lower + Upper + Digits
)

const urlSafe = Lower + Digits + Upper + "-_"

// RandomString returns n random characters from a-z, A-Z, 0-9, "-" and "_",
// six bits of entropy each.
func RandomString(n int) string { return RandomStringFrom(n, urlSafe) }

// RandomStringFrom returns n characters drawn uniformly from alphabet, which
// holds 2 to 256 distinct ASCII characters. It panics when n is not positive,
// because an empty token would match an empty input.
func RandomStringFrom(n int, alphabet string) string {
	if n <= 0 {
		panic("secret: length must be a positive integer")
	}
	if len(alphabet) < 2 || len(alphabet) > 256 {
		panic("secret: alphabet must have 2 to 256 characters")
	}
	// Bytes at or above the largest multiple of the alphabet size are thrown
	// away, since they would favor its first characters.
	limit := 256 - 256%len(alphabet)
	out := make([]byte, 0, n)
	buf := make([]byte, n+n/2+8)
	for {
		rand.Read(buf)
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			if out = append(out, alphabet[int(b)%len(alphabet)]); len(out) == n {
				return string(out)
			}
		}
	}
}
