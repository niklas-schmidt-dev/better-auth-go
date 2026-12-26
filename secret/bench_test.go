package secret

import (
	"bytes"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/alloctest"
)

func benchKeys(tb testing.TB) *Keyring {
	k, err := New(secretA)
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func BenchmarkVerify(b *testing.B) {
	k := benchKeys(b)
	for name, message := range map[string][]byte{"token": bytes.Repeat([]byte("a"), 32), "session cache": bytes.Repeat([]byte("a"), 800)} {
		b.Run(name, func(b *testing.B) {
			signature := k.Sign(message)
			b.ReportAllocs()
			for b.Loop() {
				if !k.Verify(message, signature) {
					b.Fatal("rejected")
				}
			}
		})
	}
}

func TestVerifyAllocations(t *testing.T) {
	k := benchKeys(t)
	token := "a session token of 32 characters"
	signature := k.Sign([]byte(token))
	alloctest.Max(t, 0, func() {
		if !k.Verify([]byte(token), signature) {
			t.Fatal("rejected")
		}
	})
}
