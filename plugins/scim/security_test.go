package scim_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// TestManyMembers sends an object that is expensive to order. The body is read
// before the token is checked, so anybody can send one.
func TestManyMembers(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	const n = 50_000
	body := make(object, n)
	for i := range n {
		body[strconv.Itoa(i)] = 1
	}
	begin := time.Now()
	res := f.as("wrong").send(t, http.MethodPost, "/Users", body)
	if took := time.Since(begin); res.Status < 400 || took > 10*time.Second {
		t.Errorf("answered with %d after %s", res.Status, took)
	}
}
