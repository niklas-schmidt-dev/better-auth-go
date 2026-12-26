package betterauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServeOK(t *testing.T) {
	t.Parallel()
	a, err := New(t.Context(), Config{BaseURL: "http://localhost:3000", Secret: "0123456789-0123456789-0123456789-abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/api/auth/ok": 200, "/api/auth/ok/": 404, "/api/auth//ok": 404, "/api/auth": 404, "/other": 404} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:3000"+path, nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
		if want == 200 && w.Body.String() != `{"ok":true}` {
			t.Errorf("body %q", w.Body)
		}
	}
	res, err := a.API.OK.Call(context.Background(), None{})
	if err != nil || !res.OK {
		t.Fatal(res, err)
	}
}
