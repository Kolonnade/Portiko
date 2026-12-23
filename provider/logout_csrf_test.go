package provider_test

import (
	"net/http"
	"strings"
	"testing"
)

// A cross-site page must not be able to post sign-out (or switch-default) on a
// person's behalf. These endpoints accept a form body, which a cross-site page
// can submit without a CORS preflight, so they need an origin check of their
// own; the cookie is SameSite=Lax besides.
func TestFormPostEndpointsRefuseCrossSite(t *testing.T) {
	h := newHarness(t)
	h.register("user@example.com")

	post := func(path string, set func(*http.Request)) *http.Response {
		req, err := http.NewRequest(http.MethodPost, h.srv.URL+h.prefix+path, strings.NewReader("account=0"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		set(req)
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	clearsCookie := func(r *http.Response) bool {
		for _, c := range r.Header.Values("Set-Cookie") {
			if strings.HasPrefix(c, "accounts_sso=;") || strings.Contains(c, "accounts_sso=; ") {
				return true
			}
		}
		return false
	}

	for _, p := range []string{"/accounts/v1/logout", "/accounts/v1/logout/all", "/accounts/v1/default"} {
		// A browser marks a cross-site POST; it must be refused and change nothing.
		r := post(p, func(req *http.Request) { req.Header.Set("Sec-Fetch-Site", "cross-site") })
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("%s with Sec-Fetch-Site: cross-site = %d, want 403", p, r.StatusCode)
		}
		if clearsCookie(r) {
			t.Errorf("%s cleared the session cookie on a cross-site post", p)
		}
		r.Body.Close()

		// An older browser sends no Sec-Fetch-Site but does send a foreign Origin.
		r = post(p, func(req *http.Request) { req.Header.Set("Origin", "https://evil.example") })
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("%s with a foreign Origin = %d, want 403", p, r.StatusCode)
		}
		r.Body.Close()
	}

	// A same-origin form post (the account page's own button) still works.
	r := post("/accounts/v1/default", func(req *http.Request) { req.Header.Set("Origin", h.srv.URL) })
	if r.StatusCode >= 400 {
		t.Errorf("a same-origin default post was refused: %d", r.StatusCode)
	}
	r.Body.Close()

	// A native caller that sends neither header is allowed through.
	r = post("/accounts/v1/default", func(*http.Request) {})
	if r.StatusCode == http.StatusForbidden {
		t.Error("a native caller with no browser-fetch metadata was refused")
	}
	r.Body.Close()
}
