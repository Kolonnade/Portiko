package rp_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Portiko/rp"
	"github.com/Kolonnade/Portiko/rp/session"
)

func newCookieClient(t *testing.T, insecure, host bool) (*rp.Client, *session.MemoryStore) {
	t.Helper()
	store := session.NewMemoryStore()
	c, err := rp.New(context.Background(), rp.Config{
		Issuer: newFakeIssuer(t, http.StatusOK).srv.URL, ClientID: "site", ClientSecret: "s",
		RedirectURL: "https://site.test/auth/callback", Sessions: store,
		Insecure: insecure, HostCookies: host, CookieKey: bytes.Repeat([]byte("k"), 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, store
}

// The names change only with HostCookies over HTTPS, and a __Host- cookie has
// the attributes without which browsers refuse it.
func TestCookieNames(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		insecure, host, want bool
	}{
		{"default", false, false, false}, {"host", false, true, true},
		{"insecure", true, false, false}, {"insecure host", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newCookieClient(t, tc.insecure, tc.host)
			prefix := ""
			if tc.want {
				prefix = "__Host-"
			}
			login, logout := httptest.NewRecorder(), httptest.NewRecorder()
			c.LoginHandler().ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
			c.LogoutHandler().ServeHTTP(logout, httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
			var got []*http.Cookie
			for _, ck := range append(login.Result().Cookies(), logout.Result().Cookies()...) {
				// The OpenID library's own, checked only after the flow cookie.
				if ck.Name != "state" && ck.Name != "pkce" {
					got = append(got, ck)
				}
			}
			if len(got) != 2 || got[0].Name != prefix+"portiko_rp_flow" || got[1].Name != prefix+session.CookieName {
				t.Fatalf("cookies = %v", got)
			}
			for _, ck := range got {
				if strings.HasPrefix(ck.Name, "__Host-") && (!ck.Secure || ck.Path != "/" || ck.Domain != "") {
					t.Errorf("browsers would refuse %s", ck.Raw)
				}
			}
		})
	}
}

// With HostCookies a cookie of the plain name, which another subdomain can set,
// neither signs anyone in nor carries a sign-in.
func TestHostCookiesIgnorePlainNames(t *testing.T) {
	c, store := newCookieClient(t, false, true)
	s := &session.Session{ID: "planted", Subject: "attacker",
		AccessExpiry: time.Now().Add(time.Hour), ExpiresAt: time.Now().Add(time.Hour)}
	if err := store.Put(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	visit := func(name string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: name, Value: s.ID})
		rec := httptest.NewRecorder()
		c.RequireUserAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})).ServeHTTP(rec, req)
		return rec.Code
	}
	if code := visit(session.CookieName); code != http.StatusUnauthorized {
		t.Errorf("plain session cookie: %d, want 401", code)
	}
	if code := visit(session.HostCookieName); code != http.StatusOK {
		t.Errorf("__Host- session cookie: %d, want 200", code)
	}

	rec := httptest.NewRecorder()
	c.LoginHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	state := authorizeRedirect(t, rec).Get("state")
	flow := rec.Result().Cookies()[0]
	plain := *flow
	plain.Name = "portiko_rp_flow"
	if got := callbackWithError(c.CallbackHandler(), &plain, state); got.Code != http.StatusBadRequest {
		t.Errorf("plain flow cookie: %d, want 400", got.Code)
	}
	if got := callbackWithError(c.CallbackHandler(), flow, state); got.Code != http.StatusFound {
		t.Errorf("__Host- flow cookie: %d, want the sign-in to go on", got.Code)
	}
}
