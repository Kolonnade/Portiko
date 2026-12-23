package provider_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kolonnade/Portiko/internal/store"
)

// hopper follows no redirects, so each provider hop can be inspected.
func hopper(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func loc(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.Header.Get("Location")
}

// A completed authorization request issues its code only to the browser that
// signed in. Whoever started the request knows its id but not the completion
// secret, so a callback carrying only the id gets no code: the request is bound
// to the browser, which is what stops a one-click takeover at a site.
func TestCompletionSecretBindsTheRequestToTheBrowser(t *testing.T) {
	h := newHarness(t)
	h.register("victim@example.com") // h.client is the victim's browser
	s := h.newSite("site")

	// The attacker's browser starts the sign-in and gets the /login link.
	atk := hopper(t)
	link := loc(t, atk, s.url+"/auth/login")        // -> /oauth/authorize
	link = loc(t, atk, h.srv.URL+trimHost(h.srv.URL, link)) // -> /login?authRequestID=
	if !strings.Contains(link, "authRequestID=") {
		t.Fatalf("expected a /login link, got %q", link)
	}
	id := mustQuery(t, link, "authRequestID")

	// The victim opens that link in their own browser and silently completes it.
	vc := *h.client
	vc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cb := loc(t, &vc, h.srv.URL+trimHost(h.srv.URL, link)) // -> /oauth/authorize/callback?id=..&completion=..
	if !strings.Contains(cb, "/oauth/authorize/callback") {
		t.Fatalf("completing the request did not reach the callback: %q", cb)
	}
	if mustQuery(t, cb, "completion") == "" {
		t.Fatal("the callback carries no completion secret")
	}

	// The attacker calls the callback with the id alone — the takeover attempt.
	bare := loc(t, atk, h.srv.URL+"/oauth/authorize/callback?id="+url.QueryEscape(id))
	if strings.Contains(bare, "code=") {
		t.Fatalf("the callback issued a code without the completion secret: %q", bare)
	}

	// The victim's own callback (it holds the secret) does yield a code — the
	// legitimate flow still works. The victim here plays the browser that both
	// started and completed; the point is only that the secret is required.
	toRP := loc(t, &vc, h.srv.URL+trimHost(h.srv.URL, cb))
	if !strings.HasPrefix(toRP, s.url) || !strings.Contains(toRP, "code=") {
		t.Fatalf("the browser holding the secret got no code: %q", toRP)
	}
}

// A request that is already completed cannot be completed a second time, by the
// same browser or another: it is not revived, and no second code is minted.
func TestCompletedRequestCannotBeCompletedAgain(t *testing.T) {
	h := newHarness(t)
	h.register("alice@example.com")
	s := h.newSite("site2")

	loc1, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid profile", nil)
	if loc1 == nil {
		t.Fatalf("authorize did not reach the client: %d", resp.StatusCode)
	}
	if loc1.Query().Get("code") == "" {
		t.Fatalf("no code first time: %v", loc1)
	}
	id := firstAuthRequestID(t, h)
	// Hitting /login again for the same, now-completed request must not revive it.
	again := loc(t, h.client, h.srv.URL+"/login?authRequestID="+url.QueryEscape(id))
	if strings.Contains(again, "/oauth/authorize/callback") {
		t.Fatalf("a completed request was completed again: %q", again)
	}
}

func firstAuthRequestID(t *testing.T, h *harness) string {
	t.Helper()
	var id string
	// The most recently completed request.
	if err := h.db.Pool().QueryRow(t.Context(),
		`SELECT id FROM auth_requests WHERE done ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("finding the completed request: %v", err)
	}
	return id
}

func trimHost(host, u string) string {
	if strings.HasPrefix(u, host) {
		return strings.TrimPrefix(u, host)
	}
	return u
}

func mustQuery(t *testing.T, raw, key string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parsing %q: %v", raw, err)
	}
	return u.Query().Get(key)
}

var _ = store.ErrNotFound
