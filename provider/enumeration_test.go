package provider_test

import (
	"encoding/json"
	"net/url"
	"testing"
)

// login/start must look the same for an address with an account and one
// without: an empty allowCredentials either way. A populated list both reveals
// that the address has an account and discloses that account's credential ids.
func TestLoginStartRevealsNothingAboutTheAddress(t *testing.T) {
	h := newHarness(t)
	h.register("has-account@example.com")

	allow := func(email string) int {
		r := h.get("/accounts/v1/login/start?email=" + url.QueryEscape(email))
		defer r.Body.Close()
		var out struct {
			PublicKey struct {
				AllowCredentials []json.RawMessage `json:"allowCredentials"`
			} `json:"publicKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("login/start for %s: %v", email, err)
		}
		return len(out.PublicKey.AllowCredentials)
	}

	if n := allow("has-account@example.com"); n != 0 {
		t.Fatalf("a registered address disclosed %d credential(s); the response must not name any", n)
	}
	if n := allow("no-account@example.com"); n != 0 {
		t.Fatalf("an unregistered address returned %d credential(s)", n)
	}
}

// prompt=none with a login_hint that names no signed-in account must answer
// login_required whether or not the address exists — otherwise a signed-in
// caller learns, from a silent completion, that the hinted address has no
// account here.
func TestPromptNoneLoginHintDoesNotLeakExistence(t *testing.T) {
	h := newHarness(t)
	h.register("me@example.com")    // stays signed in on this browser
	h.register("other@example.com") // same browser; signed out just below
	s := h.newSite("site")

	// Sign "other" out, so the hint names an account that exists but is not
	// signed in here — the case that must look like an address with no account.
	h.post("/accounts/v1/logout", map[string]int{"account": 1}).Body.Close()

	check := func(hint string) string {
		loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid",
			url.Values{"prompt": {"none"}, "login_hint": {hint}})
		if loc == nil {
			t.Fatalf("prompt=none did not redirect to the client: %d", resp.StatusCode)
		}
		if loc.Query().Get("code") != "" {
			t.Fatalf("prompt=none with login_hint=%q completed silently, revealing the account state", hint)
		}
		return loc.Query().Get("error")
	}
	existsNotHere := check("other@example.com")
	doesNotExist := check("ghost@example.com")
	if existsNotHere != "login_required" || doesNotExist != "login_required" {
		t.Fatalf("the two cases must be indistinguishable: exists=%q absent=%q", existsNotHere, doesNotExist)
	}
}
