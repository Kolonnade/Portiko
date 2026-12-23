package provider_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"github.com/Kolonnade/Portiko/internal/store"
)

// A third-party client must not be able to have a person's sign-in completed
// for it by routing them to the passkey ceremony at /signin, which bypasses the
// first-party check on the /oauth/authorize entry point. The ceremony may sign
// the person in to the provider, but the site's request must not be completed.
func TestThirdPartyRequestIsNotCompletedThroughSignin(t *testing.T) {
	h := newHarness(t)
	h.register("person@example.com") // signed in on this browser
	third := h.newSite("thirdparty", func(c *store.Client) { c.TrustTier = "third_party" })

	// The third party sends the browser through /oauth/authorize. Login.Start
	// already refuses it, but the request row is created; grab its id.
	h.authorize(third.clientID, third.url+"/auth/callback", "openid", nil)
	var id string
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT id FROM auth_requests WHERE client_id = $1 ORDER BY created_at DESC LIMIT 1`,
		third.clientID).Scan(&id); err != nil {
		t.Fatalf("no auth request was stored for the third party: %v", err)
	}

	// The attack: finish a passkey ceremony naming that request, as /signin
	// would. The account is already signed in, so a fresh assertion stands in.
	resp := h.get("/accounts/v1/login/start?email=person@example.com")
	options, err := virtualwebauthn.ParseAssertionOptions(bodyString(t, resp))
	if err != nil {
		t.Fatalf("assertion options: %v", err)
	}
	cred := h.auth.FindAllowedCredential(*options)
	if cred == nil {
		cred = &h.auth.Credentials[0]
	}
	assertion := virtualwebauthn.CreateAssertionResponse(h.rp, h.auth, *cred, *options)
	fin, err := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/login/finish?authRequestID="+url.QueryEscape(id),
		"application/json", strings.NewReader(assertion))
	if err != nil {
		t.Fatalf("login/finish: %v", err)
	}
	body := bodyString(t, fin)
	if fin.StatusCode == http.StatusOK && strings.Contains(body, "/oauth/authorize/callback") {
		t.Fatalf("a third-party request was completed through /signin: %s", body)
	}

	var done bool
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT done FROM auth_requests WHERE id = $1`, id).Scan(&done); err != nil {
		t.Fatal(err)
	}
	if done {
		t.Fatal("the third-party authorization request was marked completed")
	}
}
