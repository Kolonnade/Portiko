package provider

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"

	"github.com/Kolonnade/Portiko/internal/store"
	kitprotocol "github.com/Kolonnade/Portiko/protocol"
)

const maxAccounts = store.MaxAccountsPerBrowser

// Deps is everything the router needs.
type Deps struct {
	OpenID    http.Handler
	Discovery *Discovery
	Auth      *Auth
	Login     *Login
	Pages     *Pages
	Health    http.HandlerFunc
	Limiter   *limiter
}

// endpointLimits names each limited endpoint and the budget it gets. The names
// are the limiter's bucket keys, so each endpoint's budget is its own: exhausting
// the one on code requests must not also lock a person out of signing in.
var endpointLimits = map[string]limit{
	"register.start":  codeRequests,
	"register.verify": codeVerifications,
	"login.start":     loginStarts,
	"login.finish":    loginFinishes,
	"login.password":  passwordSignIns,
	"oauth.token":     tokenRequests,
	"signin.event":    signInEvents,
	// Adding an address sends a code to it and checks one, so it gets the same
	// budgets as asking for and submitting a sign-in code.
	"emails.add":    codeRequests,
	"emails.verify": codeVerifications,
}

// Router builds the complete HTTP surface.
func Router(d Deps) http.Handler {
	// Unlimited only when a caller built Deps by hand; every path through
	// provider.New supplies a limiter.
	rl := d.Limiter
	limited := func(name string, address func(*http.Request) string, next http.HandlerFunc) http.HandlerFunc {
		if rl == nil {
			return next
		}
		return rl.wrap(name, endpointLimits[name], address, next)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", d.Health)

	// The protocol itself comes from zitadel/oidc: authorize, token, userinfo,
	// revocation, introspection, end session, discovery and the key set.
	//
	// The token endpoint is limited per IP and nothing else. Its callers are
	// relying parties rather than browsers, they arrive from a handful of
	// addresses, and nothing about a request names an account before the grant is
	// verified — so there is no address to charge, and the budget is loose enough
	// that ordinary traffic never meets it.
	mux.HandleFunc("POST /oauth/token", limited("oauth.token", nil, d.OpenID.ServeHTTP))
	mux.Handle("/oauth/end_session", withBrowserToken(d.OpenID))
	mux.Handle(callbackPath, d.Login.Resume(d.OpenID))
	mux.Handle("/oauth/", d.OpenID)
	mux.Handle("GET /.well-known/openid-configuration", servedOnly(d.OpenID))
	mux.Handle("GET /.well-known/jwks.json", d.OpenID)

	// Discovery sits outside the version middleware on purpose: a client reads
	// it precisely to learn which versions exist.
	mux.HandleFunc("GET "+kitprotocol.WellKnownPath, d.Discovery.Configuration)
	mux.HandleFunc("GET "+kitprotocol.LegacyWellKnownPath, d.Discovery.Configuration)

	api := http.NewServeMux()
	api.HandleFunc("GET /accounts/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"protocol": kitprotocol.Name, "version": NegotiatedVersion(r).String()})
	})
	api.HandleFunc("POST /accounts/v1/register/start", limited("register.start", emailFromBody, d.Auth.StartRegistration))
	api.HandleFunc("POST /accounts/v1/register/verify", limited("register.verify", emailFromBody, d.Auth.VerifyCode))
	// The approval cookie is 256 random bits, so this needs no guessing budget.
	api.HandleFunc("POST /accounts/v1/register/approved", d.Auth.BeginApproved)
	api.HandleFunc("POST /accounts/v1/register/finish", d.Auth.FinishRegistration)
	// The password stands in for the passkey at the end of a verified code, so
	// it needs no budget of its own: the token it carries is single-use.
	api.HandleFunc("POST /accounts/v1/register/password", d.Auth.RegisterPassword)
	api.HandleFunc("GET /accounts/v1/login/start", limited("login.start", emailFromQuery, d.Auth.StartLogin))
	api.HandleFunc("POST /accounts/v1/login/finish", limited("login.finish", nil, d.Auth.FinishLogin))
	api.HandleFunc("POST /accounts/v1/login/password", limited("login.password", emailFromBody, d.Auth.LoginPassword))
	api.HandleFunc("POST /accounts/v1/logout", d.Auth.Logout)
	api.HandleFunc("POST /accounts/v1/logout/all", d.Auth.LogoutAll)
	api.HandleFunc("POST /accounts/v1/default", d.Auth.SetDefault)
	api.HandleFunc("POST /accounts/v1/profile", d.Auth.UpdateProfile)
	api.HandleFunc("GET /accounts/v1/passkeys", d.Auth.ListPasskeys)
	api.HandleFunc("POST /accounts/v1/passkeys/{id}/rename", d.Auth.RenamePasskey)
	api.HandleFunc("POST /accounts/v1/passkeys/{id}/revoke", d.Auth.RevokePasskey)
	api.HandleFunc("GET /accounts/v1/password", d.Auth.GetPassword)
	api.HandleFunc("POST /accounts/v1/password", d.Auth.SetPassword)
	api.HandleFunc("POST /accounts/v1/password/remove", d.Auth.RemovePassword)
	api.HandleFunc("GET /accounts/v1/emails", d.Auth.ListEmails)
	api.HandleFunc("POST /accounts/v1/emails/add", limited("emails.add", emailFromBody, d.Auth.AddEmail))
	api.HandleFunc("POST /accounts/v1/emails/verify", limited("emails.verify", emailFromBody, d.Auth.VerifyEmail))
	api.HandleFunc("POST /accounts/v1/emails/{id}/primary", d.Auth.MakePrimaryEmail)
	api.HandleFunc("POST /accounts/v1/emails/{id}/remove", d.Auth.RemoveEmail)
	api.HandleFunc("GET /accounts/v1/session", d.Auth.Session)
	mux.Handle("/accounts/", d.Auth.keepAlive(VersionMiddleware(api)))

	mux.Handle("GET /login", d.Auth.keepAlive(http.HandlerFunc(d.Login.Start)))
	mux.HandleFunc("POST /login/select", d.Login.Select)

	mux.Handle("GET /signin", d.Auth.keepAlive(http.HandlerFunc(d.Pages.SignIn)))
	mux.Handle("POST /signin/event", d.Auth.keepAlive(limited("signin.event", nil, d.Auth.SignInEvent)))
	mux.HandleFunc("GET /profile", d.Pages.ProfileRedirect)
	mux.HandleFunc("GET /u/{n}/{$}", d.Pages.Home)
	mux.HandleFunc("GET /u/{n}/profile", d.Pages.Profile)
	mux.HandleFunc("GET /passkeys", d.Pages.PasskeysRedirect)
	mux.HandleFunc("GET /u/{n}/passkeys", d.Pages.Passkeys)
	mux.HandleFunc("GET /emails", d.Pages.EmailsRedirect)
	mux.HandleFunc("GET /u/{n}/emails", d.Pages.Emails)
	mux.HandleFunc("GET /{$}", d.Pages.Root)
	return mux
}

// Discovery serves the Portiko configuration document.
type Discovery struct{ cfg *Config }

// Configuration serves the protocol version range. OpenID Connect discovery
// covers everything else and comes from zitadel/oidc.
func (d *Discovery) Configuration(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, kitprotocol.Configuration{
		Protocol:          kitprotocol.Name,
		VersionsSupported: versionStrings(),
		VersionMinimum:    Minimum.String(),
		VersionPreferred:  Preferred.String(),
		Issuer:            d.cfg.Issuer,
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// unserved lists discovery fields zitadel/oidc fills in for features Portiko
// does not provide.
var unserved = []string{"device_authorization_endpoint", "check_session_iframe"}

// promptValues is advertised as prompt_values_supported, which zitadel/oidc's
// discovery leaves out. It lists only the values Login.Start handles; there is
// no consent screen, so consent is not among them.
var promptValues = []string{"none", "login", "select_account", promptCreate}

// servedOnly removes from the OpenID discovery document every endpoint Portiko
// does not serve. A client written against discovery takes an advertised URL at
// its word, so an endpoint appears only in the change that implements it.
func servedOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		var doc map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		for _, k := range unserved {
			delete(doc, k)
		}
		doc["prompt_values_supported"] = promptValues
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(doc)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
}
