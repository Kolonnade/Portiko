package provider_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/Kolonnade/Portiko/internal/keys"
	"github.com/Kolonnade/Portiko/internal/store"
	"github.com/Kolonnade/Portiko/provider"
	"github.com/Kolonnade/Portiko/rp"
	"github.com/Kolonnade/Portiko/rp/session"
	"github.com/Kolonnade/Portiko/verify"
)

func testDatabaseURL() string {
	if v := os.Getenv("TEST_DATABASE_URL"); v != "" {
		return v
	}
	return "postgres://localhost:5432/portiko_test?sslmode=disable"
}

var (
	schemaOnce sync.Once
	schemaErr  error
)

// resetSchema applies every migration to an empty schema, once per test run.
// Tests skip, rather than fail, when there is no database to run against.
func resetSchema(t *testing.T) {
	t.Helper()
	schemaOnce.Do(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, testDatabaseURL())
		if err != nil {
			schemaErr = err
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"); err != nil {
			schemaErr = err
			return
		}
		_, schemaErr = provider.Migrate(ctx, testDatabaseURL())
	})
	if schemaErr != nil {
		t.Skipf("test database unavailable (%v); createdb portiko_test", schemaErr)
	}
}

type harness struct {
	t   *testing.T
	srv *httptest.Server
	p   *provider.Provider
	db  *store.DB
	cfg *provider.Config
	// handler is swappable so a test can restart the provider against the same
	// database on the same URL, which is what a service restart looks like.
	handler    atomic.Value
	client     *http.Client
	mail       *fakeMailer
	rp         virtualwebauthn.RelyingParty
	auth       virtualwebauthn.Authenticator
	tokenCalls atomic.Int32
	prefix     string // issuer path prefix, "" at the root
}

func newHarness(t *testing.T) *harness { t.Helper(); return newHarnessAt(t, "") }

// newHarnessAt serves the provider under an issuer path prefix such as "/id",
// mounted on the host's mux the way an embedding site does. Every harness
// request goes to the prefixed URL.
func newHarnessAt(t *testing.T, prefix string) *harness {
	t.Helper()
	resetSchema(t)

	srv := httptest.NewUnstartedServer(nil)
	origin := "http://" + srv.Listener.Addr().String()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	t.Setenv("ISSUER", origin+prefix)
	t.Setenv("DATABASE_URL", testDatabaseURL())
	t.Setenv("WEBAUTHN_RP_ID", "localhost")
	t.Setenv("WEBAUTHN_RP_ORIGINS", origin)
	t.Setenv("SERVICE_NAME", "Test Accounts")
	t.Setenv("DEV_INSECURE", "true")
	t.Setenv("CRYPTO_KEY", hex.EncodeToString(key))

	cfg, err := provider.LoadConfig()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	ctx := context.Background()
	if pre, err := store.Open(ctx, cfg.DatabaseURL); err == nil {
		_, err := pre.Pool().Exec(ctx, `TRUNCATE users, identifiers, passkey_credentials, webauthn_challenges,
			pending_registrations, sso_sessions, browsers, oauth_clients, auth_requests, refresh_tokens,
			auth_audit, signing_keys, rate_counters RESTART IDENTITY CASCADE`)
		pre.Close()
		if err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	mail := &fakeMailer{}
	p, err := provider.New(ctx, cfg, provider.Options{Mailer: mail})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	h := &harness{t: t, srv: srv, p: p, db: p.DB(), cfg: cfg, mail: mail, prefix: prefix}
	h.handler.Store(p.Handler())
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == prefix+"/oauth/token" {
			h.tokenCalls.Add(1)
		}
		h.handler.Load().(http.Handler).ServeHTTP(w, r)
	})
	if prefix == "" {
		srv.Config.Handler = serve
	} else {
		mux := http.NewServeMux()
		mux.Handle(prefix+"/", serve)
		srv.Config.Handler = mux
	}
	srv.Start()
	t.Cleanup(func() { srv.Close(); p.Close() })

	jar, _ := cookiejar.New(nil)
	h.client = &http.Client{Jar: jar, Timeout: 10 * time.Second}
	h.rp = virtualwebauthn.RelyingParty{Name: "Test Accounts", ID: "localhost", Origin: origin}
	// Backup Eligible and Backup State both set: an iCloud Keychain-style synced
	// passkey, the case that enrolled and then failed every login in ShortLinks.
	h.auth = virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
		BackupEligible: true, BackupState: true,
	})
	return h
}

// fakeMailer records what the provider asked to be sent instead of sending it.
//
// Recording rather than silently discarding: "no notice was sent" and "a notice
// was sent to the wrong address" look identical to a mailer that drops
// everything, and the second is the bug this exists to catch.
// fakeMailer names only exported types, so it also proves an importer outside
// the module can implement provider.Mailer.
var _ provider.Mailer = (*fakeMailer)(nil)

type fakeMailer struct {
	mu        sync.Mutex
	codes     []string
	sent      []sentNotice
	changes   []sentChange
	passwords []sentPassword
}

type sentPassword struct {
	to     string
	notice provider.PasswordNotice
}

func (m *fakeMailer) SendPasswordChanged(to string, n provider.PasswordNotice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passwords = append(m.passwords, sentPassword{to: to, notice: n})
	return nil
}

func (m *fakeMailer) passwordNotices() []sentPassword {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentPassword(nil), m.passwords...)
}

type sentChange struct {
	to     string
	notice provider.EmailNotice
}

func (m *fakeMailer) SendEmailChanged(to string, n provider.EmailNotice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changes = append(m.changes, sentChange{to: to, notice: n})
	return nil
}

func (m *fakeMailer) emailChanges() []sentChange {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentChange(nil), m.changes...)
}

type sentNotice struct {
	to     string
	notice provider.PasskeyNotice
}

func (m *fakeMailer) SendCode(to, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes = append(m.codes, to)
	return nil
}

func (m *fakeMailer) SendPasskeyAdded(to string, n provider.PasskeyNotice) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentNotice{to: to, notice: n})
	return nil
}

func (m *fakeMailer) notices() []sentNotice {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentNotice(nil), m.sent...)
}

// auditRows returns the audit trail's rows for one action, oldest first.
func (h *harness) auditRows(action string) []auditRow {
	h.t.Helper()
	rows, err := h.db.Pool().Query(context.Background(),
		`SELECT COALESCE(ip::text, ''), COALESCE(user_agent, ''), COALESCE(detail::text, '')
		   FROM auth_audit WHERE action = $1 ORDER BY id`, action)
	if err != nil {
		h.t.Fatalf("reading the audit trail: %v", err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.ip, &r.userAgent, &r.detail); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

type auditRow struct{ ip, userAgent, detail string }

func (h *harness) post(path string, body any) *http.Response {
	h.t.Helper()
	blob, _ := json.Marshal(body)
	resp, err := h.client.Post(h.srv.URL+h.prefix+path, "application/json", bytes.NewReader(blob))
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func (h *harness) get(path string) *http.Response {
	h.t.Helper()
	resp, err := h.client.Get(h.srv.URL + h.prefix + path)
	if err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func bodyString(t *testing.T, r *http.Response) string {
	t.Helper()
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func (h *harness) latestCode(email string) string {
	h.t.Helper()
	var code string
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT code FROM pending_registrations WHERE email = $1 ORDER BY id DESC LIMIT 1`,
		store.NormalizeEmail(email)).Scan(&code); err != nil {
		h.t.Fatalf("reading the pending code: %v", err)
	}
	return code
}

// register enrolls a new account and signs it in on the harness's browser. It
// returns the account number the browser gave it.
func (h *harness) register(email string) int {
	h.t.Helper()
	start := map[string]string{"email": email, "bootstrap_code": h.cfg.BootstrapCode}
	if resp := h.post("/accounts/v1/register/start", start); resp.StatusCode != http.StatusAccepted {
		h.t.Fatalf("register/start: %s", bodyString(h.t, resp))
	}
	resp := h.post("/accounts/v1/register/verify", map[string]string{"email": email, "code": h.latestCode(email)})
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("register/verify: %d %s", resp.StatusCode, bodyString(h.t, resp))
	}
	var verified struct {
		CreationOptions json.RawMessage `json:"creation_options"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&verified)
	resp.Body.Close()

	options, err := virtualwebauthn.ParseAttestationOptions(string(verified.CreationOptions))
	if err != nil {
		h.t.Fatalf("parsing attestation options: %v", err)
	}
	credential := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	attestation := virtualwebauthn.CreateAttestationResponse(h.rp, h.auth, credential, *options)
	fin, err := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/register/finish", "application/json", strings.NewReader(attestation))
	if err != nil {
		h.t.Fatalf("register/finish: %v", err)
	}
	if fin.StatusCode != http.StatusOK {
		h.t.Fatalf("register/finish: %d %s", fin.StatusCode, bodyString(h.t, fin))
	}
	var out struct {
		Account int `json:"account"`
	}
	_ = json.NewDecoder(fin.Body).Decode(&out)
	fin.Body.Close()
	h.auth.AddCredential(credential)
	return out.Account
}

func (h *harness) login(email string) *http.Response {
	h.t.Helper()
	path := "/accounts/v1/login/start"
	if email != "" {
		path += "?email=" + url.QueryEscape(email)
	}
	resp := h.get(path)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	options, err := virtualwebauthn.ParseAssertionOptions(string(raw))
	if err != nil {
		h.t.Fatalf("parsing assertion options: %v", err)
	}
	credential := h.auth.FindAllowedCredential(*options)
	if credential == nil {
		credential = &h.auth.Credentials[0]
	}
	assertion := virtualwebauthn.CreateAssertionResponse(h.rp, h.auth, *credential, *options)
	fin, err := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/login/finish", "application/json", strings.NewReader(assertion))
	if err != nil {
		h.t.Fatalf("login/finish: %v", err)
	}
	return fin
}

func (h *harness) subjectOf(email string) string {
	h.t.Helper()
	u, err := h.db.ByIdentifier(context.Background(), "email", email)
	if err != nil {
		h.t.Fatalf("subject of %s: %v", email, err)
	}
	return u.Subject
}

// reload restarts the provider against the same database, on the same URL.
//
// The key ring is read once at startup, so a rotation driven through the store is
// not served until this happens. That is the operational fact the rotation
// runbook is built around, and a test that reached into the live ring instead
// would prove something no operator can rely on.
func (h *harness) reload() {
	h.t.Helper()
	cfg, err := provider.LoadConfig()
	if err != nil {
		h.t.Fatalf("reload: config: %v", err)
	}
	p, err := provider.New(context.Background(), cfg, provider.Options{Mailer: h.mail})
	if err != nil {
		h.t.Fatalf("reload: provider: %v", err)
	}
	h.t.Cleanup(p.Close)
	h.handler.Store(p.Handler())
	h.p, h.db, h.cfg = p, p.DB(), cfg
}

// sealer is the sealer the running provider reads its keys with.
func (h *harness) sealer() keys.Sealer {
	return keys.SealerFor(h.cfg.CryptoKey, h.cfg.DevInsecure)
}

// kidOf returns the key id a token was signed with.
func kidOf(t *testing.T, jwt string) string {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	if header.KID == "" {
		t.Fatalf("token header carries no kid: %s", raw)
	}
	return header.KID
}

// verifiesNow checks a token the way a relying party does: fetch the published
// key set now, find the key by id, check the signature. A fresh KeySet each time,
// so the answer is about what the provider publishes at this moment rather than
// what was cached earlier.
func (h *harness) verifiesNow(token, clientID string) error {
	h.t.Helper()
	set := verify.NewKeySet(h.srv.URL+"/.well-known/jwks.json", nil)
	set.SetMinInterval(0)
	_, err := verify.AccessToken(context.Background(), token, verify.Options{
		Issuer: h.srv.URL, Audience: clientID, Keys: set, Leeway: time.Minute,
	})
	return err
}

// accessToken signs the harness's browser in at a site and returns the access
// token the site receives.
func (h *harness) accessToken(s *site) string {
	h.t.Helper()
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid profile", nil)
	if loc == nil {
		h.t.Fatalf("authorize did not reach the client: %d", resp.StatusCode)
	}
	code := loc.Query().Get("code")
	if code == "" {
		h.t.Fatalf("authorize returned no code: %s", loc)
	}
	return h.redeemCode(s, code)["access_token"].(string)
}

// ringKID is the id of the key the provider is currently signing with.
func (h *harness) ringKID(t *testing.T) string {
	t.Helper()
	var kid string
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT kid FROM signing_keys WHERE state = 'active'`).Scan(&kid); err != nil {
		t.Fatal(err)
	}
	return kid
}

// ------------------------------------------------------------------ sites

type site struct {
	url      string
	sessions *session.MemoryStore
	secret   string
	clientID string
	// afterToken, when set, runs once the provider has answered the site's
	// token request and before the site has seen the answer.
	afterToken atomic.Pointer[func()]
}

// RoundTrip is the site's own connection to the provider.
func (s *site) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if f := s.afterToken.Load(); f != nil && strings.HasSuffix(r.URL.Path, "/oauth/token") {
		(*f)()
	}
	return resp, err
}

// newSite starts a real Portiko relying party registered with the provider.
func (h *harness) newSite(clientID string, edit ...func(*store.Client)) *site {
	h.t.Helper()
	return h.newSiteWith(clientID, func(m *session.MemoryStore) session.Store { return m }, edit...)
}

// newSiteWith is newSite with the store the relying party sees made by wrap.
func (h *harness) newSiteWith(clientID string, wrap func(*session.MemoryStore) session.Store, edit ...func(*store.Client)) *site {
	h.t.Helper()
	ctx := context.Background()
	srv := httptest.NewUnstartedServer(nil)
	u := "http://" + srv.Listener.Addr().String()
	c := store.Client{
		ClientID: clientID, Audience: u, DisplayName: clientID,
		RedirectURIs: []string{u + "/auth/callback"}, TrustTier: "first_party",
		AllowedScopes: []string{"openid", "profile", "offline_access"},
	}
	for _, e := range edit {
		e(&c)
	}
	s := &site{url: u, sessions: session.NewMemoryStore(), secret: "s", clientID: clientID}
	if err := h.db.UpsertClient(ctx, c, s.secret); err != nil {
		h.t.Fatal(err)
	}
	kit, err := rp.New(ctx, rp.Config{
		Issuer: h.srv.URL, ClientID: clientID, ClientSecret: s.secret,
		RedirectURL: u + "/auth/callback", Sessions: wrap(s.sessions),
		HTTPClient: &http.Client{Transport: s, Timeout: 10 * time.Second},
		Scopes:     []string{"profile"}, Insecure: true, CookieKey: bytes.Repeat([]byte("k"), 32),
	})
	if err != nil {
		h.t.Fatalf("relying party: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /auth/login", kit.LoginHandler())
	mux.Handle("GET /auth/callback", kit.CallbackHandler())
	mux.Handle("POST /auth/backchannel-logout", kit.BackchannelLogoutHandler())
	mux.Handle("POST /auth/events", kit.EventsHandler())
	mux.Handle("GET /api/me", kit.RequireUserAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := rp.SessionFrom(r.Context())
		_, _ = io.WriteString(w, sess.Subject)
	})))
	mux.Handle("GET /picture", kit.OptionalUser(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = io.WriteString(w, "picture")
	})))
	mux.Handle("GET /{$}", kit.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := rp.SessionFrom(r.Context())
		_, _ = io.WriteString(w, sess.Name+"|"+sess.Avatar)
	})))
	srv.Config.Handler = mux
	srv.Start()
	h.t.Cleanup(srv.Close)
	return s
}

// session returns the site's session for the harness's browser.
func (h *harness) siteSession(s *site) *session.Session {
	h.t.Helper()
	u, _ := url.Parse(s.url)
	for _, ck := range h.client.Jar.Cookies(u) {
		if ck.Name == session.CookieName {
			sess, err := s.sessions.Get(context.Background(), ck.Value)
			if err != nil {
				h.t.Fatalf("site session: %v", err)
			}
			return sess
		}
	}
	h.t.Fatal("the site set no session cookie")
	return nil
}

// ssoCookie returns the browser cookie the provider set on the harness's client.
func (h *harness) ssoCookie() string {
	h.t.Helper()
	u, _ := url.Parse(h.srv.URL)
	for _, ck := range h.client.Jar.Cookies(u) {
		if ck.Name == provider.SSOCookieName {
			return ck.Value
		}
	}
	h.t.Fatal("the provider set no browser cookie")
	return ""
}

func claimsOf(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// authorize runs /oauth/authorize with the harness's browser and follows the
// provider's own redirects. It returns the redirect to the client, or — when
// the provider stops to show a page — that page's response.
func (h *harness) authorize(clientID, redirectURI, scope string, extra url.Values) (*url.URL, *http.Response) {
	h.t.Helper()
	verifier := "verifier-0123456789abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"scope": {scope}, "state": {"st"}, "nonce": {"nc"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return h.follow(h.srv.URL+"/oauth/authorize?"+q.Encode(), redirectURI)
}

// follow requests target and follows redirects that stay on the provider,
// stopping at the first one that leaves for the client.
func (h *harness) follow(target, clientPrefix string) (*url.URL, *http.Response) {
	h.t.Helper()
	c := *h.client
	c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), clientPrefix) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err := c.Get(target)
	if err != nil {
		h.t.Fatal(err)
	}
	if loc := resp.Header.Get("Location"); resp.StatusCode == http.StatusFound && strings.HasPrefix(loc, clientPrefix) {
		resp.Body.Close()
		u, _ := url.Parse(loc)
		return u, nil
	}
	return nil, resp
}

const testVerifier = "verifier-0123456789abcdefghijklmnopqrstuvwxyz"

func (h *harness) token(form url.Values) (int, map[string]any) {
	h.t.Helper()
	resp, err := h.client.PostForm(h.srv.URL+"/oauth/token", form)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (h *harness) redeemCode(s *site, code string) map[string]any {
	h.t.Helper()
	status, out := h.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {s.url + "/auth/callback"},
		"client_id": {s.clientID}, "client_secret": {s.secret}, "code_verifier": {testVerifier},
	})
	if status != http.StatusOK {
		h.t.Fatalf("code exchange: %d %v", status, out)
	}
	return out
}

// ------------------------------------------------------------------ tests

// The regression test for the bug that cost ShortLinks the most: a synced
// passkey that enrolls and then fails every login because Backup Eligible was
// not persisted. Registration passing proves nothing; only the login leg does.
func TestRegisterThenLoginWithSyncedPasskey(t *testing.T) {
	h := newHarness(t)
	h.register("family@example.com")

	resp := h.login("family@example.com")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login after enrollment failed: %d %s", resp.StatusCode, bodyString(t, resp))
	}
	resp.Body.Close()

	var be bool
	var amr []string
	ctx := context.Background()
	_ = h.db.Pool().QueryRow(ctx, `SELECT backup_eligible FROM passkey_credentials LIMIT 1`).Scan(&be)
	_ = h.db.Pool().QueryRow(ctx, `SELECT amr FROM sso_sessions LIMIT 1`).Scan(&amr)
	if !be {
		t.Fatal("backup_eligible was not persisted; every synced passkey would fail to log in")
	}
	if strings.Join(amr, ",") != "swk,user" {
		t.Errorf("a synced passkey should authenticate as swk,user, got %v", amr)
	}
}

func TestAssertionCannotBeReplayed(t *testing.T) {
	h := newHarness(t)
	h.register("replay@example.com")

	resp := h.get("/accounts/v1/login/start?email=replay@example.com")
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	options, _ := virtualwebauthn.ParseAssertionOptions(string(raw))
	assertion := virtualwebauthn.CreateAssertionResponse(h.rp, h.auth, h.auth.Credentials[0], *options)

	first, _ := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/login/finish", "application/json", strings.NewReader(assertion))
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first assertion should succeed, got %d", first.StatusCode)
	}
	second, _ := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/login/finish", "application/json", strings.NewReader(assertion))
	second.Body.Close()
	if second.StatusCode == http.StatusOK {
		t.Fatal("the same assertion was accepted twice")
	}
}

func TestRegistrationStartDoesNotRevealExistingAccounts(t *testing.T) {
	h := newHarness(t)
	h.register("known@example.com")
	known := h.post("/accounts/v1/register/start", map[string]string{"email": "known@example.com"})
	unknown := h.post("/accounts/v1/register/start", map[string]string{"email": "stranger@example.com"})
	if kb, ub := bodyString(t, known), bodyString(t, unknown); known.StatusCode != unknown.StatusCode || kb != ub {
		t.Fatalf("responses differ: %d %q vs %d %q", known.StatusCode, kb, unknown.StatusCode, ub)
	}
}

// A configured bootstrap code closes registration: without it a new address
// gets the usual 202 and nothing else — no pending row, no mail, no code that
// could be verified — for the first account and every later one. An existing
// account still recovers without it.
func TestBootstrapCodeGatesEveryNewAccount(t *testing.T) {
	const bootstrap = "correct-horse-battery-staple"
	t.Setenv("BOOTSTRAP_CODE", bootstrap)
	h := newHarness(t)

	// The first account.
	h.refused("first@example.com", "")
	h.refused("first@example.com", "wrong")
	h.register("first@example.com") // carries h.cfg.BootstrapCode

	// A later account: enrolling the operator must not reopen sign-up.
	h.refused("second@example.com", "")

	h.stillSignsInAndRecovers("first@example.com")
}

// Closing registration refuses every new account, even with the right
// bootstrap code, and leaves existing accounts able to sign in and recover.
func TestClosedRegistrationRefusesEveryNewAccount(t *testing.T) {
	const bootstrap = "correct-horse-battery-staple"
	t.Setenv("BOOTSTRAP_CODE", bootstrap)
	h := newHarness(t)
	h.register("operator@example.com")

	t.Setenv("REGISTRATION", "closed")
	h.reload()
	h.refused("stranger@example.com", "")
	h.refused("stranger@example.com", bootstrap)

	h.stillSignsInAndRecovers("operator@example.com")
}

func (h *harness) pendingRows(email string) int {
	h.t.Helper()
	var n int
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM pending_registrations WHERE email = $1`,
		store.NormalizeEmail(email)).Scan(&n); err != nil {
		h.t.Fatalf("counting pending rows: %v", err)
	}
	return n
}

func (h *harness) sentCodes() int {
	h.mail.mu.Lock()
	defer h.mail.mu.Unlock()
	return len(h.mail.codes)
}

// refused asserts that register/start for a new address answered like any
// other start, yet stored nothing, mailed nothing, and left nothing to verify.
func (h *harness) refused(email, bootstrap string) {
	h.t.Helper()
	before := h.sentCodes()
	resp := h.post("/accounts/v1/register/start", map[string]string{"email": email, "bootstrap_code": bootstrap})
	if got := bodyString(h.t, resp); resp.StatusCode != http.StatusAccepted || !strings.Contains(got, "code_sent") {
		h.t.Fatalf("a refused start must look like any other: %d %q", resp.StatusCode, got)
	}
	if n := h.pendingRows(email); n != 0 {
		h.t.Fatalf("%s: %d pending rows for a refused registration", email, n)
	}
	if h.sentCodes() != before {
		h.t.Fatalf("%s: a code was mailed for a refused registration", email)
	}
	if r := h.post("/accounts/v1/register/verify", map[string]string{"email": email, "code": "000000"}); r.StatusCode == http.StatusOK {
		h.t.Fatalf("%s: verify succeeded with no pending registration", email)
	}
}

// stillSignsInAndRecovers asserts the gate never touches an existing account:
// its passkey signs in, and recovery is mailed without any bootstrap code.
func (h *harness) stillSignsInAndRecovers(email string) {
	h.t.Helper()
	if r := h.login(email); r.StatusCode != http.StatusOK {
		h.t.Fatalf("%s: existing passkey no longer signs in: %d %s", email, r.StatusCode, bodyString(h.t, r))
	}
	before := h.sentCodes()
	if r := h.post("/accounts/v1/register/start", map[string]string{"email": email}); r.StatusCode != http.StatusAccepted {
		h.t.Fatalf("recovery start: %d", r.StatusCode)
	}
	if h.pendingRows(email) != 1 || h.sentCodes() != before+1 {
		h.t.Fatalf("%s: recovery of an existing account must not be gated", email)
	}
}

// A real site signs in through the provider, and its access token carries
// exactly what a site needs: one audience, the session, and when the person
// authenticated.
func TestSiteSignsInThroughProvider(t *testing.T) {
	h := newHarness(t)
	h.register("site@example.com")
	s := h.newSite("groups")

	resp, err := h.client.Get(s.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	if body := bodyString(t, resp); resp.StatusCode != http.StatusOK || body != "|" {
		t.Fatalf("site did not sign in: %d %q", resp.StatusCode, body)
	}
	sess := h.siteSession(s)
	if sess.RefreshToken == "" {
		t.Error("no refresh token: the site would sign out at the first access-token expiry")
	}
	c := claimsOf(t, sess.AccessToken)
	switch aud := c["aud"].(type) {
	case string:
		if aud != "groups" {
			t.Errorf("aud = %q, want groups", aud)
		}
	case []any:
		if len(aud) != 1 || aud[0] != "groups" {
			t.Errorf("aud = %v, want exactly [groups]", aud)
		}
	default:
		t.Errorf("aud missing: %v", c["aud"])
	}
	if c["sid"] == nil || c["auth_time"] == nil || c["apv"] != "1.0" {
		t.Errorf("access token lacks sid, auth_time or apv: %v", c)
	}
	if c["email"] != nil {
		t.Error("the site did not ask for email and must not receive it")
	}
}

// F3: presenting a refresh token that was already rotated away revokes its
// whole family, once the grace window has passed.
func TestRefreshReuseRevokesTheFamily(t *testing.T) {
	h := newHarness(t)
	h.register("reuse@example.com")
	s := h.newSite("groups")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()
	r1 := h.siteSession(s).RefreshToken

	refresh := func(token string) (int, map[string]any) {
		return h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token},
			"client_id": {s.clientID}, "client_secret": {s.secret}})
	}
	status, out := refresh(r1)
	if status != http.StatusOK {
		t.Fatalf("first refresh: %d %v", status, out)
	}
	r2, _ := out["refresh_token"].(string)
	if r2 == "" || r2 == r1 {
		t.Fatal("the refresh token did not rotate")
	}
	// Inside the grace window a repeat is a race between two requests, not a theft.
	if status, _ := refresh(r1); status != http.StatusOK {
		t.Fatalf("a repeat inside the grace window was refused: %d", status)
	}
	if _, err := h.db.Pool().Exec(context.Background(),
		`UPDATE refresh_tokens SET rotated_at = now() - interval '5 minutes' WHERE rotated_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if status, _ := refresh(r1); status == http.StatusOK {
		t.Fatal("a rotated-away token was accepted after the grace window")
	}
	if status, _ := refresh(r2); status == http.StatusOK {
		t.Fatal("reuse did not revoke the family: the successor still works")
	}
}

// F4: auth_time is when the person authenticated, and a refresh does not move it.
func TestAuthTimeIsTheCeremonyNotTheRefresh(t *testing.T) {
	h := newHarness(t)
	h.register("authtime@example.com")
	s := h.newSite("groups")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()
	sess := h.siteSession(s)

	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if _, err := h.db.Pool().Exec(context.Background(), `UPDATE refresh_tokens SET auth_time = $1`, past); err != nil {
		t.Fatal(err)
	}
	status, out := h.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {sess.RefreshToken},
		"client_id": {s.clientID}, "client_secret": {s.secret}})
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, out)
	}
	at, _ := claimsOf(t, out["access_token"].(string))["auth_time"].(float64)
	if int64(at) != past.Unix() {
		t.Fatalf("auth_time after refresh = %d, want the ceremony's %d", int64(at), past.Unix())
	}
}

// F5: a client receives only the scopes it was registered for, and a third-party
// client cannot sign in while there is no consent screen.
func TestScopesAreLimitedToTheClient(t *testing.T) {
	h := newHarness(t)
	h.register("scopes@example.com")
	s := h.newSite("groups")

	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid profile email offline_access", nil)
	if loc == nil {
		t.Fatalf("no redirect to the client: %d %s", resp.StatusCode, bodyString(t, resp))
	}
	out := h.redeemCode(s, loc.Query().Get("code"))
	if claimsOf(t, out["access_token"].(string))["email"] != nil {
		t.Error("a client not allowed email received it")
	}
	if !strings.Contains(out["scope"].(string), "profile") || strings.Contains(out["scope"].(string), "email") {
		t.Errorf("granted scope = %q", out["scope"])
	}

	third := h.newSite("stranger", func(c *store.Client) { c.TrustTier = "third_party" })
	loc, resp = h.authorize(third.clientID, third.url+"/auth/callback", "openid", nil)
	if loc == nil || loc.Query().Get("error") != "access_denied" {
		t.Fatalf("third-party client was not refused: %v %v", loc, resp)
	}
}

func TestPKCEAndRedirectURIsAreEnforced(t *testing.T) {
	h := newHarness(t)
	h.register("pkce@example.com")
	s := h.newSite("groups")

	loc, _ := h.authorize(s.clientID, s.url+"/auth/callback", "openid", url.Values{"code_challenge": {""}})
	if loc == nil || loc.Query().Get("code") != "" || loc.Query().Get("error") == "" {
		t.Fatalf("an authorization without PKCE was not refused: %v", loc)
	}

	loc, resp := h.authorize(s.clientID, "http://evil.example/callback", "openid", nil)
	if loc != nil {
		t.Fatalf("redirected to an unregistered URI: %v", loc)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unregistered redirect URI: status %d, want 400", resp.StatusCode)
	}
}

func TestSilentAuthorizeWithoutSession(t *testing.T) {
	h := newHarness(t)
	s := h.newSite("groups")
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid", url.Values{"prompt": {"none"}})
	if loc == nil {
		t.Fatalf("prompt=none showed a page: %d", resp.StatusCode)
	}
	if loc.Query().Get("error") != "login_required" {
		t.Fatalf("prompt=none without a session: %v", loc.Query())
	}
}

// Several accounts in one browser: a chooser when the request doesn't say which,
// a silent answer when it does, and account numbers that are never reused.
func TestSeveralAccountsInOneBrowser(t *testing.T) {
	h := newHarness(t)
	if n := h.register("alice@example.com"); n != 0 {
		t.Fatalf("first account is %d, want 0", n)
	}
	if n := h.register("bob@example.com"); n != 1 {
		t.Fatalf("second account is %d, want 1", n)
	}
	s := h.newSite("groups")
	redirect := s.url + "/auth/callback"

	loc, resp := h.authorize(s.clientID, redirect, "openid profile", nil)
	if loc != nil {
		t.Fatalf("with two accounts and no hint the provider picked one: %v", loc)
	}
	page := bodyString(t, resp)
	if !strings.Contains(page, "Choose an account") {
		t.Fatalf("expected the chooser, got %d %.200s", resp.StatusCode, page)
	}

	loc, _ = h.authorize(s.clientID, redirect, "openid", url.Values{"prompt": {"none"}})
	if loc == nil || loc.Query().Get("error") != "interaction_required" {
		t.Fatalf("prompt=none with two accounts: %v", loc)
	}

	loc, _ = h.authorize(s.clientID, redirect, "openid", url.Values{"login_hint": {"bob@example.com"}})
	if loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("login_hint did not select silently: %v", loc)
	}
	if sub := claimsOf(t, h.redeemCode(s, loc.Query().Get("code"))["access_token"].(string))["sub"]; sub != h.subjectOf("bob@example.com") {
		t.Fatalf("login_hint signed in %v, want bob", sub)
	}

	// Choosing from the page.
	m := regexp.MustCompile(`name="authRequestID" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("chooser has no authorization request id")
	}
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/login/select",
		strings.NewReader(url.Values{"authRequestID": {m[1]}, "account": {"0"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", h.srv.URL)
	c := *h.client
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), redirect) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	chosen, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	chosen.Body.Close()
	cl, _ := url.Parse(chosen.Header.Get("Location"))
	if cl.Query().Get("code") == "" {
		t.Fatalf("choosing an account issued no code: %d %s", chosen.StatusCode, chosen.Header.Get("Location"))
	}
	if sub := claimsOf(t, h.redeemCode(s, cl.Query().Get("code"))["access_token"].(string))["sub"]; sub != h.subjectOf("alice@example.com") {
		t.Fatalf("chose account 0 but signed in %v", sub)
	}

	// Sign bob out, add carol: carol is 2, never 1.
	h.post("/accounts/v1/logout", map[string]int{"account": 1}).Body.Close()
	if n := h.register("carol@example.com"); n != 2 {
		t.Fatalf("a new account reused number %d", n)
	}
	stale := h.get("/u/1/")
	if body := bodyString(t, stale); stale.StatusCode != http.StatusNotFound || !strings.Contains(body, "isn't signed in here") {
		t.Fatalf("a stale account number did not show the chooser: %d", stale.StatusCode)
	}
}

func TestSignOutReachesSitesThroughBackchannelLogout(t *testing.T) {
	h := newHarness(t)
	h.register("signout@example.com")
	s := h.newSite("notes")
	ctx := context.Background()
	if err := h.db.SetBackchannelLogoutURI(ctx, s.clientID, s.url+"/auth/backchannel-logout"); err != nil {
		t.Fatal(err)
	}
	resp, _ := h.client.Get(s.url + "/")
	if body := bodyString(t, resp); resp.StatusCode != http.StatusOK {
		t.Fatalf("site did not sign in: %d %q", resp.StatusCode, body)
	}
	bad, _ := h.client.PostForm(s.url+"/auth/backchannel-logout", url.Values{"logout_token": {"not-a-token"}})
	bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Errorf("garbage logout token: %d, want 400", bad.StatusCode)
	}

	h.post("/accounts/v1/logout", nil).Body.Close()

	api, _ := h.client.Get(s.url + "/api/me")
	api.Body.Close()
	if api.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the site session survived signing out: %d", api.StatusCode)
	}
	var live int
	_ = h.db.Pool().QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live)
	if live != 0 {
		t.Errorf("%d refresh tokens survived sign-out", live)
	}
}

// A sign-out that reaches the site while it is refreshing that session must
// still end it: the refresh must not write the session back.
func TestSignOutDuringRefreshEndsTheSession(t *testing.T) {
	for name, wrap := range map[string]func(*session.MemoryStore) session.Store{
		"store with Update": func(m *session.MemoryStore) session.Store { return m },
		"store without Update": func(m *session.MemoryStore) session.Store {
			return struct{ session.LogoutStore }{m}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.register("midrefresh@example.com")
			s := h.newSiteWith("notes", wrap)
			ctx := context.Background()
			if err := h.db.SetBackchannelLogoutURI(ctx, s.clientID, s.url+"/auth/backchannel-logout"); err != nil {
				t.Fatal(err)
			}
			resp, _ := h.client.Get(s.url + "/")
			resp.Body.Close()
			sess := h.siteSession(s)
			sess.AccessExpiry = time.Now().Add(-time.Minute)
			if err := s.sessions.Put(ctx, sess); err != nil {
				t.Fatal(err)
			}

			ended := false
			signOut := func() {
				s.afterToken.Store(nil)
				h.post("/accounts/v1/logout", nil).Body.Close()
				_, err := s.sessions.Get(ctx, sess.ID)
				ended = err != nil
			}
			s.afterToken.Store(&signOut)
			r, err := h.client.Get(s.url + "/api/me")
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if !ended {
				t.Fatal("the sign-out did not reach the site during the refresh")
			}
			if r.StatusCode != http.StatusUnauthorized {
				t.Errorf("the request that was refreshing: %d, want 401", r.StatusCode)
			}
			if _, err := s.sessions.Get(ctx, sess.ID); err == nil {
				t.Error("the refresh brought back a session that had been signed out")
			}
		})
	}
}

// A code issued before a sign-out is worth nothing after it.
func TestCodeEndsWithItsSession(t *testing.T) {
	for _, path := range []string{"/accounts/v1/logout", "/accounts/v1/logout/all"} {
		t.Run(path, func(t *testing.T) {
			h := newHarness(t)
			h.register("code@example.com")
			s := h.newSite("notes")
			for _, scope := range []string{"openid offline_access", "openid"} {
				h.loginOK("code@example.com")
				loc, _ := h.authorize(s.clientID, s.url+"/auth/callback", scope, nil)
				if loc == nil || loc.Query().Get("code") == "" {
					t.Fatalf("no code: %v", loc)
				}
				h.post(path, map[string]any{"account": 0}).Body.Close()
				status, out := h.token(url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
					"redirect_uri": {s.url + "/auth/callback"}, "code_verifier": {testVerifier},
					"client_id": {s.clientID}, "client_secret": {s.secret}})
				if status != http.StatusBadRequest || out["error"] != "invalid_grant" {
					t.Errorf("%s: redeemed after the sign-out: %d %v", scope, status, out["error"])
				}
			}
			var live int
			_ = h.db.Pool().QueryRow(context.Background(), `SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live)
			if live != 0 {
				t.Errorf("%d refresh tokens are live", live)
			}
		})
	}
}

// A sign-out that reaches the site while it is completing a sign-in ends it.
func TestSignOutDuringSignInEndsTheSession(t *testing.T) {
	for _, path := range []string{"/accounts/v1/logout", "/accounts/v1/logout/all"} {
		t.Run(path, func(t *testing.T) {
			h := newHarness(t)
			h.register("midsignin@example.com")
			s := h.newSite("notes")
			if err := h.db.SetBackchannelLogoutURI(context.Background(), s.clientID, s.url+"/auth/backchannel-logout"); err != nil {
				t.Fatal(err)
			}
			signOut := func() {
				s.afterToken.Store(nil)
				h.post(path, map[string]any{"account": 0}).Body.Close()
			}
			s.afterToken.Store(&signOut)
			resp, err := h.client.Get(s.url + "/auth/login")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if s.afterToken.Load() != nil {
				t.Fatal("the site never asked for tokens")
			}
			api, _ := h.client.Get(s.url + "/api/me")
			api.Body.Close()
			if api.StatusCode != http.StatusUnauthorized {
				t.Errorf("signed in after the sign-out: %d, want 401", api.StatusCode)
			}
		})
	}
}

// Signing in again works at once after signing out everywhere, also within the
// same second, which is as finely as tokens tell time.
func TestSignInRightAfterSignOutEverywhere(t *testing.T) {
	h := newHarness(t)
	h.register("again@example.com")
	s := h.newSite("notes")
	if err := h.db.SetBackchannelLogoutURI(context.Background(), s.clientID, s.url+"/auth/backchannel-logout"); err != nil {
		t.Fatal(err)
	}
	sameSecond := 0
	for range 5 {
		resp, _ := h.client.Get(s.url + "/")
		resp.Body.Close()
		before := time.Now().Unix()
		h.post("/accounts/v1/logout/all", map[string]any{"account": 0}).Body.Close()
		h.loginOK("again@example.com")
		resp, _ = h.client.Get(s.url + "/")
		body := bodyString(t, resp)
		if time.Now().Unix() == before {
			sameSecond++
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("signing in again: %d %q", resp.StatusCode, body)
		}
	}
	if sameSecond == 0 {
		t.Skip("too slow to sign in again within a second")
	}
}

func TestProfileChangeReachesSitesThroughPushedEvent(t *testing.T) {
	h := newHarness(t)
	h.register("push@example.com")
	s := h.newSite("groups")
	if err := h.db.SetEventsURI(context.Background(), s.clientID, s.url+"/auth/events"); err != nil {
		t.Fatal(err)
	}
	resp, _ := h.client.Get(s.url + "/")
	if body := bodyString(t, resp); body != "|" {
		t.Fatalf("before any profile the site shows %q", body)
	}
	bad, _ := h.client.Post(s.url+"/auth/events", "application/secevent+jwt", strings.NewReader("not-a-token"))
	bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Errorf("garbage security event: %d, want 400", bad.StatusCode)
	}

	h.post("/accounts/v1/profile", map[string]any{"account": 0, "display_name": "Owl Person", "avatar": "owl"}).Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, _ := h.client.Get(s.url + "/")
		body := bodyString(t, resp)
		if body == "Owl Person|🦉" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the site still shows %q after the profile was saved", body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// F2: many requests arriving as the access token expires refresh it once.
func TestConcurrentRequestsRefreshOnce(t *testing.T) {
	h := newHarness(t)
	h.register("race@example.com")
	s := h.newSite("groups")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()

	sess := h.siteSession(s)
	sess.AccessExpiry = time.Now().Add(-time.Minute)
	if err := s.sessions.Put(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	h.tokenCalls.Store(0)

	var wg sync.WaitGroup
	var failed, renewed atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := h.client.Get(s.url + "/api/me")
			if err != nil || r.StatusCode != http.StatusOK {
				failed.Add(1)
			}
			if r != nil {
				if sessionCookie(r) != nil {
					renewed.Add(1)
				}
				r.Body.Close()
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("%d of 10 concurrent requests were signed out", failed.Load())
	}
	if n := h.tokenCalls.Load(); n != 1 {
		t.Fatalf("token endpoint called %d times, want 1", n)
	}
	// The refresh is shared, but every waiting request renews its own cookie.
	if n := renewed.Load(); n != 10 {
		t.Errorf("%d of 10 responses renewed the session cookie, want all", n)
	}
}

// sessionCookie is the site session cookie a response sets, or nil.
func sessionCookie(r *http.Response) *http.Cookie {
	for _, ck := range r.Cookies() {
		if ck.Name == session.CookieName {
			return ck
		}
	}
	return nil
}

// A person who keeps visiting stays signed in: on day 29 of a session whose
// refresh token, provider SSO session and authentication are all nearly 30 days
// old, a visit renews the site session, its cookie and the refresh token for
// another 30 days.
func TestActiveSessionSlides(t *testing.T) {
	h := newHarness(t)
	h.register("regular@example.com")
	s := h.newSite("slides")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()

	ctx := context.Background()
	sess := h.siteSession(s)
	sess.AccessExpiry = time.Now().Add(-time.Minute)
	sess.ExpiresAt = time.Now().Add(time.Hour) // day 29 and change
	if err := s.sessions.Put(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.Pool().Exec(ctx, `UPDATE refresh_tokens
		   SET expires_at = now() + interval '1 hour', auth_time = now() - interval '29 days'`); err != nil {
		t.Fatal(err)
	}
	// The person has not been back to the provider itself in that time.
	if _, err := h.db.Pool().Exec(ctx, `UPDATE sso_sessions SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}

	r, err := h.client.Get(s.url + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("visit on day 29: %d, want 200", r.StatusCode)
	}
	day31 := time.Now().Add(29 * 24 * time.Hour)
	ck := sessionCookie(r)
	if ck == nil {
		t.Fatal("the refresh did not renew the session cookie")
	}
	if ck.Expires.Before(day31) {
		t.Errorf("cookie expires %v, want about 30 days from now", ck.Expires)
	}
	if got := h.siteSession(s).ExpiresAt; got.Before(day31) {
		t.Errorf("session expires %v, want about 30 days from now", got)
	}
	var live time.Time
	if err := h.db.Pool().QueryRow(ctx, `SELECT max(expires_at) FROM refresh_tokens
		  WHERE revoked_at IS NULL AND rotated_at IS NULL`).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live.Before(day31) {
		t.Errorf("current refresh token expires %v, want about 30 days from now", live)
	}
}

// A response that shared caches may store never carries someone's session
// cookie. The session is still renewed.
func TestRefreshLeavesPublicResponsesWithoutTheCookie(t *testing.T) {
	h := newHarness(t)
	h.register("cached@example.com")
	s := h.newSite("cached")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()

	for path, renewed := range map[string]bool{"/picture": false, "/api/me": true} {
		sess := h.siteSession(s)
		sess.AccessExpiry = time.Now().Add(-time.Minute)
		if err := s.sessions.Put(context.Background(), sess); err != nil {
			t.Fatal(err)
		}
		r, err := h.client.Get(s.url + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK || (sessionCookie(r) != nil) != renewed {
			t.Errorf("%s: %d, cookie %v; want a cookie: %v", path, r.StatusCode, sessionCookie(r), renewed)
		}
		if !h.siteSession(s).AccessExpiry.After(time.Now()) {
			t.Errorf("%s did not refresh the tokens", path)
		}
	}
}

// A session nobody visits for 30 days is gone, and a request that needs no
// refresh does not rewrite the cookie.
func TestIdleSessionExpires(t *testing.T) {
	h := newHarness(t)
	h.register("idle@example.com")
	s := h.newSite("idle")
	resp, _ := h.client.Get(s.url + "/")
	resp.Body.Close()

	r, err := h.client.Get(s.url + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || sessionCookie(r) != nil {
		t.Fatalf("fresh session: %d, cookie %v; want 200 and no cookie", r.StatusCode, sessionCookie(r))
	}

	sess := h.siteSession(s)
	sess.AccessExpiry = time.Now().Add(-time.Minute)
	sess.ExpiresAt = time.Now().Add(-time.Second)
	if err := s.sessions.Put(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	h.tokenCalls.Store(0)
	r, err = h.client.Get(s.url + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("idle 30 days: %d, want 401", r.StatusCode)
	}
	if ck := sessionCookie(r); ck != nil && ck.MaxAge >= 0 {
		t.Errorf("an expired session renewed its cookie: %v", ck)
	}
	if n := h.tokenCalls.Load(); n != 0 {
		t.Errorf("an expired session refreshed its tokens (%d token calls)", n)
	}
}

// F10: discovery advertises only what is served.
func TestDiscoveryListsOnlyServedEndpoints(t *testing.T) {
	h := newHarness(t)
	resp := h.get("/.well-known/openid-configuration")
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if doc["issuer"] != h.srv.URL {
		t.Fatalf("issuer = %v", doc["issuer"])
	}
	checked := 0
	for k, v := range doc {
		u, ok := v.(string)
		if !ok || !(strings.HasSuffix(k, "_endpoint") || k == "jwks_uri") {
			continue
		}
		r, err := h.client.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusNotFound {
			t.Errorf("%s advertised at %s but returns 404", k, u)
		}
		checked++
	}
	if checked < 5 {
		t.Errorf("only %d endpoints advertised", checked)
	}
	pc := h.get("/.well-known/portiko-configuration")
	if body := bodyString(t, pc); !strings.Contains(body, `"protocol":"portiko"`) {
		t.Errorf("portiko configuration: %s", body)
	}
}

func TestSessionEndpointNamesTheAccount(t *testing.T) {
	h := newHarness(t)
	if r := h.get("/accounts/v1/session"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", r.StatusCode)
	}
	h.register("state@example.com")
	r := h.get("/accounts/v1/session?account=0")
	if cc := r.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	body := bodyString(t, r)
	if r.StatusCode != http.StatusOK || !strings.Contains(body, `"sid"`) || strings.Contains(body, "usr_") {
		t.Fatalf("session endpoint: %d %s", r.StatusCode, body)
	}
	if missing := h.get("/accounts/v1/session?account=9"); missing.StatusCode != http.StatusUnauthorized {
		t.Errorf("an account this browser doesn't hold: %d", missing.StatusCode)
	}
}

// The home page asks the passkey provider to rename a passkey once per profile
// version, not on every load: the provider shows a notification for each call.
func TestHomeSignalsPasskeyNameOncePerVersion(t *testing.T) {
	h := newHarness(t)
	h.register("signal@example.com")
	h.post("/accounts/v1/profile", map[string]any{"account": 0, "display_name": "Owl Person", "avatar": "owl"}).Body.Close()

	resp := h.get("/u/0/")
	page := bodyString(t, resp)
	if strings.Contains(page, "signalPasskeyDetails({") {
		t.Fatal("the home page signals the passkey name unconditionally on every load")
	}
	var version int64
	if err := h.db.Pool().QueryRow(context.Background(), `SELECT profile_updated_at FROM users LIMIT 1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`signalPasskeyDetailsOnce\(\{.*\},\s*` + strconv.FormatInt(version, 10) + `\s*\)`).MatchString(page) {
		t.Fatalf("the home page does not gate the signal on profile version %d", version)
	}
	if os.Getenv("NODE_CHECK") != "" {
		checkScripts(t, page)
	}
}

// The browser cookie is a credential, not an identifier of something harmless:
// anyone who can set accounts_sso to a value the database holds is signed in as
// that account. So only its hash is stored, and a dump or a backup is not a set
// of working cookies.
func TestBrowserCookieIsNeverStoredInPlaintext(t *testing.T) {
	h := newHarness(t)
	h.register("atrest@example.com")
	cookie := h.ssoCookie()
	ctx := context.Background()

	// Every column of both tables, not a list of column names: casting the whole
	// row to text catches a column added later that a test naming them one by one
	// would quietly stop covering.
	for _, table := range []string{"sso_sessions", "browsers"} {
		var leaked int
		if err := h.db.Pool().QueryRow(ctx,
			`SELECT count(*) FROM `+table+` t WHERE position($1 in t::text) > 0`, cookie).Scan(&leaked); err != nil {
			t.Fatalf("scanning %s: %v", table, err)
		}
		if leaked != 0 {
			t.Errorf("%s holds the cookie value in %d row(s)", table, leaked)
		}
	}

	// The plaintext column is gone from the schema, not merely left unwritten.
	var hasToken bool
	if err := h.db.Pool().QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		                 WHERE table_name = 'sso_sessions' AND column_name = 'token')`).Scan(&hasToken); err != nil {
		t.Fatal(err)
	}
	if hasToken {
		t.Error("sso_sessions still has a plaintext token column")
	}

	// What is stored is the hash — and the hash is the lookup key, not a column
	// written and then ignored: the cookie the browser sent still resolves it.
	var stored string
	if err := h.db.Pool().QueryRow(ctx, `SELECT browser_hash FROM sso_sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if want := store.HashToken(cookie); stored != want {
		t.Errorf("browser_hash is %q, want HashToken(cookie) %q", stored, want)
	}
	sessions, err := h.db.Sessions(ctx, cookie)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("the cookie resolved %d sessions (err %v), want 1", len(sessions), err)
	}
}

// Recovery enrolls a new passkey on an existing account on the strength of
// reading its email. That is the designed root of trust, so it has to be
// visible: without a notice, anyone who takes over the mailbox has a permanent,
// silent passkey, and the holder has nothing to notice. AccountsWeb #0013.
func TestRecoveryNotifiesTheAccountHolder(t *testing.T) {
	h := newHarness(t)
	// A known AAGUID, so the notice can name the authenticator. That half of the
	// message is what lets a holder recognise an enrollment as their own.
	h.auth.Aaguid = [16]byte{0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc,
		0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd} // iCloud Keychain

	const email = "recover@example.com"
	h.register(email)

	// A first registration is the person sitting in the flow. Telling them what
	// they are doing teaches them to ignore the message that matters.
	if n := h.mail.notices(); len(n) != 0 {
		t.Fatalf("a first registration sent %d passkey notices, want 0: %+v", len(n), n)
	}
	if rows := h.auditRows(store.AuditAccountRecovered); len(rows) != 0 {
		t.Errorf("a first registration wrote %d account.recovered rows, want 0", len(rows))
	}
	// But it does write credential.added: a trail with a hole where the account
	// began cannot be read backwards.
	added := h.auditRows(store.AuditCredentialAdded)
	if len(added) != 1 {
		t.Fatalf("a first registration wrote %d credential.added rows, want 1", len(added))
	}

	// Registering the same address again is recovery, not a second account.
	h.register(email)

	notices := h.mail.notices()
	if len(notices) != 1 {
		t.Fatalf("recovery sent %d passkey notices, want 1: %+v", len(notices), notices)
	}
	got := notices[0]
	if got.to != email {
		t.Errorf("notice went to %q, want the account's primary address %q", got.to, email)
	}
	if got.notice.Authenticator != "iCloud Keychain" {
		t.Errorf("notice names the authenticator %q, want %q", got.notice.Authenticator, "iCloud Keychain")
	}
	if !strings.HasPrefix(got.notice.ReviewURL, h.srv.URL) {
		t.Errorf("notice points at %q, which is not this deployment", got.notice.ReviewURL)
	}
	if got.notice.When.IsZero() {
		t.Error("notice does not say when the passkey was added")
	}

	// Two credentials on one account, and the audit trail says how the second
	// one arrived and from where.
	var creds int
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM passkey_credentials`).Scan(&creds); err != nil {
		t.Fatal(err)
	}
	if creds != 2 {
		t.Fatalf("recovery left %d credentials, want 2 on one account", creds)
	}
	recovered := h.auditRows(store.AuditAccountRecovered)
	if len(recovered) != 1 {
		t.Fatalf("recovery wrote %d account.recovered rows, want 1", len(recovered))
	}
	if added = h.auditRows(store.AuditCredentialAdded); len(added) != 2 {
		t.Fatalf("after recovery there are %d credential.added rows, want 2", len(added))
	}
	for _, r := range append(recovered, added[1]) {
		if r.ip == "" || r.userAgent == "" {
			t.Errorf("audit row has no caller: ip=%q user_agent=%q", r.ip, r.userAgent)
		}
		if !strings.Contains(r.detail, "iCloud Keychain") {
			t.Errorf("audit detail does not name the authenticator: %s", r.detail)
		}
	}
}

// ------------------------------------------------------- signing keys at rest

// A database backup is something a deployment is right to take. It must not also
// be a kit for forging tokens for every site. AccountsWeb #0014.
func TestSigningKeysAreSealedAtRest(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	var kid string
	var blob []byte
	if err := h.db.Pool().QueryRow(ctx,
		`SELECT kid, private_key FROM signing_keys`).Scan(&kid, &blob); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("PRIVATE KEY")) {
		t.Fatalf("the signing key is stored as readable PEM: %.40q", blob)
	}
	if !keys.Sealed(blob) {
		t.Fatalf("the stored key does not carry the sealed marker: %.20q", blob)
	}
	// Sealed, and sealed with the deployment's key: it comes back as the PEM the
	// ring signs with.
	pem, err := h.sealer().Unseal(kid, blob)
	if err != nil {
		t.Fatalf("the stored key does not decrypt under CRYPTO_KEY: %v", err)
	}
	if !bytes.Contains(pem, []byte("EC PRIVATE KEY")) {
		t.Fatalf("decrypting did not produce a PEM key: %.40q", pem)
	}

	// The key id is authenticated, so one row's key cannot be moved onto another
	// row's id — which would publish a public half that no longer matches.
	if _, err := h.sealer().Unseal(kid+"x", blob); err == nil {
		t.Error("a sealed key decrypted under a different kid")
	}
	// And a different CRYPTO_KEY cannot read it, which is the whole point.
	other := keys.Sealer{Secret: [32]byte{1, 2, 3}}
	if _, err := other.Unseal(kid, blob); err == nil {
		t.Error("a sealed key decrypted under an unrelated CRYPTO_KEY")
	}
}

// A deployment must not run on a plaintext key and look healthy. The refusal is
// at startup, because that is the only moment anybody is watching.
func TestStartupRefusesAPlaintextSigningKey(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Put the database back the way issue #0014 found it.
	unsealed, err := h.db.UnsealStoredKeys(ctx, h.sealer())
	if err != nil || len(unsealed) != 1 {
		t.Fatalf("unsealing for the test: %v (%d keys)", err, len(unsealed))
	}

	// DEV_INSECURE is the harness's default, and it is the one exception: local
	// development against a database somebody seeded by hand still works.
	if _, err := provider.New(ctx, h.cfg, provider.Options{Mailer: h.mail}); err != nil {
		t.Fatalf("DEV_INSECURE=true should tolerate a plaintext key: %v", err)
	}

	production := *h.cfg
	production.DevInsecure = false
	_, err = provider.New(ctx, &production, provider.Options{Mailer: h.mail})
	if err == nil {
		t.Fatal("the provider started on a plaintext signing key")
	}
	if !errors.Is(err, keys.ErrPlaintextKey) {
		t.Fatalf("startup failed for the wrong reason: %v", err)
	}

	// seal-keys closes it, keeping the id — so every token already signed by that
	// key keeps verifying.
	before := h.ringKID(t)
	sealed, err := h.db.SealStoredKeys(ctx, h.sealer())
	if err != nil || len(sealed) != 1 {
		t.Fatalf("sealing: %v (%d keys)", err, len(sealed))
	}
	if sealed[0] != before {
		t.Errorf("sealing changed the key id from %s to %s", before, sealed[0])
	}
	// After sealing, the key is no longer what startup objects to. (It still
	// objects: an https issuer is required outside DEV_INSECURE and the harness
	// serves http. That is a different refusal, and every other test in this file
	// covers the sealed key starting cleanly.)
	if _, err := provider.New(ctx, &production, provider.Options{Mailer: h.mail}); errors.Is(err, keys.ErrPlaintextKey) {
		t.Fatalf("the provider still refuses the signing key after sealing: %v", err)
	}

	// Sealing twice is a no-op, so a deploy script can run it every time.
	again, err := h.db.SealStoredKeys(ctx, h.sealer())
	if err != nil || len(again) != 0 {
		t.Errorf("sealing again reported %v keys (err %v), want none", again, err)
	}
}

// Rotation is three phases with a wait between them, and the waits are the whole
// point: a key that signs before verifiers have it breaks them, and a key dropped
// before its tokens expire logs everybody out. AccountsWeb #0014.
func TestRotationKeepsOldTokensVerifiableUntilTheKeyRetires(t *testing.T) {
	h := newHarness(t)
	h.register("rotate@example.com")
	s := h.newSite("groups")
	ctx := context.Background()

	token := h.accessToken(s)
	oldKID := kidOf(t, token)
	if err := h.verifiesNow(token, s.clientID); err != nil {
		t.Fatalf("a fresh token does not verify: %v", err)
	}

	// Phase one: the new key is published and is NOT signing.
	next, err := h.db.BeginRotation(ctx, h.sealer())
	if err != nil {
		t.Fatalf("begin rotation: %v", err)
	}
	if next.State != keys.StatePending {
		t.Fatalf("a new key arrived in state %q, want pending", next.State)
	}
	// A second rotation while one is half-done loses track of which key the service
	// is about to start signing with, so it is refused.
	if _, err := h.db.BeginRotation(ctx, h.sealer()); !errors.Is(err, store.ErrRotationInFlight) {
		t.Errorf("starting a second rotation: %v, want ErrRotationInFlight", err)
	}
	h.reload()
	if kidOf(t, h.accessToken(s)) != oldKID {
		t.Fatal("a pending key signed a token")
	}

	// Activating before verifiers' caches have turned over is refused.
	if err := h.db.ActivateKey(ctx, next.KID, false); !errors.Is(err, store.ErrTooSoon) {
		t.Fatalf("activating a key published seconds ago: %v, want ErrTooSoon", err)
	}

	// Phase two: forced, because a test cannot wait a quarter of an hour.
	if err := h.db.ActivateKey(ctx, next.KID, true); err != nil {
		t.Fatalf("activate: %v", err)
	}
	h.reload()
	fresh := h.accessToken(s)
	if got := kidOf(t, fresh); got != next.KID {
		t.Fatalf("after activation tokens are signed by %s, want the new key %s", got, next.KID)
	}
	// The assertion this whole test exists for: the old key stopped signing but is
	// still published, so tokens it signed still verify.
	if err := h.verifiesNow(token, s.clientID); err != nil {
		t.Fatalf("a token signed by the previous key stopped verifying while that key was only retiring: %v", err)
	}
	if err := h.verifiesNow(fresh, s.clientID); err != nil {
		t.Fatalf("a token signed by the new key does not verify: %v", err)
	}

	// Phase three: retiring before the old tokens expire is refused too.
	if err := h.db.RetireKey(ctx, oldKID, false); !errors.Is(err, store.ErrTooSoon) {
		t.Fatalf("retiring a key that stopped signing seconds ago: %v, want ErrTooSoon", err)
	}
	if err := h.db.RetireKey(ctx, oldKID, true); err != nil {
		t.Fatalf("retire: %v", err)
	}
	h.reload()
	if err := h.verifiesNow(token, s.clientID); err == nil {
		t.Fatal("a token signed by a retired key still verifies")
	}
	if err := h.verifiesNow(fresh, s.clientID); err != nil {
		t.Fatalf("retiring the old key broke the new one: %v", err)
	}

	// The listing an operator reads to see where a rotation stands.
	ring, err := h.db.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]keys.State{}
	for _, k := range ring {
		states[k.KID] = k.State
		if !k.Sealed {
			t.Errorf("key %s is listed as stored in the clear", k.KID)
		}
	}
	if states[oldKID] != keys.StateRetired || states[next.KID] != keys.StateActive {
		t.Fatalf("after a full rotation the ring is %v", states)
	}
}

// The two rotation waits are not arbitrary numbers; each tracks something real.
// If one of those moves and this is not updated, a rotation silently stops
// waiting long enough.
func TestRotationWaitsCoverTheCachesTheyExistFor(t *testing.T) {
	if keys.RetireDelay < provider.AccessTokenTTL {
		t.Errorf("RetireDelay %s is shorter than the longest token lifetime %s: retiring a key would invalidate live tokens",
			keys.RetireDelay, provider.AccessTokenTTL)
	}
	if keys.PublishDelay < 15*time.Minute {
		t.Errorf("PublishDelay %s is shorter than the key-set cache lifetime in verify (15m): a new key could sign before verifiers have it",
			keys.PublishDelay)
	}
}

// ---------------------------------------------------------------- rate limits

// The bug: the attempt counter lived on the newest pending_registrations row, so
// asking for another code created another row with five fresh guesses. Five per
// code and unlimited codes is the whole six-digit space, in about 200,000
// requests. AccountsWeb #0012.
func TestGuessBudgetSurvivesANewCode(t *testing.T) {
	h := newHarness(t)
	const email = "guess@example.com"

	requestCode := func() string {
		r := h.post("/accounts/v1/register/start", map[string]string{"email": email})
		defer r.Body.Close()
		if r.StatusCode != http.StatusAccepted {
			h.t.Fatalf("register/start: %d %s", r.StatusCode, bodyString(t, r))
		}
		return h.latestCode(email)
	}
	// A guess that cannot be right by luck, so a pass means what it says.
	notTheCode := func(real string) string {
		if real == "000000" {
			return "111111"
		}
		return "000000"
	}
	guess := func(code string) *http.Response {
		return h.post("/accounts/v1/register/verify", map[string]string{"email": email, "code": code})
	}

	// Three codes, four wrong guesses each until the ADDRESS budget runs out. Each
	// new code resets the row counter, which under the old counting was the only
	// counter there was.
	spent := 0
	for round := 0; round < 3 && spent < store.MaxCodeAttemptsPerAddress; round++ {
		code := requestCode()
		for i := 0; i < 4 && spent < store.MaxCodeAttemptsPerAddress; i++ {
			r := guess(notTheCode(code))
			body := bodyString(t, r)
			if r.StatusCode != http.StatusUnauthorized {
				t.Fatalf("wrong guess %d returned %d: %s", spent+1, r.StatusCode, body)
			}
			spent++
		}
	}
	if spent != store.MaxCodeAttemptsPerAddress {
		t.Fatalf("spent %d guesses, expected to reach the address budget of %d", spent, store.MaxCodeAttemptsPerAddress)
	}

	// A fresh code, whose own row has had no guesses at all. The strongest form of
	// the assertion: even the CORRECT code is refused, because the budget belongs
	// to the address and a new code does not refill it.
	fresh := requestCode()
	r := guess(fresh)
	body := bodyString(t, r)
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a new code brought the guess budget back: the correct code returned %d: %s", r.StatusCode, body)
	}
	// And the refusal is the same generic one, saying nothing about how far the
	// guessing got.
	if strings.Contains(body, "attempt") || strings.Contains(body, "limit") || strings.Contains(body, "too many") {
		t.Errorf("the refusal reveals the state of the guessing: %s", body)
	}

	// The counter is on the address, not on the browser: another address is
	// untouched, and can still complete a registration.
	if n := h.register("other@example.com"); n != 0 {
		t.Errorf("a different address was caught by this one's budget (account %d)", n)
	}
}

// Asking for codes was unlimited, which is the other half of #0012: the guess
// budget only helps if codes cannot be requested forever.
func TestCodeRequestsAreLimitedPerAddressAndStayGeneric(t *testing.T) {
	h := newHarness(t)
	// One address with an account, one without. The refusal must not tell them
	// apart — that difference is an enumeration oracle.
	h.register("known@example.com")
	const unknown = "unknown@example.com"

	start := func(email string) *http.Response {
		return h.post("/accounts/v1/register/start", map[string]string{"email": email})
	}

	var limitedAt int
	for i := 1; i <= 20; i++ {
		r := start(unknown)
		if r.StatusCode == http.StatusTooManyRequests {
			limitedAt = i
			if ra := r.Header.Get("Retry-After"); ra == "" {
				t.Error("a 429 carries no Retry-After")
			} else if n, err := strconv.Atoi(ra); err != nil || n <= 0 {
				t.Errorf("Retry-After is %q, want a positive number of seconds", ra)
			}
			r.Body.Close()
			break
		}
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("request %d: %d %s", i, r.StatusCode, bodyString(t, r))
		}
		r.Body.Close()
	}
	if limitedAt == 0 {
		t.Fatal("twenty code requests for one address were all accepted")
	}
	if limitedAt > 20 {
		t.Fatalf("the limit only bit at request %d", limitedAt)
	}

	// Exhaust the account that exists too, and compare the two refusals exactly.
	var knownBody string
	for i := 0; i < 20; i++ {
		r := start("known@example.com")
		b := bodyString(t, r)
		if r.StatusCode == http.StatusTooManyRequests {
			knownBody = b
			break
		}
	}
	if knownBody == "" {
		t.Fatal("the registered address was never limited")
	}
	unknownRefusal := start(unknown)
	unknownBody := bodyString(t, unknownRefusal)
	if unknownRefusal.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the unknown address is no longer limited: %d", unknownRefusal.StatusCode)
	}
	if knownBody != unknownBody {
		t.Errorf("the refusal differs for a known and an unknown address:\n known:   %s\n unknown: %s", knownBody, unknownBody)
	}

	// A third address still works, so the budget is per address and not a global
	// stop-the-world.
	third := start("third@example.com")
	defer third.Body.Close()
	if third.StatusCode != http.StatusAccepted {
		t.Errorf("an untouched address was refused: %d", third.StatusCode)
	}
}

// The per-address counter has to be in Postgres rather than in each process:
// otherwise an attacker spreading requests over two replicas gets each replica's
// budget. A second provider on the same database stands in for the second replica.
func TestPerAddressBudgetIsSharedAcrossReplicas(t *testing.T) {
	h := newHarness(t)
	const email = "shared@example.com"
	ctx := context.Background()

	// Spend the address's code-request budget through the first instance.
	for i := 0; i < 20; i++ {
		r := h.post("/accounts/v1/register/start", map[string]string{"email": email})
		code := r.StatusCode
		r.Body.Close()
		if code == http.StatusTooManyRequests {
			break
		}
	}

	// A second process, same database, fresh in-process limiter.
	second, err := provider.New(ctx, h.cfg, provider.Options{Mailer: h.mail})
	if err != nil {
		t.Fatalf("second replica: %v", err)
	}
	defer second.Close()
	srv := httptest.NewServer(second.Handler())
	defer srv.Close()

	blob, _ := json.Marshal(map[string]string{"email": email})
	resp, err := http.Post(srv.URL+"/accounts/v1/register/start", "application/json", bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a second replica gave the address a fresh budget: %d", resp.StatusCode)
	}
}

// checkScripts syntax-checks every inline script with node, when asked to.
func checkScripts(t *testing.T, page string) {
	t.Helper()
	for i, m := range regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(page, -1) {
		f, err := os.CreateTemp(t.TempDir(), "script-*.js")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(m[1])
		f.Close()
		if out, err := exec.Command("node", "--check", f.Name()).CombinedOutput(); err != nil {
			t.Errorf("script %d does not parse: %v\n%s", i, err, out)
		}
	}
}

// withPolicy restarts the provider against the same database with the given
// RegistrationPolicy (nil for none).
func (h *harness) withPolicy(policy provider.RegistrationPolicy) {
	h.t.Helper()
	cfg, err := provider.LoadConfig()
	if err != nil {
		h.t.Fatalf("policy: config: %v", err)
	}
	p, err := provider.New(context.Background(), cfg, provider.Options{Mailer: h.mail, RegistrationPolicy: policy})
	if err != nil {
		h.t.Fatalf("policy: provider: %v", err)
	}
	h.t.Cleanup(p.Close)
	h.handler.Store(p.Handler())
	h.p, h.db, h.cfg = p, p.DB(), cfg
}

// declined asserts a policy refusal: 403 with the message, and nothing stored,
// mailed or verifiable.
func (h *harness) declined(email, wantMessage string) {
	h.t.Helper()
	before := h.sentCodes()
	resp := h.post("/accounts/v1/register/start", map[string]string{"email": email})
	got := bodyString(h.t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(got, "registration_refused") || !strings.Contains(got, wantMessage) {
		h.t.Fatalf("policy refusal: %d %q, want 403 registration_refused with %q", resp.StatusCode, got, wantMessage)
	}
	if h.pendingRows(email) != 0 || h.sentCodes() != before {
		h.t.Fatalf("%s: a refused registration stored or mailed something", email)
	}
	if _, err := h.db.ByIdentifier(context.Background(), "email", email); err == nil {
		h.t.Fatalf("%s: an account exists after a refusal", email)
	}
}

func TestRegistrationPolicyAllowsAndSeesNormalizedEmail(t *testing.T) {
	h := newHarness(t)
	var mu sync.Mutex
	var asked []string
	h.withPolicy(func(_ context.Context, email string) (bool, string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, email)
		return true, "", nil
	})
	h.register("  Allowed@Example.com ")
	if _, err := h.db.ByIdentifier(context.Background(), "email", "allowed@example.com"); err != nil {
		t.Fatalf("the allowed account was not created: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) == 0 || asked[0] != "allowed@example.com" {
		t.Fatalf("policy asked about %q, want the normalized address", asked)
	}
}

func TestRegistrationPolicyDenialShowsMessageAndOverridesOpenMode(t *testing.T) {
	h := newHarness(t) // static mode is open: the policy must replace it
	h.withPolicy(func(context.Context, string) (bool, string, error) { return false, "Invite only today.", nil })
	h.declined("new@example.com", "Invite only today.")

	h.withPolicy(func(context.Context, string) (bool, string, error) { return false, "", nil })
	h.declined("new@example.com", "Registration is currently closed.")
}

// The page script cannot run here, so this only checks that the shipped
// sign-in page reads the refusal message and shows it with msg().
func TestSignInPageScriptShowsPolicyRefusal(t *testing.T) {
	h := newHarness(t)
	body := bodyString(t, h.get("/signin"))
	if !strings.Contains(body, "r.status === 403") || !strings.Contains(body, "msg(body.error_description") {
		t.Error("the sign-in page does not render a refusal message")
	}
}

func TestPolicyReplacesInvitationCodeField(t *testing.T) {
	t.Setenv("BOOTSTRAP_CODE", "correct-horse-battery-staple")
	h := newHarness(t)
	if !strings.Contains(bodyString(t, h.get("/signin")), `id="bootstrap"`) {
		t.Fatal("code mode without a policy must show the invitation-code field")
	}
	h.withPolicy(func(context.Context, string) (bool, string, error) { return true, "", nil })
	if strings.Contains(bodyString(t, h.get("/signin")), `id="bootstrap"`) {
		t.Fatal("a policy replaces the code, so the field must not be shown")
	}
}

func TestAllowingPolicyOverridesClosedMode(t *testing.T) {
	t.Setenv("REGISTRATION", "closed")
	h := newHarness(t)
	h.withPolicy(func(context.Context, string) (bool, string, error) { return true, "", nil })
	h.register("invited@example.com")
	if _, err := h.db.ByIdentifier(context.Background(), "email", "invited@example.com"); err != nil {
		t.Fatalf("account not created: %v", err)
	}
}

func TestPolicyIsAskedAgainWhenTheCodeIsVerified(t *testing.T) {
	// A bad code is the reference answer a refusal must be identical to.
	h0 := newHarness(t)
	bad := h0.post("/accounts/v1/register/verify", map[string]string{"email": "nobody@example.com", "code": "000000"})
	wantStatus, wantBody := bad.StatusCode, bodyString(t, bad)
	if wantStatus != http.StatusUnauthorized || !strings.Contains(wantBody, "authentication_failed") {
		t.Fatalf("reference bad-code response: %d %s", wantStatus, wantBody)
	}

	cases := map[string]func(context.Context, string) (bool, string, error){
		"denies": func(context.Context, string) (bool, string, error) { return false, "Closed.", nil },
		"errors": func(context.Context, string) (bool, string, error) { return true, "", errors.New("policy down") },
	}
	for name, later := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			var flipped atomic.Bool
			h.withPolicy(func(ctx context.Context, e string) (bool, string, error) {
				if flipped.Load() {
					return later(ctx, e)
				}
				return true, "", nil
			})
			const email = "inflight@example.com"
			if r := h.post("/accounts/v1/register/start", map[string]string{"email": email}); r.StatusCode != http.StatusAccepted {
				t.Fatalf("start: %d", r.StatusCode)
			}
			code := h.latestCode(email)
			flipped.Store(true)
			r := h.post("/accounts/v1/register/verify", map[string]string{"email": email, "code": code})
			if body := bodyString(t, r); r.StatusCode != wantStatus || body != wantBody {
				t.Fatalf("verify after a refusal: %d %s, want the bad-code answer %d %s", r.StatusCode, body, wantStatus, wantBody)
			}
			if h.pendingRows(email) != 0 {
				t.Fatal("the pending row survived a refusal")
			}
			if _, err := h.db.ByIdentifier(context.Background(), "email", email); err == nil {
				t.Fatal("an account exists after a refusal")
			}
		})
	}
}

func TestRecoveryVerifySucceedsWhilePolicyDenies(t *testing.T) {
	h := newHarness(t)
	const email = "member2@example.com"
	h.register(email)
	h.withPolicy(func(context.Context, string) (bool, string, error) { return false, "Closed.", nil })
	if r := h.post("/accounts/v1/register/start", map[string]string{"email": email}); r.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", r.StatusCode)
	}
	r := h.post("/accounts/v1/register/verify", map[string]string{"email": email, "code": h.latestCode(email)})
	if body := bodyString(t, r); r.StatusCode != http.StatusOK || !strings.Contains(body, `"purpose":"recovery"`) {
		t.Fatalf("recovery verify was gated by the policy: %d %s", r.StatusCode, body)
	}
}

func TestRegistrationPolicyErrorFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.withPolicy(func(context.Context, string) (bool, string, error) {
		return true, "", errors.New("database exploded: secret detail")
	})
	resp := h.post("/accounts/v1/register/start", map[string]string{"email": "new@example.com"})
	got := bodyString(t, resp)
	if resp.StatusCode != http.StatusForbidden || strings.Contains(got, "secret detail") || strings.Contains(got, "exploded") {
		t.Fatalf("error must fail closed with a generic message: %d %q", resp.StatusCode, got)
	}
	if h.pendingRows("new@example.com") != 0 || h.sentCodes() != 0 {
		t.Fatal("an erroring policy let a registration through")
	}
}

func TestRecoverySucceedsWhilePolicyDenies(t *testing.T) {
	h := newHarness(t)
	h.register("member@example.com")
	var calls atomic.Int32
	h.withPolicy(func(context.Context, string) (bool, string, error) {
		calls.Add(1)
		return false, "Closed.", nil
	})
	for _, variant := range []string{"member@example.com", "  MEMBER@Example.com "} {
		before, rows := h.sentCodes(), h.pendingRows("member@example.com")
		resp := h.post("/accounts/v1/register/start", map[string]string{"email": variant})
		if resp.StatusCode != http.StatusAccepted || h.pendingRows("member@example.com") != rows+1 || h.sentCodes() != before+1 {
			t.Fatalf("recovery (%q) was gated by the policy: %d", variant, resp.StatusCode)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("recovery called the policy %d times", n)
	}
	if r := h.login("member@example.com"); r.StatusCode != http.StatusOK {
		t.Fatalf("existing passkey no longer signs in: %d", r.StatusCode)
	}
}

func TestNoPolicyLeavesStaticModeUnchanged(t *testing.T) {
	t.Setenv("REGISTRATION", "closed")
	h := newHarness(t)
	h.withPolicy(nil)
	h.refused("stranger@example.com", "") // still the silent 202
}

// prompt=create goes to the sign-in page opened on account creation, never a
// silent completion and never the chooser, however many accounts are signed in.
func TestPromptCreateSkipsSilentSignIn(t *testing.T) {
	h := newHarness(t)
	s := h.newSite("groups")
	redirect := s.url + "/auth/callback"
	for i, email := range []string{"alice@example.com", "bob@example.com"} {
		h.register(email)
		loc, resp := h.authorize(s.clientID, redirect, "openid", url.Values{"prompt": {"create"}})
		if loc != nil {
			t.Fatalf("%d account(s): prompt=create went back to the site: %v", i+1, loc)
		}
		body := bodyString(t, resp)
		if !regexp.MustCompile(`const CREATE =\s*true\b`).MatchString(body) {
			t.Errorf("%d account(s): sign-in page not opened on account creation", i+1)
		}
		if !regexp.MustCompile(`const ADDING =\s*true\b`).MatchString(body) {
			t.Errorf("%d account(s): sign-in page does not say accounts are signed in", i+1)
		}
		if strings.Contains(body, "Choose an account") {
			t.Errorf("%d account(s): prompt=create showed the chooser", i+1)
		}
	}
}

func TestPromptCreateWithNoneIsRefused(t *testing.T) {
	h := newHarness(t)
	s := h.newSite("groups")
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid", url.Values{"prompt": {"none create"}})
	if loc == nil {
		t.Fatalf("prompt=none create showed a page: %d", resp.StatusCode)
	}
	if loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("prompt=none create: %v", loc.Query())
	}
}

func TestSignInPageWithoutCreate(t *testing.T) {
	h := newHarness(t)
	s := h.newSite("groups")
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid", nil)
	if loc != nil {
		t.Fatalf("authorize without a session went back to the site: %v", loc)
	}
	if body := bodyString(t, resp); !regexp.MustCompile(`const CREATE =\s*false\b`).MatchString(body) {
		t.Errorf("sign-in page without prompt=create opened on account creation")
	}
}

func TestDiscoveryListsPromptValues(t *testing.T) {
	h := newHarness(t)
	resp := h.get("/.well-known/openid-configuration")
	var doc struct {
		Prompts []string `json:"prompt_values_supported"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	for _, want := range []string{"none", "login", "select_account", "create"} {
		found := false
		for _, p := range doc.Prompts {
			found = found || p == want
		}
		if !found {
			t.Errorf("prompt_values_supported = %v, missing %q", doc.Prompts, want)
		}
	}
}

// A listed reserved domain's code goes to the log, not the mailer; any other
// address, even another reserved one, still reaches the mailer.
func TestTestMailDomainsWrapsMailer(t *testing.T) {
	t.Setenv("TEST_MAIL_DOMAINS", "example.test")
	h := newHarness(t)
	h.post("/accounts/v1/register/start", map[string]string{"email": "x@example.test"})
	if n := h.sentCodes(); n != 0 {
		t.Fatalf("a listed test domain reached the mailer %d times", n)
	}
	h.post("/accounts/v1/register/start", map[string]string{"email": "x@mail.example.net"})
	if n := h.sentCodes(); n != 1 {
		t.Fatalf("an unlisted address reached the mailer %d times, want 1", n)
	}
}

// A Config built by hand, without Load, still cannot list a real domain.
func TestNewRefusesUnreservedTestMailDomain(t *testing.T) {
	for _, d := range []string{"gmail.com", "Example.TEST"} {
		cfg := &provider.Config{Issuer: "https://id.example.com", TestMailDomains: []string{d}}
		if _, err := provider.New(context.Background(), cfg, provider.Options{}); err == nil || !strings.Contains(err.Error(), "TestMailDomains") {
			t.Fatalf("New with TestMailDomains %q: err = %v, want a TestMailDomains error", d, err)
		}
	}
}

// idTokenFor signs the named account in to the site and returns its ID token
// and refresh token.
func (h *harness) idTokenFor(s *site, email string) (idToken, refresh string) {
	h.t.Helper()
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid offline_access",
		url.Values{"login_hint": {email}})
	if loc == nil || loc.Query().Get("code") == "" {
		h.t.Fatalf("authorize for %s issued no code: %v %v", email, loc, resp)
	}
	out := h.redeemCode(s, loc.Query().Get("code"))
	idToken, _ = out["id_token"].(string)
	refresh, _ = out["refresh_token"].(string)
	if idToken == "" {
		h.t.Fatalf("no id_token for %s: %v", email, out)
	}
	return idToken, refresh
}

// endSession posts RP-initiated logout as a site's server would.
func (h *harness) endSession(s *site, idToken string) *http.Response {
	h.t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.PostForm(h.srv.URL+"/oauth/end_session",
		url.Values{"id_token_hint": {idToken}, "client_id": {s.clientID}})
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (h *harness) ssoSessions(email string) (count int, isDefault bool) {
	h.t.Helper()
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT count(*), coalesce(bool_or(s.is_default), false)
		   FROM sso_sessions s JOIN users u ON u.id = s.user_id WHERE u.subject = $1`,
		h.subjectOf(email)).Scan(&count, &isDefault); err != nil {
		h.t.Fatal(err)
	}
	return count, isDefault
}

func TestEndSessionWithHintEndsOnlyThatAccount(t *testing.T) {
	h := newHarness(t)
	h.register("alice@example.com")
	h.register("bob@example.com")
	s := h.newSite("groups")
	aliceID, aliceRefresh := h.idTokenFor(s, "alice@example.com")

	if resp := h.endSession(s, aliceID); resp.StatusCode >= 400 {
		t.Fatalf("end_session: %d", resp.StatusCode)
	}
	if n, _ := h.ssoSessions("alice@example.com"); n != 0 {
		t.Errorf("alice has %d sessions after end_session, want 0", n)
	}
	if n, def := h.ssoSessions("bob@example.com"); n != 1 || !def {
		t.Errorf("bob has %d sessions (default %v), want 1 default", n, def)
	}
	if aliceRefresh != "" {
		status, _ := h.token(url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {aliceRefresh},
			"client_id": {s.clientID}, "client_secret": {s.secret},
		})
		if status == http.StatusOK {
			t.Error("alice's refresh token still works after end_session")
		}
	}
}

func TestEndSessionUnknownSIDIsNotAnError(t *testing.T) {
	h := newHarness(t)
	h.register("again@example.com")
	s := h.newSite("groups")
	idToken, _ := h.idTokenFor(s, "again@example.com")

	if resp := h.endSession(s, idToken); resp.StatusCode >= 400 {
		t.Fatalf("first end_session: %d", resp.StatusCode)
	}
	if resp := h.endSession(s, idToken); resp.StatusCode >= 400 {
		t.Fatalf("end_session for an ended session: %d", resp.StatusCode)
	}
}

func TestSelectAccountWithNoSessionsGoesToSignIn(t *testing.T) {
	h := newHarness(t)
	s := h.newSite("groups")
	loc, resp := h.authorize(s.clientID, s.url+"/auth/callback", "openid",
		url.Values{"prompt": {"select_account"}})
	if loc != nil {
		t.Fatalf("select_account with no sessions completed: %v", loc)
	}
	defer resp.Body.Close()
	if !strings.HasSuffix(resp.Request.URL.Path, "/signin") {
		t.Fatalf("select_account with no sessions landed on %s, want the sign-in page", resp.Request.URL.Path)
	}
}

// An ID token lives minutes and a site session lives weeks, so the hint a site
// sends at sign-out has almost always expired. Logout must still end the
// session (OpenID Connect RP-Initiated Logout 1.0, section 2).
func TestEndSessionExpiredHintStillEnds(t *testing.T) {
	h := newHarness(t)
	h.register("late@example.com")
	s := h.newSite("groups")
	idToken, _ := h.idTokenFor(s, "late@example.com")

	// Re-sign the same claims with the provider's own key, aged past expiry.
	parsed, err := jose.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(parsed.UnsafePayloadWithoutVerification(), &claims); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour).Unix()
	claims["iat"], claims["exp"] = past, past+int64(provider.IDTokenTTL/time.Second)
	if _, ok := claims["auth_time"]; ok {
		claims["auth_time"] = past
	}

	kid := h.ringKID(t)
	var blob []byte
	if err := h.db.Pool().QueryRow(context.Background(),
		`SELECT private_key FROM signing_keys WHERE kid = $1`, kid).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	pemKey, err := h.sealer().Unseal(kid, blob)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemKey)
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	if resp := h.endSession(s, expired); resp.StatusCode >= 400 {
		t.Fatalf("end_session with an expired hint: %d", resp.StatusCode)
	}
	if n, _ := h.ssoSessions("late@example.com"); n != 0 {
		t.Errorf("late has %d sessions after end_session with an expired hint, want 0", n)
	}
}
