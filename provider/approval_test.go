package provider_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"github.com/Kolonnade/Portiko/provider"
)

// approve runs one of the Approve calls as the embedding site's handler would
// and gives the cookie it sets to the harness's browser.
func (h *harness) approve(call func(http.ResponseWriter, *http.Request) error) error {
	h.t.Helper()
	w := httptest.NewRecorder()
	if err := call(w, httptest.NewRequest("POST", "/join/x", nil)); err != nil {
		if len(w.Result().Cookies()) > 0 {
			h.t.Fatal("a refused approval set a cookie")
		}
		return err
	}
	ck := w.Result().Cookies()
	if len(ck) != 1 || !ck[0].HttpOnly || ck[0].SameSite != http.SameSiteLaxMode || (h.prefix != "" && ck[0].Path != h.prefix) {
		h.t.Fatalf("approval cookie %+v", ck)
	}
	u, _ := url.Parse(h.srv.URL + h.prefix + "/")
	h.client.Jar.SetCookies(u, ck)
	return nil
}

func (h *harness) approveNew(email string) error {
	return h.approve(func(w http.ResponseWriter, r *http.Request) error { return h.p.ApproveRegistration(w, r, email) })
}

func (h *harness) approveRecovery(subject string) error {
	return h.approve(func(w http.ResponseWriter, r *http.Request) error { return h.p.ApproveRecovery(w, r, subject) })
}

func (h *harness) otherBrowser() {
	jar, _ := cookiejar.New(nil)
	h.client = &http.Client{Jar: jar, Timeout: h.client.Timeout}
}

// raw posts JSON with the given Origin and returns the status and body.
func (h *harness) raw(path, origin string, body any) (int, map[string]any) {
	h.t.Helper()
	blob, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", h.srv.URL+h.prefix+path, bytes.NewReader(blob))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (h *harness) begin() (int, map[string]any) {
	return h.raw("/accounts/v1/register/approved", h.srv.URL, map[string]any{})
}

func (h *harness) finishPassword(token any, pw string) (int, map[string]any) {
	return h.raw("/accounts/v1/register/password", h.srv.URL, map[string]any{"token": token, "password": pw})
}

func (h *harness) finishPasskey(creation any) (int, string) {
	h.t.Helper()
	blob, _ := json.Marshal(creation)
	options, err := virtualwebauthn.ParseAttestationOptions(string(blob))
	if err != nil {
		h.t.Fatal(err)
	}
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	resp, err := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/register/finish", "application/json",
		strings.NewReader(virtualwebauthn.CreateAttestationResponse(h.rp, h.auth, cred, *options)))
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, bodyString(h.t, resp)
}

func (h *harness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.Pool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// passwordHarness is a harness under a prefix with PASSWORDS=allow, as Agora runs it.
func passwordHarness(t *testing.T) *harness {
	t.Setenv("PASSWORDS", "allow")
	return newHarnessAt(t, "/id")
}

func TestApprovedRegistrationWithPasskey(t *testing.T) {
	h := passwordHarness(t)
	if err := h.approveNew(" Ada@Example.com "); err != nil {
		t.Fatal(err)
	}
	if page := bodyString(t, h.get("/signin")); !strings.Contains(page, `id="approvedStep"`) || !strings.Contains(page, "ada@example.com") {
		t.Fatalf("the sign-in page does not offer the approval:\n%s", page)
	}
	code, out := h.begin()
	if code != http.StatusOK || out["purpose"] != "registration" {
		t.Fatalf("begin: %d %v", code, out)
	}
	if code, body := h.finishPasskey(out["creation_options"]); code != http.StatusOK {
		t.Fatalf("finish: %d %s", code, body)
	}
	if n := h.count(`SELECT count(*) FROM identifiers WHERE value = 'ada@example.com' AND NOT confirmed`); n != 1 {
		t.Errorf("the address is recorded as confirmed")
	}
	// Spent: the same browser can't use it again.
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("a spent approval began again: %d", code)
	}
	if len(h.mail.codes) != 0 {
		t.Errorf("codes were mailed: %v", h.mail.codes)
	}
}

func TestApprovedRegistrationWithPassword(t *testing.T) {
	h := passwordHarness(t)
	if err := h.approveNew("ada@example.com"); err != nil {
		t.Fatal(err)
	}
	_, out := h.begin()
	if code, body := h.finishPassword(out["password_token"], "short"); code != http.StatusBadRequest || body["error"] != "weak_password" {
		t.Fatalf("weak password: %d %v", code, body)
	}
	if code, body := h.finishPassword(out["password_token"], goodPassword); code != http.StatusOK {
		t.Fatalf("password: %d %v", code, body)
	}
	if code, _ := h.finishPassword(out["password_token"], goodPassword); code != http.StatusUnauthorized {
		t.Errorf("the token worked twice: %d", code)
	}
	if n := h.count(`SELECT count(*) FROM identifiers WHERE value = 'ada@example.com' AND NOT confirmed`); n != 1 {
		t.Errorf("the address is recorded as confirmed")
	}
}

// The point of keeping the two apart: a link for new people must not open an
// account that exists, whichever address they type and whenever it was made.
func TestApprovedRegistrationNeverOpensAnAccount(t *testing.T) {
	h := passwordHarness(t)
	h.register("owner@example.com")
	h.otherBrowser()
	if err := h.approveNew("OWNER@example.com"); !errors.Is(err, provider.ErrAddressInUse) {
		t.Fatalf("approving a taken address: %v", err)
	}
	if err := h.approveNew("not an address"); !errors.Is(err, provider.ErrInvalidEmail) {
		t.Fatalf("approving nonsense: %v", err)
	}
	// Approved first, taken by someone else before it is spent.
	if err := h.approveNew("late@example.com"); err != nil {
		t.Fatal(err)
	}
	_, out := h.begin()
	attacker := h.client
	h.otherBrowser()
	h.register("late@example.com")
	late := h.subjectOf("late@example.com")
	h.client = attacker
	if code, body := h.finishPassword(out["password_token"], goodPassword); code != http.StatusUnauthorized {
		t.Fatalf("took over an account with a password: %d %v", code, body)
	}
	if err := h.approveNew("later@example.com"); err != nil {
		t.Fatal(err)
	}
	_, out = h.begin()
	h.otherBrowser()
	h.register("later@example.com")
	h.client = attacker
	if code, body := h.finishPasskey(out["creation_options"]); code != http.StatusUnauthorized {
		t.Fatalf("took over an account with a passkey: %d %s", code, body)
	}
	if h.subjectOf("late@example.com") != late || h.count(`SELECT count(*) FROM passwords`) != 0 || h.count(`SELECT count(*) FROM passkey_credentials`) != 3 {
		t.Error("an existing account changed")
	}
}

func TestApprovedRecovery(t *testing.T) {
	h := passwordHarness(t)
	h.register("owner@example.com")
	h.register("other@example.com")
	sub := h.subjectOf("owner@example.com")
	h.otherBrowser()
	if err := h.approveRecovery("nobody"); !errors.Is(err, provider.ErrNoAccount) {
		t.Fatalf("recovering nobody: %v", err)
	}
	if err := h.approveRecovery(sub); err != nil {
		t.Fatal(err)
	}
	if page := bodyString(t, h.get("/signin")); !strings.Contains(page, "Get back into") {
		t.Errorf("the page does not say it is a recovery")
	}
	code, out := h.begin()
	if code != http.StatusOK || out["purpose"] != "recovery" {
		t.Fatalf("begin: %d %v", code, out)
	}
	code, body := h.finishPassword(out["password_token"], goodPassword)
	if code != http.StatusOK || body["subject"] != sub {
		t.Fatalf("recovery: %d %v", code, body)
	}
	if h.count(`SELECT count(*) FROM passwords WHERE restricted_until > now() + interval '6 days'`) != 1 {
		t.Error("the recovered password has no hold")
	}
	if len(h.auditRows("account.recovered")) != 1 {
		t.Error("the recovery is not audited")
	}
}

// An approval names an account. If its address moves to another account before
// the approval is spent, it must not follow.
func TestApprovedRecoveryStaysWithItsAccount(t *testing.T) {
	h := passwordHarness(t)
	h.register("owner@example.com")
	h.register("other@example.com")
	if err := h.approveRecovery(h.subjectOf("owner@example.com")); err != nil {
		t.Fatal(err)
	}
	_, out := h.begin()
	if _, err := h.db.Pool().Exec(context.Background(), `UPDATE identifiers SET is_primary = FALSE, user_id = (SELECT user_id FROM identifiers WHERE value = 'other@example.com') WHERE value = 'owner@example.com'`); err != nil {
		t.Fatal(err)
	}
	if code, body := h.finishPassword(out["password_token"], goodPassword); code != http.StatusUnauthorized {
		t.Errorf("password on the other account: %d %v", code, body)
	}
	if code, _ := h.finishPasskey(out["creation_options"]); code != http.StatusUnauthorized {
		t.Errorf("passkey on the other account: %d", code)
	}
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("began for the other account: %d", code)
	}
}

func TestApprovalRefusals(t *testing.T) {
	h := passwordHarness(t)
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("no approval: %d", code)
	}
	if err := h.approveNew("ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if code, out := h.raw("/accounts/v1/register/approved", "https://evil.example", map[string]any{}); code != http.StatusForbidden || out["password_token"] != nil {
		t.Errorf("cross-origin: %d %v", code, out)
	}
	// An approval is not a code, and an empty code never matches it.
	for _, code := range []string{"", "000000"} {
		if status, _ := h.raw("/accounts/v1/register/verify", h.srv.URL, map[string]any{"email": "ada@example.com", "code": code}); status != http.StatusUnauthorized {
			t.Errorf("verify with code %q: %d", code, status)
		}
	}
	// A code's own token is not an approval.
	h.post("/accounts/v1/register/start", map[string]string{"email": "bob@example.com"}).Body.Close()
	var token string
	if err := h.db.Pool().QueryRow(context.Background(), `SELECT token FROM pending_registrations WHERE email = 'bob@example.com'`).Scan(&token); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`WITH x AS (UPDATE pending_registrations SET expires_at = now() - interval '1 second' WHERE approved RETURNING 1) SELECT count(*) FROM x`); n != 1 {
		t.Fatalf("expired %d approvals", n)
	}
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("expired: %d", code)
	}
	u, _ := url.Parse(h.srv.URL + h.prefix + "/")
	h.client.Jar.SetCookies(u, []*http.Cookie{{Name: "accounts_approval", Value: token, Path: h.prefix}})
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("a code's token as an approval: %d", code)
	}
}

// The site's policy is asked when an approval is spent, so withdrawing an
// invite stops people already approved.
func TestApprovalAsksThePolicy(t *testing.T) {
	h := passwordHarness(t)
	allow := true
	p, err := provider.New(context.Background(), h.cfg, provider.Options{NoMail: true,
		RegistrationPolicy: func(context.Context, string) (bool, string, error) { return allow, "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	h.p = p
	h.handler.Store(p.Handler())
	if err := h.approveNew("ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.begin(); code != http.StatusOK {
		t.Fatalf("allowed: %d", code)
	}
	allow = false
	if code, _ := h.begin(); code != http.StatusUnauthorized {
		t.Errorf("after the policy changed: %d", code)
	}
}

func TestNoMail(t *testing.T) {
	h := passwordHarness(t)
	h.register("owner@example.com")
	p, err := provider.New(context.Background(), h.cfg, provider.Options{NoMail: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	h.p = p
	h.handler.Store(p.Handler())
	h.otherBrowser()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	before := h.count(`SELECT count(*) FROM pending_registrations`)
	for _, email := range []string{"owner@example.com", "new@example.com"} {
		if code, out := h.raw("/accounts/v1/register/start", h.srv.URL, map[string]any{"email": email}); code != http.StatusForbidden || out["error"] != "registration_refused" {
			t.Errorf("start for %s: %d %v", email, code, out)
		}
	}
	if h.count(`SELECT count(*) FROM pending_registrations`) != before {
		t.Error("a code was made")
	}
	page := bodyString(t, h.get("/signin"))
	if strings.Contains(page, `id="showEmail"`) || !strings.Contains(page, "Ask whoever runs this site") {
		t.Error("the page still offers emailed codes")
	}
	if err := h.approveNew("new@example.com"); err != nil {
		t.Fatal(err)
	}
	_, out := h.begin()
	if code, body := h.finishPassword(out["password_token"], goodPassword); code != http.StatusOK {
		t.Fatalf("sign-up: %d %v", code, body)
	}
	if strings.Contains(buf.String(), "new@example.com") || strings.Contains(buf.String(), "code=") {
		t.Errorf("the log holds an address or a code: %s", buf.String())
	}
}
