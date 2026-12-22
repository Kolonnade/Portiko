package provider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Kolonnade/Portiko/internal/accounts"
	"github.com/Kolonnade/Portiko/internal/store"
	kitprotocol "github.com/Kolonnade/Portiko/protocol"
)

// approvalCookie carries an approval to the provider's pages: a token is never
// put in a URL, where it would reach history, logs and Referer headers.
const approvalCookie = "accounts_approval"

// ErrAddressInUse: ApproveRegistration was given an address that already has
// an account. Send the person to sign in instead.
var ErrAddressInUse = accounts.ErrAddressInUse

// ErrInvalidEmail: ApproveRegistration was given something that is not an
// email address.
var ErrInvalidEmail = accounts.ErrInvalidEmail

// ErrNoAccount: ApproveRecovery was given a subject with no active account.
var ErrNoAccount = errors.New("provider: no such account")

// ApproveRegistration lets the browser making r create an account for email
// without an emailed code, for the next 30 minutes. It sets a cookie on w, so
// call it before writing the response, then redirect to a sign-in with
// prompt=create.
//
// The site vouches for the person: call it only after checking a secret of its
// own, such as a one-time link, in a same-origin POST. The RegistrationPolicy
// still decides. An existing account is never touched, whatever address is
// given; that is ErrAddressInUse. Nobody proved the address, so sites are told
// email_verified false.
func (p *Provider) ApproveRegistration(w http.ResponseWriter, r *http.Request, email string) error {
	token, expires, err := p.auth.svc.ApproveRegistration(r.Context(), email)
	if err != nil {
		return err
	}
	p.auth.setApproval(w, token, expires)
	return nil
}

// ApproveRecovery lets the browser making r add a passkey, or set the
// password, on the account with this subject, for the next 30 minutes, then
// signs it in. Redirect to a sign-in with prompt=login afterwards.
//
// It opens the account to whoever makes the request, so check a secret that
// was made for this account, in a same-origin POST. The new passkey or
// password is under the recovery hold (docs/recovery.md).
func (p *Provider) ApproveRecovery(w http.ResponseWriter, r *http.Request, subject string) error {
	token, expires, err := p.auth.svc.ApproveRecovery(r.Context(), subject)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoAccount
	}
	if err != nil {
		return err
	}
	p.auth.setApproval(w, token, expires)
	return nil
}

func (h *Auth) setApproval(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: approvalCookie, Value: token, Path: cookiePath(h.cfg.BasePath()), Expires: expires,
		HttpOnly: true, Secure: !h.cfg.DevInsecure, SameSite: http.SameSiteLaxMode,
	})
}

func (h *Auth) clearApproval(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: approvalCookie, Path: cookiePath(h.cfg.BasePath()), MaxAge: -1,
		HttpOnly: true, Secure: !h.cfg.DevInsecure, SameSite: http.SameSiteLaxMode,
	})
}

func approvalToken(r *http.Request) string {
	if ck, err := r.Cookie(approvalCookie); err == nil {
		return ck.Value
	}
	return ""
}

// approval is the address this browser is approved for, "" for none, and
// whether that is a recovery.
func (h *Auth) approval(r *http.Request) (email string, recovery bool) {
	p, err := h.svc.Approved(context.WithoutCancel(r.Context()), approvalToken(r))
	if err != nil {
		return "", false
	}
	return p.Email, p.Purpose == "recovery"
}

// BeginApproved: POST /accounts/v1/register/approved → what register/verify
// answers, for a browser that holds an approval instead of a code.
//
// JSON from the provider's own origin only, like the password endpoints:
// password_token finishes the account, so no other site may ask for it.
func (h *Auth) BeginApproved(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, &kitprotocol.Error{
			Code: kitprotocol.ErrInvalidRequest, Description: "expected application/json"})
		return
	}
	if !sameOrigin(r, h.cfg.Issuer) {
		writeError(w, http.StatusForbidden, &kitprotocol.Error{
			Code: kitprotocol.ErrAccessDenied, Description: "cross-origin request refused"})
		return
	}
	res, err := h.svc.BeginApproved(r.Context(), approvalToken(r))
	if err != nil {
		h.emit(r, StageCodeVerified, OutcomeFail, "approval")
		generic(w)
		return
	}
	h.emit(r, StagePasskeyCreateStarted, OutcomeOK, "")
	out := map[string]any{"purpose": res.Purpose, "creation_options": res.Options}
	if h.cfg.PasswordsAllowed() {
		out["password_token"] = res.Token
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

// mailOff refuses what needs an emailed code on a site with NoMail.
func mailOff(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, &kitprotocol.Error{Code: ErrRegistrationRefused,
		Description: "This site doesn’t send email. Ask whoever runs it for a link."})
}
