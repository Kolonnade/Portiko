package provider

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/Kolonnade/Portiko/internal/store"
)

// Login is the handoff between zitadel/oidc and the people signing in: the
// provider sends every authorization request here by id, and this decides
// whether an account already signed in can complete it, whether the person must
// choose, or whether a passkey ceremony is needed.
type Login struct{ auth *Auth }

// promptCreate is OpenID Connect's prompt=create
// (https://openid.net/specs/openid-connect-prompt-create-1_0.html): the site
// asks for a new account. zitadel/oidc has no constant for it.
const promptCreate = "create"

// Start: GET /login?authRequestID=
func (l *Login) Start(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.URL.Query().Get("authRequestID")
	ar, err := l.auth.db.AuthRequestByID(ctx, id)
	if err != nil {
		l.expired(w, r, id)
		return
	}
	if ar.Done {
		// Somebody already completed it, perhaps in another browser.
		l.auth.pages.linkExpired(w)
		return
	}
	c, err := l.auth.db.ClientByID(ctx, ar.ClientID)
	if err != nil {
		l.fail(w, r, ar, oidc.ErrInvalidRequest().WithDescription("unknown client"))
		return
	}
	// There is no consent screen yet, so only this deployment's own sites may be
	// signed in to. A third party must not be able to borrow the sign-in. This is
	// also enforced at the moment of completion (see completableBy), so a path
	// that reaches completion another way — the chooser, or a passkey ceremony
	// started from /signin — is gated too, not only this entry point.
	if !c.FirstParty() {
		l.fail(w, r, ar, errThirdParty())
		return
	}

	signedIn := l.auth.accounts(r)
	candidates := l.candidates(r, ar, signedIn)
	prompt := func(p string) bool { return slices.Contains(ar.Prompt, p) }

	switch {
	case prompt(oidc.PromptNone):
		switch len(candidates) {
		case 1:
			l.complete(w, r, ar, &candidates[0])
		case 0:
			l.fail(w, r, ar, oidc.ErrLoginRequired().WithDescription("no signed-in account matches this request"))
		default:
			// OpenID Connect names this account_selection_required, a kind of
			// interaction_required: the person has to choose, and a silent
			// request cannot ask them.
			l.fail(w, r, ar, oidc.ErrInteractionRequired().WithDescription("account_selection_required: several accounts are signed in"))
		}
	case prompt(promptCreate):
		// The site asked for a new account: never complete silently and never
		// offer the chooser, even when accounts are signed in.
		http.Redirect(w, r, l.auth.cfg.BasePath()+"/signin?authRequestID="+url.QueryEscape(id), http.StatusFound)
	case prompt(oidc.PromptLogin), prompt(oidc.PromptSelectAccount) && len(candidates) == 0:
		// Asked to sign in afresh, or to choose with nobody to choose from.
		http.Redirect(w, r, l.auth.cfg.BasePath()+"/signin?authRequestID="+url.QueryEscape(id), http.StatusFound)
	case prompt(oidc.PromptSelectAccount) || len(candidates) > 1:
		l.auth.pages.chooser(w, r, chooserData{
			AuthRequestID: id, ClientName: c.DisplayName, Accounts: viewsOf(candidates, -1),
		})
	case len(candidates) == 1:
		l.complete(w, r, ar, &candidates[0])
	default:
		http.Redirect(w, r, l.auth.cfg.BasePath()+"/signin?authRequestID="+url.QueryEscape(id), http.StatusFound)
	}
}

// Select: POST /login/select — the chooser's form.
func (l *Login) Select(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r, l.auth.cfg.Issuer) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	id := r.PostFormValue("authRequestID")
	ar, err := l.auth.db.AuthRequestByID(ctx, id)
	if err != nil {
		l.expired(w, r, id)
		return
	}
	n, err := strconv.Atoi(r.PostFormValue("account"))
	if err != nil {
		http.Redirect(w, r, l.auth.cfg.BasePath()+"/login?authRequestID="+url.QueryEscape(id), http.StatusSeeOther)
		return
	}
	chosen := findAccount(l.candidates(r, ar, l.auth.accounts(r)), n)
	if chosen == nil {
		// Signed out in another tab, or not an account this request allows:
		// ask again rather than guess.
		http.Redirect(w, r, l.auth.cfg.BasePath()+"/login?authRequestID="+url.QueryEscape(id), http.StatusSeeOther)
		return
	}
	l.complete(w, r, ar, chosen)
}

// candidates narrows the signed-in accounts to those the request allows: the
// subject named by an id_token_hint, the account named by a login_hint, and only
// sessions whose authentication is recent enough for max_age.
func (l *Login) candidates(r *http.Request, ar *store.AuthRequest, signedIn []account) []account {
	var hintUser int64
	if ar.LoginHint != "" {
		if u, err := l.auth.db.BySubject(r.Context(), ar.LoginHint); err == nil {
			hintUser = u.ID
		} else if u, err := l.auth.db.ByIdentifier(r.Context(), "email", ar.LoginHint); err == nil {
			hintUser = u.ID
		}
	}
	// A login_hint that resolves to no account matches nothing, rather than
	// being ignored as if it were absent. Ignoring it would silently complete
	// with some other account and so tell the caller the address has no account
	// here — an enumeration oracle.
	if ar.LoginHint != "" && hintUser == 0 {
		return nil
	}
	out := make([]account, 0, len(signedIn))
	for _, a := range signedIn {
		if ar.HintSubject != "" && a.User.Subject != ar.HintSubject {
			continue
		}
		if ar.LoginHint != "" && a.UserID != hintUser {
			continue
		}
		if ar.MaxAge != nil && time.Since(a.AuthenticatedAt) > time.Duration(*ar.MaxAge)*time.Second {
			continue
		}
		out = append(out, a)
	}
	return out
}

// complete records which account completes the request and resumes it inside
// zitadel/oidc, which issues the code.
func (l *Login) complete(w http.ResponseWriter, r *http.Request, ar *store.AuthRequest, a *account) {
	if !l.auth.completableBy(r.Context(), ar.ClientID) {
		l.fail(w, r, ar, errThirdParty())
		return
	}
	completion, err := l.auth.db.CompleteAuthRequest(r.Context(), ar.ID, a.UserID, a.SID, a.AuthenticatedAt, a.AMR)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			l.auth.pages.linkExpired(w)
			return
		}
		slog.ErrorContext(r.Context(), "completing authorization request", "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	l.auth.emitFor(r, ar.ID, ar.ClientID, StageRedirected, OutcomeOK, "", "server")
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, callbackURL(l.auth.cfg.Issuer, ar.ID, completion), http.StatusFound)
}

const (
	// callbackPath is where zitadel/oidc issues the code of a completed request.
	callbackPath = "/oauth/authorize/callback"
	// completionParam carries the completion secret there.
	completionParam = "completion"
)

type completionKey struct{}

func completionFrom(ctx context.Context) string {
	s, _ := ctx.Value(completionKey{}).(string)
	return s
}

// Resume stands in front of zitadel/oidc's callback, which issues a code to
// whoever names a completed request. The id is known to whoever started the
// request, who need not be the person who signed in, so the browser must also
// present the secret it was given when it completed the request. Anything else
// gets a page, and the request is left as it was.
//
// The secret goes on to storage.SaveAuthCode, which spends it. That refuses
// too, so no route around this handler can issue a code.
func (l *Login) Resume(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// GET only: a form body could name another request than the query, and a
		// HEAD would spend the secret without delivering the code.
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		secret := q.Get(completionParam)
		ar, err := l.auth.db.AuthRequestByID(r.Context(), q.Get("id"))
		if err != nil || !ar.Done || !store.SecretMatches(secret, ar.CompletionHash) {
			l.auth.pages.linkExpired(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), completionKey{}, secret)))
	})
}

// fail sends a protocol error back to the client's registered redirect URI.
// expired answers for a request that is no longer live. One that ran out
// before anyone completed it, and is still retained, goes back to its site as
// login_required with the site's state, so the site can start its sign-in again
// and keep where the person was going. Anything else gets a page.
func (l *Login) expired(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	if ar, err := l.auth.db.ExpiredAuthRequest(ctx, id); err == nil {
		// The redirect URI was checked when the request was made; check it is
		// still registered, so a site that was removed is not redirected to.
		if c, err := l.auth.db.ClientByID(ctx, ar.ClientID); err == nil && slices.Contains(c.RedirectURIs, ar.RedirectURI) {
			l.auth.emitFor(r, ar.ID, ar.ClientID, StageRedirected, OutcomeFail, "request_expired", "server")
			op.AuthRequestError(w, r, errAuthRequest{ar},
				oidc.ErrLoginRequired().WithDescription("the sign-in took too long; start it again"), l.auth.op)
			return
		}
	}
	l.auth.emit(r, StagePageShown, OutcomeFail, "request_expired")
	l.auth.pages.linkExpired(w)
}

func (l *Login) fail(w http.ResponseWriter, r *http.Request, ar *store.AuthRequest, err error) {
	reason := "error"
	var oerr *oidc.Error
	if errors.As(err, &oerr) {
		reason = string(oerr.ErrorType)
	}
	l.auth.emitFor(r, ar.ID, ar.ClientID, StageRedirected, OutcomeFail, reason, "server")
	op.AuthRequestError(w, r, errAuthRequest{ar}, err, l.auth.op)
}

// crossSiteSafe reports whether a state-changing request is safe to act on: it
// came from this provider's own pages, or from a non-browser caller that sends
// no browser-fetch metadata at all. It guards the endpoints that accept a form
// post (sign-out, switch default), which — unlike the JSON-only endpoints — a
// cross-site page can submit without a CORS preflight.
//
// A browser states the request's provenance in Sec-Fetch-Site; when it is
// absent (an older browser, or a native client) the Origin header decides, and
// a request with neither header is a non-browser caller and is allowed. A
// cross-site or same-site (sibling subdomain) browser request is refused.
func crossSiteSafe(r *http.Request, issuer string) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "cross-site", "same-site":
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		iss, err := url.Parse(issuer)
		if err != nil {
			return false
		}
		return origin == iss.Scheme+"://"+iss.Host
	}
	// No Sec-Fetch-Site and no Origin: a native or server-side caller, not a
	// browser that could be driven cross-site.
	return true
}

// errThirdParty is the refusal a non-first-party client's request gets: there is
// no consent screen yet, so only this deployment's own sites may be signed in to.
func errThirdParty() *oidc.Error {
	return oidc.ErrAccessDenied().WithDescription("consent is not yet supported, so only first-party sites may sign in")
}

// completableBy reports whether a request for clientID may be completed: the
// client must exist and be first-party. Every path that completes a request
// checks this, so a request cannot be finished for a third party however the
// person was routed to the ceremony.
func (a *Auth) completableBy(ctx context.Context, clientID string) bool {
	c, err := a.db.ClientByID(ctx, clientID)
	return err == nil && c.FirstParty()
}

// sameOrigin reports whether a state-changing request came from this provider's
// own pages. The cookie is SameSite=Lax already; this is the second lock.
func sameOrigin(r *http.Request, issuer string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Older browsers omit Origin on same-origin form posts; fall back to
		// Referer, and refuse when neither is present.
		ref, err := url.Parse(r.Header.Get("Referer"))
		if err != nil || ref.Host == "" {
			return false
		}
		origin = ref.Scheme + "://" + ref.Host
	}
	iss, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	return origin == iss.Scheme+"://"+iss.Host
}
