package provider

import (
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/Kolonnade/Portiko/internal/config"
	"github.com/Kolonnade/Portiko/internal/localpath"
	"github.com/Kolonnade/Portiko/internal/password"
	"github.com/Kolonnade/Portiko/internal/store"
	"github.com/Kolonnade/Portiko/profile"
)

//go:embed templates/*.html
var builtinTemplates embed.FS

// Pages serves the provider's own pages.
type Pages struct {
	cfg  *config.Config
	tmpl *template.Template
	auth *Auth
}

// NewPages loads the templates, preferring an operator's override directory, so
// a second deployment can be rebranded without a fork.
func NewPages(cfg *config.Config, auth *Auth) (*Pages, error) {
	var (
		tmpl *template.Template
		err  error
	)
	if cfg.TemplateDir != "" {
		tmpl, err = template.ParseGlob(filepath.Join(cfg.TemplateDir, "*.html"))
	} else {
		tmpl, err = template.ParseFS(builtinTemplates, "templates/*.html")
	}
	if err != nil {
		return nil, err
	}
	p := &Pages{cfg: cfg, tmpl: tmpl, auth: auth}
	auth.pages = p
	return p, nil
}

// render writes a page that must never be cached: every one of them is either
// per-account or part of a sign-in.
func (p *Pages) render(w http.ResponseWriter, status int, name string, data map[string]any) {
	// Every page builds its links from .Base, so the provider works under a path.
	data["Base"] = p.cfg.BasePath()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := p.tmpl.ExecuteTemplate(w, name, data); err != nil {
		slog.Error("rendering page", "template", name, "err", err)
	}
}

// accountView is how an account appears in a switcher or chooser.
type accountView struct {
	Ordinal int
	Name    string
	Emoji   string
	Default bool
	Current bool
}

func viewsOf(list []account, current int) []accountView {
	out := make([]accountView, 0, len(list))
	for _, a := range list {
		out = append(out, accountView{
			Ordinal: a.Ordinal, Name: a.User.DisplayName, Emoji: profile.EmojiFor(a.User.Avatar),
			Default: a.IsDefault, Current: a.Ordinal == current,
		})
	}
	return out
}

// Root: GET / — the default account's home.
func (p *Pages) Root(w http.ResponseWriter, r *http.Request) {
	a := defaultAccount(p.auth.accounts(r))
	if a == nil {
		http.Redirect(w, r, p.cfg.BasePath()+"/signin", http.StatusFound)
		return
	}
	http.Redirect(w, r, p.cfg.BasePath()+"/u/"+strconv.Itoa(a.Ordinal)+"/", http.StatusFound)
}

// ProfileRedirect: GET /profile — sites link here without knowing numbers.
func (p *Pages) ProfileRedirect(w http.ResponseWriter, r *http.Request) {
	a := defaultAccount(p.auth.accounts(r))
	if a == nil {
		http.Redirect(w, r, p.cfg.BasePath()+"/signin?return_to="+url.QueryEscape(p.cfg.BasePath()+"/profile"), http.StatusFound)
		return
	}
	http.Redirect(w, r, p.cfg.BasePath()+"/u/"+strconv.Itoa(a.Ordinal)+"/profile", http.StatusFound)
}

// PasskeysRedirect: GET /passkeys — sites link here without knowing numbers.
func (p *Pages) PasskeysRedirect(w http.ResponseWriter, r *http.Request) {
	a := defaultAccount(p.auth.accounts(r))
	if a == nil {
		http.Redirect(w, r, p.cfg.BasePath()+"/signin?return_to="+url.QueryEscape(p.cfg.BasePath()+"/passkeys"), http.StatusFound)
		return
	}
	http.Redirect(w, r, p.cfg.BasePath()+"/u/"+strconv.Itoa(a.Ordinal)+"/passkeys", http.StatusFound)
}

// Passkeys: GET /u/{n}/passkeys — list, rename and revoke the account's passkeys.
func (p *Pages) Passkeys(w http.ResponseWriter, r *http.Request) {
	list := p.auth.accounts(r)
	a, ok := selectAccount(list, r.PathValue("n"))
	if !ok {
		p.stale(w, r, list)
		return
	}
	keys, err := p.auth.db.ListManaged(r.Context(), a.UserID)
	if err != nil {
		slog.Error("passkeys: listing", "err", err)
		p.message(w, http.StatusInternalServerError, "Something went wrong", "Your passkeys could not be loaded. Try again.")
		return
	}
	// The primary address scopes the passkey prompt when removing a passkey
	// needs a fresh sign-in; without it the prompt offers every passkey.
	primary, err := p.auth.db.PrimaryEmail(r.Context(), a.UserID)
	if err != nil {
		primary = ""
	}
	pw, err := p.passwordView(r, a)
	if err != nil {
		slog.Error("passkeys: loading the password", "err", err)
		p.message(w, http.StatusInternalServerError, "Something went wrong", "Your passkeys could not be loaded. Try again.")
		return
	}
	p.render(w, http.StatusOK, "passkeys.html", map[string]any{
		"ServiceName": p.cfg.ServiceName,
		"Account":     a.Ordinal,
		"SID":         a.SID,
		"Passkeys":    viewPasskeys(keys),
		"MaxNameLen":  profile.MaxNameLen,
		"Primary":     primary,
		"HeldUntil":   heldUntil(&a.Session),
		// The password section (PASSWORDS=allow, docs/passwords.md): shown
		// when passwords are allowed, or when the account still has one.
		"Passwords":      p.cfg.PasswordsAllowed(),
		"Password":       pw,
		"MinPassword":    password.MinLength,
		"ReauthPassword": pw != nil && p.cfg.PasswordsAllowed(),
	})
}

// passwordView is the account's password for a page, or nil when it has none.
func (p *Pages) passwordView(r *http.Request, a *account) (*passwordView, error) {
	pw, err := p.auth.db.PasswordOf(r.Context(), a.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &passwordView{CreatedAt: pw.CreatedAt.UTC(), UpdatedAt: pw.UpdatedAt.UTC(), LastUsedAt: utcPtr(pw.LastUsedAt)}, nil
}

// EmailsRedirect: GET /emails — sites, and the address-change notices, link
// here without knowing numbers.
func (p *Pages) EmailsRedirect(w http.ResponseWriter, r *http.Request) {
	a := defaultAccount(p.auth.accounts(r))
	if a == nil {
		http.Redirect(w, r, p.cfg.BasePath()+"/signin?return_to="+url.QueryEscape(p.cfg.BasePath()+"/emails"), http.StatusFound)
		return
	}
	http.Redirect(w, r, p.cfg.BasePath()+"/u/"+strconv.Itoa(a.Ordinal)+"/emails", http.StatusFound)
}

// Emails: GET /u/{n}/emails — list, add, make primary and remove the account's
// addresses. docs/emails.md lists the template data.
func (p *Pages) Emails(w http.ResponseWriter, r *http.Request) {
	list := p.auth.accounts(r)
	a, ok := selectAccount(list, r.PathValue("n"))
	if !ok {
		p.stale(w, r, list)
		return
	}
	// A TEMPLATE_DIR written before this page existed has no emails.html. The
	// endpoints still work; only the built-in page is missing.
	if p.tmpl.Lookup("emails.html") == nil {
		p.message(w, http.StatusNotFound, "Not available", "This page is not part of this site.")
		return
	}
	emails, err := p.auth.db.Emails(r.Context(), a.UserID)
	if err != nil {
		slog.Error("emails: listing", "err", err)
		p.message(w, http.StatusInternalServerError, "Something went wrong", "Your email addresses could not be loaded. Try again.")
		return
	}
	primary := ""
	for _, e := range emails {
		if e.Primary {
			primary = e.Address
		}
	}
	limit := p.cfg.EmailLimit()
	p.render(w, http.StatusOK, "emails.html", map[string]any{
		"ServiceName": p.cfg.ServiceName,
		"Account":     a.Ordinal,
		"SID":         a.SID,
		"Emails":      viewEmails(emails),
		"Primary":     primary,
		"Max":         limit,
		"CanAdd":      len(emails) < limit && !p.auth.noMail,
		"NoMail":      p.auth.noMail,
		"ReauthUntil": reauthUntil(&a.Session),
		"HeldUntil":   heldUntil(&a.Session),
		// An account with a password may confirm a change with it.
		"ReauthPassword": p.cfg.PasswordsAllowed() && p.hasPassword(r, a),
	})
}

func (p *Pages) hasPassword(r *http.Request, a *account) bool {
	pw, err := p.passwordView(r, a)
	return err == nil && pw != nil
}

// site is one first-party site linked from the home page.
type site struct{ Name, URL, Host string }

// Home: GET /u/{n}/ — one account's page, with every account in this browser in
// the switcher.
func (p *Pages) Home(w http.ResponseWriter, r *http.Request) {
	list := p.auth.accounts(r)
	a, ok := selectAccount(list, r.PathValue("n"))
	if !ok {
		p.stale(w, r, list)
		return
	}
	var sites []site
	clients, err := p.auth.db.FirstPartyClients(r.Context())
	if err != nil {
		slog.Error("home: listing first-party clients", "err", err)
	}
	for _, c := range clients {
		au, err := url.Parse(c.Audience)
		if err != nil || (au.Scheme != "https" && au.Scheme != "http") || au.Host == "" {
			continue
		}
		name := c.DisplayName
		if name == "" {
			name = c.ClientID
		}
		sites = append(sites, site{Name: name, URL: au.Scheme + "://" + au.Host + "/", Host: au.Host})
	}
	var signal *passkeySignal
	if a.User.DisplayName != "" {
		signal = p.auth.signalFor(r.Context(), a.UserID, a.User.DisplayName)
	}
	p.render(w, http.StatusOK, "home.html", map[string]any{
		"ServiceName": p.cfg.ServiceName,
		"Account":     a.Ordinal,
		"IsDefault":   a.IsDefault,
		"Name":        a.User.DisplayName,
		"Emoji":       profile.EmojiFor(a.User.Avatar),
		"AvatarKey":   a.User.Avatar,
		"SID":         a.SID,
		"Accounts":    viewsOf(list, a.Ordinal),
		"CanAdd":      len(list) < maxAccounts,
		"Sites":       sites,
		"Signal":      signal,
		"Passwords":   p.cfg.PasswordsAllowed(),
		// The profile version gates the passkey rename signal to once per change.
		"ProfileVersion": a.User.ProfileUpdatedAt,
	})
}

// Profile: GET /u/{n}/profile
func (p *Pages) Profile(w http.ResponseWriter, r *http.Request) {
	list := p.auth.accounts(r)
	a, ok := selectAccount(list, r.PathValue("n"))
	if !ok {
		p.stale(w, r, list)
		return
	}
	p.render(w, http.StatusOK, "profile.html", map[string]any{
		"ServiceName": p.cfg.ServiceName,
		"Account":     a.Ordinal,
		"SID":         a.SID,
		"DisplayName": a.User.DisplayName,
		"Avatar":      a.User.Avatar,
		"Avatars":     profile.Avatars,
		"MaxNameLen":  profile.MaxNameLen,
		"Signal":      p.auth.signalFor(r.Context(), a.UserID, a.User.DisplayName),
	})
}

// SignIn: GET /signin[?authRequestID=][&return_to=][&add=1]
func (p *Pages) SignIn(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// return_to is only ever a local path. Echoing an absolute URL would make
	// the sign-in page an open redirect.
	// The same check as the rp package's (internal/localpath): a backslash, a
	// control character or a second leading slash makes a browser leave.
	returnTo := localpath.Or(q.Get("return_to"), "")
	id := q.Get("authRequestID")
	list := p.auth.accounts(r)
	adding := q.Get("add") == "1"
	if len(list) > 0 && id == "" && !adding {
		to := returnTo
		if to == "" {
			to = p.cfg.BasePath() + "/"
		}
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	// create says the site asked for a new account (prompt=create), so the page
	// opens on account creation.
	create := false
	if id != "" {
		ar, err := p.auth.db.AuthRequestByID(r.Context(), id)
		create = err == nil && slices.Contains(ar.Prompt, promptCreate)
		// A page opened (or reloaded) after its request ran out cannot finish
		// at the site; the handoff sends the person back to start again.
		if err != nil {
			if _, err := p.auth.db.ExpiredAuthRequest(r.Context(), id); err == nil {
				http.Redirect(w, r, p.cfg.BasePath()+"/login?authRequestID="+url.QueryEscape(id), http.StatusFound)
				return
			}
		}
	}
	flow := id
	if flow == "" {
		flow = newFlowID()
	}
	if p.auth.onEvent != nil {
		p.auth.emitFor(r, flow, p.auth.clientFor(r.Context(), id), StagePageShown, OutcomeOK, "", "server")
	}
	approvedEmail, recovering := p.auth.approval(r)
	p.render(w, http.StatusOK, "signin.html", map[string]any{
		"ServiceName":   p.cfg.ServiceName,
		"ReturnTo":      returnTo,
		"AuthRequestID": id,
		"FlowID":        flow,
		"SignInEvents":  p.auth.onEvent != nil,
		"Adding":        len(list) > 0,
		"Create":        create,
		"CodeRequired":  p.cfg.RegistrationMode() == config.RegistrationCode && !p.auth.policySet,
		// This browser holds an approval (docs/approvals.md): the page opens on
		// creating a passkey for this address, with no code.
		"Approved":   approvedEmail,
		"Recovering": recovering,
		"NoMail":     p.auth.noMail,
		"EmailFrom":  codeSender(p.cfg.EmailFrom),
		// PASSWORDS=allow: offer a password sign-in beside the passkey button,
		// and a password beside the passkey once the code is accepted.
		"Passwords":   p.cfg.PasswordsAllowed(),
		"MinPassword": password.MinLength,
	})
}

// codeSender is the bare address sign-in codes come from, for the page to name
// so a person knows what to look for in their inbox. A display name never
// reaches the page, and an unset or unparsable EMAIL_FROM gives "".
func codeSender(from string) string {
	a, err := mail.ParseAddress(from)
	if err != nil {
		return ""
	}
	return a.Address
}

type chooserData struct {
	AuthRequestID string
	ClientName    string
	Accounts      []accountView
}

// chooser asks which signed-in account should sign in to a site.
func (p *Pages) chooser(w http.ResponseWriter, _ *http.Request, d chooserData) {
	p.render(w, http.StatusOK, "chooser.html", map[string]any{
		"ServiceName":   p.cfg.ServiceName,
		"Mode":          "choose",
		"AuthRequestID": d.AuthRequestID,
		"ClientName":    d.ClientName,
		"Accounts":      d.Accounts,
	})
}

// stale answers a page for an account number this browser does not hold. It
// lists the accounts that are signed in and never shows one of them in its
// place, because a stale link must not open somebody else's account.
func (p *Pages) stale(w http.ResponseWriter, _ *http.Request, list []account) {
	if len(list) == 0 {
		p.render(w, http.StatusNotFound, "chooser.html", map[string]any{
			"ServiceName": p.cfg.ServiceName, "Mode": "stale",
		})
		return
	}
	p.render(w, http.StatusNotFound, "chooser.html", map[string]any{
		"ServiceName": p.cfg.ServiceName, "Mode": "stale", "Accounts": viewsOf(list, -1),
	})
}

// message renders a plain explanation.
func (p *Pages) message(w http.ResponseWriter, status int, title, body string) {
	p.render(w, status, "chooser.html", map[string]any{
		"ServiceName": p.cfg.ServiceName, "Mode": "message", "Title": title, "Body": body,
	})
}

// linkExpired answers for an authorization request this browser cannot go on
// with: unknown, run out, or completed already.
func (p *Pages) linkExpired(w http.ResponseWriter) {
	p.message(w, http.StatusBadRequest, "This sign-in link has expired",
		"Go back to the site you were signing in to and try again.")
}
