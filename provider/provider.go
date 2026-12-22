// Package provider is Portiko's identity provider: passkey ceremonies, a set of
// signed-in accounts per browser, and an OpenID Connect provider built on
// zitadel/oidc that issues audience-scoped tokens to every site.
package provider

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"github.com/Kolonnade/Portiko/internal/accounts"
	"github.com/Kolonnade/Portiko/internal/config"
	"github.com/Kolonnade/Portiko/internal/keys"
	"github.com/Kolonnade/Portiko/internal/mailer"
	"github.com/Kolonnade/Portiko/internal/passkey"
	"github.com/Kolonnade/Portiko/internal/store"
	"github.com/Kolonnade/Portiko/profile"
)

// Config is the provider's runtime configuration.
type Config = config.Config

// LoadConfig reads configuration from the environment, reporting every problem
// at once.
func LoadConfig() (*Config, error) { return config.Load() }

// Options are the extension points a deployment may fill.
type Options struct {
	// Profiles supplies how an account is presented to sites. Nil uses the
	// built-in display name and emoji avatar.
	Profiles profile.Source
	// Mailer delivers one-time codes and new-passkey notices. Nil uses SMTP
	// when configured, otherwise the log.
	Mailer Mailer
	// NoMail says this site sends no email. The sign-in page offers no emailed
	// codes, register/start and emails/add are refused, and the notices of
	// account changes are dropped. New accounts and recovery then need
	// ApproveRegistration and ApproveRecovery (docs/approvals.md). Mailer is
	// ignored.
	NoMail bool
	// RegistrationPolicy decides at runtime whether an address with no account
	// may create one. It is called at the start of registration with the
	// normalized email, before any code is mailed or row stored, and never for
	// an address that already has an account (recovery is not gated). Deny with
	// a message to have it shown on the sign-in page; an empty message becomes
	// "Registration is currently closed.". An error fails closed with a generic
	// message. It is asked again when the emailed code is verified, so closing
	// registration also stops sign-ups already in flight. When set it replaces the REGISTRATION / BOOTSTRAP_CODE decision;
	// nil leaves that setting in charge.
	RegistrationPolicy RegistrationPolicy
	// OnSignInEvent, when set, is called once for each stage of each sign-in
	// attempt on the sign-in page: shown, email submitted, code sent and
	// verified, passkey created or used, and the redirect back to the site
	// (docs/sign-in-events.md). It is called synchronously on the request
	// goroutine, so it must return fast; hand the event off rather than doing
	// I/O inline. An event never carries an email address, IP address or user
	// ID, and Portiko stores none of them: this hook is the only sink. Nil, the
	// default, turns the events off.
	OnSignInEvent func(context.Context, SignInEvent)
}

// Provider is a running identity provider.
type Provider struct {
	cfg     *Config
	db      *store.DB
	auth    *Auth
	limiter *limiter
	handler http.Handler
}

// New connects to the database, loads or creates the signing key, and builds
// the HTTP surface. The schema must be current: call Migrate first. Configuration mistakes fail here rather than at a person's
// first sign-in.
func New(ctx context.Context, cfg *Config, opts Options) (*Provider, error) {
	if err := cfg.CheckIssuerPath(); err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}
	// Load already refuses these; check again for a Config built by hand.
	for _, d := range cfg.TestMailDomains {
		if !config.ReservedTestDomain(d) {
			return nil, fmt.Errorf("provider: TestMailDomains: %q is not a lowercase reserved test domain (RFC 2606/6761)", d)
		}
	}
	for _, p := range cfg.RateLimitExempt {
		if err := config.CheckRateLimitExempt(p); err != nil {
			return nil, fmt.Errorf("provider: RateLimitExempt: %w", err)
		}
	}
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Provider, error) {
		db.Close()
		return nil, err
	}

	wa, err := passkey.New(cfg)
	if err != nil {
		return fail(err)
	}
	ring, err := db.EnsureActiveKey(ctx, keys.SealerFor(cfg.CryptoKey, cfg.DevInsecure))
	if err != nil {
		return fail(err)
	}

	m := opts.Mailer
	if m == nil {
		m = &mailer.Stdout{ServiceName: cfg.ServiceName}
		if cfg.SMTPHost != "" {
			// A deployment's own wording, from mail-*.txt in TEMPLATE_DIR.
			var tmpl *mailer.Templates
			if cfg.TemplateDir != "" {
				if tmpl, err = mailer.LoadTemplates(cfg.TemplateDir); err != nil {
					return fail(err)
				}
			}
			m = &mailer.SMTP{
				Host: cfg.SMTPHost, Port: cfg.SMTPPort,
				Username: cfg.SMTPUsername, Password: cfg.SMTPPassword,
				From: cfg.EmailFrom, ServiceName: cfg.ServiceName, Templates: tmpl,
			}
		}
	}
	if opts.NoMail {
		m = mailer.None{}
	} else if len(cfg.TestMailDomains) > 0 {
		slog.Warn("TEST_MAIL_DOMAINS is set: sign-in codes for these domains are written to the log, not emailed. Never set this on a production deployment.",
			"domains", strings.Join(cfg.TestMailDomains, ","))
		m = &mailer.TestDomains{Domains: cfg.TestMailDomains, Next: m}
	}
	profiles := opts.Profiles
	if profiles == nil {
		profiles = builtinProfiles{db: db}
	}

	auth := &Auth{noMail: opts.NoMail, policySet: opts.RegistrationPolicy != nil, cfg: cfg, db: db, svc: accounts.New(cfg, db, wa, m, opts.RegistrationPolicy), ring: ring, profiles: profiles, onEvent: opts.OnSignInEvent}
	st := &storage{db: db, ring: ring, cfg: cfg, profiles: profiles, ended: auth.notifyLogout}

	opOpts := []op.Option{
		op.WithCustomEndpoints(
			op.NewEndpoint("oauth/authorize"),
			op.NewEndpoint("oauth/token"),
			op.NewEndpoint("oauth/userinfo"),
			op.NewEndpoint("oauth/revoke"),
			op.NewEndpoint("oauth/end_session"),
			op.NewEndpoint(".well-known/jwks.json"),
		),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint("oauth/introspect")),
	}
	if cfg.DevInsecure {
		opOpts = append(opOpts, op.WithAllowInsecure())
	}
	oidcProvider, err := op.NewProvider(&op.Config{
		CryptoKey:                         cfg.CryptoKey,
		DefaultLogoutRedirectURI:          cfg.Issuer + "/signin",
		CodeMethodS256:                    true,
		AuthMethodPost:                    true,
		GrantTypeRefreshToken:             true,
		SupportedUILocales:                []language.Tag{language.English},
		SupportedScopes:                   []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
	}, st, op.StaticIssuer(cfg.Issuer), opOpts...)
	if err != nil {
		return fail(fmt.Errorf("provider: building the OpenID provider: %w", err))
	}
	auth.op = oidcProvider

	pages, err := NewPages(cfg, auth)
	if err != nil {
		return fail(err)
	}
	health := func(w http.ResponseWriter, r *http.Request) {
		// A health check that always says ok never catches anything; touch the database.
		if err := db.Pool().Ping(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"degraded","database":"unreachable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}

	rl, err := newLimiter(db, cfg, endpointLimits)
	if err != nil {
		return fail(err)
	}
	rl.onLimited = auth.limitedEvent
	// Loud, because the failure mode is not a security hole but an outage: behind
	// a reverse proxy with nothing trusted, every request's address is the proxy's
	// loopback address, so one per-IP budget is shared by everybody who uses the
	// deployment. Trusting the header from anyone would be the other mistake, so
	// the default stays safe and says so.
	if len(cfg.TrustedProxies) == 0 && !cfg.DevInsecure {
		slog.Warn("TRUSTED_PROXIES is not set, so every request's address is its RemoteAddr; "+
			"behind a reverse proxy that is one address for all callers and the per-IP rate limits are shared",
			"issuer", cfg.Issuer)
	}

	if len(cfg.RateLimitExempt) > 0 {
		exempt := make([]string, len(cfg.RateLimitExempt))
		for i, p := range cfg.RateLimitExempt {
			exempt[i] = p.String()
		}
		slog.Warn("RATE_LIMIT_EXEMPT is set: requests from these addresses skip the endpoint rate limits. Never set this on a production deployment.",
			"addresses", strings.Join(exempt, ","))
	}

	router := Router(Deps{
		OpenID:    oidcProvider.HttpHandler(),
		Discovery: &Discovery{cfg: cfg},
		Auth:      auth,
		Login:     &Login{auth: auth},
		Pages:     pages,
		Health:    health,
		Limiter:   rl,
	})
	return &Provider{cfg: cfg, db: db, auth: auth, limiter: rl, handler: mountedAt(cfg.BasePath(), router)}, nil
}

// mountedAt serves router under base. At the root (base "") it is router itself.
// Otherwise it answers only paths that are base or begin with base+"/" (a plain
// string prefix would also match /idx and /idhealth), 404s the rest, redirects a
// path that is not clean (//, /./, /../) to its clean form keeping the prefix,
// and sends the bare base to base+"/".
func mountedAt(base string, router http.Handler) http.Handler {
	if base == "" {
		return router
	}
	strip := http.StripPrefix(base, router)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped := r.URL.EscapedPath()
		if escaped != base && !strings.HasPrefix(escaped, base+"/") {
			http.NotFound(w, r)
			return
		}
		clean := path.Clean(r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/") && clean != "/" {
			clean += "/"
		}
		if clean == base {
			clean = base + "/"
		}
		// path.Clean resolves ".." above the base; never redirect out of the prefix.
		if !strings.HasPrefix(clean, base+"/") {
			http.NotFound(w, r)
			return
		}
		if clean != r.URL.Path {
			to := (&url.URL{Path: clean, RawQuery: r.URL.RawQuery}).String()
			http.Redirect(w, r, to, http.StatusPermanentRedirect)
			return
		}
		strip.ServeHTTP(w, r)
	})
}

// Handler is the provider's complete HTTP surface.
//
// Where it must be mounted follows from the issuer. With no path in the issuer
// (https://accounts.example.com) mount it at the root: it owns every path of
// its host. With a path (https://go.example.com/id) the provider lives under
// that path and Handler already expects it: mount it, unmodified, at the
// issuer's path with a trailing slash, and do not wrap it in http.StripPrefix.
//
//	mux.Handle("/id/", p.Handler()) // ISSUER=https://go.example.com/id
//
// Requests outside the prefix get 404, so the host's own routes stay the
// host's. Cfg.BasePath() reports the prefix. Every URL the provider emits
// (discovery, endpoints, redirects, links, form actions and the pages' script
// fetches) carries it, and its cookie is limited to it.
func (p *Provider) Handler() http.Handler { return p.handler }

// DB exposes the store, for operator commands and tests.
func (p *Provider) DB() *store.DB { return p.db }

// Close releases the database and the in-process rate limiters.
func (p *Provider) Close() {
	p.limiter.close()
	p.db.Close()
}

// Sweep removes lapsed ceremonies, codes and authorization requests until ctx
// ends.
func (p *Provider) Sweep(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := p.db.SweepExpired(ctx); err != nil {
				slog.Warn("sweeping expired rows", "err", err)
			} else if n > 0 {
				slog.Info("swept expired rows", "n", n)
			}
		}
	}
}
