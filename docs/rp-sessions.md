# Site sessions that survive a restart

A site signed in through the `rp` package keeps each signed-in browser as a
server-side `session.Session`: the tokens, the person's name, avatar and email,
and the provider's `sid`. The browser holds only an opaque id in the
`accounts_rp_session` cookie.

`session.NewMemoryStore()` keeps those sessions in the process. Every deploy or
restart signs everyone out, and two replicas do not share sessions. Use it for
tests and local development only. It drops expired sessions, but every sign-in
adds one that lasts 30 days, so on a public site its memory use has no limit.

`rp/session/pgstore` keeps them in PostgreSQL.

## Using it

```go
import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Kolonnade/Portiko/rp"
	"github.com/Kolonnade/Portiko/rp/session/pgstore"
)

pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
// ...
key, err := hex.DecodeString(os.Getenv("SESSION_KEY")) // 32 bytes: openssl rand -hex 32
// ...
sessions, err := pgstore.New(pgstore.Config{Pool: pool, Key: key})
if err != nil { ... }
if err := sessions.Migrate(ctx); err != nil { ... } // creates the table; safe on every start
go sessions.RunPruner(ctx, time.Hour)               // deletes expired rows

client, err := rp.New(ctx, rp.Config{ /* ... */ Sessions: sessions})
```

The environment variable names are the site's choice; the package reads no
environment itself.

| Config | |
|---|---|
| `Pool` | The site's database. Required. |
| `Key` | Exactly 32 random bytes that seal the session contents. Required. The same on every replica and stable across restarts, or every session stops opening and everyone is signed out. Keep it with the site's other secrets. |
| `OldKeys` | Earlier keys, tried when `Key` does not open a row. See rotation below. |
| `Table` | The table, optionally schema-qualified (`app.sessions`). Defaults to `portiko_rp_sessions`. Lowercase letters, digits and `_` only. |

The store implements `session.UpdateStore`, `session.LogoutStore` and
`session.ProfileStore`, so signing out during a token refresh, back-channel
logout and pushed profile changes work as they do with the memory store.

A site with a store of its own should implement all three. `Update` is `Put`
that never creates: `UPDATE … WHERE id = … AND expires_at > now()`, and
`session.ErrNotFound` when it changed no row. Without it, a sign-out that lands
in the moment before a refresh is stored can be undone, until the next refresh
is refused, at most about 15 minutes later.

## Cookies other subdomains cannot set

Any host under `example.com` can set a cookie for all of `example.com`, and a
site cannot tell it from its own. A hostile or hacked `other.example.com` could
so give a visitor of `site.example.com` a session of someone else's account.

`HostCookies: true` in `rp.Config` gives the session cookie, and the one that
carries a sign-in, the `__Host-` prefix, which browsers accept only from the
host itself. (`state` and `pkce`, two more short-lived cookies, keep their
names: a sign-in needs the prefixed one as well.) Turn it on for every site
served over HTTPS, in this order:

1. Where the site reads the cookie itself, replace
   `r.Cookie(session.CookieName)` with `client.SessionCookie(r)`.
2. Set `HostCookies: true`. The cookie is then `__Host-accounts_rp_session`, and
   the old one is ignored. People sign in again, usually without a prompt while
   they are signed in at the provider. A sign-in that is under way fails once.

With `Insecure` it does nothing, because the prefix needs HTTPS.

## What is stored

| Column | Contents |
|---|---|
| `id_hash` | SHA-256 of the session id. The cookie value itself is never stored, so a copy of the table cannot be replayed as cookies. |
| `subject`, `sid` | The provider's opaque subject and SSO session id, in the clear because logout queries on them. |
| `profile_version` | So pushed profile updates arriving out of order never regress a session. |
| `sealed` | AES-256-GCM of the access, refresh and ID tokens, the email, name, avatar and access-token expiry, with the row's `id_hash` as associated data, so a sealed value copied to another row does not open there. |
| `expires_at`, `updated_at` | Expiry and last write. |

A row that no configured key opens reads as signed out (`session.ErrNotFound`),
not as an error, and is logged once per read.

## Lifetime

A session lasts 30 days without a visit, not 30 days from sign-in. Each time a
visit refreshes the access token (at most once per access-token lifetime, about
15 minutes), the session's expiry and the cookie's `Expires` move to 30 days
from then. There is no absolute cap: a person who keeps visiting stays signed
in until they sign out, are signed out from the provider (back-channel logout,
end of session, deactivation), or their refresh tokens are revoked. The window
counts from the last refresh rather than the last request, so a visitor can
lose up to one access-token lifetime of it.

The renewed cookie goes on whatever response the refresh happened to land on.
The library keeps it out of shared caches: a response the handler marks
`public`, or gives a `max-age` or `s-maxage` without `private`, goes out without
the cookie, which is then renewed at the next refresh. One that says neither is
marked `private`. Only `Cache-Control` counts: a CDN told to cache by its own
rules, or by a header such as `CDN-Cache-Control`, must be told to leave
responses with `Set-Cookie` alone.

## Pruning

`Get` never returns an expired session. Expired rows stay in the table until
`Prune` deletes them; `RunPruner(ctx, every)` calls it on a ticker until `ctx`
ends. Running it on several replicas at once is harmless. A site with its own
scheduler can call `Prune` instead.

## Rotating the key

1. Deploy with the new key as `Key` and the old one in `OldKeys`.
2. Rows are resealed under the new key the next time they are written (sign-in,
   token refresh, profile change). Rows that are not written keep opening with
   the old key.
3. After 30 days, every live row has been written since step 1 (a session in
   use is rewritten at each token refresh) or has expired. Remove the old key.

A key that leaked needs no grace period: deploy without it, and every session
sealed under it signs out.
