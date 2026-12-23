// Package verify checks Portiko tokens wherever they arrive from the network:
// at a relying party (back-channel logout tokens, pushed security events) and
// at a resource-server API (bearer access tokens). Every check here assumes the
// token may be hostile.
//
// APIs should build a Verifier with New and call Verify on each bearer token.
// Verify applies the access-token profile: an ID token, refresh token, logout
// token or event token is refused even when its signature is good.
package verify

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Kolonnade/Portiko/protocol"
)

// DefaultLeeway is the clock skew a Verifier allows unless told otherwise.
const DefaultLeeway = 60 * time.Second

// Errors returned by this package, wrapped with detail. Test with errors.Is.
var (
	ErrConfig         = errors.New("verify: incomplete configuration")
	ErrMalformed      = errors.New("verify: malformed token")
	ErrType           = errors.New("verify: wrong token type")
	ErrUnknownKey     = errors.New("verify: unknown signing key")
	ErrKeySet         = errors.New("verify: key set unavailable")
	ErrSignature      = errors.New("verify: bad signature")
	ErrIssuer         = errors.New("verify: wrong issuer")
	ErrAudience       = errors.New("verify: wrong audience")
	ErrExpired        = errors.New("verify: token expired")
	ErrNotYetValid    = errors.New("verify: token not yet valid")
	ErrMissingClaim   = errors.New("verify: required claim missing")
	ErrNotAccessToken = errors.New("verify: not an access token")
)

// KeySet fetches and caches the issuer's public keys.
//
// The rule that matters more than the caching: **at most one fetch per
// minInterval, whatever arrives.** A token carrying a random key id is otherwise
// a request amplifier pointed at the identity provider, because every unknown id
// looks like a rotation worth checking for. A genuinely new key after rotation is
// still picked up within one interval.
type KeySet struct {
	url    string
	client *http.Client

	mu          sync.Mutex
	keys        map[string]*jose.JSONWebKey
	fetchedAt   time.Time
	lastAttempt time.Time
	fetching    *fetchState // non-nil while a refresh is in progress

	ttl           time.Duration
	minInterval   time.Duration
	retryInterval time.Duration
}

// fetchState is one in-progress refresh, shared by every caller waiting on it.
// done is closed when the refresh finishes; err is its outcome, read only after
// done is closed.
type fetchState struct {
	done chan struct{}
	err  error
}

// fetchTimeout bounds a single detached refresh, independent of any one
// caller's context and of the HTTP client's own timeout (which may be unset).
const fetchTimeout = 30 * time.Second

// NewKeySet builds a cache for the key set at url.
func NewKeySet(url string, client *http.Client) *KeySet {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &KeySet{url: url, client: client, keys: map[string]*jose.JSONWebKey{},
		ttl: 15 * time.Minute, minInterval: time.Minute, retryInterval: 5 * time.Second}
}

// SetMinInterval changes the refetch limit. Tests only.
func (k *KeySet) SetMinInterval(d time.Duration) {
	k.mu.Lock()
	k.minInterval = d
	if k.retryInterval > d {
		k.retryInterval = d
	}
	k.mu.Unlock()
}

// Key returns the public key for kid.
//
// At most one refresh runs at a time: a caller that needs a key while a refresh
// is in progress waits for that one rather than starting another, and still at
// most one refresh starts per minInterval whatever key ids arrive, so a stream
// of unknown ids cannot amplify into a stream of fetches. The refresh is
// detached from the caller that starts it, so that caller going away does not
// abandon the others; each waiter still honours its own context while waiting.
func (k *KeySet) Key(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	key, ok := k.keys[kid]
	fresh := time.Since(k.fetchedAt) < k.ttl
	if ok && fresh {
		k.mu.Unlock()
		return key, nil
	}
	f := k.fetching
	if f == nil && time.Since(k.lastAttempt) >= k.minInterval {
		// Start one shared, detached refresh. Claimed under the lock, so
		// concurrent callers join this fetch rather than each starting one.
		k.lastAttempt = time.Now()
		f = &fetchState{done: make(chan struct{})}
		k.fetching = f
		go k.runFetch(context.WithoutCancel(ctx), f)
	}
	k.mu.Unlock()

	if f != nil {
		select {
		case <-f.done:
		case <-ctx.Done():
			if ok {
				return key, nil // a stale key still verifies; better than failing
			}
			return nil, ctx.Err()
		}
	}

	k.mu.Lock()
	key, found := k.keys[kid]
	k.mu.Unlock()
	if found {
		return key, nil
	}
	if f != nil && f.err != nil && !ok {
		return nil, f.err
	}
	return nil, fmt.Errorf("%w: no key for kid %q", ErrUnknownKey, kid)
}

// runFetch performs one refresh on behalf of every caller waiting on f, then
// wakes them. A failed refresh may be retried sooner than minInterval (but no
// sooner than retryInterval), so a provider that was briefly unreachable does
// not lock out sign-ins for a full minute; a successful one holds the full
// minInterval, which is what blunts unknown-kid amplification.
func (k *KeySet) runFetch(ctx context.Context, f *fetchState) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			f.err = fmt.Errorf("%w: refresh panicked: %v", ErrKeySet, r)
		}
		k.mu.Lock()
		if f.err != nil {
			// Allow a retry after retryInterval rather than the full minInterval.
			if back := k.minInterval - k.retryInterval; back > 0 {
				k.lastAttempt = time.Now().Add(-back)
			}
		}
		k.fetching = nil
		k.mu.Unlock()
		close(f.done)
	}()
	f.err = k.refresh(ctx)
}

func (k *KeySet) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeySet, err)
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: fetching keys: %v", ErrKeySet, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: keys endpoint returned %s", ErrKeySet, resp.Status)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("%w: decoding keys: %v", ErrKeySet, err)
	}
	keys := map[string]*jose.JSONWebKey{}
	for i := range set.Keys {
		jwk := set.Keys[i]
		// Only signing keys for the one algorithm this protocol permits. A key with
		// no id cannot be selected deterministically, and guessing is how the
		// wrong key gets used.
		if jwk.KeyID == "" || (jwk.Use != "" && jwk.Use != "sig") {
			continue
		}
		if _, ok := jwk.Key.(*ecdsa.PublicKey); !ok {
			continue
		}
		keys[jwk.KeyID] = &jwk
	}
	if len(keys) == 0 {
		return fmt.Errorf("%w: key set contained no usable keys", ErrKeySet)
	}
	k.mu.Lock()
	k.keys, k.fetchedAt = keys, time.Now()
	k.mu.Unlock()
	return nil
}

// Options are the checks applied to a token. Issuer, Audience and Keys are
// required.
type Options struct {
	Issuer   string
	Audience string // this relying party's client_id, or this API's audience
	Keys     *KeySet
	Leeway   time.Duration
	// Type, when set, must equal the token's typ header, so one kind of token
	// cannot be replayed as another. When empty, Token does not check typ:
	// callers verifying bearer tokens must use AccessToken instead, which always
	// does.
	Type string
}

// Claims is a verified token's payload.
type Claims struct {
	Subject         string
	Issuer          string
	Audience        string
	Email           string
	EmailVerified   bool
	Name            string
	Avatar          string
	SessionID       string
	UpdatedAt       int64
	Scope           string
	TokenID         string
	ProtocolVersion string
	AuthTime        time.Time
	ExpiresAt       time.Time
	Raw             map[string]any
}

// Token parses and verifies a compact JWS.
//
// The algorithm is pinned to ES256 rather than read from the header, the token
// must carry exactly one audience equal to Options.Audience, and expiry is
// required.
func Token(ctx context.Context, raw string, opts Options) (*Claims, error) {
	var types []string
	if opts.Type != "" {
		types = []string{opts.Type}
	}
	return parse(ctx, raw, opts, types)
}

// accessTypes are the typ headers an access token may carry.
var accessTypes = []string{"JWT", "at+jwt"}

// idTokenMarkers are claims only an ID token or event token carries.
var idTokenMarkers = []string{"at_hash", "c_hash", "azp", protocol.ClaimNonce, protocol.ClaimEvents}

// AccessToken verifies a bearer access token: everything Token checks, plus
// typ must be JWT or at+jwt (Options.Type is ignored), the token must carry a
// jti, and it must carry none of the claims that mark an ID token or event
// token. Scope is not required.
func AccessToken(ctx context.Context, raw string, opts Options) (*Claims, error) {
	c, err := parse(ctx, raw, opts, accessTypes)
	if err != nil {
		return nil, err
	}
	for _, k := range idTokenMarkers {
		if _, ok := c.Raw[k]; ok {
			return nil, fmt.Errorf("%w: carries %q", ErrNotAccessToken, k)
		}
	}
	if c.TokenID == "" {
		return nil, fmt.Errorf("%w: jti", ErrMissingClaim)
	}
	return c, nil
}

// parse verifies raw. types nil means any typ is accepted.
func parse(ctx context.Context, raw string, opts Options, types []string) (*Claims, error) {
	if opts.Issuer == "" || opts.Audience == "" || opts.Keys == nil {
		return nil, fmt.Errorf("%w: Issuer, Audience and Keys are all required", ErrConfig)
	}
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one signature", ErrMalformed)
	}
	header := jws.Signatures[0].Header
	if types != nil {
		typ, _ := header.ExtraHeaders[jose.HeaderType].(string)
		matched := false
		for _, want := range types {
			if strings.EqualFold(typ, want) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("%w: %q, want one of %q", ErrType, typ, types)
		}
	}
	if header.KeyID == "" {
		return nil, fmt.Errorf("%w: token has no kid", ErrUnknownKey)
	}
	key, err := opts.Keys.Key(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}

	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, fmt.Errorf("%w: claims: %v", ErrMalformed, err)
	}
	c := &Claims{
		Subject:         str(m, protocol.ClaimSubject),
		Issuer:          str(m, protocol.ClaimIssuer),
		Email:           str(m, protocol.ClaimEmail),
		Name:            str(m, protocol.ClaimName),
		Avatar:          str(m, protocol.ClaimAvatar),
		SessionID:       str(m, protocol.ClaimSessionID),
		Scope:           str(m, protocol.ClaimScope),
		TokenID:         str(m, protocol.ClaimJWTID),
		ProtocolVersion: str(m, protocol.ClaimProtocolVersion),
		Audience:        opts.Audience,
		Raw:             m,
	}
	if c.Issuer != opts.Issuer {
		return nil, fmt.Errorf("%w: %q, want %q", ErrIssuer, c.Issuer, opts.Issuer)
	}
	// Exactly one audience. Membership alone would let the holder of a token
	// meant for two sites present it at either.
	switch aud := m[protocol.ClaimAudience].(type) {
	case string:
		if aud != opts.Audience {
			return nil, fmt.Errorf("%w: %q, want %q", ErrAudience, aud, opts.Audience)
		}
	case []any:
		if len(aud) != 1 || aud[0] != opts.Audience {
			return nil, fmt.Errorf("%w: token must carry exactly the audience %q", ErrAudience, opts.Audience)
		}
	default:
		return nil, fmt.Errorf("%w: token has no audience", ErrAudience)
	}
	now := time.Now()
	exp, ok := num(m, protocol.ClaimExpiry)
	if !ok {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	c.ExpiresAt = time.Unix(exp, 0)
	if now.After(c.ExpiresAt.Add(opts.Leeway)) {
		return nil, ErrExpired
	}
	if iat, ok := num(m, protocol.ClaimIssuedAt); ok && time.Unix(iat, 0).After(now.Add(opts.Leeway)) {
		return nil, fmt.Errorf("%w: issued in the future", ErrNotYetValid)
	}
	if nbf, ok := num(m, "nbf"); ok && time.Unix(nbf, 0).After(now.Add(opts.Leeway)) {
		return nil, fmt.Errorf("%w: not before %s", ErrNotYetValid, time.Unix(nbf, 0).UTC().Format(time.RFC3339))
	}
	if c.Subject == "" {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	if v, ok := m[protocol.ClaimEmailVerified].(bool); ok {
		c.EmailVerified = v
	}
	if v, ok := num(m, protocol.ClaimUpdatedAt); ok {
		c.UpdatedAt = v
	}
	if v, ok := num(m, protocol.ClaimAuthTime); ok {
		c.AuthTime = time.Unix(v, 0)
	}
	return c, nil
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string) (int64, bool) {
	f, ok := m[k].(float64)
	return int64(f), ok
}
