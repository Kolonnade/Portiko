package verify_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Kolonnade/Portiko/verify"
)

// A token may embed a public key in its "jwk" header. go-jose parses that key
// while it parses the token, before any signature or key-id check, so an
// absurdly large RSA modulus there is work an unauthenticated caller can make
// the server do (GO-2026-6810). The parser must reject it up front, which shows
// here as a malformed-token error rather than the later unknown-key one.
func TestTokenRejectsOversizedEmbeddedModulus(t *testing.T) {
	// 8192-bit public key, over go-jose's 4096-bit parse limit.
	priv, err := rsa.GenerateKey(rand.Reader, 8192)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := (&jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "big", Use: "sig"}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "big", "jwk": json.RawMessage(jwk)})
	token := base64.RawURLEncoding.EncodeToString(header) + ".e30.AA"

	_, err = verify.Token(context.Background(), token, verify.Options{
		Issuer: "https://id.example", Audience: "site",
		Keys: verify.NewKeySet("http://127.0.0.1:1/", nil),
	})
	if !errors.Is(err, verify.ErrMalformed) {
		t.Fatalf("an oversized embedded modulus was not rejected at parse time: got %v", err)
	}
}
