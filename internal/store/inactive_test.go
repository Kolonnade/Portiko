package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Completing an authorization request must fail closed for a deactivated
// account, so that a request cannot be finished — and a code issued — for an
// account that has been switched off, whatever sign-in path reaches completion.
func TestCompleteAuthRequestRefusesDeactivatedUser(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()

	var userID int64
	if err := db.pool.QueryRow(ctx,
		`INSERT INTO users (subject, active) VALUES ('usr_inactive_'||gen_random_uuid(), TRUE) RETURNING id`).
		Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID) })

	clientID := "inactive-test-client"
	if err := db.UpsertClient(ctx, Client{
		ClientID: clientID, Audience: "a", DisplayName: "c",
		RedirectURIs: []string{"http://x/cb"}, TrustTier: "first_party",
		AllowedScopes: []string{"openid"},
	}, "secret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE client_id = $1`, clientID) })

	mkReq := func() string {
		var id string
		if err := db.pool.QueryRow(ctx,
			`INSERT INTO auth_requests (id, client_id, scopes, response_type, redirect_uri, expires_at, done)
			 VALUES (gen_random_uuid()::text, $1, ARRAY['openid'], 'code', 'http://x/cb', now() + interval '5 min', FALSE)
			 RETURNING id`, clientID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	// An active account completes normally.
	if _, err := db.CompleteAuthRequest(ctx, mkReq(), userID, "sid", time.Now(), nil); err != nil {
		t.Fatalf("active account should complete: %v", err)
	}

	// Deactivate, then completion must be refused and the request left not done.
	if _, err := db.pool.Exec(ctx, `UPDATE users SET active = FALSE WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	id := mkReq()
	if _, err := db.CompleteAuthRequest(ctx, id, userID, "sid", time.Now(), nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deactivated account: got %v, want ErrNotFound", err)
	}
	var done bool
	if err := db.pool.QueryRow(ctx, `SELECT done FROM auth_requests WHERE id = $1`, id).Scan(&done); err != nil {
		t.Fatal(err)
	}
	if done {
		t.Fatal("the request was marked completed for a deactivated account")
	}
}
