package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func testDB(t *testing.T) *DB {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://localhost:5432/portiko_test?sslmode=disable"
	}
	db, err := Open(context.Background(), url)
	if err != nil {
		t.Skipf("test database unavailable (%v)", err)
	}
	t.Cleanup(db.Close)
	return db
}

// A refresh validated just before a sign-out revoked its family must not then
// rotate into a fresh, live token — that would undo the sign-out. The
// legitimate concurrent-rotation grace, where a sibling is still live, must
// still rotate.
func TestRotateRefreshRefusesRevokedFamily(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()

	var userID int64
	if err := db.pool.QueryRow(ctx,
		`INSERT INTO users (subject, active) VALUES ('usr_rotate_'||gen_random_uuid(), TRUE) RETURNING id`).
		Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID) })

	// A client to hang the tokens off (refresh_tokens.client_id is a FK).
	clientID := "rotate-test-client"
	if err := db.UpsertClient(ctx, Client{
		ClientID: clientID, Audience: "a", DisplayName: "c",
		RedirectURIs: []string{"http://x/cb"}, TrustTier: "first_party",
		AllowedScopes: []string{"openid"},
	}, "secret"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE client_id = $1`, clientID) })

	mint := func() string {
		tok, err := db.CreateRefreshToken(ctx, RefreshToken{
			ClientID: clientID, UserID: userID, Scopes: []string{"openid", "offline_access"},
			AuthTime: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	// A sign-out revokes the whole family (rotated_at stays null), then a refresh
	// that was in flight tries to rotate. It must be refused, and mint nothing.
	tok := mint()
	if err := db.RevokeRefreshForClient(ctx, userID, clientID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RotateRefreshToken(ctx, tok, RefreshToken{ClientID: clientID, UserID: userID, AuthTime: time.Now()}); !errors.Is(err, ErrRefreshReused) {
		t.Fatalf("rotating into a revoked family: got %v, want ErrRefreshReused", err)
	}
	var live int
	if err := db.pool.QueryRow(ctx,
		`SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL`, userID).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 0 {
		t.Fatalf("a live token survived the revoked family: %d", live)
	}

	// A live token rotates normally, and its successor rotates again — the family
	// always has a live member, so rotation is never wrongly refused.
	tok = mint()
	next, err := db.RotateRefreshToken(ctx, tok, RefreshToken{ClientID: clientID, UserID: userID, AuthTime: time.Now()})
	if err != nil {
		t.Fatalf("rotating a live token: %v", err)
	}
	if _, err := db.RotateRefreshToken(ctx, next, RefreshToken{ClientID: clientID, UserID: userID, AuthTime: time.Now()}); err != nil {
		t.Fatalf("rotating the successor: %v", err)
	}
}
