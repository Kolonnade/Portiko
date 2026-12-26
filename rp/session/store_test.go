package session

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Expired sessions leave the memory store without anyone asking for them.
func TestMemoryStoreDropsExpiredSessions(t *testing.T) {
	s, ctx := NewMemoryStore(), context.Background()
	put := func(id string, ttl time.Duration) {
		t.Helper()
		if err := s.Put(ctx, &Session{ID: id, ExpiresAt: time.Now().Add(ttl)}); err != nil {
			t.Fatal(err)
		}
	}
	put("live", time.Hour)
	for i := range 100 {
		put(fmt.Sprint("old", i), -time.Second)
	}
	s.sweep = time.Now() // a minute later
	put("new", time.Hour)
	if len(s.m) != 2 {
		t.Errorf("%d sessions held, want the 2 live ones", len(s.m))
	}
	for _, id := range []string{"live", "new"} {
		if _, err := s.Get(ctx, id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}
