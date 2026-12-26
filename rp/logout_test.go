package rp

import (
	"testing"
	"time"

	"github.com/Kolonnade/Portiko/protocol"
	"github.com/Kolonnade/Portiko/verify"
)

func TestEndedSessionsCovers(t *testing.T) {
	claims := func(subject, sid string, iat int64) *verify.Claims {
		return &verify.Claims{Subject: subject, SessionID: sid, Raw: map[string]any{protocol.ClaimIssuedAt: float64(iat)}}
	}
	var one, all endedSessions
	before := time.Now().Add(-time.Second) // under way when the logout arrived
	after := time.Now().Add(time.Second)
	one.add(claims("ann", "s1", 100))
	all.add(claims("ann", "", 100))
	for _, tc := range []struct {
		name  string
		e     *endedSessions
		token *verify.Claims
		asked time.Time
		want  bool
	}{
		{"that session", &one, claims("ann", "s1", 99), before, true},
		{"that session, whatever the time", &one, claims("ann", "s1", 101), after, true},
		{"another browser", &one, claims("ann", "s2", 99), before, false},
		{"another person", &one, claims("bob", "s1", 99), before, false},
		{"no sid, before", &one, claims("ann", "", 99), before, true},
		{"everywhere, before", &all, claims("ann", "s1", 100), before, true},
		{"everywhere, signed in again", &all, claims("ann", "s3", 101), before, false},
		{"everywhere, signed in again in the same second", &all, claims("ann", "s3", 100), after, false},
		{"everywhere, another person", &all, claims("bob", "s1", 99), before, false},
	} {
		if got := tc.e.covers(tc.token, tc.asked); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	one.list[0].seen = time.Now().Add(-endedMemory - time.Second)
	one.add(claims("cat", "s9", 200))
	if len(one.list) != 1 {
		t.Errorf("%d logouts remembered, want the recent one", len(one.list))
	}
}
