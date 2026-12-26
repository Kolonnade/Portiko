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
	one.add(claims("ann", "s1", 100))
	all.add(claims("ann", "", 100))
	for _, tc := range []struct {
		name  string
		e     *endedSessions
		token *verify.Claims
		want  bool
	}{
		{"that session", &one, claims("ann", "s1", 99), true},
		{"that session, whatever the time", &one, claims("ann", "s1", 101), true},
		{"another browser", &one, claims("ann", "s2", 99), false},
		{"another person", &one, claims("bob", "s1", 99), false},
		{"no sid, before", &one, claims("ann", "", 99), true},
		{"everywhere, before", &all, claims("ann", "s1", 100), true},
		{"everywhere, signed in again", &all, claims("ann", "s3", 101), false},
		{"everywhere, another person", &all, claims("bob", "s1", 99), false},
	} {
		if got := tc.e.covers(tc.token); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	one.list[0].seen = time.Now().Add(-endedMemory - time.Second)
	one.add(claims("cat", "s9", 200))
	if len(one.list) != 1 {
		t.Errorf("%d logouts remembered, want the recent one", len(one.list))
	}
}
