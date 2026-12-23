package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Kolonnade/Portiko/verify"
)

func slowKeyServer(t *testing.T, fetches *atomic.Int32, delay time.Duration) *httptest.Server {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		time.Sleep(delay)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &priv.PublicKey, KeyID: "real", Algorithm: "ES256", Use: "sig"},
		}})
	}))
}

// Two callers that arrive together on an empty key set must both get the key
// from a single shared fetch — not one succeeding and the other getting a 401
// because a fetch was "in progress". This is the reported bug.
func TestConcurrentCallersShareOneFetch(t *testing.T) {
	var fetches atomic.Int32
	srv := slowKeyServer(t, &fetches, 60*time.Millisecond)
	defer srv.Close()
	ks := verify.NewKeySet(srv.URL, nil)

	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = ks.Key(context.Background(), "real")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("caller %d: %v", i, err)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Fatalf("%d fetches for 8 concurrent callers, want 1", n)
	}
}

// If the caller that starts a fetch goes away, the fetch must still finish for
// everyone else — the fetch is detached from that caller's context.
func TestFetchSurvivesStartingCallerCancellation(t *testing.T) {
	var fetches atomic.Int32
	srv := slowKeyServer(t, &fetches, 60*time.Millisecond)
	defer srv.Close()
	ks := verify.NewKeySet(srv.URL, nil)

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	go func() {
		close(started)
		_, _ = ks.Key(ctx, "real") // this caller will be cancelled mid-fetch
	}()
	<-started
	time.Sleep(15 * time.Millisecond) // let the fetch begin
	cancel()                          // the starting caller abandons its request

	// A later caller still gets the key, from the one detached fetch.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := ks.Key(context.Background(), "real"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the key never became available after the starting caller was cancelled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := fetches.Load(); n != 1 {
		t.Fatalf("%d fetches, want 1 (the detached fetch should not have been restarted)", n)
	}
}
