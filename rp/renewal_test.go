package rp

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestRenewedCookieStaysOutOfSharedCaches(t *testing.T) {
	const cookie = "accounts_rp_session=secret; Path=/"
	cache := func(v string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", v)
			w.WriteHeader(http.StatusOK)
		}
	}
	for name, tc := range map[string]struct {
		h     http.HandlerFunc
		sent  bool
		cache string
	}{
		"public":            {cache("public, max-age=31536000, immutable"), false, "public, max-age=31536000, immutable"},
		"upper case":        {cache("Public"), false, "Public"},
		"max-age alone":     {cache("max-age=300"), false, "max-age=300"},
		"s-maxage":          {cache("s-maxage=60"), false, "s-maxage=60"},
		"private":           {cache("private, max-age=300"), true, "private, max-age=300"},
		"no-store":          {cache("no-store"), true, "no-store"},
		"no-cache":          {cache("no-cache"), true, "no-cache, private"},
		"says nothing":      {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }, true, "private"},
		"writes nothing":    {func(http.ResponseWriter, *http.Request) {}, true, "private"},
		"public, unwritten": {func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Cache-Control", "public") }, false, "public"},
		"public, body only": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public")
			_, _ = w.Write([]byte("x"))
		}, false, "public"},
		"public, flushed": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public")
			w.(http.Flusher).Flush()
		}, false, "public"},
		"public, after a deadline, flushed by a controller": {func(w http.ResponseWriter, _ *http.Request) {
			rc := http.NewResponseController(w)
			if err := rc.SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
				t.Error(err)
			}
			w.Header().Set("Cache-Control", "public")
			if err := rc.Flush(); err != nil {
				t.Error(err)
			}
		}, false, "public"},
		"public, after early hints": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Set("Cache-Control", "public")
		}, false, "public"},
		"removed by the handler": {func(w http.ResponseWriter, _ *http.Request) { w.Header().Del("Set-Cookie") }, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Add("Set-Cookie", "other=1")
				w.Header().Add("Set-Cookie", cookie)
				rw, renewal := renewCookie(w, cookie)
				defer renewal.settle()
				tc.h(rw, r)
			}))
			defer srv.Close()
			resp, err := http.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			got := resp.Header.Values("Set-Cookie")
			if slices.Contains(got, cookie) != tc.sent {
				t.Errorf("Set-Cookie = %q, want the session cookie: %v", got, tc.sent)
			}
			if name != "removed by the handler" && !slices.Contains(got, "other=1") {
				t.Errorf("Set-Cookie = %q lost another cookie", got)
			}
			var cc string
			for i, v := range resp.Header.Values("Cache-Control") {
				if i > 0 {
					cc += ", "
				}
				cc += v
			}
			if cc != tc.cache {
				t.Errorf("Cache-Control = %q, want %q", cc, tc.cache)
			}
		})
	}
}

// Handlers find out what a writer can do by type assertion.
func TestRenewalWriterOffersWhatItWraps(t *testing.T) {
	type plain struct{ http.ResponseWriter }
	type flusher struct {
		http.ResponseWriter
		http.Flusher
	}
	type hijacker struct {
		http.ResponseWriter
		http.Hijacker
	}
	type both struct {
		http.ResponseWriter
		http.Flusher
		http.Hijacker
	}
	rec := httptest.NewRecorder()
	for _, w := range []http.ResponseWriter{plain{rec}, flusher{rec, nil}, hijacker{rec, nil}, both{rec, nil, nil}} {
		got, _ := renewCookie(w, "")
		_, f := w.(http.Flusher)
		_, h := w.(http.Hijacker)
		_, gf := got.(http.Flusher)
		_, gh := got.(http.Hijacker)
		if f != gf || h != gh {
			t.Errorf("%T: flusher %v, hijacker %v; wrapped: %v, %v", w, f, h, gf, gh)
		}
	}
}
