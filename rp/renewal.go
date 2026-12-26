package rp

import (
	"bufio"
	"net"
	"net/http"
	"slices"
	"strings"
)

// renewalWriter keeps a renewed session cookie out of shared caches. The cookie
// is set before the site's handler runs, and only the handler knows whether its
// response may be stored for other people, so this looks when the headers are
// about to be sent.
type renewalWriter struct {
	http.ResponseWriter
	cookie string // the Set-Cookie value
	done   bool
}

// renewCookie watches w for the Set-Cookie value it already carries. The caller
// calls settle once the handler returns, for one that wrote nothing.
//
// The writer it returns offers Flusher and Hijacker exactly when w does, since
// handlers test for them, and Unwrap for http.ResponseController.
func renewCookie(w http.ResponseWriter, cookie string) (http.ResponseWriter, *renewalWriter) {
	rw := &renewalWriter{ResponseWriter: w, cookie: cookie}
	_, flushes := w.(http.Flusher)
	_, hijacks := w.(http.Hijacker)
	switch {
	case flushes && hijacks:
		return struct {
			*renewalWriter
			http.Flusher
			http.Hijacker
		}{rw, renewalFlusher{rw}, renewalHijacker{rw}}, rw
	case flushes:
		return struct {
			*renewalWriter
			http.Flusher
		}{rw, renewalFlusher{rw}}, rw
	case hijacks:
		return struct {
			*renewalWriter
			http.Hijacker
		}{rw, renewalHijacker{rw}}, rw
	}
	return rw, rw
}

// settle drops the cookie from a response a shared cache may store, and marks
// one that doesn't say as private. A cookie dropped here is renewed with the
// next token refresh.
func (w *renewalWriter) settle() {
	if w.done {
		return
	}
	w.done = true
	h := w.Header()
	i := slices.Index(h["Set-Cookie"], w.cookie)
	if i < 0 {
		return // the handler removed it
	}
	shared := false
	for d := range strings.SplitSeq(strings.Join(h.Values("Cache-Control"), ","), ",") {
		name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(d)), "=")
		switch name {
		case "private", "no-store":
			return
		case "public", "max-age", "s-maxage":
			shared = true
		}
	}
	if !shared {
		// Without this, a cache may still store it: heuristically, or to
		// revalidate it under no-cache.
		h.Add("Cache-Control", "private")
		return
	}
	if left := slices.Delete(slices.Clone(h["Set-Cookie"]), i, i+1); len(left) > 0 {
		h["Set-Cookie"] = left
	} else {
		h.Del("Set-Cookie")
	}
}

func (w *renewalWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		w.settle()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *renewalWriter) Write(b []byte) (int, error) {
	w.settle()
	return w.ResponseWriter.Write(b)
}

// FlushError is what http.ResponseController calls to flush, which sends the
// headers too.
func (w *renewalWriter) FlushError() error {
	w.settle()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap is for http.ResponseController's other methods. It doesn't settle:
// a handler may set a deadline before it sets its headers.
func (w *renewalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type renewalFlusher struct{ w *renewalWriter }

func (f renewalFlusher) Flush() {
	f.w.settle()
	f.w.ResponseWriter.(http.Flusher).Flush()
}

type renewalHijacker struct{ w *renewalWriter }

func (j renewalHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	j.w.settle()
	return j.w.ResponseWriter.(http.Hijacker).Hijack()
}
