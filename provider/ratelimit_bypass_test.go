package provider_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The per-address rate limit on code requests must be charged however the JSON
// body is framed. Trailing bytes after the object were parsed happily by the
// handler but made the limiter read no address, so the per-address budget was
// skipped while codes were still sent.
func TestPerAddressLimitNotBypassedByTrailingJSON(t *testing.T) {
	h := newHarness(t)
	const email = "target@example.com"

	accepted := 0
	for i := 0; i < 12; i++ {
		// A valid object followed by trailing bytes: the handler's decoder reads
		// the object and ignores the rest.
		body := fmt.Sprintf(`{"email":%q}  trailing`, email)
		r, err := h.client.Post(h.srv.URL+h.prefix+"/accounts/v1/register/start", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		code := r.StatusCode
		r.Body.Close()
		if code == http.StatusAccepted {
			accepted++
		}
	}
	// The per-address budget for code requests is 5/hour; a boundary-straddling
	// fixed window allows at most twice that. More than that means the trailing
	// bytes bypassed the per-address budget entirely.
	if accepted > 10 {
		t.Fatalf("%d of 12 trailing-byte requests were accepted; the per-address budget was bypassed", accepted)
	}
}
