package serve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openbin.ai/binny/internal/plugin"
)

func TestApprovals(t *testing.T) {
	s := &server{}
	call := func(method, body string) (int, string) {
		r := httptest.NewRequest(method, "/api/plugins/approvals", strings.NewReader(body))
		r.Host = "127.0.0.1:8899"
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	pending := func() (id string) {
		for i := 0; i < 200; i++ {
			_, body := call("GET", "")
			var out struct {
				Approvals []struct{ ID, Args, Access string }
			}
			_ = json.Unmarshal([]byte(body), &out)
			if len(out.Approvals) == 1 {
				if a := out.Approvals[0]; a.Args != `{"f":1}` || a.Access != "transmit" {
					t.Fatalf("shown: %s", body)
				}
				return out.Approvals[0].ID
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("no question appeared")
		return ""
	}
	type result struct {
		ok  bool
		err error
	}
	ask := func(ctx context.Context) chan result {
		ch := make(chan result, 1)
		go func() {
			ok, err := s.ask(ctx, plugin.Request{Plugin: "Demo", Tool: "send", Access: "transmit", Args: `{"f":1}`})
			ch <- result{ok, err}
		}()
		return ch
	}

	for _, allow := range []string{"true", "false"} {
		ch := ask(context.Background())
		id := pending()
		if code, _ := call("POST", `{"id":"nope","allow":true}`); code != http.StatusGone {
			t.Fatalf("a made-up id: %d", code)
		}
		if code, body := call("POST", `{"id":"`+id+`","allow":`+allow+`}`); code != 200 {
			t.Fatal(body)
		}
		if r := <-ch; r.err != nil || r.ok != (allow == "true") {
			t.Fatalf("allow=%s: %+v", allow, r)
		}
		if code, _ := call("POST", `{"id":"`+id+`","allow":true}`); code != http.StatusGone {
			t.Fatal("answered twice")
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	ch := ask(ctx)
	id := pending()
	cancel()
	if r := <-ch; r.ok || r.err == nil {
		t.Fatalf("stopped: %+v", r)
	}
	if code, _ := call("POST", `{"id":"`+id+`","allow":true}`); code != http.StatusGone {
		t.Fatal("a stopped question could still be allowed")
	}
}

// Another website must not be able to answer for the analyst.
func TestApprovalsRefuseOtherSites(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/plugins/approvals", strings.NewReader(`{"id":"x","allow":true}`))
	r.Host = "127.0.0.1:8899"
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	(&server{}).routes().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d", w.Code)
	}
}
