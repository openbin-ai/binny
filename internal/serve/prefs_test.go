package serve

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"openbin.ai/binny/internal/config"
)

// What is set in Desktop must still be there for a freshly started server.
func TestPrefsSurviveARestart(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	call := func(method, body string) (int, prefs) {
		r := httptest.NewRequest(method, "/api/prefs", strings.NewReader(body))
		r.Host = "127.0.0.1:8899"
		w := httptest.NewRecorder()
		(&server{}).routes().ServeHTTP(w, r) // a new server each time
		var p prefs
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return w.Code, p
	}
	set := func(body string, want int) {
		t.Helper()
		if code, _ := call("POST", body); code != want {
			t.Fatalf("POST %s: %d, want %d", body, code, want)
		}
	}
	expect := func(want prefs) {
		t.Helper()
		if _, got := call("GET", ""); got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}

	set(`{"contextBudget":1000000}`, 200)
	set(`{"providerId":"kimi","model":"kimi-k3"}`, 200)
	set(`{"maxTokens":4096}`, 200)
	want := prefs{ProviderID: "kimi", Model: "kimi-k3", ContextBudget: 1000000, MaxTokens: 4096}
	expect(want)

	for _, bad := range []string{`{"contextBudget":5}`, `{"contextBudget":-1}`, `{"maxTokens":99999}`, `{"providerId":"nope","model":"x"}`, `nope`} {
		set(bad, 400)
	}
	expect(want)

	// A local server's model is remembered without losing the provider the
	// terminal UI uses; picking a provider again replaces it.
	set(`{"baseURL":"http://localhost:1337/v1","model":"qwen"}`, 200)
	expect(prefs{ProviderID: "kimi", BaseURL: "http://localhost:1337/v1", Model: "qwen", ContextBudget: 1000000, MaxTokens: 4096})
	if cfg, _, _ := config.Load(); cfg.DefaultProvider != "kimi" || cfg.DefaultModel != "kimi-k3" {
		t.Errorf("the terminal UI's model changed to %s/%s", cfg.DefaultProvider, cfg.DefaultModel)
	}
	set(`{"providerId":"openai","model":"gpt-4o"}`, 200)
	expect(prefs{ProviderID: "openai", Model: "gpt-4o", ContextBudget: 1000000, MaxTokens: 4096})
}
