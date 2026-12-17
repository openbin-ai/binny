package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os/exec"
	"testing"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/llm"
	"openbin.ai/binny/internal/plugin"
)

// The chat and the plugin's own crew member reach its tools with nothing open.
func TestPluginToolsInChatWithoutATarget(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	h := plugin.NewHost(plugin.NewStore(t.TempDir()), t.TempDir())
	defer h.Close()
	s := &server{plugins: h}
	defer agent.SyncPlugins(nil)
	post := func(args []string) (confirm []string) {
		body, _ := json.Marshal(map[string]any{"args": args})
		r := httptest.NewRequest("POST", "/api/plugins", bytes.NewReader(body))
		r.Host = "127.0.0.1:8899"
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%v: %s", args, w.Body)
		}
		var out struct{ Confirm []string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Confirm
	}
	post([]string{"install", "../plugin/testdata/demo"})
	post(post([]string{"on", "demo"}))

	has := func(defs []llm.Tool) bool {
		for _, d := range defs {
			if d.Name == "demo_echo" {
				return true
			}
		}
		return false
	}
	if !has(s.agentTools()) {
		t.Error("the chat doesn't have the plugin's tools")
	}
	if out, isErr := s.runTool(context.Background(), "demo_echo", json.RawMessage(`{"text":"hi"}`)); isErr || out != "hi" {
		t.Errorf("runTool = %q, %v", out, isErr)
	}
	if target, err := s.askTarget("demo-hand"); err != nil || !has(target.defs) {
		t.Errorf("@demo-hand: %v", err)
	}
	if _, err := s.askTarget("trace"); err == nil {
		t.Error("a built-in member still needs a target")
	}
	post([]string{"off", "demo"})
	if _, err := s.askTarget("demo-hand"); err == nil || has(s.agentTools()) {
		t.Error("the plugin is still there after it was switched off")
	}
}
