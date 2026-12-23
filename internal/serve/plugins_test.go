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

// The analyst's own icon is served for the plugin and for its crew member.
func TestPluginIcon(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	h := plugin.NewHost(plugin.NewStore(t.TempDir()), t.TempDir())
	defer h.Close()
	s := &server{plugins: h}
	defer agent.SyncPlugins(nil)
	do := func(method, url string, body []byte, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, url, bytes.NewReader(body))
		r.Host = "127.0.0.1:8899"
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w
	}
	run := func(args ...string) []string {
		body, _ := json.Marshal(map[string]any{"args": args})
		w := do("POST", "/api/plugins", body)
		if w.Code != 200 {
			t.Fatalf("%v: %s", args, w.Body)
		}
		var out struct{ Confirm []string }
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out.Confirm
	}
	run("install", "../plugin/testdata/demo")
	run(run("on", "demo")...)

	if w := do("GET", "/api/plugins/icon?id=demo", nil); w.Code != 404 {
		t.Fatalf("no icon yet: %d", w.Code)
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 16)...)
	if w := do("POST", "/api/plugins/icon?id=demo", png, "Origin", "https://evil.example"); w.Code != 403 {
		t.Fatalf("another site set an icon: %d", w.Code)
	}
	if w := do("POST", "/api/plugins/icon?id=demo", []byte("<svg/>")); w.Code != 400 {
		t.Fatalf("svg accepted: %d", w.Code)
	}
	w := do("POST", "/api/plugins/icon?id=demo", png)
	var out struct {
		Plugins []struct {
			ID, Icon   string
			CustomIcon bool
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != 200 || err != nil || len(out.Plugins) != 1 || !out.Plugins[0].CustomIcon {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	icon := out.Plugins[0].Icon
	if w := do("GET", icon, nil); w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w.Body.Bytes(), png) {
		t.Fatalf("GET %s: %d %q", icon, w.Code, w.Header().Get("Content-Type"))
	}

	var crew struct{ Crew []struct{ ID, Avatar string } }
	_ = json.Unmarshal(do("GET", "/api/crew", nil).Body.Bytes(), &crew)
	found := false
	for _, c := range crew.Crew {
		if c.ID == "demo-hand" {
			found = true
			if c.Avatar != icon {
				t.Errorf("crew member avatar = %q, want %q", c.Avatar, icon)
			}
		}
	}
	if !found {
		t.Error("the plugin's crew member isn't in the crew")
	}

	if w := do("DELETE", "/api/plugins/icon?id=demo", nil); w.Code != 200 {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/plugins/icon?id=demo", nil); w.Code != 404 {
		t.Fatalf("icon still there after reset: %d", w.Code)
	}
}
