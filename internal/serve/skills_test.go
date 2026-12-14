package serve

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A skill is listed but stays out of the prompt until the analyst switches it
// on; then it is in the context every chat and mission starts from.
func TestSkillsActivation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("BINNY_SKILLS_PATH", "")
	dir := filepath.Join(home, ".claude", "skills", "yara-rules")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: yara-rules\ndescription: Write YARA rules\n---\nAnchor every rule on a unique string.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &server{}
	call := func(method, body string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.handleSkills(rec, httptest.NewRequest(method, "/api/skills", bytes.NewBufferString(body)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := call(http.MethodGet, "")
	found := false
	for _, v := range out["skills"].([]any) {
		if m := v.(map[string]any); m["name"] == "yara-rules" {
			found = m["active"] == false && m["description"] == "Write YARA rules"
		}
	}
	if code != http.StatusOK || !found {
		t.Fatalf("list: %d %v", code, out)
	}
	if strings.Contains(s.chatContext(), "Anchor every rule") {
		t.Fatal("an installed skill must not reach the prompt before it is switched on")
	}

	if code, out = call(http.MethodPost, `{"name":"yara"}`); code != http.StatusOK || len(out["active"].([]any)) != 1 {
		t.Fatalf("activate by prefix: %d %v", code, out)
	}
	if ctx := s.chatContext(); !strings.Contains(ctx, "ACTIVE SKILLS") || !strings.Contains(ctx, "Anchor every rule on a unique string.") {
		t.Errorf("the active skill is missing from the chat context")
	}
	if code, _ = call(http.MethodPost, `{"name":"nope"}`); code != http.StatusNotFound {
		t.Errorf("unknown skill: %d", code)
	}
	if code, out = call(http.MethodPost, `{"name":"yara-rules","on":false}`); code != http.StatusOK || len(out["active"].([]any)) != 0 {
		t.Errorf("deactivate: %d %v", code, out)
	}
	call(http.MethodPost, `{"name":"yara-rules"}`)
	if code, out = call(http.MethodPost, `{"clear":true}`); code != http.StatusOK || len(out["active"].([]any)) != 0 || strings.Contains(s.chatContext(), "ACTIVE SKILLS") {
		t.Errorf("clear: %d %v", code, out)
	}
}
