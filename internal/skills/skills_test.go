package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscover(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("BINNY_SKILLS_PATH", "")

	write(t, filepath.Join(home, ".claude/skills/yara-rules/SKILL.md"),
		"---\nname: yara-rules\ndescription: >\n  Write YARA rules\n  from findings.\nallowed-tools: Read\n---\n\n# YARA\nAnchor on unique strings.\n")
	write(t, filepath.Join(home, ".agents/skills/Report Style/SKILLS.md"), "# House style\n\nShort sentences. No hedging.\n")
	write(t, filepath.Join(home, ".config/binny/skills/unpacking/skill.md"), "---\nname: \"unpacking\"\ndescription: 'Find the OEP'\n---\nDump at the tail jump.\n")
	// The project's copy wins over the user's same-named skill.
	write(t, filepath.Join(cwd, ".claude/skills/yara-rules/SKILL.md"), "---\nname: yara-rules\ndescription: project rules\n---\nProject YARA conventions.\n")
	// A plugin's skills, nested the way Claude Code installs them.
	write(t, filepath.Join(home, ".claude/plugins/cache/market/reverser/1.2.0/skills/ghidra-scripting/SKILL.md"),
		"---\nname: ghidra-scripting\ndescription: Script Ghidra\n---\nUse the flat API.\n")
	// Not skills: no skill file, an empty one, a hidden folder.
	write(t, filepath.Join(home, ".claude/skills/notes/README.md"), "nope")
	write(t, filepath.Join(home, ".claude/skills/empty/SKILL.md"), "---\nname: empty\n---\n")
	write(t, filepath.Join(home, ".claude/skills/.hidden/SKILL.md"), "hidden")

	got := map[string]Skill{}
	var order []string
	for _, s := range Discover(cwd) {
		got[s.Name] = s
		order = append(order, s.Name)
	}
	if want := "ghidra-scripting,Report-Style,unpacking,yara-rules"; strings.Join(order, ",") != want {
		t.Fatalf("discovered %v, want %s", order, want)
	}
	if s := got["yara-rules"]; s.Description != "project rules" || !strings.Contains(s.Body, "Project YARA") || !strings.HasPrefix(s.Source, "project") {
		t.Errorf("the project's skill should win: %+v", s)
	}
	if s := got["Report-Style"]; s.Description != "Short sentences. No hedging." || strings.Contains(s.Body, "---") {
		t.Errorf("a skill without front matter: %+v", s)
	}
	if s := got["unpacking"]; s.Description != "Find the OEP" || s.Body != "Dump at the tail jump." || s.Source != "binny" {
		t.Errorf("quoted front matter: %+v", s)
	}
	if s := got["ghidra-scripting"]; s.Source != "plugin reverser" {
		t.Errorf("plugin source: %q", s.Source)
	}

	// The folded description of the user's copy, read directly.
	if s, ok := load(filepath.Join(home, ".claude/skills/yara-rules"), "x"); !ok || s.Description != "Write YARA rules from findings." || strings.Contains(s.Body, "allowed-tools") {
		t.Errorf("folded description / front matter stripped: %+v", s)
	}
}

func TestFindToggleAndPrompt(t *testing.T) {
	all := []Skill{{Name: "yara-rules", Body: "A"}, {Name: "yara-hunting", Body: "B"}, {Name: "unpacking", Description: "find the OEP", Body: "C"}}
	if s, err := Find(all, "UNPACK"); err != nil || s.Name != "unpacking" {
		t.Errorf("unique prefix: %v %v", s, err)
	}
	if s, err := Find(all, "yara-rules"); err != nil || s.Name != "yara-rules" {
		t.Errorf("exact: %v %v", s, err)
	}
	if _, err := Find(all, "yara"); err == nil || !strings.Contains(err.Error(), "yara-rules, yara-hunting") {
		t.Errorf("ambiguous: %v", err)
	}
	if _, err := Find(all, "nope"); err == nil {
		t.Errorf("unknown skill should be an error")
	}

	if Prompt(nil) != "" {
		t.Errorf("no active skills must add nothing to the prompt")
	}
	active, changed := Toggle(nil, all[2], true)
	if !changed || !IsActive(active, "Unpacking") {
		t.Fatalf("activate: %v %v", active, changed)
	}
	if _, changed := Toggle(active, all[2], true); changed {
		t.Errorf("activating twice is not a change")
	}
	p := Prompt(active)
	for _, want := range []string{"ACTIVE SKILLS", "===== SKILL: unpacking =====", "(find the OEP)", "\nC\n", "those win"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt is missing %q:\n%s", want, p)
		}
	}
	if active, changed = Toggle(active, all[2], false); !changed || len(active) != 0 {
		t.Errorf("deactivate: %v %v", active, changed)
	}

	dir := t.TempDir()
	write(t, filepath.Join(dir, "long/SKILL.md"), strings.Repeat("word ", MaxBody))
	long, ok := load(filepath.Join(dir, "long"), "x")
	if !ok || !long.Truncated || len(long.Body) > MaxBody || !strings.Contains(Prompt([]Skill{long}), "cut for length") {
		t.Errorf("an oversized skill must be capped and say so")
	}
}
