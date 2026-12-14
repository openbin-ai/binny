package serve

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"

	"openbin.ai/binny/internal/skills"
)

// Agent skills (internal/skills): the SKILL.md folders already installed on
// this machine for Claude Code, Codex and friends. The analyst lists them and
// switches one on with /skill in the chat box; only then do its instructions
// reach the model, as part of the chat context every chat, crew member and
// mission starts from. The choice lasts until BINNY Desktop is closed.

func (s *server) activeSkills() []skills.Skill {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]skills.Skill(nil), s.skillsOn...)
}

// skillContext is the active skills as a block for the system prompt.
func (s *server) skillContext() string { return skills.Prompt(s.activeSkills()) }

func (s *server) skillsStatus() map[string]any {
	cwd, _ := os.Getwd()
	active := s.activeSkills()
	list := []map[string]any{}
	for _, sk := range skills.Discover(cwd) {
		list = append(list, map[string]any{
			"name": sk.Name, "description": sk.Description, "source": sk.Source, "path": sk.Path,
			"active": skills.IsActive(active, sk.Name), "tokens": len(sk.Body) / 4, "truncated": sk.Truncated,
		})
	}
	names := []string{}
	for _, sk := range active {
		names = append(names, sk.Name)
	}
	return map[string]any{"skills": list, "active": names}
}

// handleSkills: GET lists installed skills; POST {"name": "...", "on": true|false}
// switches one, POST {"clear": true} switches them all off.
func (s *server) handleSkills(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.skillsStatus())
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
		return
	}
	var in struct {
		Name  string `json:"name"`
		On    *bool  `json:"on"`
		Clear bool   `json:"clear"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return
	}
	on := in.On == nil || *in.On
	var changed *skills.Skill
	switch {
	case in.Clear:
		s.mu.Lock()
		s.skillsOn = nil
		s.mu.Unlock()
	case on:
		cwd, _ := os.Getwd()
		sk, err := skills.Find(skills.Discover(cwd), in.Name)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		s.mu.Lock()
		s.skillsOn, _ = skills.Toggle(s.skillsOn, sk, true)
		s.mu.Unlock()
		changed = &sk
	default:
		// Switching off goes by what is on, so it works even if the folder is gone.
		sk, err := skills.Find(s.activeSkills(), in.Name)
		if err != nil {
			writeErr(w, http.StatusNotFound, strings.Replace(err.Error(), "no installed skill", "no active skill", 1))
			return
		}
		s.mu.Lock()
		s.skillsOn, _ = skills.Toggle(s.skillsOn, sk, false)
		s.mu.Unlock()
		changed = &sk
	}
	out := s.skillsStatus()
	if changed != nil {
		out["changed"] = map[string]any{"name": changed.Name, "on": on, "path": changed.Path, "tokens": len(changed.Body) / 4, "truncated": changed.Truncated}
	}
	writeJSON(w, http.StatusOK, out)
}
