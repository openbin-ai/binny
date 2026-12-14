package agent

import (
	"strings"
	"testing"

	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/config"
	"openbin.ai/binny/internal/skills"
	"openbin.ai/binny/internal/tools"
)

// /skill changes the session mid-run; BINNY's next request must carry the
// skill, and drop it again when it is switched off.
func TestActiveSkillsReachTheSystemPrompt(t *testing.T) {
	sess := &app.Session{Mode: app.ModeMalware, Config: &config.Config{}, Project: &api.Project{ID: "p", Name: "x.bin", Kind: api.KindBIN}}
	e := NewEngine(sess, NewInvestigation(), tools.NewRegistry(), nil)
	base := e.systemNow()
	if strings.Contains(base, "ACTIVE SKILLS") {
		t.Fatal("no skill is on yet")
	}
	sess.Skills = []skills.Skill{{Name: "yara-rules", Body: "Anchor every rule on a unique string."}}
	got := e.systemNow()
	if !strings.HasPrefix(got, base) || !strings.Contains(got, "===== SKILL: yara-rules =====") || !strings.Contains(got, "Anchor every rule") {
		t.Errorf("the active skill is missing from the system prompt")
	}
	sess.Skills = nil
	if e.systemNow() != base {
		t.Errorf("switching the skill off must restore the prompt")
	}
}
