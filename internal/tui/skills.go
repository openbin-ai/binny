package tui

import (
	"fmt"
	"os"
	"strings"

	"openbin.ai/binny/internal/skills"
)

// cmdSkill lists the agent skills installed on this machine, or switches one
// on or off for this session:
//
//	/skill              list them (● = on)
//	/skill <name>       switch one on (a unique prefix is enough)
//	/skill off <name>   switch it off
//	/skill off          switch them all off
//
// A skill's instructions only reach the model once it is switched on here.
func (m *Model) cmdSkill(args []string) []line {
	cwd, _ := os.Getwd()
	all := skills.Discover(cwd)
	s := m.sess

	if len(args) == 0 {
		if len(all) == 0 {
			return []line{
				sysLine("No skills found. A skill is a folder with a SKILL.md; BINNY looks in ./.claude/skills, ./.agents/skills,"),
				sysLine("~/.config/binny/skills, ~/.claude/skills, ~/.agents/skills, ~/.codex/skills and Claude Code plugins."),
			}
		}
		out := []line{sysLine(fmt.Sprintf("Skills installed on this machine (%d) — ● = on for this session:", len(all)))}
		for _, sk := range all {
			mark := " "
			if skills.IsActive(s.Skills, sk.Name) {
				mark = "●"
			}
			desc := sk.Description
			if len(desc) > 96 {
				desc = desc[:96] + "…"
			}
			out = append(out, sysLine(fmt.Sprintf(" %s %-28s %s  [%s]", mark, sk.Name, desc, sk.Source)))
		}
		return append(out, sysLine("/skill <name> switches one on · /skill off <name> switches it off · /skill off clears them all"))
	}

	if strings.EqualFold(args[0], "off") || strings.EqualFold(args[0], "clear") || strings.EqualFold(args[0], "none") {
		if len(args) == 1 {
			n := len(s.Skills)
			s.Skills = nil
			return []line{okLine(fmt.Sprintf("Skills off (%d switched off).", n))}
		}
		// Switching off goes by what is on, so it works even if the folder is gone.
		sk, err := skills.Find(s.Skills, strings.Join(args[1:], " "))
		if err != nil {
			return []line{errLine(strings.Replace(err.Error(), "no installed skill", "no active skill", 1))}
		}
		s.Skills, _ = skills.Toggle(s.Skills, sk, false)
		return []line{okLine("Skill off: " + sk.Name)}
	}

	query := strings.Join(args, " ")
	if strings.EqualFold(args[0], "on") && len(args) > 1 {
		query = strings.Join(args[1:], " ")
	}
	sk, err := skills.Find(all, query)
	if err != nil {
		return []line{errLine(err.Error())}
	}
	var changed bool
	s.Skills, changed = skills.Toggle(s.Skills, sk, true)
	if !changed {
		return []line{sysLine("Skill " + sk.Name + " is already on (re-read from disk).")}
	}
	out := []line{okLine(fmt.Sprintf("Skill on: %s — BINNY and the crew follow it from the next message (about %d tokens per request).", sk.Name, len(sk.Body)/4))}
	out = append(out, sysLine("  "+sk.Path))
	if sk.Truncated {
		out = append(out, sysLine("  It is long: only the first part is used."))
	}
	return out
}
