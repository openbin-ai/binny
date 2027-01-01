package plugin

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Usage is the help for the command in all three places it exists.
const Usage = `plugin                     list installed plugins
plugin search [words]      look through the plugins on openbin.ai
plugin info <id>           what one of them does, and its versions
plugin install <id>        install it from openbin.ai (<id>@1.2.3 for one version)
plugin install <file.bar>  install from a file, or from a folder (./my-plugin)
plugin on <id>             show what it can do, then switch it on
plugin off <id>            switch it off and stop it
plugin update [id]         check for new versions; with an id, install its newest
plugin remove <id>         delete it
plugin icon <id> <image>   show your own picture for it (PNG, JPEG, GIF or WebP)
plugin icon <id> reset     go back to the icon it ships with

Writing one (docs/PLUGINS.md):
plugin new <id> [folder]   start from a small working plugin
plugin check <folder>      check it without running it (a .bar works too)
plugin test <folder>       start it and compare its tools with plugin.json
plugin test <folder> <tool> [json]   run one of its tools
plugin pack <folder> [out] build a .bar from it
plugin publish <folder>    send it to openbin.ai for review`

// Question is what to ask before running the confirm arguments Command gave.
func Question(confirm []string) string {
	if len(confirm) > 0 && confirm[0] == "publish" {
		return "Send it to openbin.ai?"
	}
	return "Switch it on?"
}

// Declined is what to say when the answer was no.
func Declined(confirm []string) string {
	if len(confirm) > 0 && confirm[0] == "publish" {
		return "Nothing was sent."
	}
	return "Left off."
}

// Command runs one /plugin command. It is the whole feature for the CLI, the
// terminal UI and BINNY Desktop, so consent works the same everywhere: a
// command that needs a yes only describes what would happen and returns
// confirm, the exact arguments that go ahead with the content just described.
// Question says what to ask.
func (h *Host) Command(args []string) (out []string, confirm []string, err error) {
	verb := "list"
	if len(args) > 0 {
		verb, args = strings.ToLower(args[0]), args[1:]
	}
	one := func() (string, error) {
		if len(args) == 0 {
			return "", fmt.Errorf("which one? %s", strings.SplitN(Usage, "\n", 2)[0])
		}
		return strings.Join(args, " "), nil
	}
	switch verb {
	case "list", "ls":
		return h.listing()
	case "help", "-h", "--help":
		return strings.Split(Usage, "\n"), nil, nil
	case "install", "add", "import":
		src, err := one()
		if err != nil {
			return nil, nil, err
		}
		if id, version, ok := marketName(src); ok {
			return h.fromMarket(id, version)
		}
		p, replaced, err := h.Store.Install(expandHome(src))
		if err != nil {
			return nil, nil, err
		}
		if err := h.Store.setOrigin(p.ID, nil); err != nil {
			return nil, nil, err
		}
		return h.installed(p, replaced, nil)
	case "search", "find", "browse":
		return h.search(strings.Join(args, " "))
	case "info", "show":
		id, err := one()
		if err != nil {
			return nil, nil, err
		}
		return h.info(strings.ToLower(id))
	case "update", "upgrade":
		if len(args) == 0 {
			return h.outdated()
		}
		return h.update(strings.ToLower(args[0]))
	case "new", "create", "init":
		id, err := one()
		if err != nil {
			return nil, nil, err
		}
		dir := args[0]
		if len(args) > 1 {
			id, dir = args[0], expandHome(strings.Join(args[1:], " "))
		}
		if err := New(id, dir); err != nil {
			return nil, nil, err
		}
		return []string{
			"Made a working plugin in " + dir + ".",
			"Its tools are in server/server.py; plugin.json lists them and says what they may do.",
			"Try it: plugin test ./" + strings.TrimPrefix(dir, "./"),
		}, nil, nil
	case "check", "validate", "lint":
		src, err := one()
		if err != nil {
			return nil, nil, err
		}
		p, bar, done, err := open(expandHome(src))
		if err != nil {
			return nil, nil, err
		}
		defer done()
		out := append(describe(p), "", "The plugin is valid.")
		for _, a := range advice(p, bar) {
			out = append(out, "  could be better: "+a)
		}
		return out, nil, nil
	case "test", "try":
		src, err := one()
		if err != nil {
			return nil, nil, err
		}
		tool, input := "", ""
		if len(args) > 1 {
			src, tool, input = args[0], args[1], strings.Join(args[2:], " ")
		}
		out, err := Trial(expandHome(src), tool, input)
		return out, nil, err
	case "publish", "submit":
		src, err := one()
		if err != nil {
			return nil, nil, err
		}
		sum := ""
		if last := args[len(args)-1]; len(args) > 1 && sumRe.MatchString(last) {
			src, sum = strings.Join(args[:len(args)-1], " "), last
		}
		return h.publish(src, sum)
	case "on", "enable":
		if len(args) == 0 {
			_, err := one()
			return nil, nil, err
		}
		p, err := h.Store.Get(args[0])
		if err != nil {
			return nil, nil, err
		}
		if len(args) == 1 {
			if p.Err != nil {
				return nil, nil, p.Err
			}
			if p.Enabled {
				h.retry()
				return h.started(p)
			}
			return describe(p), []string{"on", p.ID, p.Digest}, nil
		}
		if err := h.Store.Enable(p.ID, args[1]); err != nil {
			return nil, nil, err
		}
		h.retry()
		return h.started(p)
	case "off", "disable":
		id, err := one()
		if err != nil {
			return nil, nil, err
		}
		p, err := h.Store.Get(id)
		if err != nil {
			return nil, nil, err
		}
		if err := h.Store.Disable(p.ID); err != nil {
			return nil, nil, err
		}
		h.sync()
		return []string{p.ID + " is off."}, nil, nil
	case "remove", "rm", "uninstall":
		id, err := one()
		if err != nil {
			return nil, nil, err
		}
		if err := h.Store.Remove(id); err != nil {
			return nil, nil, err
		}
		if err := h.Store.setOrigin(strings.ToLower(id), nil); err != nil {
			return nil, nil, err
		}
		h.sync()
		return []string{strings.ToLower(id) + " is removed. Files it saved are kept in " + filepath.Join(h.data, strings.ToLower(id)) + "."}, nil, nil
	case "icon":
		if len(args) < 2 {
			return nil, nil, fmt.Errorf("usage: plugin icon <id> <image file> (or reset)")
		}
		p, err := h.Store.Get(args[0])
		if err != nil {
			return nil, nil, err
		}
		src := strings.Join(args[1:], " ")
		if strings.EqualFold(src, "reset") {
			if err := h.Store.ResetIcon(p.ID); err != nil {
				return nil, nil, err
			}
			return []string{p.ID + " shows the icon it ships with again."}, nil, nil
		}
		f, err := os.Open(expandHome(src))
		if err != nil {
			return nil, nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, MaxIconBytes+1))
		f.Close()
		if err != nil {
			return nil, nil, err
		}
		if err := h.Store.SetIcon(p.ID, data); err != nil {
			return nil, nil, err
		}
		return []string{p.ID + " now shows " + filepath.Base(src) + ". `plugin icon " + p.ID + " reset` undoes it."}, nil, nil
	case "pack":
		if len(args) == 0 {
			_, err := one()
			return nil, nil, err
		}
		dir := expandHome(args[0])
		m, _, err := readManifest(dir)
		if err != nil {
			return nil, nil, err
		}
		dst := barName(m)
		if len(args) > 1 {
			dst = expandHome(args[1])
		}
		if _, err := Pack(dir, dst); err != nil {
			return nil, nil, err
		}
		return []string{fmt.Sprintf("Packed %s %s into %s", m.Name, m.Version, dst)}, nil, nil
	}
	return nil, nil, fmt.Errorf("unknown plugin command %q — plugin help lists them", verb)
}

func (h *Host) listing() ([]string, []string, error) {
	all, err := h.Store.List()
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return []string{"No plugins installed. `plugin search` shows what is on openbin.ai."}, nil, nil
	}
	_, problems := h.sync()
	var out []string
	for _, p := range all {
		if p.Err != nil {
			out = append(out, fmt.Sprintf("%s — broken: %v", p.ID, p.Err))
			continue
		}
		state := "off"
		switch {
		case p.Enabled:
			state = "ON"
		case p.Changed:
			state = "off — its files changed since you switched it on"
		}
		line := fmt.Sprintf("%s — %s %s [%s]", p.ID, p.Name, p.Version, state)
		if names, known := p.Connected(); len(names) > 0 {
			line += " — plugged in"
		} else if known {
			line += " — not plugged in"
		}
		out = append(out, line)
	}
	for _, s := range problems {
		out = append(out, "Problem — "+s)
	}
	return out, nil, nil
}

// describe is what the analyst reads before switching a plugin on.
func describe(p Plugin) []string {
	out := []string{fmt.Sprintf("%s %s", p.Name, p.Version), p.Description}
	if p.Author != "" {
		out = append(out, "Author (as the plugin states it, not verified): "+p.Author)
	}
	out = append(out, "It says it will:")
	for _, s := range p.Permissions {
		out = append(out, "  - "+s)
	}
	var read, held []string
	for n, t := range p.Tools {
		if t.Access == AccessRead {
			read = append(read, n)
		} else {
			held = append(held, n+" ("+t.Access+")")
		}
	}
	out = append(out, "Tools it says only read, which BINNY uses without asking: "+join(read))
	if len(held) > 0 {
		out = append(out, "Tools that ask you before every single call: "+join(held))
	}
	if p.Agent != nil {
		out = append(out, fmt.Sprintf("It adds a crew member: %s — %s", p.Agent.Name, p.Agent.Title))
	}
	out = append(out, "It runs: "+strings.Join(append([]string{p.Server.Command}, p.Server.Args...), " "))
	return append(out, "A plugin is a program that runs on this computer with your access. Only switch it on if you trust where it came from.")
}

func (h *Host) started(p Plugin) ([]string, []string, error) {
	live, problems := h.sync()
	for _, in := range live {
		if in.plugin.ID != p.ID {
			continue
		}
		var names []string
		for _, t := range in.offered(nil) {
			names = append(names, t.Def.Name)
		}
		for _, t := range in.asking {
			names = append(names, t.Def.Name+" (asks you first)")
		}
		out := []string{fmt.Sprintf("%s is on. Tools: %s", p.Name, join(names))}
		if p.Agent != nil {
			out = append(out, fmt.Sprintf("%s joined the crew (@%s).", p.Agent.Name, p.Agent.ID))
		}
		if names, known := p.Connected(); known && len(names) == 0 {
			out = append(out, "Its device isn't plugged in yet.")
		}
		return out, nil, nil
	}
	for _, s := range problems {
		if strings.HasPrefix(s, p.ID+": ") {
			return nil, nil, fmt.Errorf("%s is switched on but didn't start: %s", p.Name, strings.TrimPrefix(s, p.ID+": "))
		}
	}
	return nil, nil, fmt.Errorf("%s is switched on but isn't running", p.Name)
}

func join(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
