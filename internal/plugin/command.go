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
plugin install <file.bar>  install a plugin (a plugin folder works too); it stays off
plugin on <id>             show what it can do, then switch it on
plugin off <id>            switch it off and stop it
plugin remove <id>         delete it
plugin icon <id> <image>   show your own picture for it (PNG, JPEG, GIF or WebP)
plugin icon <id> reset     go back to the icon it ships with
plugin pack <folder> [out] build a .bar from a plugin folder`

// Command runs one /plugin command. It is the whole feature for the CLI, the
// terminal UI and BINNY Desktop, so consent works the same everywhere: `on`
// only describes the plugin and returns confirm, the exact arguments that
// switch on the content just described.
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
		p, replaced, err := h.Store.Install(expandHome(src))
		if err != nil {
			return nil, nil, err
		}
		h.sync() // a replaced version stops now
		out = append(out, fmt.Sprintf("Installed %s %s (%s).", p.Name, p.Version, p.ID))
		if replaced != "" {
			out = append(out, fmt.Sprintf("It replaces %s. New files need switching on again.", replaced))
		}
		return append(out, "It is off. `plugin on "+p.ID+"` shows what it can do and switches it on."), nil, nil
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
		dst := m.ID + "-" + m.Version + ".bar"
		if strings.ContainsAny(dst, `/\`) {
			return nil, nil, fmt.Errorf("plugin.json: version %q can't be part of a file name", m.Version)
		}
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
		return []string{"No plugins installed. `plugin install <file.bar>` adds one."}, nil, nil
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
	out = append(out, "Tools BINNY can use: "+join(read))
	if len(held) > 0 {
		out = append(out, "Tools kept from BINNY for now: "+join(held))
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
		for _, t := range in.tools {
			names = append(names, t.Def.Name)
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
