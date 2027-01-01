package plugin

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// What someone writing a plugin needs: a working one to start from, a check
// of the folder, and a way to run its tools before anything is installed.

//go:embed scaffold
var scaffold embed.FS

// New writes a small working plugin called id into dir, which must be empty
// or not exist.
func New(id, dir string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("id %q must be 2-31 characters of a-z, 0-9 and -, starting with a letter", id)
	}
	if reserved(id) {
		return fmt.Errorf("the id %q is kept for OpenBin's own plugins; choose another one", id)
	}
	if len(id)+len("-hand") > 31 {
		return fmt.Errorf("id %q is too long to start from (at most 26 characters)", id)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s isn't empty", dir)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	words := strings.FieldsFunc(id, func(r rune) bool { return r == '-' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	m := Manifest{ID: id}
	fill := strings.NewReplacer("__ID__", id, "__NAME__", strings.Join(words, " "), "__PREFIX__", m.ToolPrefix())
	return fs.WalkDir(scaffold, "scaffold", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := scaffold.ReadFile(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(strings.Replace(strings.TrimPrefix(p, "scaffold/"), "skills/ID/", "skills/"+id+"/", 1)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, []byte(fill.Replace(string(data))), 0o644)
	})
}

// reserved ids are refused by openbin.ai from anyone but OpenBin.
func reserved(id string) bool {
	switch id {
	case "openbin", "openapk", "binny", "flipper", "tigard":
		return true
	}
	return strings.HasPrefix(id, "openbin-") || strings.HasPrefix(id, "openapk-") || strings.HasPrefix(id, "binny-")
}

// starterText finds sentences of the scaffold that p still has.
func starterText(p Plugin) []string {
	var from Manifest
	data, _ := scaffold.ReadFile("scaffold/plugin.json")
	if json.Unmarshal(data, &from) != nil {
		return nil
	}
	var out []string
	if p.Description == from.Description {
		out = append(out, "description")
	}
	for _, a := range p.Permissions {
		for _, b := range from.Permissions {
			if a == b {
				return append(out, "permissions")
			}
		}
	}
	return out
}

// unknownTools finds names in text that look like this plugin's tools and
// aren't.
func unknownTools(p Plugin, text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`\b`+p.ToolPrefix()+`[a-z0-9][a-z0-9_]*`).FindAllString(text, -1) {
		if _, ok := p.Tools[strings.TrimPrefix(m, p.ToolPrefix())]; !ok && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// open loads a plugin from a folder or a .bar without installing or running
// it, the way it would be after installing. The caller calls done.
func open(src string) (p Plugin, bar string, done func(), err error) {
	tmp, err := os.MkdirTemp("", "binny-plugin-")
	if err != nil {
		return p, "", nil, err
	}
	done = func() { os.RemoveAll(tmp) }
	defer func() {
		if err != nil {
			os.RemoveAll(tmp) // not done(): an error return has set it to nil
		}
	}()
	info, err := os.Stat(src)
	if err != nil {
		return p, "", nil, err
	}
	bar = src
	if info.IsDir() {
		bar = filepath.Join(tmp, "plugin.bar")
		if _, err = Pack(src, bar); err != nil {
			return p, "", nil, err
		}
	}
	dir := filepath.Join(tmp, "plugin")
	if err = os.Mkdir(dir, 0o755); err != nil {
		return p, "", nil, err
	}
	if err = unpack(bar, dir); err != nil {
		return p, "", nil, err
	}
	p = load(dir)
	return p, bar, done, p.Err
}

// advice is what an author would want to fix although the plugin is valid.
func advice(p Plugin, bar string) []string {
	var out []string
	say := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if info, err := os.Stat(bar); err == nil && info.Size() > maxBarArchive {
		say("the .bar is %d MB; openbin.ai takes at most %d MB", info.Size()>>20, maxBarArchive>>20)
	}
	if p.Author == "" {
		say("plugin.json has no author")
	}
	if p.License == "" {
		say("plugin.json has no license, so nobody knows whether they may change or share it")
	}
	for _, f := range starterText(p) {
		say("plugin.json: %s still has the starter's text", f)
	}
	if _, err := os.Stat(filepath.Join(p.Dir, "README.md")); err != nil {
		say("there is no README.md, which is the plugin's page on openbin.ai")
	}
	if len(p.Skills) == 0 {
		say("there is no skills/<name>/SKILL.md, so the model only has the tools' own descriptions to go by")
	}
	for _, s := range p.Skills {
		if s.Truncated {
			say("skill %s is too long; the end is cut off", s.Name)
		}
		for _, t := range unknownTools(p, s.Body) {
			say("skill %s names %s, which isn't one of the plugin's tools", s.Name, t)
		}
	}
	paths := []string{}
	if strings.Contains(p.Server.Command, "/") {
		paths = append(paths, p.Server.Command)
	}
	for _, a := range p.Server.Args {
		if strings.HasPrefix(a, "${PLUGIN_DIR}/") {
			paths = append(paths, strings.TrimPrefix(a, "${PLUGIN_DIR}/"))
		}
	}
	for _, f := range paths {
		if _, err := os.Stat(filepath.Join(p.Dir, filepath.FromSlash(f))); err != nil {
			say("the server uses %s, which isn't in the plugin", f)
		}
	}
	if p.Agent != nil {
		for _, t := range unknownTools(p, p.Agent.Job) {
			say("agent.json names %s, which isn't one of the plugin's tools", t)
		}
		for _, t := range p.Agent.ReadTools {
			if !isReadTool(t) {
				say("agent.json: %s isn't a tool a plugin's crew member can have; it is ignored (allowed: %s)", t, strings.Join(ReadTools, ", "))
			}
		}
	}
	return out
}

// Trial starts the plugin in src without installing it, compares the tools it
// offers with plugin.json, and runs one of them if tool isn't "". The author
// typed the call themselves, so a tool that writes or transmits isn't asked
// about again.
func Trial(src, tool, args string) ([]string, error) {
	p, _, done, err := open(src)
	if err != nil {
		return nil, err
	}
	defer done()
	data, err := os.MkdirTemp("", "binny-plugin-data-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(data)
	h := NewHost(nil, data)
	start := time.Now()
	in, err := h.start(p)
	if err != nil {
		return nil, fmt.Errorf("it didn't start: %w", err)
	}
	defer in.client.close()
	out := []string{fmt.Sprintf("%s %s started in %d ms.", p.Name, p.Version, time.Since(start).Milliseconds())}

	if tool != "" {
		spec, ok := p.Tools[tool]
		if !ok {
			return nil, fmt.Errorf("plugin.json lists no tool %q", tool)
		}
		if args == "" {
			args = "{}"
		}
		if !json.Valid([]byte(args)) {
			return nil, fmt.Errorf("the arguments must be JSON, like '{\"name\": \"value\"}'")
		}
		limit := callTimeout
		if spec.TimeoutSec > 0 {
			limit = time.Duration(spec.TimeoutSec) * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		res, err := in.client.callTool(ctx, tool, json.RawMessage(args))
		if err != nil {
			return nil, fmt.Errorf("%s failed: %w", tool, err)
		}
		return append(out, tool+" returned:", clip(res)), nil
	}

	offered := map[string]bool{}
	problems := []string{}
	for _, t := range in.listed {
		offered[t.Name] = true
		spec, declared := p.Tools[t.Name]
		switch {
		case !declared:
			problems = append(problems, "  PROBLEM  "+t.Name+" isn't in plugin.json, so BINNY ignores it")
		case strings.TrimSpace(t.Description) == "":
			problems = append(problems, "  PROBLEM  "+t.Name+" has no description; the model won't know when to use it")
		default:
			out = append(out, fmt.Sprintf("  ok       %s (%s)", t.Name, spec.Access))
		}
	}
	for n := range p.Tools {
		if !offered[n] {
			problems = append(problems, "  PROBLEM  "+n+" is in plugin.json, but the server doesn't offer it")
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("the server and plugin.json don't match:\n%s", strings.Join(problems, "\n"))
	}
	return append(out, "Run one with: plugin test "+src+" <tool> '{\"argument\": \"value\"}'"), nil
}
