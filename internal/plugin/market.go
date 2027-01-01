package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The plugin commands that involve openbin.ai.

var sumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func barName(m *Manifest) string { return m.ID + "-" + m.Version + ".bar" }

// marketName splits "flipper" or "flipper@1.2.0". Anything that looks like a
// path is a path: whether a name means openbin.ai must not depend on what
// happens to be in the current folder.
func marketName(src string) (id, version string, ok bool) {
	parts := strings.SplitN(src, "@", 2)
	if len(parts) == 2 {
		version = parts[1]
	}
	if !idRe.MatchString(parts[0]) || len(parts) == 2 && !validVersion(version) {
		return "", "", false
	}
	return parts[0], version, true
}

func (h *Host) market() (*Registry, error) {
	if h.Registry == nil {
		return nil, errors.New("the plugin store isn't available")
	}
	return h.Registry, nil
}

func (h *Host) search(q string) ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	page, err := r.Search(q, "downloads", 0)
	if err != nil {
		return nil, nil, err
	}
	if len(page.Items) == 0 {
		return []string{"No plugin on openbin.ai matches that."}, nil, nil
	}
	var out []string
	for _, l := range page.Items {
		out = append(out, displayLine(fmt.Sprintf("%s %s — %s (%s)", l.ID, l.Version, l.Description, byline(l))))
	}
	if more := page.Total - int64(len(page.Items)); more > 0 {
		out = append(out, fmt.Sprintf("…and %d more. Add a word to narrow it down, or see %s", more, r.Site))
	}
	return append(out, "`plugin info <id>` says more; `plugin install <id>` installs one."), nil, nil
}

func byline(l Listing) string {
	if l.Official {
		return "by OpenBin"
	}
	return "by " + l.Author.DisplayName
}

func (h *Host) info(id string) ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	d, err := r.Detail(id)
	if err != nil {
		return nil, nil, err
	}
	out := []string{
		displayLine(d.Name + " " + d.Version + " (" + byline(d.Listing) + ")"),
		displayLine(d.Description),
		"It says it will:",
	}
	for _, p := range d.Permissions {
		out = append(out, "  - "+displayLine(p))
	}
	var names []string
	for _, t := range d.Tools {
		n := t.Name
		if t.Access != AccessRead {
			n += " (" + t.Access + ", asks you first)"
		}
		names = append(names, n)
	}
	out = append(out, displayLine("Tools: "+join(names)))
	if len(d.Platforms) > 0 {
		out = append(out, displayLine("Runs on: "+strings.Join(d.Platforms, ", ")))
	}
	if d.License != "" {
		out = append(out, displayLine("License: "+d.License))
	}
	var versions []string
	for _, v := range d.Versions {
		s := v.Version
		if v.Yanked {
			s += " (withdrawn)"
		}
		versions = append(versions, s)
	}
	return append(out, displayLine("Versions: "+strings.Join(versions, ", ")), "More: "+r.Site+"/"+id), nil, nil
}

// fromMarket installs a plugin from openbin.ai, switched off as always.
func (h *Host) fromMarket(id, version string) ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	d, err := r.Detail(id)
	if err != nil {
		if info, serr := os.Stat(id); serr == nil && info.IsDir() {
			err = fmt.Errorf("%w — for the folder here, write ./%s", err, id)
		}
		return nil, nil, err
	}
	rel, err := d.pick(version)
	if err != nil {
		return nil, nil, err
	}
	tmp, err := os.MkdirTemp("", "binny-download-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmp)
	bar, err := r.download(id, rel, tmp)
	if err != nil {
		return nil, nil, err
	}
	p, _, done, err := open(bar)
	if err != nil {
		return nil, nil, err
	}
	done()
	if p.ID != id || p.Version != rel.Version {
		return nil, nil, fmt.Errorf("the download is %s %s, not %s %s, so it wasn't installed", p.ID, p.Version, id, rel.Version)
	}
	old, _ := h.Store.Get(id)
	p, replaced, err := h.Store.Install(bar)
	if err != nil {
		return nil, nil, err
	}
	if err := h.Store.setOrigin(id, &origin{Registry: r.Base, Version: rel.Version}); err != nil {
		return nil, nil, err
	}
	var note []string
	if old.Err == nil && old.ID == id {
		note = changes(old, p)
	}
	note = append(note, displayLine("From openbin.ai, published "+byline(d.Listing)+"."))
	return h.installed(p, replaced, note)
}

// installed reports an installation and goes straight on to the question
// whether to switch it on, if it can run here.
func (h *Host) installed(p Plugin, replaced string, note []string) ([]string, []string, error) {
	h.sync() // a replaced version stops now
	out := []string{fmt.Sprintf("Installed %s %s (%s). It is off.", p.Name, p.Version, p.ID)}
	if replaced != "" {
		out = append(out, fmt.Sprintf("It replaces %s. New files need switching on again.", replaced))
	}
	out = append(out, note...)
	if why := p.Supported(); why != "" {
		return append(out, why), nil, nil
	}
	return append(append(out, ""), describe(p)...), []string{"on", p.ID, p.Digest}, nil
}

// changes says what a new version can do that the old one couldn't.
func changes(old, now Plugin) []string {
	var out []string
	for n, t := range now.Tools {
		was, had := old.Tools[n]
		if !had {
			out = append(out, fmt.Sprintf("New tool: %s (%s)", n, t.Access))
		} else if was.Access != t.Access {
			out = append(out, fmt.Sprintf("Changed: %s was %s, now %s", n, was.Access, t.Access))
		}
	}
	had := map[string]bool{}
	for _, s := range old.Permissions {
		had[s] = true
	}
	for _, s := range now.Permissions {
		if !had[s] {
			out = append(out, "New permission text: "+s)
		}
	}
	sort.Strings(out)
	return out
}

// outdated compares what came from openbin.ai with what is there now. A
// plugin that was taken down is switched off.
func (h *Host) outdated() ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	from, err := h.Store.origins()
	if err != nil {
		return nil, nil, err
	}
	all, err := h.Store.List()
	if err != nil {
		return nil, nil, err
	}
	var out []string
	for _, p := range all {
		o, ok := from[p.ID]
		if !ok || o.Registry != r.Base {
			continue
		}
		d, err := r.Detail(p.ID)
		var gone errGone
		if errors.As(err, &gone) {
			line := p.ID + " — " + err.Error()
			if p.Enabled {
				if err := h.Store.Disable(p.ID); err != nil {
					return nil, nil, err
				}
				line += ". BINNY switched it off."
			}
			out = append(out, line+" `plugin remove "+p.ID+"` deletes it.")
			continue
		}
		if err != nil {
			out = append(out, p.ID+" — couldn't check: "+err.Error())
			continue
		}
		withdrawn := false
		for _, v := range d.Versions {
			if v.Version == o.Version && v.Yanked {
				withdrawn = true
				out = append(out, fmt.Sprintf("%s — its author withdrew %s, the version you have: %s", p.ID, o.Version, displayLine(v.YankReason)))
			}
		}
		rel, err := d.pick("")
		switch {
		case err != nil:
			out = append(out, p.ID+" — "+err.Error())
		case compareVersions(rel.Version, o.Version) > 0:
			out = append(out, fmt.Sprintf("%s — %s is out (you have %s). `plugin update %s` installs it.", p.ID, rel.Version, o.Version, p.ID))
		case withdrawn:
			out = append(out, fmt.Sprintf("%s — there is no newer version. `plugin off %s` stops using it.", p.ID, p.ID))
		default:
			out = append(out, p.ID+" — "+o.Version+" is the newest.")
		}
	}
	h.sync()
	if len(out) == 0 {
		return []string{"None of your plugins came from openbin.ai, so there is nothing to check."}, nil, nil
	}
	return out, nil, nil
}

func (h *Host) update(id string) ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	if _, err := h.Store.Get(id); err != nil {
		return nil, nil, err
	}
	from, err := h.Store.origins()
	if err != nil {
		return nil, nil, err
	}
	o, ok := from[id]
	if !ok || o.Registry != r.Base {
		// A name match isn't proof that it is the same plugin.
		return nil, nil, fmt.Errorf("%s was installed from a file, so BINNY can't tell whether openbin.ai's is the same plugin. `plugin install %s` replaces it with that one", id, id)
	}
	d, err := r.Detail(id)
	if err != nil {
		return nil, nil, err
	}
	rel, err := d.pick("")
	if err != nil {
		return nil, nil, err
	}
	if compareVersions(rel.Version, o.Version) <= 0 {
		return []string{id + " " + o.Version + " is the newest."}, nil, nil
	}
	return h.fromMarket(id, rel.Version)
}

// publish describes what would be sent; with sum, the checksum of what was
// described, it sends exactly that.
func (h *Host) publish(src, sum string) ([]string, []string, error) {
	r, err := h.market()
	if err != nil {
		return nil, nil, err
	}
	p, bar, done, err := open(expandHome(src))
	if err != nil {
		return nil, nil, err
	}
	defer done()
	info, err := os.Stat(bar)
	if err != nil {
		return nil, nil, err
	}
	if info.Size() > maxBarArchive {
		return nil, nil, fmt.Errorf("the .bar is %d MB; openbin.ai takes at most %d MB", info.Size()>>20, maxBarArchive>>20)
	}
	data, err := os.ReadFile(bar)
	if err != nil {
		return nil, nil, err
	}
	hash := sha256.Sum256(data)
	got := hex.EncodeToString(hash[:])
	if sum == "" {
		names, err := files(p.Dir, true)
		if err != nil {
			return nil, nil, err
		}
		out := append(describe(p), "", fmt.Sprintf("These %d files would be sent (%d KB):", len(names), len(data)>>10+1))
		for i, n := range names {
			if i == 30 {
				out = append(out, fmt.Sprintf("  …and %d more", len(names)-i))
				break
			}
			out = append(out, "  "+n)
		}
		for _, a := range advice(p, bar) {
			out = append(out, "Could be better: "+a)
		}
		return append(out, "", "OpenBin reviews it first. Once approved, anyone can see and download it, under your account's name."),
			[]string{"publish", src, got}, nil
	}
	if got != sum {
		return nil, nil, fmt.Errorf("%s changed since it was shown — look at it again with `plugin publish %s`", filepath.Base(src), src)
	}
	msg, err := r.publish(barName(&p.Manifest), data)
	if err != nil {
		return nil, nil, err
	}
	out := []string{fmt.Sprintf("Sent %s %s to openbin.ai for review.", p.Name, p.Version), "SHA-256: " + got}
	if msg != "" {
		out = append(out, msg)
	}
	return out, nil, nil
}
