package plugin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"openbin.ai/binny/internal/skills"
)

// Plugin is one installed plugin.
type Plugin struct {
	Manifest
	Dir     string
	Agent   *AgentSpec // nil = no crew member
	Skills  []skills.Skill
	Digest  string
	Enabled bool // switched on, and unchanged since
	Changed bool // was switched on, but the files are different now
	Err     error
}

// Store is the plugins folder:
//
//	<root>/installed/<id>/   the unpacked plugins
//	<root>/state.json        which content the analyst switched on
type Store struct {
	root string
	mu   sync.Mutex
}

// NewStore opens the plugins folder at root (it need not exist yet).
func NewStore(root string) *Store { return &Store{root: root} }

func (s *Store) installed() string { return filepath.Join(s.root, "installed") }
func (s *Store) statePath() string { return filepath.Join(s.root, "state.json") }

// enabled maps plugin id → the digest that was approved.
func (s *Store) enabled() (map[string]string, error) {
	out := map[string]string{}
	data, err := os.ReadFile(s.statePath())
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", s.statePath(), err)
	}
	return out, nil
}

func (s *Store) setEnabled(id, digest string) error {
	on, err := s.enabled()
	if err != nil {
		return err
	}
	if digest == "" {
		delete(on, id)
	} else {
		on[id] = digest
	}
	data, err := json.MarshalIndent(on, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return err
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

// List returns the installed plugins, sorted by id. A broken one is listed
// with Err set rather than hiding the others.
func (s *Store) List() ([]Plugin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list()
}

func (s *Store) list() ([]Plugin, error) {
	on, err := s.enabled()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.installed())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Plugin
	for _, e := range entries {
		if !e.IsDir() || !idRe.MatchString(e.Name()) {
			continue
		}
		p := load(filepath.Join(s.installed(), e.Name()))
		if p.Err == nil && p.ID != e.Name() {
			p.Err = fmt.Errorf("plugin.json says id %q but the folder is %q", p.ID, e.Name())
		}
		p.ID = e.Name()
		if want := on[p.ID]; want != "" && p.Err == nil {
			p.Enabled = want == p.Digest
			p.Changed = !p.Enabled
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func load(dir string) Plugin {
	p := Plugin{Dir: dir}
	m, a, err := readManifest(dir)
	if err != nil {
		p.Err = err
		return p
	}
	p.Manifest, p.Agent = *m, a
	if p.Digest, p.Err = digest(dir); p.Err != nil {
		return p
	}
	p.Skills = skills.In(filepath.Join(dir, "skills"), "plugin "+m.ID)
	return p
}

// Get returns one installed plugin.
func (s *Store) Get(id string) (Plugin, error) {
	all, err := s.List()
	if err != nil {
		return Plugin{}, err
	}
	for _, p := range all {
		if p.ID == strings.ToLower(strings.TrimSpace(id)) {
			return p, nil
		}
	}
	return Plugin{}, fmt.Errorf("no plugin %q is installed", id)
}

// Install adds a plugin from a .bar file or a plugin folder, replacing an
// installed one with the same id. It is always left switched off: installing
// copies files, switching on is the decision to run them.
func (s *Store) Install(src string) (p Plugin, replaced string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(src)
	if err != nil {
		return p, "", err
	}
	if err := os.MkdirAll(s.installed(), 0o700); err != nil {
		return p, "", err
	}
	tmp, err := os.MkdirTemp(s.root, "unpack-")
	if err != nil {
		return p, "", err
	}
	defer os.RemoveAll(tmp)
	bar := src
	if info.IsDir() {
		// Through an archive, so a folder install is exactly what its .bar would be.
		bar = filepath.Join(tmp, "plugin.bar")
		if _, err := Pack(src, bar); err != nil {
			return p, "", err
		}
	}
	dir := filepath.Join(tmp, "plugin")
	if err := os.Mkdir(dir, 0o755); err != nil {
		return p, "", err
	}
	if err := unpack(bar, dir); err != nil {
		return p, "", err
	}
	if p = load(dir); p.Err != nil {
		return p, "", p.Err
	}
	if err := s.setEnabled(p.ID, ""); err != nil {
		return p, "", err
	}
	dst := filepath.Join(s.installed(), p.ID)
	if _, err := os.Stat(dst); err == nil {
		replaced = "an unreadable version"
		if old := load(dst); old.Err == nil {
			replaced = old.Version
		}
		if err := os.Rename(dst, filepath.Join(tmp, "old")); err != nil {
			return p, "", err
		}
	}
	if err := os.Rename(dir, dst); err != nil {
		return p, "", err
	}
	return load(dst), replaced, nil
}

// Enable switches on exactly the content the analyst was shown (want is its
// digest); if the files changed in between, it refuses.
func (s *Store) Enable(id, want string) error {
	p, err := s.Get(id)
	if err != nil {
		return err
	}
	if p.Err != nil {
		return p.Err
	}
	if why := p.Supported(); why != "" {
		return fmt.Errorf("%s", why)
	}
	if want != p.Digest {
		return fmt.Errorf("%s changed since its permissions were shown — look at them again", p.Name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setEnabled(p.ID, p.Digest)
}

// Disable switches a plugin off.
func (s *Store) Disable(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setEnabled(strings.ToLower(id), "")
}

// Remove switches a plugin off and deletes its files.
func (s *Store) Remove(id string) error {
	p, err := s.Get(id)
	if err != nil {
		return err
	}
	if err := s.Disable(p.ID); err != nil {
		return err
	}
	if err := s.ResetIcon(p.ID); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(s.installed(), p.ID))
}
