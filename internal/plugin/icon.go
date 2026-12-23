package plugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// A plugin's icon is a picture shown for it and for its crew member. The
// author can ship one (plugin.json "icon"), and the analyst can put their own
// in its place. The analyst's is kept outside the plugin's folder, in
// <root>/icons/<id>, so choosing one doesn't change the content that was
// switched on (which would switch the plugin off).

// MaxIconBytes is the largest icon accepted.
const MaxIconBytes = 512 << 10

// ErrNoIcon is returned by Icon when a plugin has none.
var ErrNoIcon = errors.New("no icon")

// Icon formats a browser shows without running anything. SVG is refused: it
// can hold scripts.
var iconTypes = []struct {
	magic []byte
	mime  string
}{
	{[]byte("\x89PNG\r\n\x1a\n"), "image/png"},
	{[]byte("\xff\xd8\xff"), "image/jpeg"},
	{[]byte("GIF87a"), "image/gif"},
	{[]byte("GIF89a"), "image/gif"},
}

// sniffIcon returns the MIME type of an icon, or why it isn't one.
func sniffIcon(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("the icon is empty")
	}
	if len(data) > MaxIconBytes {
		return "", fmt.Errorf("the icon is %d KB; the limit is %d KB", len(data)>>10, MaxIconBytes>>10)
	}
	for _, t := range iconTypes {
		if bytes.HasPrefix(data, t.magic) {
			return t.mime, nil
		}
	}
	if len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		return "image/webp", nil
	}
	return "", fmt.Errorf("an icon must be a PNG, JPEG, GIF or WebP image")
}

// iconPathOK checks plugin.json's "icon": a picture file inside the plugin.
func iconPathOK(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp":
		return insidePath(p)
	}
	return false
}

func (s *Store) iconsDir() string          { return filepath.Join(s.root, "icons") }
func (s *Store) iconPath(id string) string { return filepath.Join(s.iconsDir(), id) }

// Icon returns a plugin's icon: the analyst's if they chose one, else the one
// the plugin ships. custom says which. ErrNoIcon when there is neither.
func (s *Store) Icon(id string) (data []byte, mime string, custom bool, err error) {
	p, err := s.Get(id)
	if err != nil {
		return nil, "", false, err
	}
	return s.icon(p)
}

func (s *Store) icon(p Plugin) (data []byte, mime string, custom bool, err error) {
	data, err = os.ReadFile(s.iconPath(p.ID))
	if err == nil {
		custom = true
	} else if os.IsNotExist(err) {
		if p.Err != nil || p.Manifest.Icon == "" {
			return nil, "", false, ErrNoIcon
		}
		data, err = os.ReadFile(filepath.Join(p.Dir, filepath.FromSlash(p.Manifest.Icon)))
		if os.IsNotExist(err) {
			return nil, "", false, ErrNoIcon
		}
	}
	if err != nil {
		return nil, "", false, err
	}
	if mime, err = sniffIcon(data); err != nil {
		return nil, "", false, err
	}
	return data, mime, custom, nil
}

// IconStamp identifies the icon a plugin shows now ("" = none), so a page can
// tell when it changed.
func (s *Store) IconStamp(p Plugin) (stamp string, custom bool) {
	data, _, custom, err := s.icon(p)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6]), custom
}

// SetIcon makes data the icon of plugin id, in place of the one it ships.
func (s *Store) SetIcon(id string, data []byte) error {
	p, err := s.Get(id)
	if err != nil {
		return err
	}
	if _, err := sniffIcon(data); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.iconsDir(), 0o700); err != nil {
		return err
	}
	tmp := s.iconPath(p.ID) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.iconPath(p.ID))
}

// ResetIcon goes back to the icon the plugin ships (or none).
func (s *Store) ResetIcon(id string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !idRe.MatchString(id) {
		return fmt.Errorf("no plugin %q is installed", id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.iconPath(id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
