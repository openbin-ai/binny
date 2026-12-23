package plugin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var pngIcon = append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...)

// copyDemo copies the demo plugin, so a test can change its plugin.json.
func copyDemo(t *testing.T, edit func(m string) string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "demo")
	names, err := files("testdata/demo", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join("testdata/demo", n))
		if err != nil {
			t.Fatal(err)
		}
		if n == "plugin.json" {
			data = []byte(edit(string(data)))
		}
		p := filepath.Join(dst, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func withIcon(m string) string {
	return strings.Replace(m, `"author":"tests",`, `"author":"tests","icon":"icon.png",`, 1)
}

func TestShippedIconAndAnalystsOwn(t *testing.T) {
	h := testHost(t)
	dir := copyDemo(t, withIcon)
	if err := os.WriteFile(filepath.Join(dir, "icon.png"), pngIcon, 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, h, "install", dir)
	switchOn(t, h, "demo")

	data, mime, custom, err := h.Store.Icon("demo")
	if err != nil || mime != "image/png" || custom || !bytes.Equal(data, pngIcon) {
		t.Fatalf("shipped icon: %v %q custom=%v", err, mime, custom)
	}

	mine := filepath.Join(t.TempDir(), "mine.gif")
	gif := []byte("GIF89a....")
	if err := os.WriteFile(mine, gif, 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, h, "icon", "demo", mine)
	if data, mime, custom, _ = h.Store.Icon("demo"); !custom || mime != "image/gif" || !bytes.Equal(data, gif) {
		t.Fatalf("own icon not shown: %q custom=%v", mime, custom)
	}
	// The analyst's icon is not part of the plugin: it stays switched on.
	if p, _ := h.Store.Get("demo"); !p.Enabled {
		t.Fatal("choosing an icon switched the plugin off")
	}
	mustRun(t, h, "icon", "demo", "reset")
	if _, _, custom, _ = h.Store.Icon("demo"); custom {
		t.Fatal("reset kept the analyst's icon")
	}

	if err := h.Store.SetIcon("demo", gif); err != nil {
		t.Fatal(err)
	}
	mustRun(t, h, "remove", "demo")
	if _, err := os.Stat(h.Store.iconPath("demo")); !os.IsNotExist(err) {
		t.Fatal("removing the plugin left its icon behind")
	}
}

func TestNoIcon(t *testing.T) {
	h := testHost(t)
	mustRun(t, h, "install", "testdata/demo")
	if _, _, _, err := h.Store.Icon("demo"); !errors.Is(err, ErrNoIcon) {
		t.Fatalf("Icon = %v, want ErrNoIcon", err)
	}
	if stamp, _ := h.Store.IconStamp(Plugin{Manifest: Manifest{ID: "demo"}}); stamp != "" {
		t.Fatalf("stamp %q for no icon", stamp)
	}
}

func TestBadIcons(t *testing.T) {
	h := testHost(t)
	mustRun(t, h, "install", "testdata/demo")
	for name, data := range map[string][]byte{
		"svg":   []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"html":  []byte("<html>"),
		"empty": nil,
		"huge":  append(append([]byte{}, pngIcon...), make([]byte, MaxIconBytes)...),
	} {
		if err := h.Store.SetIcon("demo", data); err == nil {
			t.Errorf("%s accepted as an icon", name)
		}
	}
	if err := h.Store.SetIcon("nope", pngIcon); err == nil {
		t.Error("icon set for a plugin that isn't installed")
	}

	for _, icon := range []string{"../icon.png", "/etc/icon.png", "icon.svg", "missing.png"} {
		dir := copyDemo(t, func(m string) string {
			return strings.Replace(m, `"author":"tests",`, `"author":"tests","icon":"`+icon+`",`, 1)
		})
		if _, _, err := readManifest(dir); err == nil {
			t.Errorf("plugin.json icon %q accepted", icon)
		}
	}
	dir := copyDemo(t, withIcon)
	_ = os.WriteFile(filepath.Join(dir, "icon.png"), []byte("not a picture"), 0o644)
	if _, _, err := readManifest(dir); err == nil {
		t.Error("an icon that isn't a picture was accepted")
	}
}
