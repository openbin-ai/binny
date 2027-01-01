package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// store is openbin.ai's plugin API, as far as BINNY uses it.
type store struct {
	bars    map[string][]byte // version → .bar
	yanked  map[string]string
	sha     map[string]string // overrides the published checksum
	gone    string
	uploads [][]byte
	auth    []string
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.auth = append(s.auth, r.Method+" "+r.Header.Get("Authorization"))
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	const root = "/api/public/plugins"
	switch path := r.URL.Path; {
	case path == root:
		reply(200, map[string]any{"total": 1, "items": []any{map[string]any{"id": "demo", "name": "Demo", "version": "1.0.0", "description": "line\none\u202e", "author": map[string]any{"displayName": "ann"}}}})
	case path == root+"/demo" && s.gone != "":
		reply(410, map[string]any{"message": s.gone})
	case path == root+"/demo":
		var versions []any
		for v, data := range s.bars {
			sum := sha256.Sum256(data)
			sha := hex.EncodeToString(sum[:])
			if o := s.sha[v]; o != "" {
				sha = o
			}
			versions = append(versions, map[string]any{"version": v, "sha256": sha, "yanked": s.yanked[v] != "", "yankReason": s.yanked[v]})
		}
		reply(200, map[string]any{"id": "demo", "name": "Demo", "author": map[string]any{"displayName": "ann"}, "versions": versions})
	case strings.HasPrefix(path, root+"/demo/versions/"):
		_, _ = w.Write(s.bars[strings.Split(path, "/")[6]])
	case path == "/api/plugins" && r.Method == "POST":
		f, _, err := r.FormFile("file")
		if err != nil {
			reply(400, map[string]any{"message": err.Error()})
			return
		}
		data, _ := io.ReadAll(f)
		s.uploads = append(s.uploads, data)
		reply(201, map[string]any{"message": "Waiting for review."})
	default:
		reply(404, map[string]any{})
	}
}

func marketHost(t *testing.T) (*Host, *store) {
	t.Helper()
	h, s := testHost(t), &store{bars: map[string][]byte{}, yanked: map[string]string{}, sha: map[string]string{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	h.Registry = NewRegistry(srv.URL, func() (string, error) { return "tok", nil })
	return h, s
}

// release builds the demo plugin as another version.
func release(t *testing.T, edit func(string) string) []byte {
	t.Helper()
	dir := t.TempDir()
	names, err := files("testdata/demo", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		data, _ := os.ReadFile(filepath.Join("testdata/demo", n))
		if n == "plugin.json" {
			data = []byte(edit(string(data)))
		}
		writeFile(t, filepath.Join(dir, n), string(data))
	}
	bar := filepath.Join(t.TempDir(), "x.bar")
	if _, err := Pack(dir, bar); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(bar)
	return data
}

func version(v string) func(string) string {
	return func(s string) string { return strings.Replace(s, `"1.0.0"`, `"`+v+`"`, 1) }
}

func TestInstallAndUpdateFromTheStore(t *testing.T) {
	h, s := marketHost(t)
	s.bars["1.0.0"] = release(t, version("1.0.0"))
	s.bars["1.3.0-beta.1"] = release(t, version("1.3.0-beta.1"))
	s.bars["1.2.0"], s.yanked["1.2.0"] = release(t, version("1.2.0")), "broken"

	out, confirm := mustRun(t, h, "install", "demo")
	text := strings.Join(out, "\n")
	if !strings.Contains(text, "Installed Demo 1.0.0") || !strings.Contains(text, "It says it will:") || len(h.Tools().Names()) != 0 {
		t.Fatalf("install: %s", text)
	}
	if len(confirm) != 3 || confirm[0] != "on" {
		t.Fatalf("confirm = %v", confirm)
	}
	mustRun(t, h, confirm...)
	if out, _ := h.Tools().Run(context.Background(), "demo_echo", json.RawMessage(`{"text":"hi"}`)); out != "hi" {
		t.Fatalf("echo = %q", out)
	}
	if out, _ := mustRun(t, h, "update"); !strings.Contains(out[0], "is the newest") {
		t.Fatalf("update check: %v", out)
	}

	s.yanked["1.0.0"] = "leaks"
	s.bars["0.9.0"] = release(t, version("0.9.0"))
	if out, _ := mustRun(t, h, "update"); len(out) != 2 || !strings.Contains(out[0], "leaks") || strings.Contains(out[1], "is the newest") {
		t.Fatalf("withdrawn version: %v", out)
	}
	delete(s.yanked, "1.0.0")

	s.bars["1.10.0"] = release(t, func(m string) string {
		return version("1.10.0")(strings.Replace(m, `"echo":{"access":"read"}`, `"echo":{"access":"write"}`, 1))
	})
	if out, _ := mustRun(t, h, "update"); !strings.Contains(out[0], "1.10.0 is out") {
		t.Fatalf("update check: %v", out)
	}
	out, _ = mustRun(t, h, "update", "demo")
	if text := strings.Join(out, "\n"); !strings.Contains(text, "Changed: echo was read, now write") {
		t.Fatalf("update: %s", text)
	}
	if p, _ := h.Store.Get("demo"); p.Version != "1.10.0" || p.Enabled {
		t.Fatalf("after the update: %s, enabled %v", p.Version, p.Enabled)
	}

	switchOn(t, h, "demo")
	s.gone = "it stole keys"
	out, _ = mustRun(t, h, "update")
	if p, _ := h.Store.Get("demo"); p.Enabled || !strings.Contains(out[0], "it stole keys") {
		t.Fatalf("taken down: %v, still on: %v", out, p.Enabled)
	}
	for _, a := range s.auth {
		if a != "GET " {
			t.Errorf("reading the store sent credentials: %q", a)
		}
	}
}

func TestStoreCantSwapTheDownload(t *testing.T) {
	h, s := marketHost(t)
	s.bars["1.0.0"] = release(t, version("1.0.0"))
	s.sha["1.0.0"] = strings.Repeat("0", 64)
	s.bars["2.0.0"] = release(t, version("2.0.1"))
	s.bars["3.0.0"] = release(t, func(m string) string { return version("3.0.0")(strings.Replace(m, `"id":"demo"`, `"id":"other"`, 1)) })
	s.bars["4.0.0"], s.yanked["4.0.0"] = release(t, version("4.0.0")), "bad"
	for v, why := range map[string]string{"1.0.0": "checksum", "2.0.0": "2.0.1", "3.0.0": "other", "4.0.0": "withdrawn", "9.0.0": "no version"} {
		if _, _, err := h.Command([]string{"install", "demo@" + v}); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", v, err)
		}
	}
	if all, _ := h.Store.List(); len(all) != 0 {
		t.Fatalf("installed: %v", all)
	}
}

func TestPluginFromAFileIsNotUpdatedFromTheStore(t *testing.T) {
	h, s := marketHost(t)
	s.bars["2.0.0"] = release(t, version("2.0.0"))
	mustRun(t, h, "install", "testdata/demo")
	if _, _, err := h.Command([]string{"update", "demo"}); err == nil || !strings.Contains(err.Error(), "from a file") {
		t.Fatalf("err = %v", err)
	}
	mustRun(t, h, "install", "demo")
	mustRun(t, h, "update", "demo")
	mustRun(t, h, "install", "testdata/demo") // and back: the origin is forgotten
	if _, _, err := h.Command([]string{"update", "demo"}); err == nil {
		t.Fatal("still taken for the store's")
	}
}

func TestPublish(t *testing.T) {
	h, s := marketHost(t)
	dir := filepath.Join(t.TempDir(), "my plugin")
	if err := New("my-thing", dir); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".env"), "SECRET=1")
	out, confirm := mustRun(t, h, "publish", dir)
	text := strings.Join(out, "\n")
	if len(s.uploads) != 0 || !strings.Contains(text, "server/server.py") || strings.Contains(text, ".env") || Question(confirm) != "Send it to openbin.ai?" {
		t.Fatalf("publish must ask first: %s", text)
	}
	writeFile(t, filepath.Join(dir, "extra.txt"), "x")
	if _, _, err := h.Command(confirm); err == nil || len(s.uploads) != 0 {
		t.Fatal("sent something other than what was shown")
	}
	_, confirm = mustRun(t, h, "publish", dir)
	out, _ = mustRun(t, h, confirm...)
	if len(s.uploads) != 1 || !strings.Contains(strings.Join(out, "\n"), "Waiting for review.") || s.auth[len(s.auth)-1] != "POST Bearer tok" {
		t.Fatalf("publish: %v, auth %v", out, s.auth)
	}
	bar := filepath.Join(t.TempDir(), "sent.bar")
	writeFile(t, bar, string(s.uploads[0]))
	mustRun(t, h, "check", bar)
}

func TestSearchShowsStoreTextSafely(t *testing.T) {
	h, _ := marketHost(t)
	out, _ := mustRun(t, h, "search", "demo")
	if strings.ContainsAny(out[0], "\n\u202e") || !strings.Contains(out[0], "by ann") {
		t.Fatalf("%q", out[0])
	}
}

func TestStoreNeedsHTTPS(t *testing.T) {
	r := NewRegistry("http://plugins.example.com", nil)
	if _, err := r.Detail("demo"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v", err)
	}
}

// What `plugin new` writes has to work as it is, and teach the right helper.
func TestScaffoldWorks(t *testing.T) {
	h := testHost(t)
	dir := filepath.Join(t.TempDir(), "rf-probe")
	mustRun(t, h, "new", "rf-probe", dir)
	if _, _, err := h.Command([]string{"new", "rf-probe", dir}); err == nil {
		t.Fatal("wrote over an existing folder")
	}
	out, _ := mustRun(t, h, "test", dir)
	if text := strings.Join(out, "\n"); strings.Contains(text, "PROBLEM") || !strings.Contains(text, "save_note (write)") {
		t.Fatalf("test: %s", text)
	}
	out, _ = mustRun(t, h, "test", dir, "save_note", `{"text":"a`, `b"}`)
	if out[len(out)-1] != "Saved." {
		t.Fatalf("save_note: %v", out)
	}
	if _, _, err := h.Command([]string{"test", dir, "save_note", `{"text":"` + strings.Repeat("a", 2001) + `"}`}); err == nil {
		t.Fatal("a failing tool looked fine")
	}
	if all, _ := h.Store.List(); len(all) != 0 {
		t.Fatal("testing installed it")
	}
	names, _ := files(dir, true)
	for _, n := range names {
		data, _ := os.ReadFile(filepath.Join(dir, n))
		if strings.Contains(string(data), "__ID__") || strings.Contains(string(data), "__NAME__") || strings.Contains(n, "ID") {
			t.Errorf("%s still has a placeholder", n)
		}
	}
	want, _ := os.ReadFile("../../plugins/flipper/server/binny_plugin.py")
	got, _ := os.ReadFile(filepath.Join(dir, "server", "binny_plugin.py"))
	if string(got) != string(want) {
		t.Error("the scaffold's binny_plugin.py differs from the plugins' copy")
	}
}

func TestTrialFindsMismatches(t *testing.T) {
	_, err := Trial("testdata/demo", "", "")
	if err == nil || !strings.Contains(err.Error(), "undeclared isn't in plugin.json") {
		t.Fatalf("err = %v", err)
	}
}

// A mistake in the files has to come back as a message, for both commands.
func TestAuthorMistakesAreExplained(t *testing.T) {
	h := testHost(t)
	dir := filepath.Join(t.TempDir(), "rf-probe")
	mustRun(t, h, "new", "rf-probe", dir)
	manifest := filepath.Join(dir, "plugin.json")
	good, _ := os.ReadFile(manifest)
	for want, bad := range map[string]string{
		"unknown field":     strings.Replace(string(good), `"format"`, `"foo": 1, "format"`, 1),
		"must look like":    strings.Replace(string(good), "0.1.0", "0.1", 1),
		"invalid character": "{nope",
		"not a plugin":      "",
	} {
		os.WriteFile(manifest, []byte(bad), 0o644)
		if bad == "" {
			os.Remove(manifest)
		}
		for _, verb := range []string{"check", "test"} {
			if _, _, err := h.Command([]string{verb, dir}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want %q", verb, err, want)
			}
		}
	}
	if _, _, err := h.Command([]string{"check", filepath.Join(dir, "missing")}); err == nil {
		t.Error("a missing folder passed")
	}

	os.WriteFile(manifest, good, 0o644)
	skill := filepath.Join(dir, "skills", "rf-probe", "SKILL.md")
	text, _ := os.ReadFile(skill)
	os.WriteFile(skill, append(text, "\nThen rf_probe_nope.\n"...), 0o644)
	out, _ := mustRun(t, h, "check", dir)
	for _, want := range []string{"description still has", "permissions still has", "names rf_probe_nope"} {
		if !strings.Contains(strings.Join(out, "\n"), want) {
			t.Errorf("check didn't say %q: %v", want, out)
		}
	}
	if strings.Contains(strings.Join(out, "\n"), "names rf_probe_read_note") {
		t.Error("check complained about a real tool")
	}
	for _, id := range []string{"flipper", "binny-x"} {
		if err := New(id, filepath.Join(t.TempDir(), id)); err == nil {
			t.Errorf("made a plugin with the reserved id %s", id)
		}
	}
}
