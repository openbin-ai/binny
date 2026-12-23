package plugin

import (
	"archive/zip"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testHost(t *testing.T) *Host {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	h := NewHost(NewStore(filepath.Join(t.TempDir(), "plugins")), t.TempDir())
	t.Cleanup(h.Close)
	return h
}

func mustRun(t *testing.T, h *Host, args ...string) ([]string, []string) {
	t.Helper()
	out, confirm, err := h.Command(args)
	if err != nil {
		t.Fatalf("plugin %v: %v", args, err)
	}
	return out, confirm
}

func switchOn(t *testing.T, h *Host, id string) {
	t.Helper()
	_, confirm := mustRun(t, h, "on", id)
	if confirm == nil {
		t.Fatal("switching on didn't ask first")
	}
	mustRun(t, h, confirm...)
}

func TestLifecycle(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "secret")
	h := testHost(t)
	bar := filepath.Join(t.TempDir(), "demo.bar")
	mustRun(t, h, "pack", "testdata/demo", bar)
	mustRun(t, h, "install", bar)
	if n := h.Tools().Names(); len(n) != 0 {
		t.Fatalf("an installed plugin ran before it was switched on: %v", n)
	}
	if _, confirm := mustRun(t, h, "on", "demo"); confirm == nil || len(h.Tools().Names()) != 0 {
		t.Fatal("describing a plugin must not switch it on")
	}
	switchOn(t, h, "demo")

	reg, ctx := h.Tools(), context.Background()
	if got := strings.Join(reg.Names(), " "); got != "demo_echo demo_env demo_fail demo_hang" {
		t.Fatalf("tools = %s (transmit and undeclared tools must be held back)", got)
	}
	if out, isErr := reg.Run(ctx, "demo_echo", json.RawMessage(`{"text":"hi"}`)); isErr || out != "hi" {
		t.Fatalf("echo = %q, %v", out, isErr)
	}
	if out, isErr := reg.Run(ctx, "demo_fail", json.RawMessage(`{"text":"broken"}`)); !isErr || !strings.Contains(out, "broken") {
		t.Fatalf("fail = %q, %v", out, isErr)
	}
	if out, _ := reg.Run(ctx, "demo_env", nil); strings.Contains(out, "ANTHROPIC") || !strings.Contains(out, "BINNY_PLUGIN_DATA") {
		t.Fatalf("plugin environment = %s", out)
	}
	if m := h.Members(); len(m) != 1 || m[0].ID != "demo-hand" || m[0].Tools[len(m[0].Tools)-1] != "search" {
		t.Fatalf("members = %+v", m)
	}
	if p := h.Prompt(); !strings.Contains(p, "Use demo_echo.") || !strings.Contains(p, "send") {
		t.Fatalf("prompt = %s", p)
	}

	mustRun(t, h, "off", "demo")
	if _, isErr := reg.Run(ctx, "demo_echo", nil); !isErr {
		t.Fatal("a tool still worked after its plugin was switched off")
	}
	mustRun(t, h, "remove", "demo")
	if all, _ := h.Store.List(); len(all) != 0 {
		t.Fatalf("still installed: %v", all)
	}
}

func TestStoppedCallEndsThePluginAndItRestarts(t *testing.T) {
	h := testHost(t)
	mustRun(t, h, "install", "testdata/demo")
	switchOn(t, h, "demo")
	start := time.Now()
	if out, isErr := h.Tools().Run(context.Background(), "demo_hang", nil); !isErr || !strings.Contains(out, "in time") {
		t.Fatalf("hang = %q, %v", out, isErr)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	if out, isErr := h.Tools().Run(context.Background(), "demo_echo", json.RawMessage(`{"text":"back"}`)); isErr || out != "back" {
		t.Fatalf("after restart: %q, %v", out, isErr)
	}
}

func TestChangedFilesSwitchItOff(t *testing.T) {
	h := testHost(t)
	mustRun(t, h, "install", "testdata/demo")
	_, confirm := mustRun(t, h, "on", "demo")
	p, _ := h.Store.Get("demo")
	edit := func(s string) {
		if err := os.WriteFile(filepath.Join(p.Dir, "server", "extra.py"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	edit("1")
	if _, _, err := h.Command(confirm); err == nil {
		t.Fatal("approval of the old content applied to changed files")
	}
	switchOn(t, h, "demo")
	edit("2")
	if n := h.Tools().Names(); len(n) != 0 {
		t.Fatalf("changed plugin still runs: %v", n)
	}
	switchOn(t, h, "demo")
	mustRun(t, h, "install", "testdata/demo")
	if n := h.Tools().Names(); len(n) != 0 {
		t.Fatalf("a reinstalled plugin must be switched on again: %v", n)
	}
}

func TestHostileArchives(t *testing.T) {
	manifest, _ := os.ReadFile("testdata/demo/plugin.json")
	type entry struct {
		name, body string
		mode       os.FileMode
	}
	ok := entry{"plugin.json", string(manifest), 0o644}
	for name, entries := range map[string][]entry{
		"parent path":   {ok, {"../evil", "x", 0o644}},
		"deep parent":   {ok, {"a/../../evil", "x", 0o644}},
		"absolute path": {ok, {"/tmp/evil", "x", 0o644}},
		"backslash":     {ok, {`..\evil`, "x", 0o644}},
		"symlink":       {ok, {"link", "/etc/passwd", os.ModeSymlink | 0o777}},
		"twice":         {ok, {"a", "1", 0o644}, {"A", "2", 0o644}},
		"too big":       {ok, {"big", strings.Repeat("\x00", maxBarBytes+1), 0o644}},
		"no manifest":   {{"readme", "x", 0o644}},
		"bad id":        {{"plugin.json", strings.Replace(string(manifest), `"demo"`, `"../x"`, 1), 0o644}},
	} {
		t.Run(name, func(t *testing.T) {
			bar := filepath.Join(t.TempDir(), "x.bar")
			f, _ := os.Create(bar)
			zw := zip.NewWriter(f)
			for _, e := range entries {
				h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
				h.SetMode(e.mode)
				w, err := zw.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write([]byte(e.body))
			}
			zw.Close()
			f.Close()
			s := NewStore(filepath.Join(t.TempDir(), "plugins"))
			if _, _, err := s.Install(bar); err == nil {
				t.Fatal("installed")
			}
			if all, _ := s.List(); len(all) != 0 {
				t.Fatalf("left behind: %v", all)
			}
		})
	}
}

func TestPackIsReproducible(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a.bar"), filepath.Join(t.TempDir(), "b.bar")
	for _, p := range []string{a, b} {
		if _, err := Pack("testdata/demo", p); err != nil {
			t.Fatal(err)
		}
	}
	x, _ := os.ReadFile(a)
	y, _ := os.ReadFile(b)
	if string(x) != string(y) {
		t.Fatal("two packs of the same folder differ")
	}
}

// The plugins in this repository must load, and offer only read tools.
func TestBundledPlugins(t *testing.T) {
	var helper string
	for _, id := range []string{"flipper", "tigard"} {
		p := load(filepath.Join("..", "..", "plugins", id))
		if p.Err != nil {
			t.Fatalf("%s: %v", id, p.Err)
		}
		if p.ID != id || p.Agent == nil || len(p.Skills) != 1 {
			t.Errorf("%s: id %q, agent %v, %d skills", id, p.ID, p.Agent, len(p.Skills))
		}
		for n, tool := range p.Tools {
			if tool.Access != AccessRead {
				t.Errorf("%s: %s is %s", id, n, tool.Access)
			}
		}
		data, err := os.ReadFile(filepath.Join(p.Dir, "server", "binny_plugin.py"))
		if err != nil {
			t.Fatal(err)
		}
		if helper != "" && helper != string(data) {
			t.Error("the plugins' copies of binny_plugin.py differ")
		}
		helper = string(data)
	}
}

// What the Flipper's WiFi board prints, in the shapes it was seen to arrive in.
func TestFlipperWiFiScanOutput(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	const script = `
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, "../../plugins/flipper/server")
import server
print(server.networks("#scanall\n> -74 Ch: 2 f6:e2:c6:23:71:2d ESSID: Home Net 11 10 \n"
  "-50 Ch: 6 f6:e2:c6:13:71:2d ESSID: Split 11 10 \r\n"
  "-60 Ch: 6 f6:e2:c6:13:71:2d ESSID: Split 11 10 \n"
  "-78 Ch: 6 26:0b:8b:c2:4b:8b ESSID:  26:0b:8b:c2:4b:8b 31 14 \n"
  "1: sta: 56:3a:c3:0d:39:5e -> ap: f6:e2:c6:1c:ef:2d\n", 5))`
	out, err := exec.Command(py, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := `3 access points heard in 5 seconds (2.4 GHz only):
 -50 dBm  ch 6   f6:e2:c6:13:71:2d  "Split"
 -74 dBm  ch 2   f6:e2:c6:23:71:2d  "Home Net"
 -78 dBm  ch 6   26:0b:8b:c2:4b:8b  (hidden)
`
	if string(out) != want {
		t.Fatalf("got:\n%s", out)
	}
}

func TestNilHost(t *testing.T) {
	var h *Host
	if len(h.Tools().Names()) != 0 || h.Prompt() != "" || h.Members() != nil {
		t.Fatal("nil host has plugins")
	}
	h.Close()
}
