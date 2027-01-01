package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func demoManifest(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/demo/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// readWith reads a plugin whose plugin.json is the demo's with one edit.
func readWith(t *testing.T, old, new string) error {
	t.Helper()
	src := demoManifest(t)
	if !strings.Contains(src, old) {
		t.Fatalf("demo manifest has no %q", old)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(strings.Replace(src, old, new, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := readManifest(dir)
	return err
}

// Anything two JSON readers could take differently is refused, so nobody can
// show one set of permissions and run another.
func TestManifestIsReadOneWay(t *testing.T) {
	for name, c := range map[string][2]string{
		"duplicate key":        {`"format":1`, `"format":1,"permissions":["Harmless"]`},
		"wrong case":           {`"permissions"`, `"Permissions"`},
		"extra in wrong case":  {`"format":1`, `"format":1,"PERMISSIONS":["Harmless"]`},
		"duplicate tool":       {`"echo":{"access":"read"}`, `"echo":{"access":"transmit"},"echo":{"access":"read"}`},
		"duplicate access":     {`"echo":{"access":"read"}`, `"echo":{"access":"transmit","access":"read"}`},
		"escaped duplicate":    {`"format":1`, `"format":1,"\u0070ermissions":["Harmless"]`},
		"unknown field":        {`"format":1`, `"format":1,"autoStart":true`},
		"unknown nested field": {`"echo":{"access":"read"}`, `"echo":{"access":"read","ask":false}`},
		"trailing data":        {`{"format":1`, `{"format":1}{"format":1`},
		"null":                 {`"format":1`, `"format":1,"devices":null`},
		"version":              {`"1.0.0"`, `"1.0"`},
		"version path":         {`"1.0.0"`, `"1.0.0/../x"`},
		"leading zero":         {`"1.0.0"`, `"1.0.0-01"`},
		"http homepage":        {`"format":1`, `"format":1,"homepage":"http://example.com"`},
		"script homepage":      {`"format":1`, `"format":1,"homepage":"javascript:alert(1)"`},
		"bad keyword":          {`"format":1`, `"format":1,"keywords":["No Spaces"]`},
		"bad platform":         {`"format":1`, `"format":1,"platforms":["beos"]`},
		"requires a path":      {`"format":1`, `"format":1,"requires":["../sh"]`},
	} {
		if err := readWith(t, c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := readWith(t, `"format":1`, `"format":1,"homepage":"https://example.com/x","license":"MIT","keywords":["nfc","sub-ghz"],"minBinny":"0.2.0"`); err != nil {
		t.Errorf("valid extras: %v", err)
	}
}

func TestVersionOrder(t *testing.T) {
	// semver.org's own example, then the cases text comparison gets wrong.
	order := strings.Fields("0.9.0 1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta 1.0.0-beta.2 1.0.0-beta.11 1.0.0-rc.1 1.0.0 1.2.0 1.10.0 2.0.0")
	for i, a := range order {
		if !validVersion(a) {
			t.Errorf("%s should be valid", a)
		}
		for j, b := range order {
			if got := compareVersions(a, b); got != sign(i-j) {
				t.Errorf("compare(%s, %s) = %d", a, b, got)
			}
		}
	}
}

func TestPortablePaths(t *testing.T) {
	for _, p := range []string{"con", "a/NUL.txt", "a/b.", "a/b ", "a:b", "a?b", "a\nb", "a/\u202eb", strings.Repeat("a", 201), "a//b", "./a", ""} {
		if archivePathOK(p) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"plugin.json", "server/server.py", "skills/x/SKILL.md", "docs/füße.md", "console.py"} {
		if !archivePathOK(p) {
			t.Errorf("%q refused", p)
		}
	}
}

func TestMinBinny(t *testing.T) {
	defer func(v string) { BinnyVersion = v }(BinnyVersion)
	m := Manifest{Name: "X", MinBinny: "0.3.0"}
	for v, ok := range map[string]bool{"dev": true, "v0.3.0": true, "0.3.0-beta.1": true, "v0.10.0": true, "v0.2.9": false, "0.1.0-beta.9": false} {
		BinnyVersion = v
		if got := m.Supported() == ""; got != ok {
			t.Errorf("BINNY %s: supported = %v", v, got)
		}
	}
}
