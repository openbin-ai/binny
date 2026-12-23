package plugin

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestHardware runs bundled plugins against devices that are plugged in. Give
// it the calls to make, one per line:
//
//	BINNY_PLUGIN_HW='flipper device_info {}
//	tigard status {}' go test ./internal/plugin -run Hardware -v
func TestHardware(t *testing.T) {
	calls := os.Getenv("BINNY_PLUGIN_HW")
	if calls == "" {
		t.Skip("BINNY_PLUGIN_HW not set")
	}
	h := testHost(t)
	on := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(calls), "\n") {
		f := strings.SplitN(strings.TrimSpace(line), " ", 3)
		if len(f) != 3 {
			t.Fatalf("want `plugin tool json`, got %q", line)
		}
		if !on[f[0]] {
			mustRun(t, h, "install", "../../plugins/"+f[0])
			switchOn(t, h, f[0])
			on[f[0]] = true
		}
		out, isErr := h.Tools().Run(context.Background(), f[0]+"_"+f[1], json.RawMessage(f[2]))
		t.Logf("%s (error=%v)\n%s", line, isErr, out)
	}
}
