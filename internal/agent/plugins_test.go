package agent

import (
	"strings"
	"testing"

	"openbin.ai/binny/internal/plugin"
)

func TestPluginReadToolsAreTheCrews(t *testing.T) {
	if a, b := strings.Join(plugin.ReadTools, " "), strings.Join(readTools, " "); a != b {
		t.Fatalf("plugin.ReadTools and readTools differ:\n%s\n%s", a, b)
	}
}
