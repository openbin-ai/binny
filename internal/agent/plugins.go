package agent

import (
	"sync"

	"openbin.ai/binny/internal/plugin"
)

// Crew members that came with plugins. They follow the built-in crew in the
// lineup and never join an auto-assembled mission: the analyst picks them by
// name, because their work is on a device, not on the open target.
var (
	pluginMu    sync.RWMutex
	pluginRoles []Role
)

// SyncPlugins makes the crew match the plugins that are running.
func SyncPlugins(h *plugin.Host) {
	var roles []Role
	taken := map[string]bool{CaptainID: true}
	for _, r := range crew {
		taken[r.ID] = true
	}
	for _, m := range h.Members() {
		if taken[m.ID] {
			continue // a plugin can't replace a crew member
		}
		taken[m.ID] = true
		accent := m.Accent
		if accent == "" {
			accent = "#7F8DA3"
		}
		roles = append(roles, Role{
			ID: m.ID, Name: m.Name, Title: m.Title, Accent: accent,
			Tools: m.Tools, SystemAdd: m.Job, Voice: m.Voice, Blurb: m.Blurb,
			DefaultTask: m.DefaultTask, Plugin: m.Plugin, PluginID: m.PluginID,
		})
	}
	pluginMu.Lock()
	pluginRoles = roles
	pluginMu.Unlock()
}
