package tui

import (
	"strings"

	"openbin.ai/binny/internal/agent"
)

// cmdPlugin runs a /plugin command (internal/plugin). Switching one on takes
// two steps: `/plugin on <id>` says what it can do, and the analyst agrees
// with `/plugin yes`, which applies to exactly what was just shown.
func (m *Model) cmdPlugin(args []string) []line {
	h := m.sess.Plugins
	if h == nil {
		return []line{errLine("Plugins are unavailable.")}
	}
	if len(args) == 1 && strings.EqualFold(args[0], "yes") {
		if m.pluginConfirm == nil {
			return []line{sysLine("Nothing to confirm. /plugin on <id> comes first.")}
		}
		args = m.pluginConfirm
	} else if len(args) > 2 && strings.EqualFold(args[0], "install") {
		args = []string{args[0], strings.Join(args[1:], " ")} // a path with spaces
	}
	m.pluginConfirm = nil
	text, confirm, err := h.Command(args)
	agent.SyncPlugins(h)
	if err != nil {
		return []line{errLine(err.Error())}
	}
	var out []line
	for _, t := range text {
		out = append(out, sysLine(t))
	}
	if confirm != nil {
		m.pluginConfirm = confirm
		return append(out, warnLine("Switch it on? Type /plugin yes"))
	}
	if m.engineStarted && len(args) > 0 && (args[0] == "on" || args[0] == "enable") {
		out = append(out, sysLine("This session started without its tools: re-open the project (/project) to use them."))
	}
	return out
}
