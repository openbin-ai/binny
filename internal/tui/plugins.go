package tui

import (
	"context"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/plugin"
)

// pluginDoneMsg is a finished /plugin command. Commands run off the UI
// thread: they start programs and talk to openbin.ai.
type pluginDoneMsg struct {
	args    []string
	text    []string
	confirm []string
	err     error
}

// pluginAskMsg is a plugin call that writes or transmits, waiting for the
// analyst; pluginAskGoneMsg says it stopped waiting.
type pluginAskMsg struct{ ask *pluginAsk }
type pluginAskGoneMsg struct{ ask *pluginAsk }

type pluginAsk struct {
	plugin.Request
	answer chan bool
}

// cmdPlugin runs a /plugin command (internal/plugin). Commands that need a
// yes take two steps: the first says what would happen, and the analyst agrees
// with `/plugin yes`, which applies to exactly what was just shown.
func (m *Model) cmdPlugin(args []string) tea.Cmd {
	h := m.sess.Plugins
	if h == nil {
		m.append(errLine("Plugins are unavailable."))
		return nil
	}
	if len(args) == 1 {
		switch strings.ToLower(args[0]) {
		case "yes":
			if m.pluginConfirm == nil {
				m.append(sysLine("Nothing to confirm. /plugin on <id> comes first."))
				return nil
			}
			args = m.pluginConfirm
		case "allow", "deny":
			m.answerPlugin(strings.EqualFold(args[0], "allow"))
			return nil
		}
	}
	if m.pluginBusy {
		m.append(sysLine("The last /plugin command is still running."))
		return nil
	}
	m.pluginConfirm, m.pluginBusy = nil, true
	return func() tea.Msg {
		text, confirm, err := h.Command(args)
		agent.SyncPlugins(h)
		return pluginDoneMsg{args, text, confirm, err}
	}
}

func (m *Model) handlePluginDone(msg pluginDoneMsg) {
	m.pluginBusy = false
	if msg.err != nil {
		m.append(errLine(msg.err.Error()))
		return
	}
	for _, t := range msg.text {
		m.append(sysLine(t))
	}
	if msg.confirm != nil {
		m.pluginConfirm = msg.confirm
		m.append(warnLine(plugin.Question(msg.confirm) + " Type /plugin yes"))
		return
	}
	if m.engineStarted && len(msg.args) > 0 && (msg.args[0] == "on" || msg.args[0] == "enable") {
		m.append(sysLine("This session started without its tools: re-open the project (/project) to use them."))
	}
}

// askPlugin is the plugin.Approver of the terminal UI. It runs on the agent's
// goroutine and waits for /plugin allow or /plugin deny.
func (m *Model) askPlugin(ctx context.Context, r plugin.Request) (bool, error) {
	a := &pluginAsk{Request: r, answer: make(chan bool, 1)}
	m.program.Send(pluginAskMsg{a})
	select {
	case ok := <-a.answer:
		return ok, nil
	case <-ctx.Done():
		m.program.Send(pluginAskGoneMsg{a})
		return false, ctx.Err()
	}
}

// showPluginAsk puts the oldest open question on screen. An answer is a typed
// command, not a single key, because the analyst may be typing when it comes.
func (m *Model) showPluginAsk() {
	if len(m.pluginAsks) == 0 {
		return
	}
	a := m.pluginAsks[0]
	m.append(
		warnLine("⚠ "+a.Title()+"."),
		warnLine("  It would send: "+a.Args),
		warnLine("  /plugin allow runs this one call. /plugin deny refuses it."),
	)
}

func (m *Model) answerPlugin(allow bool) {
	if len(m.pluginAsks) == 0 {
		m.append(sysLine("No plugin is waiting for an answer."))
		return
	}
	a := m.pluginAsks[0]
	m.pluginAsks = m.pluginAsks[1:]
	a.answer <- allow
	if allow {
		m.append(okLine("Allowed once: " + a.Tool))
	} else {
		m.append(sysLine("Refused: " + a.Tool))
	}
	m.showPluginAsk()
}

// dropPluginAsk removes a question that was stopped before it was answered.
func (m *Model) dropPluginAsk(a *pluginAsk) {
	for i, x := range m.pluginAsks {
		if x == a {
			m.pluginAsks = append(m.pluginAsks[:i:i], m.pluginAsks[i+1:]...)
			m.append(sysLine("No longer waiting for your answer on " + a.Tool + "; it wasn't run."))
			if i == 0 {
				m.showPluginAsk()
			}
			return
		}
	}
}
