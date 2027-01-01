package tui

import (
	"strings"
	"testing"

	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/plugin"
)

func lastText(m *Model) string {
	var b strings.Builder
	for _, l := range m.transcript {
		b.WriteString(l.text + "\n")
	}
	return b.String()
}

// Two calls wait at once: each answer goes to the one on screen, and a
// stopped call leaves the queue without taking an answer.
func TestPluginQuestionsAreAnsweredInOrder(t *testing.T) {
	m := New(&app.Session{Plugins: plugin.NewHost(plugin.NewStore(t.TempDir()), t.TempDir())}, false)
	ask := func(tool string) *pluginAsk {
		a := &pluginAsk{Request: plugin.Request{Plugin: "Demo", Tool: tool, Access: "transmit", Args: `{"n":"` + tool + `"}`}, answer: make(chan bool, 1)}
		m.Update(pluginAskMsg{a})
		return a
	}
	one, two, three := ask("one"), ask("two"), ask("three")
	if s := lastText(m); !strings.Contains(s, `{"n":"one"}`) || strings.Contains(s, `{"n":"two"}`) {
		t.Fatalf("only the first question should show:\n%s", s)
	}
	m.submitSlash("/plugin allow")
	if !<-one.answer || len(two.answer) != 0 || len(three.answer) != 0 {
		t.Fatal("the answer went to the wrong call")
	}
	m.Update(pluginAskGoneMsg{two})
	if s := lastText(m); !strings.Contains(s, `{"n":"three"}`) {
		t.Fatalf("the next question didn't show:\n%s", s)
	}
	m.submitSlash("/plugin deny")
	if <-three.answer || len(two.answer) != 0 {
		t.Fatal("deny went wrong")
	}
	m.submitSlash("/plugin allow")
	if !strings.Contains(lastText(m), "No plugin is waiting") {
		t.Fatal("an answer with no question was taken")
	}
}
