package agent

import (
	"fmt"
	"strings"

	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/tools"
)

// registerExtractionTools adds the active-extraction toolset (write_file / run
// / read_artifact) — the sandboxed config-extraction capability.
//
// The tools are ALWAYS registered, even with no sample attached yet: the
// sandbox reads the sample path lazily from the session, so the analyst can
// attach it mid-run with /sample <path>. Without one, the tools return an
// actionable error telling BINNY to ask the analyst to attach the binary —
// rather than the capability silently not existing (which just made BINNY
// describe crypto instead of extracting it).
//
// The dynamic tier rides on the same sandbox (same sample, same workspace):
// `emulate` for BIN projects, `frida` for APK projects. Both stay switched off
// until the analyst turns them on with /dynamic.
//
// trace (optional) receives what the sandbox is doing as it happens — the
// command a `run` executes and its output, and an emulation run's GDB and
// console lines live — for a host with somewhere to show it (BINNY Desktop's
// Console).
func registerExtractionTools(reg *tools.Registry, inv *Investigation, sess *app.Session, trace TraceFunc) {
	sb := registerSandboxTools(reg, inv, sess, trace)
	if sess.Project == nil {
		return
	}
	switch sess.Project.Kind {
	case api.KindBIN:
		registerDynamicTools(reg, inv, sess, sb, trace)
	case api.KindAPK:
		registerFridaTools(reg, inv, sess, sb, trace)
	}
}

// TraceFunc receives one line of low-level activity. source says where it
// came from: "sandbox" (a static `run`) or "emu" (an emulation run).
type TraceFunc func(source, line string)

// emit sends each line of text to the trace, if there is one. Long output is
// capped so one noisy command cannot flood the console.
func (t TraceFunc) emit(source, prefix, text string) {
	if t == nil {
		return
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	const max = 400
	for i, l := range lines {
		if i == max {
			t(source, fmt.Sprintf("%s… %d more lines (see the tool result)", prefix, len(lines)-max))
			return
		}
		t(source, prefix+l)
	}
}
