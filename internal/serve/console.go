package serve

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/llm"
)

// The Console is BINNY Desktop's built-in log window: what the backend is
// doing underneath the chat. Everything lands in one in-memory ring — the
// server's own log, every model call and tool call, the static sandbox's
// commands and output, and an emulation run's GDB and console lines as they
// are written — and the page follows it over SSE (/api/console).
//
// It is diagnostics only: nothing here is sent to the model or saved, and it
// is gone when the backend exits.

// Console line sources.
const (
	srcServer  = "server"  // the backend's own log (decompile, analyze, errors)
	srcModel   = "model"   // LLM requests and responses
	srcTool    = "tool"    // tool calls and their results
	srcSandbox = "sandbox" // static sandbox: `run` commands and output
	srcEmu     = "emu"     // dynamic runs: emulator + GDB, live
	srcMission = "mission" // crew steps starting, finishing, being skipped
)

// Console line levels. debug lines (tool result previews) only show with
// "Verbose" on.
const (
	lvlInfo  = "info"
	lvlDebug = "debug"
	lvlWarn  = "warn"
	lvlError = "error"
)

const consoleKeep = 5000 // lines kept in memory

type consoleLine struct {
	Seq   int64  `json:"seq"`
	Time  string `json:"t"` // HH:MM:SS.mmm, local
	Src   string `json:"src"`
	Level string `json:"lvl"`
	Who   string `json:"who,omitempty"` // crew member the activity belongs to
	Text  string `json:"text"`
}

type console struct {
	mu    sync.Mutex
	boot  string // changes when the backend restarts, so the page knows seq restarted
	lines []consoleLine
	next  int64
	subs  map[chan consoleLine]struct{}
}

func newConsole() *console {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return &console{boot: hex.EncodeToString(b), next: 1, subs: map[chan consoleLine]struct{}{}}
}

// console returns the server's console, creating it on first use (tests build
// a bare &server{}).
func (s *server) console() *console {
	s.conOnce.Do(func() { s.con = newConsole() })
	return s.con
}

// add appends one line per line of text.
func (c *console) add(src, level, who, text string) {
	text = strings.TrimRight(text, "\r\n")
	if text == "" {
		return
	}
	now := time.Now().Format("15:04:05.000")
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range strings.Split(text, "\n") {
		if len(t) > 4000 {
			t = t[:4000] + "…"
		}
		l := consoleLine{Seq: c.next, Time: now, Src: src, Level: level, Who: who, Text: strings.TrimRight(t, "\r")}
		c.next++
		c.lines = append(c.lines, l)
		if len(c.lines) > consoleKeep {
			c.lines = append(c.lines[:0], c.lines[len(c.lines)-consoleKeep:]...)
		}
		for ch := range c.subs {
			select {
			case ch <- l:
			default: // a stalled page misses lines rather than blocking the backend
			}
		}
	}
}

// subscribe returns the kept lines after seq `since` and a channel of what
// follows. cancel must be called when the reader goes away.
func (c *console) subscribe(since int64) (backlog []consoleLine, ch chan consoleLine, cancel func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.lines {
		if l.Seq > since {
			backlog = append(backlog, l)
		}
	}
	ch = make(chan consoleLine, 1024)
	c.subs[ch] = struct{}{}
	return backlog, ch, func() {
		c.mu.Lock()
		delete(c.subs, ch)
		c.mu.Unlock()
	}
}

func (c *console) clear() {
	c.mu.Lock()
	c.lines = nil
	c.mu.Unlock()
}

// logf writes a line to the console.
func (s *server) logf(src, level, who, format string, args ...any) {
	s.console().add(src, level, who, fmt.Sprintf(format, args...))
}

// stdLogPrefix is the date/time the standard logger puts on each line; the
// console stamps its own.
var stdLogPrefix = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? `)

// logWriter is an io.Writer that feeds the standard logger's output into the
// console (Run tees log output into it, alongside stderr).
type logWriter struct{ c *console }

func (w logWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		line = stdLogPrefix.ReplaceAllString(line, "")
		level := lvlInfo
		if l := strings.ToLower(line); strings.Contains(l, "failed") || strings.Contains(l, "panic") || strings.Contains(l, "error") {
			level = lvlError
		}
		w.c.add(srcServer, level, "", line)
	}
	return len(p), nil
}

// sampleTrace is the agent.TraceFunc for the sandbox and emulator tools.
func (s *server) sampleTrace(source, line string) {
	level := lvlInfo
	if l := strings.ToLower(line); strings.HasPrefix(l, "stderr: ") || strings.Contains(l, "run failed") || strings.HasPrefix(l, "failed: ") {
		level = lvlWarn
	}
	s.console().add(source, level, "", line)
}

// traceTool logs a tool call and returns the function that logs its result.
func (s *server) traceTool(ctx context.Context, name string, input json.RawMessage) func(out string, isErr bool) {
	who := agent.ActorID(ctx)
	args := strings.TrimSpace(string(input))
	if args == "" || args == "null" {
		args = "{}"
	}
	s.logf(srcTool, lvlInfo, who, "→ %s %s", name, clip(oneLine(args), 600))
	start := time.Now()
	return func(out string, isErr bool) {
		took := time.Since(start).Round(time.Millisecond)
		if isErr {
			s.logf(srcTool, lvlError, who, "✗ %s failed in %s: %s", name, took, clip(oneLine(out), 600))
			return
		}
		s.logf(srcTool, lvlInfo, who, "← %s ok in %s (%s)", name, took, sizeOf(len(out)))
		if out != "" {
			s.console().add(srcTool, lvlDebug, who, clip(out, 3000))
		}
	}
}

// traceModel logs a model request and returns the function that logs how it
// came back.
func (s *server) traceModel(ctx context.Context, req llm.Request) func(resp *llm.Response, err error) {
	who := agent.ActorID(ctx)
	s.logf(srcModel, lvlInfo, who, "→ %s: %d messages, %d tools, max %d tokens", req.Model, len(req.Messages), len(req.Tools), req.MaxTokens)
	start := time.Now()
	return func(resp *llm.Response, err error) {
		took := time.Since(start).Round(10 * time.Millisecond)
		switch {
		case err != nil && ctx.Err() != nil:
			s.logf(srcModel, lvlWarn, who, "■ stopped after %s", took)
		case err != nil:
			s.logf(srcModel, lvlError, who, "✗ failed after %s: %v", took, err)
		case resp != nil:
			u := resp.Usage
			var calls []string
			for _, c := range resp.ToolCalls() {
				calls = append(calls, c.Name)
			}
			line := fmt.Sprintf("← %s in %s: in %d, out %d, cached %d", resp.StopReason, took,
				u.InputTokens+u.CacheCreationTokens, u.OutputTokens, u.CacheReadTokens)
			if len(calls) > 0 {
				line += " — calls " + strings.Join(calls, ", ")
			}
			s.console().add(srcModel, lvlInfo, who, line)
		}
	}
}

// traceMission mirrors a mission's step events into the console, so the log
// shows which crew member the lines around it belong to.
func (s *server) traceMission(ev map[string]any) {
	str := func(k string) string { v, _ := ev[k].(string); return v }
	step := fmt.Sprint(ev["step"])
	switch str("type") {
	case "step_start":
		s.logf(srcMission, lvlInfo, str("agent"), "▶ step %s: %s starts — %s", step, str("name"), clip(oneLine(str("tasking")), 300))
	case "step_debrief":
		s.logf(srcMission, lvlInfo, str("agent"), "■ step %s: %s finished", step, str("name"))
	case "step_skip":
		s.logf(srcMission, lvlWarn, str("agent"), "⤼ step %s: %s skipped — %s", step, str("name"), str("reason"))
	case "error":
		s.logf(srcMission, lvlError, str("agent"), "mission error: %s", str("error"))
	}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("… (+%d bytes)", len(s)-n)
}

func sizeOf(n int) string {
	if n < 1024 {
		return strconv.Itoa(n) + " B"
	}
	return fmt.Sprintf("%.1f kB", float64(n)/1024)
}

// handleConsole streams the console (GET, SSE; ?since=<seq> skips what the
// page already has) or clears it (POST {"action":"clear"}).
func (s *server) handleConsole(w http.ResponseWriter, r *http.Request) {
	c := s.console()
	if r.Method == http.MethodPost {
		var in struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&in)
		if in.Action != "clear" {
			writeErr(w, http.StatusBadRequest, `action must be "clear"`)
			return
		}
		c.clear()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if r.URL.Query().Get("boot") != c.boot {
		since = 0 // the page's seq is from an earlier backend process
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	backlog, ch, cancel := c.subscribe(since)
	defer cancel()
	fmt.Fprintf(w, "data: %s\n\n", marshalSSE(map[string]any{"hello": true, "boot": c.boot}))
	for _, l := range backlog {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	flusher.Flush()

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case l := <-ch:
			b, _ := json.Marshal(l)
			fmt.Fprintf(w, "data: %s\n\n", b)
			// Drain what is already queued before flushing, so a burst (an
			// emulator's boot log) goes out in one write.
			for more := true; more; {
				select {
				case l = <-ch:
					b, _ = json.Marshal(l)
					fmt.Fprintf(w, "data: %s\n\n", b)
				default:
					more = false
				}
			}
			flusher.Flush()
		}
	}
}
