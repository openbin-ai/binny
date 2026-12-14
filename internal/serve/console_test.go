package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/llm"
	"openbin.ai/binny/internal/sandbox"
	"openbin.ai/binny/internal/tools"
)

func consoleTexts(c *console) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, l := range c.lines {
		out = append(out, l.Src+"/"+l.Level+"/"+l.Who+": "+l.Text)
	}
	return out
}

func TestConsoleRing(t *testing.T) {
	c := newConsole()
	c.add(srcServer, lvlInfo, "", "one\ntwo\r\n")
	c.add(srcServer, lvlInfo, "", "") // nothing to say, nothing added
	if got := consoleTexts(c); len(got) != 2 || got[1] != "server/info/: two" {
		t.Fatalf("multi-line text becomes one line each: %q", got)
	}
	backlog, ch, cancel := c.subscribe(1)
	defer cancel()
	if len(backlog) != 1 || backlog[0].Seq != 2 {
		t.Fatalf("since=1 should replay only seq 2: %+v", backlog)
	}
	c.add(srcTool, lvlError, "hex", "boom")
	select {
	case l := <-ch:
		if l.Seq != 3 || l.Src != srcTool || l.Level != lvlError || l.Who != "hex" || l.Text != "boom" {
			t.Errorf("live line: %+v", l)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber got nothing")
	}
	for i := 0; i < consoleKeep+50; i++ {
		c.add(srcEmu, lvlInfo, "", fmt.Sprint("l", i))
	}
	c.mu.Lock()
	n, first := len(c.lines), c.lines[0].Text
	c.mu.Unlock()
	if n != consoleKeep || first != "l50" {
		t.Errorf("ring should keep the newest %d lines: have %d starting at %q", consoleKeep, n, first)
	}
	c.clear()
	if len(consoleTexts(c)) != 0 {
		t.Error("clear should empty the ring")
	}
}

// The standard logger's output lands in the console without its own date.
func TestConsoleCapturesServerLog(t *testing.T) {
	c := newConsole()
	lg := log.New(logWriter{c}, "", log.LstdFlags)
	lg.Printf("analyze: Analyzing evil.elf")
	lg.Printf("analyze: evil.elf FAILED: no ghidra")
	got := consoleTexts(c)
	if len(got) != 2 || got[0] != "server/info/: analyze: Analyzing evil.elf" || got[1] != "server/error/: analyze: evil.elf FAILED: no ghidra" {
		t.Errorf("got %q", got)
	}
}

// Tool calls and model calls are traced with who made them, how long they
// took and how they came back.
func TestConsoleTracesToolsAndModel(t *testing.T) {
	s := &server{opts: Options{Dir: sampleTree(t)}}
	ctx := agent.WithActor(context.Background(), "trace", 2)

	s.runTool(ctx, "list_files", json.RawMessage(`{"dir":""}`))
	s.runTool(ctx, "write_artifact", json.RawMessage(`{}`)) // fails: needs title + content

	done := s.traceModel(ctx, llm.Request{Model: "m1", Messages: []llm.Message{llm.UserText("hi")}, MaxTokens: 100})
	done(&llm.Response{StopReason: llm.StopToolUse, Usage: llm.Usage{InputTokens: 7, OutputTokens: 3},
		Blocks: []llm.Block{{Kind: llm.BlockToolUse, ToolID: "t1", ToolName: "get_function", Input: json.RawMessage(`{}`)}}}, nil)
	s.traceModel(ctx, llm.Request{Model: "m1"})(nil, fmt.Errorf("401 bad key"))

	all := strings.Join(consoleTexts(s.console()), "\n")
	for _, want := range []string{
		`tool/info/trace: → list_files {"dir":""}`,
		"tool/info/trace: ← list_files ok in ",
		"tool/debug/trace: ", // the result preview, shown with Verbose
		"tool/error/trace: ✗ write_artifact failed in ",
		"model/info/trace: → m1: 1 messages, 0 tools, max 100 tokens",
		"in 7, out 3, cached 0 — calls get_function",
		"model/error/trace: ✗ failed after ",
		"401 bad key",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("console is missing %q in:\n%s", want, all)
		}
	}
}

func TestConsoleStream(t *testing.T) {
	s := &server{opts: Options{Dir: sampleTree(t)}}
	s.logf(srcServer, lvlInfo, "", "before")
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	read := func(url string, n int, during func()) []map[string]any {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("content type %q", ct)
		}
		var evs []map[string]any
		sc := bufio.NewScanner(resp.Body)
		for len(evs) < n && sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
				t.Fatalf("bad event %q: %v", line, err)
			}
			evs = append(evs, ev)
			if len(evs) == 2 && during != nil {
				during() // after hello + backlog: this one must arrive live
			}
		}
		if len(evs) != n {
			t.Fatalf("got %d events, want %d: %v", len(evs), n, evs)
		}
		return evs
	}

	evs := read(ts.URL+"/api/console", 3, func() { s.logf(srcEmu, lvlInfo, "", "gdb | Breakpoint 1, main ()") })
	boot, _ := evs[0]["boot"].(string)
	if evs[0]["hello"] != true || boot == "" || evs[1]["text"] != "before" || evs[2]["text"] != "gdb | Breakpoint 1, main ()" || evs[2]["src"] != "emu" {
		t.Fatalf("stream: %v", evs)
	}

	// A reconnect that knows the boot id gets only what it has not seen...
	evs = read(fmt.Sprintf("%s/api/console?since=1&boot=%s", ts.URL, boot), 2, nil)
	if evs[1]["text"] != "gdb | Breakpoint 1, main ()" {
		t.Errorf("since=1 should skip the first line: %v", evs)
	}
	// ...and one from before a backend restart gets everything again.
	evs = read(ts.URL+"/api/console?since=99&boot=stale", 3, nil)
	if evs[1]["text"] != "before" {
		t.Errorf("a stale boot id should replay from the start: %v", evs)
	}

	resp, err := http.Post(ts.URL+"/api/console", "application/json", strings.NewReader(`{"action":"clear"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("clear: %v %v", resp, err)
	}
	resp.Body.Close()
	if len(consoleTexts(s.console())) != 0 {
		t.Error("clear did not empty the console")
	}
}

// End to end against the real image: an emulation run's GDB lines reach the
// console WHILE the run is going. Opt-in, like sandbox.TestEmulateEndToEnd:
//
//	BINNY_DYNAMIC_TEST_DIR=/path/to/targets go test ./internal/serve -run ConsoleLive -v
func TestConsoleLiveEmulation(t *testing.T) {
	dir := os.Getenv("BINNY_DYNAMIC_TEST_DIR")
	if dir == "" {
		t.Skip("set BINNY_DYNAMIC_TEST_DIR to run the emulator end-to-end tests")
	}
	if err := sandbox.EnsureDynamicImage(context.Background()); err != nil {
		t.Skip(err)
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir()) // the run's workspace
	s := &server{opts: Options{}}
	s.setBinaryProject("p1", tools.NewRegistry(), nil)
	s.setTargetProject(&api.Project{ID: "p1", Name: "bare.elf", Kind: api.KindBIN})
	s.setSample(filepath.Join(dir, "bare.elf"))
	s.setDynamic(app.DynamicEmulated)

	_, ch, cancel := s.console().subscribe(0)
	defer cancel()
	type seen struct {
		text string
		at   time.Time
	}
	var lines []seen
	collected := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(collected)
		for {
			select {
			case l := <-ch:
				lines = append(lines, seen{l.Src + ": " + l.Text, time.Now()})
			case <-stop:
				return
			}
		}
	}()

	// The script stops at a breakpoint, then runs on with nothing to stop it,
	// so the run only ends at the 4s limit — long after the breakpoint line.
	out, isErr := s.runTool(agent.WithActor(context.Background(), "rig", 1), "emulate", json.RawMessage(
		`{"backend":"qemu-system","arch":"arm","qemu_args":["-M","netduinoplus2","-kernel","/sample"],"gdb":"break work\ncontinue\nprint/x counter\ndelete\ncontinue","timeout_sec":4}`))
	end := time.Now()
	time.Sleep(100 * time.Millisecond)
	close(stop)
	<-collected
	if isErr {
		t.Fatalf("emulate failed: %s", out)
	}
	var all []string
	var hit time.Time
	for _, l := range lines {
		all = append(all, l.text)
		if strings.Contains(l.text, "emu: gdb | Breakpoint 1, ") {
			hit = l.at
		}
	}
	joined := strings.Join(all, "\n")
	t.Log("\n" + joined)
	for _, want := range []string{"tool: → emulate ", "emu: starting qemu-system arm run", "emu:   (gdb) break work", "emu: gdb | $1 = 0x1234", "emu: run finished in ", "tool: ← emulate ok in "} {
		if !strings.Contains(joined, want) {
			t.Errorf("console is missing %q", want)
		}
	}
	if hit.IsZero() || end.Sub(hit) < 2*time.Second {
		t.Errorf("the breakpoint line should reach the console while the run is still going (arrived %s before the tool returned)", end.Sub(hit))
	}
}
