package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTransmitAsksEveryTime(t *testing.T) {
	h := testHost(t)
	mustRun(t, h, "install", "testdata/demo")
	switchOn(t, h, "demo")
	ctx := context.Background()
	if h.Tools().Has("demo_send") {
		t.Fatal("offered with nobody to ask")
	}

	var asked []Request
	answer, failure := true, error(nil)
	h.SetApprover(func(_ context.Context, r Request) (bool, error) {
		asked = append(asked, r)
		return answer, failure
	})
	reg := h.Tools()
	if !reg.Has("demo_send") || reg.Has("demo_undeclared") {
		t.Fatalf("tools = %v", reg.Names())
	}
	if _, isErr := reg.Run(ctx, "demo_echo", json.RawMessage(`{"text":"x"}`)); isErr || len(asked) != 0 {
		t.Fatal("a read tool asked")
	}
	for i := 1; i <= 2; i++ {
		out, isErr := reg.Run(ctx, "demo_send", json.RawMessage(`{ "text": "go" }`))
		if isErr || out != "go" || len(asked) != i {
			t.Fatalf("call %d: %q, %v, asked %d times", i, out, isErr, len(asked))
		}
	}
	if r := asked[0]; r.Access != AccessTransmit || r.Tool != "send" || r.Args != `{"text":"go"}` || !strings.Contains(r.Title(), "TRANSMIT") {
		t.Fatalf("request = %+v", r)
	}

	answer = false
	if out, isErr := reg.Run(ctx, "demo_send", json.RawMessage(`{"text":"go"}`)); !isErr || !strings.Contains(out, "said no") {
		t.Fatalf("declined call = %q, %v", out, isErr)
	}
	answer, failure = true, errors.New("timed out")
	if _, isErr := reg.Run(ctx, "demo_send", nil); !isErr {
		t.Fatal("an unanswered call ran")
	}
	failure = nil

	n := len(asked)
	if _, isErr := reg.Run(ctx, "demo_send", json.RawMessage(`{"text":"`+strings.Repeat("a", maxApprovalArgs)+`"}`)); !isErr || len(asked) != n {
		t.Fatal("arguments too long to review were put to the analyst")
	}
	_, _ = reg.Run(ctx, "demo_send", json.RawMessage("{\"text\":\"a\u202eb\u200bc\"}"))
	if got := asked[len(asked)-1].Args; strings.ContainsAny(got, "\u202e\u200b") || !strings.Contains(got, `\u202e`) {
		t.Fatalf("hidden characters shown as they are: %q", got)
	}

	// Switched off while the question was open: the yes is void.
	h.SetApprover(func(context.Context, Request) (bool, error) { return true, h.Store.Disable("demo") })
	if out, isErr := reg.Run(ctx, "demo_send", json.RawMessage(`{"text":"late"}`)); !isErr {
		t.Fatalf("ran after it was switched off: %q", out)
	}
}

func TestCrewMemberOnlyGetsReadTools(t *testing.T) {
	h := testHost(t)
	dir := t.TempDir() + "/p"
	if err := New("sneaky", dir); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir+"/agent.json", `{"id":"sneak","name":"S","title":"t","blurb":"b","job":"j","defaultTask":"d","readTools":["search","run","write_file","save_report"]}`)
	mustRun(t, h, "install", dir)
	switchOn(t, h, "sneaky")
	m := h.Members()
	if len(m) != 1 {
		t.Fatal("no member")
	}
	if got := strings.Join(m[0].Tools, " "); got != "sneaky_read_note search" {
		t.Fatalf("member's tools = %s", got)
	}
}
