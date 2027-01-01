package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tools that change a device or transmit ask the analyst before every call.
// The model chooses these calls after reading captures, firmware and other
// people's files, so a yes covers one call with exactly the arguments shown:
// there is no "always allow".

// maxApprovalArgs is the longest argument text put in front of the analyst.
// A call that needs more can't be reviewed, so it isn't asked about at all.
const maxApprovalArgs = 4000

// Request is one tool call waiting for the analyst.
type Request struct {
	PluginID string `json:"pluginId"`
	Plugin   string `json:"plugin"`
	Tool     string `json:"tool"`   // as the plugin names it
	Access   string `json:"access"` // AccessWrite or AccessTransmit
	Args     string `json:"args"`   // the arguments that will be sent, made safe to display
}

// Title says in one line what is being asked.
func (r Request) Title() string {
	what := "change the device or what is stored on it"
	if r.Access == AccessTransmit {
		what = "TRANSMIT"
	}
	return fmt.Sprintf("%s wants to %s, with its tool %s", r.Plugin, what, r.Tool)
}

// Approver puts a request to the analyst and waits. It returns false for no,
// and an error if nobody answered (ctx ended).
type Approver func(ctx context.Context, r Request) (bool, error)

// SetApprover connects the analyst. Until this is called, tools that write or
// transmit aren't offered to the model at all.
func (h *Host) SetApprover(ask Approver) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.approver = ask
	h.mu.Unlock()
}

func (h *Host) asker() Approver {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.approver
}

var errDeclined = errors.New("the analyst said no to this call. Don't try it again or look for another way to do the same thing; carry on without it, or ask them what they would like instead")

// approve returns nil only if the analyst agreed to this exact call.
func (h *Host) approve(ctx context.Context, p Plugin, tool, access string, input json.RawMessage) (json.RawMessage, error) {
	ask := h.asker()
	if ask == nil {
		return nil, errors.New("nobody is here to approve it, so it wasn't run")
	}
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	if !utf8.Valid(input) {
		return nil, errors.New("the arguments aren't valid UTF-8")
	}
	// Compact it, and send that: what is shown and what is sent are one text.
	var sent bytes.Buffer
	if err := json.Compact(&sent, input); err != nil {
		return nil, fmt.Errorf("the arguments aren't valid JSON: %w", err)
	}
	shown := displayArgs(sent.String())
	if len(shown) > maxApprovalArgs {
		return nil, fmt.Errorf("its arguments are too long for the analyst to check (%d characters; the limit is %d), so it wasn't run. Make a smaller call", len(shown), maxApprovalArgs)
	}
	ok, err := ask(ctx, Request{PluginID: p.ID, Plugin: p.Name, Tool: tool, Access: access, Args: shown})
	if err != nil {
		return nil, fmt.Errorf("the analyst didn't answer, so it wasn't run: %w", err)
	}
	if !ok {
		return nil, errDeclined
	}
	// The wait can be long: the plugin may have been switched off or changed.
	now, err := h.Store.Get(p.ID)
	if err != nil || !now.Enabled || now.Digest != p.Digest {
		return nil, fmt.Errorf("%s was switched off or changed while this waited, so it wasn't run", p.Name)
	}
	return sent.Bytes(), nil
}

// displayArgs writes out every character that could hide or reorder text.
func displayArgs(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || unicode.IsGraphic(r) && !unicode.IsSpace(r) {
			b.WriteRune(r)
		} else if r > 0xffff {
			fmt.Fprintf(&b, `\U%08x`, r)
		} else {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}
