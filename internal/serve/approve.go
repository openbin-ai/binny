package serve

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"openbin.ai/binny/internal/plugin"
)

// Plugin tools that write or transmit ask before every call. The tool call
// waits here while the page shows the request (GET /api/plugins/approvals,
// which the page polls) and the analyst answers it (POST {"id", "allow"}).

// approvalWait is how long a question stays open. Past it the answer is no:
// an old question mustn't start a transmission when someone finds it later.
const approvalWait = 5 * time.Minute

type approval struct {
	ID string `json:"id"`
	plugin.Request
	Title  string `json:"title"`
	answer chan bool
}

// approvals are the questions open now, oldest first.
type approvals struct {
	mu   sync.Mutex
	open []*approval
}

// ask is the plugin.Approver of BINNY Desktop.
func (s *server) ask(ctx context.Context, r plugin.Request) (bool, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return false, err
	}
	a := &approval{ID: hex.EncodeToString(raw[:]), Request: r, Title: r.Title(), answer: make(chan bool, 1)}
	s.approvals.mu.Lock()
	s.approvals.open = append(s.approvals.open, a)
	s.approvals.mu.Unlock()
	defer s.approvals.take(a.ID)

	ctx, cancel := context.WithTimeout(ctx, approvalWait)
	defer cancel()
	remind := time.NewTicker(10 * time.Second) // an idle stream gets cut
	defer remind.Stop()
	s.emitProgress("Waiting for your answer: " + r.Title())
	for {
		select {
		case ok := <-a.answer:
			return ok, nil
		case <-ctx.Done():
			return false, ctx.Err()
		case <-remind.C:
			s.emitProgress("Waiting for your answer: " + r.Title())
		}
	}
}

// take removes a question and returns it; nil if it is no longer open. Only
// the caller that gets it may answer it.
func (q *approvals) take(id string) *approval {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, a := range q.open {
		if a.ID == id {
			q.open = append(q.open[:i:i], q.open[i+1:]...)
			return a
		}
	}
	return nil
}

func (s *server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.approvals.mu.Lock()
		list := append([]*approval{}, s.approvals.open...)
		s.approvals.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
	case http.MethodPost:
		var in struct {
			ID    string `json:"id"`
			Allow bool   `json:"allow"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
			return
		}
		a := s.approvals.take(in.ID)
		if a == nil {
			writeErr(w, http.StatusGone, "That question is no longer open: it was answered, stopped or timed out.")
			return
		}
		a.answer <- in.Allow
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}
