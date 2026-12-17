package serve

import (
	"encoding/json"
	"io"
	"net/http"

	"openbin.ai/binny/internal/agent"
)

// Plugins (internal/plugin) in BINNY Desktop: /plugin in the chat box. GET
// lists them; POST {"args": ["on", "flipper"]} runs one /plugin command and
// returns its lines, plus `confirm` when the analyst has to agree first.

func (s *server) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if s.plugins == nil {
		writeErr(w, http.StatusServiceUnavailable, "plugins are unavailable")
		return
	}
	var in struct {
		Args []string `json:"args"`
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
			return
		}
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
		return
	}
	lines, confirm, err := s.plugins.Command(in.Args)
	agent.SyncPlugins(s.plugins)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "confirm": confirm})
}
