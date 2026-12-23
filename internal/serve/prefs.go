package serve

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"openbin.ai/binny/internal/config"
)

// prefs is what BINNY Desktop starts with: the model picked last (shared with
// the terminal UI) and the numbers under Settings. 0 = never set.
type prefs struct {
	ProviderID    string `json:"providerId"`
	BaseURL       string `json:"baseURL"` // a detected local server, instead of providerId
	Model         string `json:"model"`
	ContextBudget int    `json:"contextBudget"`
	MaxTokens     int    `json:"maxTokens"`
}

const (
	minContextBudget, maxContextBudget = 4_000, 10_000_000
	minMaxTokens, maxMaxTokens         = 256, 32_768
)

// handlePrefs returns the saved preferences (GET) or saves the ones given
// (POST); fields left out keep their value.
func (s *server) handlePrefs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, _, err := config.Load()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := prefs{ProviderID: cfg.DefaultProvider, Model: cfg.DefaultModel,
			ContextBudget: cfg.Desktop.ContextBudget, MaxTokens: cfg.Desktop.MaxTokens}
		if cfg.Desktop.LocalURL != "" {
			out.BaseURL, out.Model = cfg.Desktop.LocalURL, cfg.Desktop.LocalModel
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var in prefs
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
			return
		}
		if err := s.withConfig(func(cfg *config.Config) error { return in.save(cfg) }); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
	}
}

func (in prefs) save(cfg *config.Config) error {
	if n := in.ContextBudget; n != 0 {
		if n < minContextBudget || n > maxContextBudget {
			return fmt.Errorf("the context window must be %d to %d tokens", minContextBudget, maxContextBudget)
		}
		cfg.Desktop.ContextBudget = n
	}
	if n := in.MaxTokens; n != 0 {
		if n < minMaxTokens || n > maxMaxTokens {
			return fmt.Errorf("the response limit must be %d to %d tokens", minMaxTokens, maxMaxTokens)
		}
		cfg.Desktop.MaxTokens = n
	}
	switch {
	case in.Model == "":
	case in.BaseURL != "":
		cfg.Desktop.LocalURL, cfg.Desktop.LocalModel = in.BaseURL, in.Model
	default:
		if cfg.Find(in.ProviderID) == nil {
			return fmt.Errorf("unknown provider %q", in.ProviderID)
		}
		cfg.DefaultProvider, cfg.DefaultModel = in.ProviderID, in.Model
		cfg.Desktop.LocalURL, cfg.Desktop.LocalModel = "", ""
	}
	return cfg.Save()
}
