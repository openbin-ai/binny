package serve

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"openbin.ai/binny/internal/agent"
	"openbin.ai/binny/internal/plugin"
)

// Plugins (internal/plugin) in BINNY Desktop: /plugin in the chat box and the
// Plugins window. GET lists them; POST {"args": ["on", "flipper"]} runs one
// /plugin command and returns its lines, plus `confirm` when the analyst has
// to agree first.

// pluginDTO is one installed plugin as the Plugins window shows it. Every
// text field is the plugin author's: the page shows it as text, never markup.
type pluginDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Author      string `json:"author,omitempty"`
	Description string `json:"description"`
	State       string `json:"state"` // on, off, changed, broken
	Error       string `json:"error,omitempty"`
	Member      string `json:"member,omitempty"` // @id of its crew member
	Icon        string `json:"icon,omitempty"`   // URL; "" = none
	CustomIcon  bool   `json:"customIcon,omitempty"`
	Plugged     *bool  `json:"plugged,omitempty"` // nil = it names no device
}

func (s *server) pluginList() []pluginDTO {
	all, err := s.plugins.Store.List()
	if err != nil {
		return nil
	}
	out := []pluginDTO{}
	for _, p := range all {
		d := pluginDTO{ID: p.ID, Name: p.Name, Version: p.Version, Author: p.Author, Description: p.Description, State: "off"}
		switch {
		case p.Err != nil:
			d.State, d.Error, d.Name = "broken", p.Err.Error(), p.ID
		case p.Enabled:
			d.State = "on"
		case p.Changed:
			d.State = "changed"
		}
		if p.Agent != nil {
			d.Member = p.Agent.ID
		}
		if p.Err == nil {
			if names, known := p.Connected(); known {
				in := len(names) > 0
				d.Plugged = &in
			}
		}
		d.Icon, d.CustomIcon = s.pluginIconURL(p)
		out = append(out, d)
	}
	return out
}

// pluginIconURL is where the page loads a plugin's icon; the stamp changes
// with the picture, so a new one shows at once.
func (s *server) pluginIconURL(p plugin.Plugin) (string, bool) {
	stamp, custom := s.plugins.Store.IconStamp(p)
	if stamp == "" {
		return "", false
	}
	return "/api/plugins/icon?id=" + p.ID + "&v=" + stamp, custom
}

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
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "confirm": confirm, "plugins": s.pluginList()})
}

// handlePluginIcon serves a plugin's icon (GET), puts the analyst's own picture
// in its place (POST, the image as the body), or goes back to the one the
// plugin ships (DELETE).
func (s *server) handlePluginIcon(w http.ResponseWriter, r *http.Request) {
	if s.plugins == nil {
		writeErr(w, http.StatusServiceUnavailable, "plugins are unavailable")
		return
	}
	id := r.URL.Query().Get("id")
	switch r.Method {
	case http.MethodGet:
		data, mime, _, err := s.plugins.Store.Icon(id)
		if errors.Is(err, plugin.ErrNoIcon) {
			writeErr(w, http.StatusNotFound, "no icon")
			return
		}
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		w.Header().Set("Content-Type", mime)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable") // the URL carries the stamp
		_, _ = w.Write(data)
		return
	case http.MethodPost:
		data, err := io.ReadAll(io.LimitReader(r.Body, plugin.MaxIconBytes+1))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.plugins.Store.SetIcon(id, data); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case http.MethodDelete:
		if err := s.plugins.Store.ResetIcon(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	default:
		writeErr(w, http.StatusMethodNotAllowed, "GET, POST or DELETE")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": s.pluginList()})
}
