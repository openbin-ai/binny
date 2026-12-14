package serve

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/sandbox"
)

// Dynamic analysis — RUNNING the sample under an emulator (QEMU, Renode) with
// GDB attached, or an APK in an Android guest with Frida — is off for every newly opened target. The analyst turns it
// on per target (/dynamic in the chat box); the level is never persisted.

func (s *server) dynamic() app.Dynamic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.curDyn
}

// setDynamic changes the level. The sample tools are rebuilt on next use so
// `emulate` sees it.
func (s *server) setDynamic(d app.Dynamic) {
	s.mu.Lock()
	s.curDyn = d
	s.curXReg = nil
	s.mu.Unlock()
}

func (s *server) dynamicStatus() map[string]any {
	d := s.dynamic()
	out := map[string]any{"level": string(d), "on": d != app.DynamicOff, "label": app.DynamicLabel(d), "image": sandbox.DynamicImage}
	if d != app.DynamicOff {
		if d == app.DynamicAndroid {
			// An Android run needs its own image and the host's KVM.
			out["image"] = sandbox.AndroidImage
			if err := sandbox.EnsureAndroidImage(context.Background()); err != nil {
				out["warning"] = err.Error()
			} else if err := sandbox.EnsureKVM(); err != nil {
				out["warning"] = err.Error()
			}
		} else if err := sandbox.EnsureDynamicImage(context.Background()); err != nil {
			out["warning"] = err.Error()
		}
		if s.samplePath() == "" {
			out["needsSample"] = true
		}
	}
	return out
}

// dynamicContext tells the agent whether `emulate` is usable right now.
func (s *server) dynamicContext() string {
	switch s.dynamic() {
	case app.DynamicEmulated:
		return " DYNAMIC ANALYSIS: on. `emulate` runs the sample under qemu-system or Renode with GDB attached (offline, one scripted run per call); qemu-user is not enabled (the analyst enables it with `/dynamic user`)."
	case app.DynamicAndroid:
		return " DYNAMIC ANALYSIS: on, Android included. On an APK, `frida` runs it in an Android guest with a Frida script loaded (offline, one scripted run per call); on a binary, `emulate` runs it under qemu-system or Renode with GDB attached."
	case app.DynamicUser:
		return " DYNAMIC ANALYSIS: on, qemu-user included. `emulate` runs the sample under qemu-user, qemu-system or Renode with GDB attached (offline, one scripted run per call)."
	}
	return " DYNAMIC ANALYSIS: off. `emulate` fails until the analyst types `/dynamic on` in the chat box (`frida`, on an APK, until `/dynamic android`); the sample is otherwise never run. Suggest it only when a run would settle something static analysis cannot."
}

func (s *server) handleDynamic(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.dynamicStatus())
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST")
		return
	}
	var in struct {
		Level string `json:"level"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return
	}
	d, ok := app.ParseDynamic(in.Level)
	if !ok {
		writeErr(w, http.StatusBadRequest, "level must be on, user, android or off")
		return
	}
	if d != app.DynamicOff && !s.hasTarget() {
		writeErr(w, http.StatusConflict, "nothing is open yet — open a binary first")
		return
	}
	s.setDynamic(d)
	writeJSON(w, http.StatusOK, s.dynamicStatus())
}
