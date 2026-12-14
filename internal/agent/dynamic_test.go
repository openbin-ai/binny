package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/sandbox"
	"openbin.ai/binny/internal/tools"
)

func dynSession(kind api.ProjectKind, mode app.Mode, d app.Dynamic) *app.Session {
	return &app.Session{Mode: mode, Dynamic: d, Project: &api.Project{ID: "p", Name: "fw.bin", Kind: kind}}
}

// The sample is only ever run after the analyst opts in, and qemu-user (where
// the container is the only boundary) needs a second opt-in for malware.
func TestDynamicGates(t *testing.T) {
	cases := []struct {
		mode    app.Mode
		level   app.Dynamic
		backend string
		blocked string // "" = allowed
	}{
		{app.ModeMalware, app.DynamicOff, sandbox.BackendQemuSystem, "dynamic analysis is off"},
		{app.ModeVuln, app.DynamicOff, sandbox.BackendRenode, "dynamic analysis is off"},
		{app.ModeMalware, app.DynamicEmulated, sandbox.BackendQemuSystem, ""},
		{app.ModeMalware, app.DynamicEmulated, sandbox.BackendRenode, ""},
		{app.ModeMalware, app.DynamicEmulated, sandbox.BackendQemuUser, "qemu-user is not enabled"},
		{app.ModeVuln, app.DynamicEmulated, sandbox.BackendQemuUser, ""},
		{app.ModeMalware, app.DynamicUser, sandbox.BackendQemuUser, ""},
		{app.ModeMalware, app.DynamicAndroid, sandbox.BackendQemuSystem, ""},
		{app.ModeMalware, app.DynamicAndroid, sandbox.BackendQemuUser, "qemu-user is not enabled"},
	}
	for _, c := range cases {
		got := dynamicBlocked(dynSession(api.KindBIN, c.mode, c.level), c.backend)
		if (c.blocked == "") != (got == "") || !strings.Contains(got, c.blocked) {
			t.Errorf("%s / %q / %s: got %q, want %q", c.mode, c.level, c.backend, got, c.blocked)
		}
	}
}

// `emulate` exists for binaries only, and with dynamic analysis off it fails
// before touching Docker or the sample, telling the model to ask.
func TestEmulateToolIsGated(t *testing.T) {
	reg := tools.NewRegistry()
	registerExtractionTools(reg, NewInvestigation(), dynSession(api.KindAPK, app.ModeMalware, app.DynamicUser), nil)
	if reg.Has(EmulateToolName) {
		t.Errorf("emulate must not exist for an APK project")
	}

	reg = tools.NewRegistry()
	sess := dynSession(api.KindBIN, app.ModeMalware, app.DynamicOff)
	registerExtractionTools(reg, NewInvestigation(), sess, nil)
	if !reg.Has(EmulateToolName) {
		t.Fatal("emulate should be registered for a BIN project")
	}
	in := json.RawMessage(`{"backend":"qemu-system","arch":"arm","qemu_args":["-M","virt","-kernel","/sample"],"gdb":"continue"}`)
	if out, _ := reg.Run(context.Background(), EmulateToolName, in); !strings.Contains(out, "dynamic analysis is off") || !strings.Contains(out, "/dynamic on") {
		t.Errorf("off: got %q", out)
	}

	// On: it gets past the gate; a script that shells out is refused, and a
	// valid one stops at the missing sample — never at running anything.
	sess.Dynamic = app.DynamicEmulated
	bad := json.RawMessage(`{"backend":"qemu-system","arch":"arm","qemu_args":["-M","virt"],"gdb":"shell /sample"}`)
	if out, _ := reg.Run(context.Background(), EmulateToolName, bad); !strings.Contains(out, "not allowed") {
		t.Errorf("shell in gdb script: got %q", out)
	}
	if out, _ := reg.Run(context.Background(), EmulateToolName, in); !strings.Contains(out, "no local sample attached") {
		t.Errorf("no sample: got %q", out)
	}
}

// Rig is a crew member that sits out — visibly, with the way to fix
// it — until dynamic analysis is on, and never joins an auto-assembled crew.
func TestRigRole(t *testing.T) {
	rig, ok := RoleByID("rig")
	if !ok || !rig.NeedsDynamic || !rig.NeedsSandbox {
		t.Fatalf("rig role: %+v", rig)
	}
	reg := tools.NewRegistry()
	fakeRead(reg, "get_metadata", "get_function")

	// An APK needs the Android level specifically.
	if why := cantRun(rig, dynSession(api.KindAPK, app.ModeMalware, app.DynamicUser), reg); why != AndroidOffMessage {
		t.Errorf("APK, no android level: %q", why)
	}
	if why := cantRun(rig, dynSession(api.KindAPK, app.ModeMalware, app.DynamicAndroid), reg); !strings.Contains(why, "no raw sample attached") {
		t.Errorf("APK, android on, no sample: %q", why)
	}
	if why := cantRun(rig, dynSession(api.KindBIN, app.ModeMalware, app.DynamicOff), reg); why != DynamicOffMessage {
		t.Errorf("off: %q", why)
	}
	if why := cantRun(rig, dynSession(api.KindBIN, app.ModeMalware, app.DynamicEmulated), reg); !strings.Contains(why, "no raw sample attached") {
		t.Errorf("on, no sample: %q", why)
	}

	for _, kind := range []api.ProjectKind{api.KindBIN, api.KindAPK} {
		objs, _ := DefaultObjectives(app.ModeMalware, kind)
		for _, st := range autoSteps(objs, kind, app.ModeMalware, true) {
			if st.RoleID == "rig" {
				t.Errorf("%s: Rig must not be auto-assembled: running the sample is opt-in per mission", kind)
			}
		}
	}

	view := rig.view(func() *tools.Registry {
		r := tools.NewRegistry()
		fakeRead(r, "get_function", EmulateToolName, "run", "decompile_sample", "set_verdict")
		return r
	}(), tools.NewRegistry())
	if !view.Has(EmulateToolName) || !view.Has("run") || view.Has("set_verdict") || view.Has("decompile_sample") {
		t.Errorf("rig's view: %v", view.Names())
	}
}

// `frida` exists for APKs only, and it runs nothing until the analyst has
// chosen /dynamic android specifically — the other levels do not cover it.
func TestFridaToolIsGated(t *testing.T) {
	reg := tools.NewRegistry()
	registerExtractionTools(reg, NewInvestigation(), dynSession(api.KindBIN, app.ModeMalware, app.DynamicAndroid), nil)
	if reg.Has(FridaToolName) {
		t.Errorf("frida must not exist for a BIN project")
	}
	in := json.RawMessage(`{"script":"Java.perform(function(){ send('x') })"}`)
	for _, level := range []app.Dynamic{app.DynamicOff, app.DynamicEmulated, app.DynamicUser} {
		reg = tools.NewRegistry()
		sess := dynSession(api.KindAPK, app.ModeMalware, level)
		registerExtractionTools(reg, NewInvestigation(), sess, nil)
		if !reg.Has(FridaToolName) {
			t.Fatal("frida should be registered for an APK project")
		}
		if out, _ := reg.Run(context.Background(), FridaToolName, in); !strings.Contains(out, "/dynamic android") {
			t.Errorf("level %q: frida should refuse and name /dynamic android, got %q", level, out)
		}
		if why := dynamicOffFor(sess); !strings.Contains(why, "/dynamic android") {
			t.Errorf("level %q: Rig should sit out an APK, got %q", level, why)
		}
	}
	if why := dynamicOffFor(dynSession(api.KindAPK, app.ModeMalware, app.DynamicAndroid)); why != "" {
		t.Errorf("Rig should work an APK at /dynamic android, got %q", why)
	}
	if why := dynamicOffFor(dynSession(api.KindBIN, app.ModeMalware, app.DynamicAndroid)); why != "" {
		t.Errorf("/dynamic android includes emulation of binaries, got %q", why)
	}
	// With the level on, a bad spec is still rejected before Docker is touched.
	reg = tools.NewRegistry()
	registerExtractionTools(reg, NewInvestigation(), dynSession(api.KindAPK, app.ModeMalware, app.DynamicAndroid), nil)
	if out, _ := reg.Run(context.Background(), FridaToolName, json.RawMessage(`{"script":"send(1)","inputs":["reboot"]}`)); !strings.Contains(out, "must start with one of") {
		t.Errorf("a bad input should be rejected, got %q", out)
	}
}
