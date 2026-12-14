package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"openbin.ai/binny/internal/api"
	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/sandbox"
	"openbin.ai/binny/internal/tools"
)

// FridaToolName is the Android dynamic-analysis tool: one scripted run of the
// APK in an Android guest with a Frida script loaded.
const FridaToolName = "frida"

// AndroidOffMessage is what the tool (and a skipped crew step) says while the
// analyst hasn't turned Android runs on.
const AndroidOffMessage = "Android dynamic analysis is off — it RUNS the APK in an Android guest with Frida attached, so the analyst has to turn it on: /dynamic android"

// registerFridaTools adds `frida` for an APK project. Like `emulate` it is
// always registered and reads the session at call time, so /dynamic takes
// effect mid-run; until then it returns an error telling the model to ask.
func registerFridaTools(reg *tools.Registry, inv *Investigation, sess *app.Session, sb *sandboxHolder, trace TraceFunc) {
	reg.Add(&tools.Tool{
		Def: tools.Def(FridaToolName,
			"DYNAMIC analysis: run the APK in an Android guest with your Frida script loaded, and get back what the script reported. "+
				"One call is one scripted run from a cold start — a fresh Android 11 guest boots (x86_64, rooted, ARM libraries are translated), the APK is installed, "+
				"the app is launched with `script` loaded, your `inputs` are played, then everything is thrown away. Nothing carries over between calls, "+
				"so put the whole experiment in one script and re-run with a changed script to go further. Booting takes about a minute on top of `timeout_sec`. "+
				"Offline: the guest has no network — connections fail, so hook the code that builds a request (URL, body, key) rather than waiting for a response.\n"+
				"`script` is ordinary Frida JavaScript (Frida 16: `Java`, `Interceptor`, `Module`, `Memory` are built in). Report with `send(...)` or `console.log(...)`; "+
				"both land in frida.log. Wrap Java hooks in `Java.perform(function(){ ... })`, use class and method names from the decompiled code, "+
				"and name the overload when a method has several (`.overload('java.lang.String')`). Typical hooks: a decryption routine's return value, "+
				"`javax.crypto.Cipher.doFinal` / `SecretKeySpec.$init` for keys, `java.net.URL.$init` for endpoints, `dalvik.system.DexClassLoader.$init` for dropped code, "+
				"`android.telephony.SmsManager.sendTextMessage`, and the app's own checks (root, emulator, debugger) forced to return false. "+
				"Call `send('BINNY_DONE')` to end the run as soon as you have the answer instead of waiting out the clock.\n"+
				"`launch`: spawn (default) starts the app suspended so hooks are in place before any of its code runs; attach starts it normally and attaches afterwards "+
				"(for an app that dies when spawned) and misses start-up code.\n"+
				"`inputs` drive the app once it is running, one command per item, in order: `sleep 3`, `ui` (prints the screen's elements with tap coordinates — "+
				"run it in a first call to learn the layout), `tap X Y`, `swipe X1 Y1 X2 Y2`, `text hello`, `keyevent 66` (Enter; 4 = Back), "+
				"`start com.example/.SomeActivity`, `monkey 200` (random UI events), `shell <command>` (a root shell command in the guest, e.g. "+
				"`am broadcast -a android.intent.action.BOOT_COMPLETED -p <package>`, `am startservice ...`, `ls -la /data/data/<package>/files`). "+
				"Most behaviour needs a trigger: start the component the static analysis pointed at, or send the broadcast its receiver waits for.\n"+
				"Hooks in ARM-only native libraries are unreliable (the code is translated); Java-level hooks are not affected. "+
				"A run in which a hook never fired proves nothing either way. Full logs (frida.log, logcat.log, android.log) are kept under dyn/run-NNN in the workspace; cite that run directory as evidence.",
			tools.Obj(map[string]any{
				"script":  tools.StrProp("the Frida script (JavaScript) loaded into the app"),
				"inputs":  tools.ArrProp("commands that drive the app once it runs, in order: sleep N | ui | tap X Y | swipe X1 Y1 X2 Y2 | text S | keyevent K | start PKG/.Activity | monkey N | shell CMD"),
				"launch":  tools.StrProp("spawn (default) | attach"),
				"target":  tools.StrProp("the APK to install: /sample (default) or an APK under /work, e.g. a payload the sample dropped"),
				"package": tools.StrProp("the package to hook; default is whatever the APK installs"),
				"timeout_sec": map[string]any{"type": "integer",
					"description": fmt.Sprintf("how long the app runs with the script loaded (default %d, max %d)", sandbox.DefaultFridaSeconds, sandbox.MaxFridaSeconds)},
			}, "script")),
		Handler: func(ctx context.Context, input json.RawMessage) (string, error) {
			var a struct {
				Script     string   `json:"script"`
				Inputs     []string `json:"inputs"`
				Launch     string   `json:"launch"`
				Target     string   `json:"target"`
				Package    string   `json:"package"`
				TimeoutSec int      `json:"timeout_sec"`
			}
			if err := json.Unmarshal(input, &a); err != nil {
				return "", err
			}
			if why := androidBlocked(sess); why != "" {
				return "", fmt.Errorf("%s", why)
			}
			spec := sandbox.FridaSpec{Target: a.Target, Package: a.Package, Script: a.Script, Launch: a.Launch, Inputs: a.Inputs, Seconds: a.TimeoutSec}
			if err := spec.Validate(); err != nil {
				return "", err
			}
			s, err := sb.get()
			if err != nil {
				return "", err
			}
			if err := sandbox.EnsureAndroidImage(ctx); err != nil {
				return "", err
			}
			if err := sandbox.EnsureKVM(); err != nil {
				return "", err
			}
			trace.emit("emu", "", "starting Android run (Frida) — script:")
			trace.emit("emu", "  (frida) ", spec.Script)
			var live func(file, line string)
			if trace != nil {
				live = func(file, line string) { trace("emu", strings.TrimSuffix(file, ".log")+" | "+line) }
			}
			start := time.Now()
			res, runDir, err := s.Frida(ctx, spec, live)
			if err != nil {
				trace.emit("emu", "", "run failed: "+err.Error())
				return "", err
			}
			trace.emit("emu", "", fmt.Sprintf("run finished in %s — logs kept in %s", time.Since(start).Round(10*time.Millisecond), runDir))
			for _, f := range []struct{ name, desc string }{
				{"frida.js", "Frida script of an Android run"},
				{"frida.log", "what the Frida script reported in an Android run"},
				{"android.log", "timeline and inputs of an Android run"},
			} {
				if data, err := s.ReadArtifact(runDir + "/" + f.name); err == nil && len(data) > 0 {
					inv.AddArtifact(Artifact{Path: runDir + "/" + f.name, Kind: "other",
						Description: fmt.Sprintf("%s (%s)", f.desc, runDir), Bytes: data})
				}
			}
			return formatFrida(res, runDir), nil
		},
	})
}

// androidBlocked returns why an Android run may not happen in this session
// ("" = it may): the analyst must have chosen /dynamic android, which is off
// at the start of every session.
func androidBlocked(sess *app.Session) string {
	if sess.Dynamic == app.DynamicAndroid {
		return ""
	}
	return AndroidOffMessage + ". Ask the analyst; do not work around it."
}

// dynamicOffFor returns why a role that runs the sample cannot work in this
// session ("" = it can): an APK needs /dynamic android, anything else any
// level but off.
func dynamicOffFor(sess *app.Session) string {
	if sess.Project != nil && sess.Project.Kind == api.KindAPK {
		if sess.Dynamic != app.DynamicAndroid {
			return AndroidOffMessage
		}
		return ""
	}
	if sess.Dynamic == app.DynamicOff {
		return DynamicOffMessage
	}
	return ""
}

// formatFrida renders a run for the model: where the logs are, how it ended,
// then the driver's output (timeline, script output, the app's logcat lines).
func formatFrida(r *sandbox.RunResult, runDir string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "run: %s (android, frida) — full logs in that workspace directory\n", runDir)
	out := strings.TrimRight(r.Stdout, "\n")
	switch {
	case r.TimedOut:
		b.WriteString("TIMED OUT: the container was killed. Logs written before that are in the run directory.\n")
	case r.ExitCode < 0:
		b.WriteString("The run was stopped before it finished; the container was killed.\n")
	case r.ExitCode != 0:
		fmt.Fprintf(&b, "driver exit=%d\n", r.ExitCode)
	case strings.HasPrefix(out, "status=ok") && !strings.Contains(out, "--- frida.log"):
		b.WriteString("The app ran but the script reported NOTHING: no hook fired and nothing was sent. " +
			"Check the class and method names against the decompiled code, and whether the code path needs a trigger (an input, a broadcast, a component start).\n")
	}
	if out != "" {
		b.WriteString(truncateStr(out, 16000))
		b.WriteByte('\n')
	}
	if s := strings.TrimSpace(r.Stderr); s != "" {
		b.WriteString("stderr:\n" + truncateStr(s, 2000) + "\n")
	}
	return b.String()
}
