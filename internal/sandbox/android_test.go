package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFridaSpecValidate(t *testing.T) {
	js := "Java.perform(function(){ send('hi') })"
	cases := []struct {
		name string
		spec FridaSpec
		want string // "" = valid
	}{
		{"minimal", FridaSpec{Script: js}, ""},
		{"work apk", FridaSpec{Script: js, Target: "/work/apk/assets/payload.apk", Package: "com.evil.payload", Launch: "attach"}, ""},
		{"inputs", FridaSpec{Script: js, Inputs: []string{"sleep 2", "ui", "tap 540 1200", "text hello world", "shell am broadcast -a x.Y"}}, ""},
		{"no script", FridaSpec{}, "script is empty"},
		{"outside", FridaSpec{Script: js, Target: "/etc/passwd"}, "must be /sample or an APK under /work"},
		{"escape", FridaSpec{Script: js, Target: "/work/../etc/passwd"}, "must be /sample or an APK under /work"},
		{"bad package", FridaSpec{Script: js, Package: "com.x; rm -rf /"}, "not an Android package name"},
		{"bad launch", FridaSpec{Script: js, Launch: "inject"}, "must be spawn or attach"},
		{"bad input", FridaSpec{Script: js, Inputs: []string{"reboot"}}, "must start with one of"},
		{"multiline input", FridaSpec{Script: js, Inputs: []string{"shell ls\nrm x"}}, "one command per input"},
	}
	for _, c := range cases {
		err := c.spec.Validate()
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want an error containing %q", c.name, err, c.want)
		}
	}
}

// The run is described by data files read by a fixed driver: nothing the
// caller supplies is ever part of a command line in the container.
func TestFridaFiles(t *testing.T) {
	spec := FridaSpec{Script: "send(1)", Inputs: []string{"shell echo '$(id)' \"; reboot"}, Seconds: 100000}
	f := spec.Files()
	for _, name := range []string{"android_run.py", "run.json", "frida.js"} {
		if f[name] == "" {
			t.Fatalf("missing %s", name)
		}
	}
	var got struct {
		Target, Launch string
		Inputs         []string
		Seconds        int
	}
	if err := json.Unmarshal([]byte(f["run.json"]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Target != "/sample" || got.Launch != LaunchSpawn || got.Seconds != MaxFridaSeconds || len(got.Inputs) != 1 || got.Inputs[0] != spec.Inputs[0] {
		t.Errorf("run.json = %+v", got)
	}
	if strings.Contains(f["android_run.py"], "reboot") || !strings.Contains(f["android_run.py"], `json.load(open("run.json"))`) {
		t.Errorf("the driver must be fixed and read its inputs from run.json")
	}
	// The whole run has to fit under the container's outer limit.
	if limit := androidBootSeconds + MaxFridaSeconds + 90; limit > int(MaxRunTimeout.Seconds()) {
		t.Errorf("an Android run may take %ds, over MaxRunTimeout", limit)
	}
}

// End to end against the real image and a real APK (any harmless app with a
// launcher activity). Needs Docker, the Android image and /dev/kvm; takes a
// minute or two.
//
// BINNY_ANDROID_TEST_APK=/path/to/app.apk go test ./internal/sandbox -run FridaEndToEnd -v -timeout 20m
func TestFridaEndToEnd(t *testing.T) {
	apk := os.Getenv("BINNY_ANDROID_TEST_APK")
	if apk == "" {
		t.Skip("set BINNY_ANDROID_TEST_APK to run the Android end-to-end test")
	}
	if err := EnsureAndroidImage(context.Background()); err != nil {
		t.Skip(err)
	}
	if err := EnsureKVM(); err != nil {
		t.Skip(err)
	}
	sb, err := New(apk, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, spec FridaSpec) string {
		t.Helper()
		var live []string
		res, rel, err := sb.Frida(context.Background(), spec, func(file, line string) { live = append(live, file+": "+line) })
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("run %s exit=%d timedOut=%v\n%s\n%s", rel, res.ExitCode, res.TimedOut, res.Stdout, res.Stderr)
		if _, err := sb.ReadArtifact(rel + "/frida.js"); err != nil {
			t.Errorf("frida.js not kept in the run directory: %v", err)
		}
		if len(live) == 0 {
			t.Errorf("nothing was streamed live")
		}
		return res.Stdout
	}

	// A Java hook that fires on any app (every Activity goes through onCreate),
	// reported with send(); console.log; the UI dump; a guest shell command.
	t.Run("spawn", func(t *testing.T) {
		out := run(t, FridaSpec{
			Script: `Java.perform(function () {
  var Activity = Java.use("android.app.Activity");
  Activity.onCreate.overload("android.os.Bundle").implementation = function (b) {
    send({hook: "Activity.onCreate", cls: this.getClass().getName()});
    return this.onCreate(b);
  };
  console.log("hooks installed in " + Java.use("android.app.ActivityThread").currentPackageName());
});`,
			Inputs:  []string{"sleep 6", "ui", "shell id -u"},
			Seconds: 25,
		})
		for _, want := range []string{"status=ok", "guest booted", "installed ", "hooks installed in ", `"hook": "Activity.onCreate"`, "input> ui", "\n0\n"} {
			if !strings.Contains(out, want) {
				t.Errorf("output is missing %q", want)
			}
		}
	})

	// The script can end the run early, and attach mode works.
	t.Run("attach, done early", func(t *testing.T) {
		out := run(t, FridaSpec{
			Launch:  LaunchAttach,
			Script:  `Java.perform(function () { send("pid " + Process.id + " arch " + Process.arch); send("BINNY_DONE"); });`,
			Seconds: 120,
		})
		for _, want := range []string{"status=ok", "(attach)", " arch ", "BINNY_DONE"} {
			if !strings.Contains(out, want) {
				t.Errorf("output is missing %q", want)
			}
		}
		if strings.Contains(out, "time budget") {
			t.Errorf("BINNY_DONE should have ended the run before the time budget")
		}
	})

	// A script error is reported, not swallowed.
	t.Run("script error", func(t *testing.T) {
		out := run(t, FridaSpec{Script: `Java.perform(function () { Java.use("com.does.not.Exist"); });`, Seconds: 8})
		if !strings.Contains(out, "SCRIPT ERROR") || !strings.Contains(out, "com.does.not.Exist") {
			t.Errorf("the script's error was not reported")
		}
	})
}
