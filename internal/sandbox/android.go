package sandbox

// DYNAMIC tier, Android: run an APK in an Android guest with Frida attached.
//
// Like an emulation run (dynamic.go) a Frida run is SCRIPTED and cold: one
// container boots a fresh Android guest (the Android Emulator, a KVM virtual
// machine), starts frida-server in it, installs the APK, launches it with the
// caller's Frida script loaded, plays the scripted inputs, collects what the
// script reported, and is thrown away. Each run is reproducible from the files
// it leaves in its run directory (/work/dyn/run-NNN: android_run.py, run.json,
// frida.js, android.log, frida.log, logcat.log).
//
// Safety posture:
//
//   - The APK only ever runs inside the guest — a virtual machine, so its
//     kernel is not the host's. The Frida script runs inside the guest too.
//   - The container keeps every hardening flag of the other tiers (offline,
//     non-root, read-only rootfs, no capabilities). What it adds is /dev/kvm:
//     the guest needs hardware virtualisation, and that hands the container
//     the host's KVM interface. Hence the separate opt-in (/dynamic android).
//   - Nothing the caller supplies reaches a shell in the container: the run is
//     described by a JSON file read by a fixed driver. `inputs` are commands
//     for the GUEST.
//   - The guest's disks live on an anonymous volume that is deleted with the
//     container; the workspace is read-only apart from the run directory.

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// AndroidImage is the Android sandbox image: the Android Emulator, an Android
// system image, frida-server and the frida Python bindings. Built locally from
// binny/sandbox/android (it cannot be redistributed — see the Dockerfile).
const AndroidImage = "openbin/binny-android:1"

// DefaultFridaSeconds is how long the app runs with the script loaded when the
// caller sets no budget; MaxFridaSeconds caps it. androidBootSeconds is the
// separate allowance for the guest to boot.
const (
	DefaultFridaSeconds = 60
	MaxFridaSeconds     = 540
	androidBootSeconds  = 240
)

// How the app is started.
const (
	LaunchSpawn  = "spawn"  // Frida starts the app suspended: hooks are in place before any app code runs
	LaunchAttach = "attach" // the app is started normally, then Frida attaches (misses start-up code)
)

//go:embed android_run.py
var androidDriver string

var (
	packageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	// The verbs an input line may start with (see android_run.py: play).
	inputVerbs = map[string]bool{"sleep": true, "tap": true, "swipe": true, "text": true, "keyevent": true,
		"start": true, "monkey": true, "ui": true, "shell": true}
)

// FridaSpec describes one scripted Frida run.
type FridaSpec struct {
	// Target is the container path of the APK: /sample (the default) or a
	// file under /work (e.g. a payload APK dropped by the sample).
	Target string
	// Package is the app to hook. Empty = whatever the APK installs.
	Package string
	// Script is the Frida script (JavaScript) loaded into the app.
	Script string
	// Launch is LaunchSpawn (default) or LaunchAttach.
	Launch string
	// Inputs drive the app once it is running, one per line: tap/swipe/text/
	// keyevent, sleep, ui (dump the screen), start, monkey, shell.
	Inputs []string
	// Seconds bounds the run once the app is started (DefaultFridaSeconds when 0).
	Seconds int
}

func (f FridaSpec) seconds() int {
	switch {
	case f.Seconds <= 0:
		return DefaultFridaSeconds
	case f.Seconds > MaxFridaSeconds:
		return MaxFridaSeconds
	}
	return f.Seconds
}

func (f FridaSpec) target() string {
	if strings.TrimSpace(f.Target) == "" {
		return "/sample"
	}
	return path.Clean(f.Target)
}

func (f FridaSpec) launch() string {
	if strings.TrimSpace(f.Launch) == "" {
		return LaunchSpawn
	}
	return strings.ToLower(strings.TrimSpace(f.Launch))
}

// Validate rejects a spec that is incomplete or reaches outside what a run is
// allowed to touch. The messages are written for the model to act on.
func (f FridaSpec) Validate() error {
	if strings.TrimSpace(f.Script) == "" {
		return fmt.Errorf("script is empty — give the Frida script (JavaScript) to load into the app, e.g. Java.perform(function(){ ... send(...) })")
	}
	if t := f.target(); t != "/sample" && !strings.HasPrefix(t, "/work/") {
		return fmt.Errorf("target %q must be /sample or an APK under /work", f.Target)
	}
	if p := strings.TrimSpace(f.Package); p != "" && !packageRE.MatchString(p) {
		return fmt.Errorf("package %q is not an Android package name (like com.example.app)", f.Package)
	}
	if l := f.launch(); l != LaunchSpawn && l != LaunchAttach {
		return fmt.Errorf("launch %q must be %s or %s", f.Launch, LaunchSpawn, LaunchAttach)
	}
	if len(f.Inputs) > 200 {
		return fmt.Errorf("too many inputs (%d) — at most 200 per run", len(f.Inputs))
	}
	for i, in := range f.Inputs {
		verb := strings.Fields(in + " ")
		if len(verb) == 0 || !inputVerbs[verb[0]] {
			return fmt.Errorf("input %d (%q) must start with one of: sleep, tap, swipe, text, keyevent, ui, start, monkey, shell", i+1, in)
		}
		if strings.ContainsAny(in, "\n\r") {
			return fmt.Errorf("input %d spans several lines — one command per input", i+1)
		}
	}
	return nil
}

// Files returns the files a run needs in its run directory.
func (f FridaSpec) Files() map[string]string {
	spec, _ := json.MarshalIndent(map[string]any{
		"target":       f.target(),
		"package":      strings.TrimSpace(f.Package),
		"launch":       f.launch(),
		"inputs":       f.Inputs,
		"seconds":      f.seconds(),
		"boot_seconds": androidBootSeconds,
		"ram_mb":       3072,
		"cores":        4,
	}, "", "  ")
	return map[string]string{
		"android_run.py": androidDriver,
		"run.json":       string(spec) + "\n",
		"frida.js":       strings.TrimRight(f.Script, "\n") + "\n",
	}
}

// Frida performs one scripted run and returns the driver's output (the run's
// timeline, what the script reported, the app's logcat lines) plus the
// workspace-relative run directory holding the full logs. onLine, when set, is
// called with each log line as the run writes it.
func (s *Sandbox) Frida(ctx context.Context, spec FridaSpec, onLine func(file, line string)) (*RunResult, string, error) {
	if err := spec.Validate(); err != nil {
		return nil, "", err
	}
	rel, err := s.NextRunDir()
	if err != nil {
		return nil, "", err
	}
	runDir := "/work/" + rel
	for name, content := range spec.Files() {
		if err := s.WriteFile(rel+"/"+name, content); err != nil {
			return nil, rel, err
		}
	}
	hostRun := filepath.Join(s.workDir, filepath.FromSlash(rel))
	stopTail := func() {}
	if onLine != nil {
		stopTail = tailLogs(hostRun, []string{"android.log", "frida.log"}, onLine)
	}
	cs := containerSpec{
		image: AndroidImage,
		mounts: []string{
			s.workDir + ":/work:ro",
			hostRun + ":" + runDir + ":rw",
			s.samplePath + ":/sample:ro",
		},
		memory:  "6g", // 3g guest RAM plus the emulator's own
		cpus:    "4",
		name:    "binny-android-" + randHex(6),
		devices: []string{"/dev/kvm"},
		volumes: []string{"/avd"}, // the guest's disks: too big for the tmpfs, gone with the container
	}
	if gid := kvmGroup(); gid != "" {
		cs.groups = []string{gid}
	}
	res, err := s.runContainer(ctx, cs, "python3 "+shQuote(runDir+"/android_run.py"),
		// Outer limit: boot + the run + room to install, collect and shut down.
		time.Duration(androidBootSeconds+spec.seconds()+90)*time.Second)
	stopTail()
	return res, rel, err
}

// EnsureAndroidImage checks the Android sandbox image is available locally.
func EnsureAndroidImage(ctx context.Context) error {
	c := exec.CommandContext(ctx, "docker", "image", "inspect", AndroidImage)
	if err := c.Run(); err != nil {
		return fmt.Errorf("Android sandbox image %s not found — build it (a few GB; it cannot be shipped prebuilt): docker build -t %s binny/sandbox/android", AndroidImage, AndroidImage)
	}
	return nil
}

// EnsureKVM checks the host can run the Android guest at all: the emulator
// needs hardware virtualisation, which on Linux is /dev/kvm.
func EnsureKVM() error {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("this machine has no /dev/kvm — the Android guest needs hardware virtualisation (a Linux host with KVM; enable VT-x/AMD-V in the firmware, or nested virtualisation in a VM)")
		}
		return fmt.Errorf("/dev/kvm is not usable by this user (%v) — add yourself to the kvm group: sudo usermod -aG kvm $USER, then log in again", err)
	}
	f.Close()
	return nil
}
