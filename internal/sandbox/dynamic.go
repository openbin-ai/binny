package sandbox

// DYNAMIC tier: run the sample under an emulator with GDB attached.
//
// A run is SCRIPTED, not interactive: the caller describes the emulator and
// hands over a GDB command script; one container boots the emulator, GDB
// attaches, runs the script, and everything is torn down. Each run is
// reproducible from the files it leaves in its run directory
// (/work/dyn/run-NNN: driver.sh, gdb.cmd, gdb.log, console.log).
//
// Safety posture, on top of the static tier's hardening:
//
//   - The sample is never executed natively. The command line is BUILT here
//     from structured fields (every value shell-quoted); the caller cannot
//     supply a shell command, and the GDB script may not shell out, run
//     Python, or `run` the file.
//   - The workspace is mounted READ-ONLY; only this run's directory is
//     writable, so a detonated program cannot damage earlier artifacts.
//   - The container is named and killed on timeout or cancel — a runaway
//     emulator does not outlive the tool call.
//   - qemu-user is NOT an isolation boundary: the guest's syscalls are passed
//     to the container's kernel, so for that backend the container alone is
//     the boundary. qemu-system and Renode emulate the whole machine. Callers
//     decide which backends a session may use (see agent.registerDynamicTools).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DynamicImage is the dynamic-analysis image: qemu-user, qemu-system,
// gdb-multiarch, Renode and cross libcs. Built from binny/sandbox/dynamic.
const DynamicImage = "openbin/binny-dynamic:1"

// Emulation backends.
const (
	BackendQemuUser   = "qemu-user"
	BackendQemuSystem = "qemu-system"
	BackendRenode     = "renode"
)

// DefaultEmuSeconds is how long the GDB script may run when the caller sets
// no budget; MaxEmuSeconds caps it.
const (
	DefaultEmuSeconds = 60
	MaxEmuSeconds     = 600
)

// qemu-user binaries (qemu-<arch>) and qemu-system binaries
// (qemu-system-<arch>) the image ships.
var (
	userArchs = map[string]bool{
		"arm": true, "armeb": true, "aarch64": true, "aarch64_be": true,
		"mips": true, "mipsel": true, "mips64": true, "mips64el": true, "mipsn32": true, "mipsn32el": true,
		"ppc": true, "ppc64": true, "ppc64le": true, "riscv32": true, "riscv64": true,
		"i386": true, "x86_64": true, "sh4": true, "sh4eb": true, "sparc": true, "sparc64": true,
		"m68k": true, "s390x": true, "xtensa": true, "xtensaeb": true, "microblaze": true, "microblazeel": true,
	}
	systemArchs = map[string]bool{
		"arm": true, "aarch64": true, "mips": true, "mipsel": true, "mips64": true, "mips64el": true,
		"ppc": true, "ppc64": true, "riscv32": true, "riscv64": true, "i386": true, "x86_64": true,
		"sh4": true, "sh4eb": true, "sparc": true, "sparc64": true, "m68k": true, "xtensa": true,
		"xtensaeb": true, "microblaze": true, "microblazeel": true, "avr": true, "rx": true, "tricore": true,
	}
)

// qemu-system options BINNY sets itself (debug stub, console capture, no
// network, no display) or that reach outside the emulated machine.
var reservedQemuArgs = map[string]bool{
	"-s": true, "-S": true, "-gdb": true, "-serial": true, "-monitor": true, "-qmp": true, "-qmp-pretty": true,
	"-chardev": true, "-display": true, "-nographic": true, "-vnc": true, "-spice": true, "-daemonize": true,
	"-nic": true, "-net": true, "-netdev": true, "-virtfs": true, "-fsdev": true, "-enable-kvm": true,
	"-pidfile": true, "-D": true, "-incoming": true,
}

// GDB commands a script may not use: anything that leaves GDB (shell, Python,
// Guile, pipes, sourced files) or starts the file natively instead of talking
// to the emulator's stub.
//
// Besides the commands themselves, everything that runs ANOTHER command from
// its arguments is denied or scanned, or it would launder a denied one:
// `alias x = shell`, `with confirm off -- shell ...`, `server shell ...`,
// `interpreter-exec console "shell ..."`, `thread apply all shell ...`.
var (
	// Single characters GDB resolves to a denied command (`r` = run, `w` =
	// with). Longer abbreviations are covered by the prefix rule in gdbDenied.
	deniedGDBExact = map[string]bool{"!": true, "|": true, "r": true, "w": true}
	deniedGDBLong  = []string{"shell", "python", "python-interactive", "guile", "guile-repl", "pipe", "source",
		"run", "start", "starti", "attach", "target", "eval", "make", "edit", "compile",
		"alias", "with", "server", "interpreter-exec", "new-ui"}
	// Commands that run the rest of their line as a command once per thread
	// or frame; every word after them is checked.
	applyGDB = []string{"thread", "frame", "taas", "faas", "tfaas"}
)

// gdbDenied reports whether a command word names a denied command. GDB accepts
// any unambiguous prefix (`ru` runs, `at` attaches, `so` sources), so every
// prefix of two or more characters is denied; none of them is a command a
// script needs.
func gdbDenied(word string) bool {
	if deniedGDBExact[word] {
		return true
	}
	if len(word) < 2 {
		return false
	}
	for _, long := range deniedGDBLong {
		if strings.HasPrefix(long, word) {
			return true
		}
	}
	return false
}

// EmuSpec describes one scripted emulation run.
type EmuSpec struct {
	Backend string // BackendQemuUser | BackendQemuSystem | BackendRenode
	Arch    string // qemu-user / qemu-system architecture, e.g. "arm", "mipsel"

	// Target is the container path of the program or image: /sample (the
	// default) or a file under /work (e.g. a binary carved out of firmware).
	Target string

	// qemu-user
	Args      []string // the program's arguments
	Env       []string // KEY=VALUE for the program
	Sysroot   string   // -L: where the program's loader and libraries live (under /work or /usr)
	StdinFile string   // file under /work fed to the program's stdin ("" = empty stdin)

	// qemu-system: machine, memory and how the image is loaded (-M, -cpu, -m,
	// -kernel, -bios, -device loader,..., -drive ...).
	QemuArgs []string

	// Renode: the .resc script that creates the machine and loads the image.
	Resc string

	// GDB is the command script run once GDB is attached to the stopped
	// target: breakpoints, continue, register and memory dumps.
	GDB string

	// Seconds bounds the GDB script (DefaultEmuSeconds when 0).
	Seconds int
}

// gdbPort is where each backend's GDB server listens (loopback only — the
// container has no other interface).
func (e EmuSpec) gdbPort() int {
	if e.Backend == BackendRenode {
		return 3333
	}
	return 1234
}

// seconds is the effective GDB budget.
func (e EmuSpec) seconds() int {
	switch {
	case e.Seconds <= 0:
		return DefaultEmuSeconds
	case e.Seconds > MaxEmuSeconds:
		return MaxEmuSeconds
	}
	return e.Seconds
}

// target is the effective target path.
func (e EmuSpec) target() string {
	if strings.TrimSpace(e.Target) == "" {
		return "/sample"
	}
	return path.Clean(e.Target)
}

// Validate rejects a spec that is incomplete or reaches outside what a run is
// allowed to touch. The messages are written for the model to act on.
func (e EmuSpec) Validate() error {
	if strings.TrimSpace(e.GDB) == "" {
		return fmt.Errorf("gdb is empty — give the GDB commands to run once attached (breakpoints, continue, info registers, x/...)")
	}
	if err := CheckGDBScript(e.GDB); err != nil {
		return err
	}
	if t := e.target(); t != "/sample" && !strings.HasPrefix(t, "/work/") {
		return fmt.Errorf("target %q must be /sample or a file under /work", e.Target)
	}
	switch e.Backend {
	case BackendQemuUser:
		if !userArchs[e.Arch] {
			return fmt.Errorf("qemu-user has no arch %q — one of: %s", e.Arch, archList(userArchs))
		}
		if s := strings.TrimSpace(e.Sysroot); s != "" {
			c := path.Clean(s)
			if !strings.HasPrefix(c, "/work/") && !strings.HasPrefix(c, "/usr/") {
				return fmt.Errorf("sysroot %q must be under /work (a carved firmware root) or /usr (a bundled cross libc, e.g. /usr/arm-linux-gnueabihf)", e.Sysroot)
			}
		}
		if s := strings.TrimSpace(e.StdinFile); s != "" && !strings.HasPrefix(path.Clean(s), "/work/") {
			return fmt.Errorf("stdin_file %q must be a file under /work", e.StdinFile)
		}
		for _, kv := range e.Env {
			if i := strings.IndexByte(kv, '='); i <= 0 {
				return fmt.Errorf("env entry %q is not KEY=VALUE", kv)
			}
		}
	case BackendQemuSystem:
		if !systemArchs[e.Arch] {
			return fmt.Errorf("qemu-system has no arch %q — one of: %s", e.Arch, archList(systemArchs))
		}
		if len(e.QemuArgs) == 0 {
			return fmt.Errorf("qemu_args is empty — give at least the machine and how the image loads, e.g. [\"-M\",\"virt\",\"-kernel\",\"/sample\"]")
		}
		for _, a := range e.QemuArgs {
			if reservedQemuArgs[a] {
				return fmt.Errorf("qemu_args may not contain %s — BINNY sets the debug stub, console capture and no-network itself", a)
			}
		}
	case BackendRenode:
		if strings.TrimSpace(e.Resc) == "" {
			return fmt.Errorf("resc is empty — give the Renode script that creates the machine, loads a platform description and loads the image")
		}
	default:
		return fmt.Errorf("unknown backend %q — one of: %s, %s, %s", e.Backend, BackendQemuUser, BackendQemuSystem, BackendRenode)
	}
	return nil
}

// CheckGDBScript rejects GDB commands that would leave the debugger or run
// the file natively. Abbreviations count: GDB accepts any unique prefix.
func CheckGDBScript(script string) error {
	if strings.Contains(script, "\\\n") || strings.Contains(script, "\\\r") || strings.HasSuffix(strings.TrimRight(script, " \t"), "\\") {
		// GDB joins a line ending in a backslash with the next one, which
		// would let a command be split across lines to dodge this check.
		return fmt.Errorf("the gdb script may not end a line with a backslash (line continuation) — put each command on one line")
	}
	if strings.Contains(script, "$_shell") {
		return fmt.Errorf("the gdb script may not use $_shell — it runs a shell command")
	}
	for n, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words := strings.Fields(strings.ToLower(line))
		word := words[0]
		if strings.HasPrefix(word, "!") || strings.HasPrefix(word, "|") {
			word = word[:1]
		}
		denied := gdbDenied(word)
		for _, apply := range applyGDB {
			if strings.HasPrefix(apply, word) {
				for _, w := range words[1:] {
					denied = denied || gdbDenied(w)
				}
			}
		}
		if denied {
			return fmt.Errorf("gdb line %d (%q) is not allowed: the script may not shell out, run Python/Guile, source files, start/attach a process, "+
				"or wrap another command (alias, with, server, interpreter-exec) — "+
				"GDB is already attached to the emulator's stub, so use break/continue/stepi/info registers/x/bt/finish", n+1, line)
		}
	}
	return nil
}

func archList(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// Files returns the files a run needs in its run directory: the driver
// script, the GDB command file and (Renode) the .resc. runDir is the
// container path of the run directory.
func (e EmuSpec) Files(runDir string) map[string]string {
	files := map[string]string{
		"driver.sh": e.driver(runDir),
		"gdb.cmd":   e.gdbFile(),
	}
	if e.Backend == BackendRenode {
		files["run.resc"] = strings.TrimRight(e.Resc, "\n") +
			fmt.Sprintf("\n\n# added by BINNY: wait for GDB, which starts the machine with `continue`\nmachine StartGdbServer %d\n", e.gdbPort())
	}
	return files
}

// rawGDBArch is what GDB must be told before it attaches to a qemu-system
// stub when no ELF is loaded (a raw firmware image): for these targets it
// cannot work the register layout out from the stub and fails with
// "Truncated register N in remote 'g' packet", and without the byte order a
// big-endian target's registers read back reversed (and 64-bit MIPS needs the
// n64 ABI or addresses are cut to 32 bits). Targets not listed attach correctly
// on their own (arm, aarch64, riscv, ppc, x86).
var rawGDBArch = map[string][]string{ // qemu arch -> GDB commands
	"mips":     {"set architecture mips", "set endian big"},
	"mipsel":   {"set architecture mips", "set endian little"},
	"mips64":   {"set architecture mips:isa64", "set mips abi n64", "set endian big"},
	"mips64el": {"set architecture mips:isa64", "set mips abi n64", "set endian little"},
	"sh4":      {"set architecture sh4", "set endian little"},
	"sh4eb":    {"set architecture sh4", "set endian big"},
	"m68k":     {"set architecture m68k", "set endian big"},
}

// gdbFile wraps the caller's script: quiet settings, then a retry loop that
// attaches once the emulator's stub is listening (emulators take from a
// fraction of a second to several seconds to come up).
func (e EmuSpec) gdbFile() string {
	tries := 80 // ~20s
	if e.Backend == BackendRenode {
		tries = 240 // Renode's runtime takes a while to start
	}
	sysroot := ""
	if s := strings.TrimSpace(e.Sysroot); s != "" && e.Backend == BackendQemuUser {
		// Lets GDB resolve the program's shared libraries for symbols.
		sysroot = "set sysroot " + path.Clean(s) + "\n"
	}
	// Must happen BEFORE the attach, so it cannot be left to the crew's script.
	preset := ""
	if cmds, ok := rawGDBArch[e.Arch]; ok && e.Backend == BackendQemuSystem {
		preset = "if not gdb.objfiles():  # raw image: no ELF to take the architecture from\n"
		for _, c := range cmds {
			preset += fmt.Sprintf("    gdb.execute(%q)\n", c)
		}
	}
	return fmt.Sprintf(`set pagination off
set confirm off
set width 0
set tcp auto-retry off
%spython
import os, time
def _emulator_alive():
    try:
        return os.path.exists("/proc/" + open("emu.pid").read().strip())
    except OSError:
        return True
%s_last, _rejected = "", 0
for _i in range(%d):
    try:
        gdb.execute("target remote 127.0.0.1:%d")
        break
    except gdb.error as _e:
        _last = str(_e)
        if not _emulator_alive():
            raise gdb.GdbError("the emulator exited before its GDB server came up - see console.log / emulator.log for why")
        if "onnection" not in _last:
            # The stub answered, GDB could not use the answer. Retrying will not help.
            _rejected += 1
            if _rejected >= 4:
                raise gdb.GdbError("the emulator's GDB server is up but GDB could not attach: " + _last + " - GDB probably has the wrong architecture for this target (a raw image has no ELF header to take it from)")
        time.sleep(0.25)
else:
    raise gdb.GdbError("the emulator's GDB server never came up (last error: " + _last + ") - see console.log / emulator.log")
end
# --- the crew's script
%s
`, sysroot, preset, tries, e.gdbPort(), strings.TrimRight(e.GDB, "\n"))
}

// emulatorCmd is the shell-quoted emulator command line.
func (e EmuSpec) emulatorCmd(runDir string) string {
	var a []string
	switch e.Backend {
	case BackendQemuUser:
		a = append(a, "qemu-"+e.Arch, "-g", fmt.Sprint(e.gdbPort()))
		if s := strings.TrimSpace(e.Sysroot); s != "" {
			a = append(a, "-L", path.Clean(s))
		}
		for _, kv := range e.Env {
			a = append(a, "-E", kv)
		}
		a = append(a, e.target())
		a = append(a, e.Args...)
	case BackendQemuSystem:
		a = append(a, "qemu-system-"+e.Arch)
		a = append(a, e.QemuArgs...)
		a = append(a, "-display", "none", "-monitor", "none", "-serial", "file:console.log",
			"-nic", "none", "-no-reboot", "-S", "-gdb", fmt.Sprintf("tcp:127.0.0.1:%d", e.gdbPort()))
	case BackendRenode:
		a = append(a, "renode", "--disable-xwt", "--plain", "--port", "-2", path.Join(runDir, "run.resc"))
	}
	for i := range a {
		a[i] = shQuote(a[i])
	}
	return strings.Join(a, " ")
}

// driver is the script the container runs: start the emulator stopped at its
// GDB stub, run the GDB script under a time limit, tear down, print the logs.
func (e EmuSpec) driver(runDir string) string {
	stdin := "/dev/null"
	if s := strings.TrimSpace(e.StdinFile); s != "" && e.Backend == BackendQemuUser {
		stdin = path.Clean(s)
	}
	emuOut := "console.log"
	if e.Backend == BackendQemuSystem {
		emuOut = "emulator.log" // console.log is the guest's serial port
	}
	return fmt.Sprintf(`#!/bin/sh
# Generated by BINNY (dynamic tier). Re-run by hand inside the sandbox image:
#   sh %[1]s/driver.sh
cd %[1]s || exit 97
T=%[2]s
[ -r "$T" ] || { echo "target $T does not exist or is not readable"; exit 96; }
SYM=
case "$(head -c 4 "$T" | tr -d '\000')" in *ELF) SYM="$T" ;; esac

%[3]s > %[4]s 2>&1 < %[5]s &
EMU=$!
echo $EMU > emu.pid

timeout -s KILL %[6]d gdb-multiarch -q -nx -batch -x gdb.cmd $SYM > gdb.log 2>&1
GDBRC=$?
kill -9 $EMU 2>/dev/null
wait $EMU 2>/dev/null

echo "gdb_exit=$GDBRC"
for f in gdb.log console.log emulator.log; do
  [ -s "$f" ] || continue
  echo "--- $f"
  tail -c 12000 "$f"
  echo
done
exit 0
`, shQuote(runDir), shQuote(e.target()), e.emulatorCmd(runDir), emuOut, shQuote(stdin), e.seconds())
}

// shQuote single-quotes s for /bin/sh.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// NextRunDir creates and returns the next free run directory in the
// workspace, as a workspace-relative path ("dyn/run-003").
func (s *Sandbox) NextRunDir() (string, error) {
	base := filepath.Join(s.workDir, "dyn")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	for n := 1; n < 100000; n++ {
		rel := fmt.Sprintf("dyn/run-%03d", n)
		err := os.Mkdir(filepath.Join(s.workDir, rel), 0o755)
		if err == nil {
			return rel, nil
		}
		if !os.IsExist(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("no free run directory under %s", base)
}

// Emulate performs one scripted run and returns the driver's output (the GDB
// transcript and the emulator's console) plus the workspace-relative run
// directory holding the full logs. onLine, when set, is called with each log
// line as the run writes it (file is "gdb.log", "console.log" or
// "emulator.log"), so a host can show the run live.
func (s *Sandbox) Emulate(ctx context.Context, spec EmuSpec, onLine func(file, line string)) (*RunResult, string, error) {
	if err := spec.Validate(); err != nil {
		return nil, "", err
	}
	rel, err := s.NextRunDir()
	if err != nil {
		return nil, "", err
	}
	runDir := "/work/" + rel
	for name, content := range spec.Files(runDir) {
		if err := s.WriteFile(rel+"/"+name, content); err != nil {
			return nil, rel, err
		}
	}
	hostRun := filepath.Join(s.workDir, filepath.FromSlash(rel))
	stopTail := func() {}
	if onLine != nil {
		stopTail = tailLogs(hostRun, []string{"gdb.log", "console.log", "emulator.log"}, onLine)
	}
	// The workspace is read-only for the run; only the run directory (a
	// nested bind mount) is writable.
	res, err := s.runContainer(ctx, containerSpec{
		image: DynamicImage,
		mounts: []string{
			s.workDir + ":/work:ro",
			hostRun + ":" + runDir + ":rw",
			s.samplePath + ":/sample:ro",
		},
		memory:  "4g",
		env:     []string{"HOME=/tmp"},
		name:    "binny-dyn-" + randHex(6),
		tmpExec: spec.Backend == BackendRenode,
	}, "sh "+shQuote(runDir+"/driver.sh"),
		// Outer limit: the GDB budget plus room for the emulator to boot and
		// the logs to be collected.
		time.Duration(spec.seconds()+90)*time.Second)
	stopTail()
	return res, rel, err
}

// tailLogs follows the named files in dir (which need not exist yet) and
// reports each complete line. The returned stop function does a final read,
// flushes any unterminated last line and waits for the follower to finish.
func tailLogs(dir string, names []string, onLine func(file, line string)) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		offsets := map[string]int64{}
		partial := map[string]string{}
		read := func(final bool) {
			for _, name := range names {
				f, err := os.Open(filepath.Join(dir, name))
				if err != nil {
					continue
				}
				if _, err := f.Seek(offsets[name], io.SeekStart); err == nil {
					data, _ := io.ReadAll(io.LimitReader(f, 1<<20))
					offsets[name] += int64(len(data))
					buf := partial[name] + string(data)
					for {
						i := strings.IndexByte(buf, '\n')
						if i < 0 {
							break
						}
						onLine(name, strings.TrimRight(buf[:i], "\r"))
						buf = buf[i+1:]
					}
					if final && buf != "" {
						onLine(name, buf)
						buf = ""
					}
					partial[name] = buf
				}
				f.Close()
			}
		}
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-quit:
				read(true)
				return
			case <-t.C:
				read(false)
			}
		}
	}()
	return func() { close(quit); <-done }
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// EnsureDynamicImage checks the dynamic-analysis image is available locally.
func EnsureDynamicImage(ctx context.Context) error {
	c := exec.CommandContext(ctx, "docker", "image", "inspect", DynamicImage)
	if err := c.Run(); err != nil {
		return fmt.Errorf("dynamic-analysis image %s not found — build it: docker build -t %s binny/sandbox/dynamic", DynamicImage, DynamicImage)
	}
	return nil
}
