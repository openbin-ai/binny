package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCheckGDBScript(t *testing.T) {
	ok := []string{
		"break *0x8001234\ncontinue\ninfo registers\nx/16xw $sp\nbt",
		"# comment\n\nset architecture arm\nstepi 4\nfinish\ndisplay/i $pc\ndisable 1\nshow version\nprint $r0\nstep\ntbreak main",
		"commands 1\n  silent\n  x/s $r0\n  continue\nend",
		// Near misses of denied names, and the apply commands used normally.
		"s\nsi\nshow architecture\nstepi\nstatus\ninfo target\nbreak run\nbreak start\nwatch *0x20000000\nwhere\nrwatch counter\nreturn\ntbreak *0x8000000",
		"thread apply all bt\nframe 1\nf 2\nthread 1\nframe apply all info registers pc\ninfo threads\nx/s source\np target\nmaint info sections\nmacro expand X\nfinish\nfile /sample\nwhile $pc != 0x8000100\n  stepi\nend",
	}
	for _, s := range ok {
		if err := CheckGDBScript(s); err != nil {
			t.Errorf("should be allowed:\n%s\n-> %v", s, err)
		}
	}
	bad := []string{
		"shell id", "!id", "she id", "python print(1)", "py print(1)", "pi", "source /work/x.gdb",
		"run", "r", "start", "starti", "attach 1", "target exec /sample", "tar remote :1",
		"pipe info registers | sh", "| sh", "eval \"shell id\"", "guile (display 1)",
		"break main\ncommands\n  shell id\nend",
		// Abbreviations GDB resolves to a denied command.
		"ru", "at 1", "so /work/x.gdb", "ev \"shell id\"", "mak",
		// Commands that run another command from their arguments.
		"alias zz = shell\nzz id", "with confirm off -- shell id", "w confirm off -- shell id",
		"server shell id", "interpreter-exec console \"shell id\"", "new-ui console /dev/null",
		"thread apply all shell id", "t apply all ru", "frame apply all shell id", "taas shell id", "faas python print(1)",
		"define yy\nshell id\nend\nyy",
		// Split across lines, or through the convenience function.
		"she\\\nll id", "print $_shell(\"id\")", "edit", "compile code int x;",
	}
	for _, s := range bad {
		if err := CheckGDBScript(s); err == nil {
			t.Errorf("should be rejected: %q", s)
		}
	}
}

func TestEmuSpecValidate(t *testing.T) {
	gdb := "break main\ncontinue"
	cases := []struct {
		name string
		spec EmuSpec
		want string // "" = valid, else a substring of the error
	}{
		{"user ok", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: gdb, Sysroot: "/usr/arm-linux-gnueabihf"}, ""},
		{"user carved target", EmuSpec{Backend: BackendQemuUser, Arch: "mipsel", GDB: gdb, Target: "/work/root/bin/httpd", Sysroot: "/work/root"}, ""},
		{"user bad arch", EmuSpec{Backend: BackendQemuUser, Arch: "arm; id", GDB: gdb}, "no arch"},
		{"target escapes", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: gdb, Target: "/work/../etc/passwd"}, "must be /sample"},
		{"sysroot outside", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: gdb, Sysroot: "/etc"}, "sysroot"},
		{"stdin outside", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: gdb, StdinFile: "/etc/passwd"}, "stdin_file"},
		{"bad env", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: gdb, Env: []string{"NOEQUALS"}}, "KEY=VALUE"},
		{"no gdb", EmuSpec{Backend: BackendQemuUser, Arch: "arm"}, "gdb is empty"},
		{"gdb shells out", EmuSpec{Backend: BackendQemuUser, Arch: "arm", GDB: "shell /sample"}, "not allowed"},
		{"system ok", EmuSpec{Backend: BackendQemuSystem, Arch: "arm", GDB: gdb, QemuArgs: []string{"-M", "virt", "-kernel", "/sample"}}, ""},
		{"system no args", EmuSpec{Backend: BackendQemuSystem, Arch: "arm", GDB: gdb}, "qemu_args is empty"},
		{"system network", EmuSpec{Backend: BackendQemuSystem, Arch: "arm", GDB: gdb, QemuArgs: []string{"-M", "virt", "-nic", "user"}}, "may not contain -nic"},
		{"system own stub", EmuSpec{Backend: BackendQemuSystem, Arch: "arm", GDB: gdb, QemuArgs: []string{"-M", "virt", "-s"}}, "may not contain -s"},
		{"renode ok", EmuSpec{Backend: BackendRenode, GDB: gdb, Resc: "mach create"}, ""},
		{"renode no resc", EmuSpec{Backend: BackendRenode, GDB: gdb}, "resc is empty"},
		{"unknown backend", EmuSpec{Backend: "native", GDB: gdb}, "unknown backend"},
	}
	for _, c := range cases {
		err := c.spec.Validate()
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: want error containing %q, got %v", c.name, c.want, err)
		}
	}
}

// The command line is built here, never taken from the caller: every value is
// quoted, so an argument cannot become a second shell command.
func TestDriverQuotesEverything(t *testing.T) {
	spec := EmuSpec{
		Backend: BackendQemuUser, Arch: "arm", GDB: "continue",
		Args: []string{"a b", "$(id)", "x'; id; '"}, Env: []string{"K=v w"},
		Sysroot: "/work/root dir", StdinFile: "/work/in.bin", Seconds: 5,
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	d := spec.Files("/work/dyn/run-001")["driver.sh"]
	for _, want := range []string{
		`'qemu-arm' '-g' '1234' '-L' '/work/root dir' '-E' 'K=v w' '/sample' 'a b' '$(id)' 'x'\''; id; '\'''`,
		`< '/work/in.bin' &`,
		`timeout -s KILL 5 gdb-multiarch`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("driver missing %q:\n%s", want, d)
		}
	}

	sys := EmuSpec{Backend: BackendQemuSystem, Arch: "mipsel", GDB: "continue", QemuArgs: []string{"-M", "malta", "-kernel", "/sample"}}
	d = sys.Files("/work/dyn/run-002")["driver.sh"]
	if !strings.Contains(d, `'-nic' 'none'`) || !strings.Contains(d, `'-S' '-gdb' 'tcp:127.0.0.1:1234'`) || !strings.Contains(d, `'-serial' 'file:console.log'`) {
		t.Errorf("qemu-system must be offline, stopped at the stub, console captured:\n%s", d)
	}

	rn := EmuSpec{Backend: BackendRenode, GDB: "continue", Resc: "mach create\n"}
	f := rn.Files("/work/dyn/run-003")
	if !strings.Contains(f["run.resc"], "machine StartGdbServer 3333") || !strings.Contains(f["gdb.cmd"], "target remote 127.0.0.1:3333") {
		t.Errorf("renode run must start the GDB server GDB attaches to:\n%s\n%s", f["run.resc"], f["gdb.cmd"])
	}
}

func TestTailLogs(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var got []string
	stop := tailLogs(dir, []string{"a.log", "missing.log"}, func(file, line string) {
		mu.Lock()
		got = append(got, file+"|"+line)
		mu.Unlock()
	})
	f, err := os.Create(filepath.Join(dir, "a.log")) // appears after the follower started
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("one\ntw")
	time.Sleep(450 * time.Millisecond)
	f.WriteString("o\r\nlast, unterminated")
	f.Close()
	stop()
	if want := "a.log|one,a.log|two,a.log|last, unterminated"; strings.Join(got, ",") != want {
		t.Errorf("got %q, want %q", strings.Join(got, ","), want)
	}
}

func TestNextRunDir(t *testing.T) {
	sample := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(sample, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sb, err := New(sample, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, _ := sb.NextRunDir()
	b, err := sb.NextRunDir()
	if err != nil || a != "dyn/run-001" || b != "dyn/run-002" {
		t.Fatalf("got %q, %q, %v", a, b, err)
	}
}

// End-to-end runs against the real image. Opt-in: needs Docker, the image
// (docker build -t openbin/binny-dynamic:1 sandbox/dynamic) and a directory
// holding the test targets, built from testdata/dynamic:
//
//	vuln      ARM (armhf) Linux ELF with a function `check` that strcpy's stdin into a 16-byte buffer
//	bare.elf  Cortex-M4 bare-metal ELF with `reset` and `work`, linked at 0x08000000
//
// sh internal/sandbox/testdata/dynamic/build.sh /tmp/binny-dyn-targets
// BINNY_DYNAMIC_TEST_DIR=/tmp/binny-dyn-targets go test ./internal/sandbox -run Emulate -v
func TestEmulateEndToEnd(t *testing.T) {
	dir := os.Getenv("BINNY_DYNAMIC_TEST_DIR")
	if dir == "" {
		t.Skip("set BINNY_DYNAMIC_TEST_DIR to run the emulator end-to-end tests")
	}
	if err := EnsureDynamicImage(context.Background()); err != nil {
		t.Skip(err)
	}
	run := func(t *testing.T, sample string, spec EmuSpec, prep func(sb *Sandbox)) string {
		t.Helper()
		sb, err := New(filepath.Join(dir, sample), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if prep != nil {
			prep(sb)
		}
		var live []string
		res, rel, err := sb.Emulate(context.Background(), spec, func(file, line string) { live = append(live, file+": "+line) })
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("run %s exit=%d timedOut=%v\n%s\n%s", rel, res.ExitCode, res.TimedOut, res.Stdout, res.Stderr)
		kept, err := sb.ReadArtifact(rel + "/gdb.log")
		if err != nil {
			t.Errorf("gdb.log not kept in the run directory: %v", err)
		}
		// Everything written to gdb.log must also have been streamed live.
		var streamed []string
		for _, l := range live {
			if strings.HasPrefix(l, "gdb.log: ") {
				streamed = append(streamed, strings.TrimPrefix(l, "gdb.log: "))
			}
		}
		if got, want := strings.Join(streamed, "\n"), strings.TrimRight(string(kept), "\n"); got != want {
			t.Errorf("live gdb.log stream differs from the file:\n--- streamed\n%s\n--- file\n%s", got, want)
		}
		return res.Stdout
	}

	t.Run("qemu-user breakpoint and crash", func(t *testing.T) {
		out := run(t, "vuln", EmuSpec{
			Backend: BackendQemuUser, Arch: "arm", Sysroot: "/usr/arm-linux-gnueabihf", StdinFile: "/work/in.txt",
			GDB: "break check\ncontinue\ninfo registers pc\nx/s $r0\ncontinue\ninfo registers pc", Seconds: 30,
		}, func(sb *Sandbox) {
			if err := sb.WriteFile("in.txt", strings.Repeat("A", 200)+"\n"); err != nil {
				t.Fatal(err)
			}
		})
		for _, want := range []string{"gdb_exit=0", "Breakpoint 1, check", "'A' <repeats 200 times>", "SIGSEGV", "0x41414140"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("a script that never returns is cut off", func(t *testing.T) {
		out := run(t, "bare.elf", EmuSpec{
			Backend: BackendQemuSystem, Arch: "arm", QemuArgs: []string{"-M", "netduinoplus2", "-kernel", "/sample"},
			GDB: "continue", Seconds: 3, // work() loops forever and nothing stops it
		}, nil)
		if !strings.Contains(out, "gdb_exit=137") {
			t.Errorf("want the gdb script killed at its time limit")
		}
	})

	t.Run("an emulator that fails to start is reported at once", func(t *testing.T) {
		out := run(t, "bare.elf", EmuSpec{
			Backend: BackendQemuSystem, Arch: "arm", QemuArgs: []string{"-M", "no-such-machine"}, GDB: "continue", Seconds: 30,
		}, nil)
		if !strings.Contains(out, "exited before its GDB server came up") || !strings.Contains(out, "unsupported machine type") {
			t.Errorf("want the emulator's own error surfaced")
		}
	})

	t.Run("qemu-system cortex-m", func(t *testing.T) {
		out := run(t, "bare.elf", EmuSpec{
			Backend: BackendQemuSystem, Arch: "arm", QemuArgs: []string{"-M", "netduinoplus2", "-kernel", "/sample"},
			GDB: "break work\ncontinue\nprint/x counter\ninfo registers pc", Seconds: 30,
		}, nil)
		for _, want := range []string{"gdb_exit=0", "Breakpoint 1, ", "in work ()", "0x1234"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q", want)
			}
		}
	})

	t.Run("renode cortex-m", func(t *testing.T) {
		out := run(t, "bare.elf", EmuSpec{
			Backend: BackendRenode,
			Resc:    "mach create\nmachine LoadPlatformDescription @platforms/cpus/stm32f4.repl\nsysbus LoadELF @/sample\n",
			GDB:     "break work\ncontinue\nprint/x counter\ninfo registers pc", Seconds: 90,
		}, nil)
		for _, want := range []string{"gdb_exit=0", "Breakpoint 1, ", "in work ()", "0x1234"} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q", want)
			}
		}
	})
}

// A raw image gives GDB no ELF to read the architecture from, and for MIPS it
// cannot attach without one — so the wrapper must set it BEFORE `target
// remote`, with the byte order, and must report why an attach was rejected.
func TestGDBFilePresetsArchBeforeAttach(t *testing.T) {
	for arch, want := range map[string][2]string{
		"mipsel": {`set architecture mips"`, `set endian little"`},
		"mips":   {`set architecture mips"`, `set endian big"`},
		"mips64": {`set architecture mips:isa64"`, `set mips abi n64"`},
	} {
		g := EmuSpec{Backend: BackendQemuSystem, Arch: arch, GDB: "continue", QemuArgs: []string{"-M", "malta"}}.gdbFile()
		attach := strings.Index(g, "target remote")
		for _, w := range want {
			if i := strings.Index(g, w); i < 0 || i > attach {
				t.Errorf("%s: %q missing or after the attach:\n%s", arch, w, g)
			}
		}
		if !strings.Contains(g, "if not gdb.objfiles()") {
			t.Errorf("%s: the preset must only apply when no ELF is loaded", arch)
		}
	}
	// arm attaches on its own; qemu-user always has an ELF.
	for _, e := range []EmuSpec{
		{Backend: BackendQemuSystem, Arch: "arm", GDB: "continue", QemuArgs: []string{"-M", "virt"}},
		{Backend: BackendQemuUser, Arch: "mipsel", GDB: "continue"},
	} {
		if g := e.gdbFile(); strings.Contains(g, "set architecture") {
			t.Errorf("%s %s: unexpected architecture preset", e.Backend, e.Arch)
		}
	}
	g := EmuSpec{Backend: BackendRenode, Resc: "mach create", GDB: "continue"}.gdbFile()
	if !strings.Contains(g, "GDB could not attach: \" + _last") || !strings.Contains(g, "last error: \" + _last") {
		t.Errorf("the wrapper must surface GDB's own attach error:\n%s", g)
	}
}
