package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"openbin.ai/binny/internal/app"
	"openbin.ai/binny/internal/sandbox"
	"openbin.ai/binny/internal/tools"
)

// EmulateToolName is the dynamic-analysis tool: one scripted run of the
// sample under an emulator with GDB attached.
const EmulateToolName = "emulate"

// DynamicOffMessage is what the tool (and a skipped crew step) says while the
// analyst hasn't turned dynamic analysis on.
const DynamicOffMessage = "dynamic analysis is off — it RUNS the sample under an emulator, so the analyst has to turn it on: /dynamic on"

// registerDynamicTools adds `emulate`. Like the extraction tools it is always
// registered and reads the session at call time, so /dynamic and /sample take
// effect mid-run; while dynamic analysis is off it returns an error telling
// the model to ask the analyst, rather than the capability being invisible.
func registerDynamicTools(reg *tools.Registry, inv *Investigation, sess *app.Session, sb *sandboxHolder, trace TraceFunc) {
	reg.Add(&tools.Tool{
		Def: tools.Def(EmulateToolName,
			"DYNAMIC analysis: run the sample under an emulator with GDB attached, and get back the GDB transcript and the emulator's console. "+
				"One call is one scripted run from a cold start — the emulator boots stopped at its GDB stub, your `gdb` script runs "+
				"(set breakpoints, `continue`, dump registers/memory/backtrace), then everything is torn down. Nothing carries over between calls, "+
				"so put the whole experiment in one script and re-run with a changed script to go further. Offline: there is no network.\n"+
				"Backends:\n"+
				"- qemu-user: one Linux ELF of any arch. Needs `arch` (arm, armeb, aarch64, mips, mipsel, mips64, ppc, riscv64, x86_64, i386, ...). "+
				"A dynamically linked program needs `sysroot` — a carved firmware root under /work, or a bundled cross libc "+
				"(/usr/arm-linux-gnueabihf, /usr/arm-linux-gnueabi, /usr/aarch64-linux-gnu, /usr/mips-linux-gnu, /usr/mipsel-linux-gnu, /usr/riscv64-linux-gnu). "+
				"`args`, `env` and `stdin_file` feed the program its input. The program stops at its entry point; `continue` runs it.\n"+
				"- qemu-system: a whole machine (kernel, bootloader, firmware image). Needs `arch` and `qemu_args` as a list, "+
				"e.g. [\"-M\",\"virt\",\"-cpu\",\"cortex-a15\",\"-m\",\"256\",\"-kernel\",\"/sample\"] or [\"-M\",\"lm3s6965evb\",\"-kernel\",\"/sample\"] "+
				"or a raw image at its load base with [\"-M\",\"virt\",\"-device\",\"loader,file=/sample,addr=0x80000000,cpu-num=0\"]. The guest's serial port is captured as console.log. "+
				"Machines are per-arch: `virt` exists for arm, aarch64 and riscv only. For mips/mipsel/mips64 use `malta` "+
				"(a raw MIPS image: [\"-M\",\"malta\",\"-device\",\"loader,file=/sample,addr=0x80000000,cpu-num=0\"], then `set $pc = <entry>` in gdb — `-kernel` only takes an ELF). "+
				"Only the board's own peripherals exist, so SoC firmware runs until it touches hardware the board lacks: break before that.\n"+
				"- renode: bare-metal MCU firmware. Needs `resc`, the Renode script: create the machine, load a platform description and the image, e.g. "+
				"`mach create` / `machine LoadPlatformDescription @platforms/cpus/stm32f4.repl` / `sysbus LoadELF @/sample` "+
				"(raw image: `sysbus LoadBinary @/sample 0x08000000`, then set `sysbus.cpu VectorTableOffset`). "+
				"To capture a UART add `sysbus.usart2 CreateFileBackend @uart.log true`. Do not `start` — GDB's `continue` starts the machine. "+
				"Renode has cores for Cortex-M/A/R, RISC-V, PowerPC, SPARC, Xtensa and x86 — NOT MIPS: use qemu-system for MIPS.\n"+
				"The `gdb` script may not use shell, python, source, run, start, attach, target, alias, with or interpreter-exec (GDB is already attached), and one command per line — no backslash continuation. "+
				"ALWAYS bound the run: set a breakpoint you expect to hit before `continue`, or it runs until timeout_sec. "+
				"With a raw image under renode, `set architecture` first (qemu-system: BINNY sets it from `arch` before attaching). Use addresses from the static analysis (`break *0x8001234`). "+
				"Full logs are kept under dyn/run-NNN in the workspace; cite that run directory as evidence.",
			tools.Obj(map[string]any{
				"backend":    tools.StrProp("qemu-user | qemu-system | renode"),
				"arch":       tools.StrProp("emulated architecture for qemu-user / qemu-system, e.g. arm, mipsel, aarch64, riscv32"),
				"gdb":        tools.StrProp("GDB commands to run once attached, one per line"),
				"target":     tools.StrProp("what to run: /sample (default) or a file under /work, e.g. a binary carved from firmware"),
				"args":       tools.ArrProp("qemu-user: the program's command-line arguments"),
				"env":        tools.ArrProp("qemu-user: environment for the program, KEY=VALUE each"),
				"sysroot":    tools.StrProp("qemu-user: root holding the program's loader and libraries (under /work or /usr)"),
				"stdin_file": tools.StrProp("qemu-user: file under /work fed to the program's stdin (write it first with write_file)"),
				"qemu_args":  tools.ArrProp("qemu-system: machine, cpu, memory and image-loading options, one list item per argument"),
				"resc":       tools.StrProp("renode: the .resc script (machine, platform description, image load)"),
				"timeout_sec": map[string]any{"type": "integer",
					"description": fmt.Sprintf("how long the gdb script may run (default %d, max %d)", sandbox.DefaultEmuSeconds, sandbox.MaxEmuSeconds)},
			}, "backend", "gdb")),
		Handler: func(ctx context.Context, input json.RawMessage) (string, error) {
			var a struct {
				Backend    string   `json:"backend"`
				Arch       string   `json:"arch"`
				GDB        string   `json:"gdb"`
				Target     string   `json:"target"`
				Args       []string `json:"args"`
				Env        []string `json:"env"`
				Sysroot    string   `json:"sysroot"`
				StdinFile  string   `json:"stdin_file"`
				QemuArgs   []string `json:"qemu_args"`
				Resc       string   `json:"resc"`
				TimeoutSec int      `json:"timeout_sec"`
			}
			if err := json.Unmarshal(input, &a); err != nil {
				return "", err
			}
			spec := sandbox.EmuSpec{
				Backend: strings.ToLower(strings.TrimSpace(a.Backend)), Arch: strings.ToLower(strings.TrimSpace(a.Arch)),
				Target: a.Target, Args: a.Args, Env: a.Env, Sysroot: a.Sysroot, StdinFile: a.StdinFile,
				QemuArgs: a.QemuArgs, Resc: a.Resc, GDB: a.GDB, Seconds: a.TimeoutSec,
			}
			if why := dynamicBlocked(sess, spec.Backend); why != "" {
				return "", fmt.Errorf("%s", why)
			}
			if err := spec.Validate(); err != nil {
				return "", err
			}
			s, err := sb.get()
			if err != nil {
				return "", err
			}
			if err := sandbox.EnsureDynamicImage(ctx); err != nil {
				return "", err
			}
			what := spec.Backend
			if spec.Arch != "" {
				what += " " + spec.Arch
			}
			trace.emit("emu", "", "starting "+what+" run — gdb script:")
			trace.emit("emu", "  (gdb) ", spec.GDB)
			var live func(file, line string)
			if trace != nil {
				live = func(file, line string) { trace("emu", strings.TrimSuffix(file, ".log")+" | "+line) }
			}
			start := time.Now()
			res, runDir, err := s.Emulate(ctx, spec, live)
			if err != nil {
				trace.emit("emu", "", "run failed: "+err.Error())
				return "", err
			}
			trace.emit("emu", "", fmt.Sprintf("run finished in %s — logs kept in %s", time.Since(start).Round(10*time.Millisecond), runDir))
			for _, f := range []struct{ name, desc string }{
				{"gdb.cmd", "GDB script of a dynamic run"},
				{"gdb.log", "GDB transcript of a dynamic run"},
				{"console.log", "emulator console of a dynamic run"},
			} {
				if data, err := s.ReadArtifact(runDir + "/" + f.name); err == nil && len(data) > 0 {
					inv.AddArtifact(Artifact{Path: runDir + "/" + f.name, Kind: "other",
						Description: fmt.Sprintf("%s (%s, %s)", f.desc, spec.Backend, runDir), Bytes: data})
				}
			}
			return formatEmulate(res, runDir, spec), nil
		},
	})
}

// dynamicBlocked returns why a dynamic run may not happen in this session
// ("" = it may). Two gates:
//
//   - The analyst must have turned dynamic analysis on (/dynamic on). It is
//     off at the start of every session.
//   - qemu-user passes the guest's syscalls to the container's kernel, so it
//     is not offered for a malware session unless the analyst explicitly
//     accepts that (/dynamic user). qemu-system and Renode emulate the whole
//     machine and need no second opt-in.
func dynamicBlocked(sess *app.Session, backend string) string {
	switch sess.Dynamic {
	case app.DynamicOff:
		return DynamicOffMessage + ". Ask the analyst; do not work around it."
	case app.DynamicEmulated, app.DynamicAndroid:
		if backend == sandbox.BackendQemuUser && sess.Mode != app.ModeVuln {
			return "qemu-user is not enabled: it emulates the CPU but hands the sample's system calls to the sandbox container's kernel, " +
				"so only the container stands between the sample and the host. Use qemu-system or renode (the whole machine is emulated), " +
				"or ask the analyst to accept that with /dynamic user."
		}
	}
	return ""
}

// formatEmulate renders a run for the model: where the logs are, whether the
// script finished, then the driver's output (GDB transcript + console).
func formatEmulate(r *sandbox.RunResult, runDir string, spec sandbox.EmuSpec) string {
	var b strings.Builder
	fmt.Fprintf(&b, "run: %s (%s", runDir, spec.Backend)
	if spec.Arch != "" {
		fmt.Fprintf(&b, " %s", spec.Arch)
	}
	b.WriteString(") — full logs in that workspace directory\n")
	out := strings.TrimRight(r.Stdout, "\n")
	switch {
	case r.TimedOut:
		b.WriteString("TIMED OUT: the container was killed. Logs written before that are in the run directory.\n")
	case strings.Contains(out, "gdb_exit=137"):
		b.WriteString("The gdb script did NOT finish within timeout_sec: the target was still running (a `continue` that never reached a breakpoint, " +
			"or a program waiting for input). Set a breakpoint that is reached, feed it input, or raise timeout_sec.\n")
	case r.ExitCode < 0:
		b.WriteString("The run was stopped before it finished; the container was killed.\n")
	case r.ExitCode != 0:
		fmt.Fprintf(&b, "driver exit=%d\n", r.ExitCode)
	}
	if out != "" {
		b.WriteString(truncateStr(out, 14000))
		b.WriteByte('\n')
	}
	if s := strings.TrimSpace(r.Stderr); s != "" {
		b.WriteString("stderr:\n" + truncateStr(s, 2000) + "\n")
	}
	return b.String()
}
