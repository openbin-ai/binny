# BINNY Desktop — design

> Status: draft / in progress. The GUI for BINNY: a local-first, agent-centric
> reverse-engineering workstation. Lives in this repo (`desktop/`) because its
> backend *is* `binny --serve` — a new mode of this binary, reusing the engine.

## 1. Vision

BINNY Desktop is **GitHub Desktop for reverse engineering**: a graphical shell
around the same agent the CLI already runs. The agent is the product; the code
viewer and file tree are secondary, opt-in surfaces.

The defining property is **fully offline / air-gapped**:

- **Decompile is local** — JADX/Ghidra Docker workers, already downloaded and run
  by this binary.
- **Code serving is local** — the source cache (`internal/tools/cache.go`,
  `localsrc.go`), read from disk, not S3.
- **The model can be local** — `internal/llm` already speaks to Ollama / LM Studio
  (`openai.go:132` handles keyless local servers; `catalog.go` lists `/v1/models`).

> **The pitch: "Your sample never leaves your machine."** Analysts and vuln
> researchers often legally/contractually cannot upload samples or decompiled
> code to a cloud API. A 100%-offline agent is the differentiator.

**Connected mode (opt-in).** Local-first is the default, but the desktop is not
local-*only*: you can sign in to the openbin backend **from the GUI** (browser
device flow — no terminal) and open any of your existing cloud projects. BINNY
downloads that project's decompiled source into the local cache and serves it
exactly like a dropped APK, so chat/findings/reports all work against it. Login
shares the openbin CLI's credentials file, so signing in either place satisfies
both. See §8.

## 2. Architecture

```
Electron shell
  React frontend (chat-first; tree/code/findings/report are toggleable drawers)
        │ localhost HTTP + SSE/WS
  binny --serve   (ONE Go binary — the entire local backend)
    ├─ engine · tools · vuln framework · reports        (internal/agent, …)
    ├─ local file serving: /files /file /search /manifest (from the cache)
    ├─ agent stream: /binny/stream (SSE, same event shape the frontend knows)
    ├─ local-model detection: /local-models
    ├─ JADX/Ghidra workers (Docker)                     (internal/worker, jadx)
    └─ Ollama / LM Studio (auto-detected)               (internal/llm)
```

No Spring Boot, no Postgres, no Keycloak in the desktop app. One Go binary, one
React bundle, Docker for decompilation, optional Ollama for the model.

### Monorepo layout

```
binny/
  main.go               --serve flag branches here (TUI stays the default)
  internal/             engine/tools/llm — shared by CLI + desktop, unchanged
  internal/serve/       NEW: HTTP+WS adapter + session manager
  desktop/              NEW: React frontend + Electron shell
  .github/workflows/    release.yml (CLI, unchanged) + release-desktop.yml (new)
```

## 3. Agent-first UI

Invert the platform's `tree │ code │ chat` grid. **Chat is the root, full-bleed.**
Everything else is a drawer, **off by default**.

- **Default:** a centered conversation (Claude/ChatGPT-desktop feel). The input is
  the hero; an **Investigate** button next to it turns the engine loose (full
  autopilot, streaming stages into the conversation).
- **Code lives inline:** when the agent reads a file / finds a sink, the tool-card
  expands *in the conversation* to show the relevant lines. You rarely need the
  full pane.
- **Drawers (toggles, default off):** `Explorer` (tree), `Code` (full-file Shiki
  viewer), `Findings` (CWE/severity/reachability list), `Report` (CVE draft).
  Overlay for quick peeks; push only for Code (side-by-side reading).
- **The menu** on the left holds the chats, opening files and cloud projects, the
  panels and Settings. It collapses to icons (Ctrl+B); on a narrow window it
  opens over the chat.
- **What is remembered**: the model picked last (shared with the terminal UI),
  the context window and the reply limit go to `~/.config/binny/config.json`
  (`/api/prefs`). Chats, theme and panel sizes stay in the browser.
- **Mode + focus** (Malware/Vuln + class chips) sit in the top bar, always visible,
  set *before* starting — kills the "stuck in malware mode" problem.

Decisions (current): file-open is **inline-only** by default (drawer never
auto-pops); Investigate is a **button**, chat is for steering.

## 4. Local-model detection

On launch, probe well-known local endpoints and auto-populate the model picker —
the Open WebUI / AUTOMATIC1111 UX. The engine already talks to these; detection
is a thin probe on top.

| Runtime  | Probe                              |
|----------|------------------------------------|
| Ollama   | `GET localhost:11434/api/tags`     |
| LM Studio| `GET localhost:1234/v1/models`     |
| Jan      | `GET localhost:1337/v1/models`     |
| llama.cpp / LocalAI / vLLM | `/v1/models` (configurable) |

Hit → register a keyless OpenAI-compatible provider at that base URL → show its
models as "Detected: <runtime>".

## 5. Reuse map (from the codebase survey)

Reuse from `platform/openapk-frontend` + `shared/` (strip auth/social):
- the three-pane `ProjectView` shell (invert to chat-first), drag-resize
- `HighlightedCode` (Shiki viewer; add a line-number gutter)
- `FileTreeNode` + `lib/localTree.ts` (repoint from presigned URL → local FS)
- the whole chat stack: `AskPanel`, `shared/api/streaming.ts` (SSE:
  `onChunk/onToolCall/onToolResult/onDone`), `askSessions.ts`, `BinnyToolCards.tsx`
- findings panels: `HighlightsPanel`, `AnalysisTab`/`SeverityPill`,
  `Symbols`/`Native`/`Crypto`/`Network`/`EntryPoints`/`CallChain`
- `shared/config/runtime.ts` (runtime endpoint config — already supports localhost)

Leave behind: Keycloak/OIDC, team chat, DMs, CTF, leaderboards, blog, profiles,
fork/share/publish, BYO-credential gating, the landing site.

Do **not** reuse the Java "BINNY light" agent — it's a 2/5 single-file chat loop
with none of the four pillars (pipeline / vuln framework / structured findings /
CVE reports). The Go engine is "terminal BINNY," the real one.

## 6. Build phases

1. ✅ **Vertical slice (prove the spine):** `binny --serve` with `/api/files` +
   `/api/file` from a decompiled tree on disk (`--serve-dir`); an **embedded**
   chat-first web UI (`internal/serve/web/`) served at `/`; tree loads +
   click-to-view code with a line-number gutter + light syntax highlight.
   Path-traversal guarded. *(DONE)*
2. ✅ **Local-model detection:** `/api/local-models` probe + picker wiring (and
   `/api/config` for configured cloud providers). *(DONE)*
3. ✅ **Chat (MVP):** `POST /api/chat` streams (SSE) a real conversation through
   the `internal/llm` provider layer — **fully offline against a detected local
   model**, or a configured cloud provider. Mode (Malware/Vuln) + focus chips
   shape the system prompt; the open file is sent as context. *(DONE)*
3b. ✅ **Agentic tool loop** (`internal/serve/agent.go`): with a served tree the
   model gets read-only tools — `list_files`, `read_file`, `search_code` — and
   *investigates on its own* (lists/searches/reads, then reports), streaming
   `tool_call`/`tool_result` SSE events the UI renders as cards. The GUI
   equivalent of the CLI's direct mode; fully offline against a tool-capable
   local model. Tools only ever touch the served tree (traversal-guarded).
   *(DONE)*
4. ⏭ **Full staged engine stream:** replace this lightweight loop with the real
   staged engine (triage→…→review, the full tool registry, structured findings,
   CVE reports) over SSE/WS + a typed event DTO mapping `StepResult`/stream-sink
   to the same `tool_call`/`tool_result` shape. Session-manager goroutine driver
   (port the loop from `internal/tui/agent.go`).
5. ⏭ **Answer/checkpoint protocol over WS** (`ask_user`, checkpoints, cap
   extension — engine support exists: `Provide`/`Ask`/`ContinuePastCap`/`Stop`).
6. 🟡 **Decompile from the GUI:** ✅ for APK — drop an `.apk` on the window (or
   ＋ APK) → `POST /api/decompile` runs the local JADX worker, streams progress
   (SSE), swaps the served tree to the result and opens Explorer. Cached by
   sha256 in the local store, so re-dropping is instant; the served dir is now
   runtime-swappable (`internal/serve/decompile.go`). ✅ binary/Ghidra path too —
   ＋ Open takes any file; binaries go to `POST /api/analyze` (Ghidra) and open in
   chat mode (`internal/serve/binary.go`); see §8.5. ✅ The opened file is kept
   as the session's **raw sample** (`analyses/<sha>/sample/`), and the chat
   agent gets the extraction sandbox over it (`run` / `write_file` /
   `read_artifact`, plus `decompile_sample` on binaries). Cloud projects have no
   local file, so the menu has **Attach sample** (upload) and the chat box
   takes `/sample <path>` (used in place) — `POST /api/sample`,
   `internal/serve/sample.go`.
7. 🟡 **Findings + report drawers**, inline code cards. Findings: ✅ — a
   `record_finding` tool pins structured findings (title/severity/CWE/file:line/
   reachability/note) that stream as `finding` SSE events into a severity-sorted
   Findings drawer; click a finding to open its file. Report drawer + inline code
   cards: ⏭.
8. 🟡 **Electron shell** (`desktop/`): ✅ — `main.js` starts `binny --serve` as a
   loopback sidecar (free port, health-wait, kill on quit), opens a window on it,
   and has a File → Open Decompiled Folder menu that restarts the sidecar on the
   chosen tree. `preload.js` (contextIsolation) is the seam for native bridges.
   Run: `go build -o desktop/bin/binny . && cd desktop && npm i && BINNY_BIN=./bin/binny npm start`.
   ✅ **Installers** — `npm run dist` builds the Go sidecar into `desktop/bin/`
   (`build-sidecar.js`) and runs `electron-builder` (dmg/zip · nsis/zip ·
   AppImage/tar.gz). `.github/workflows/release-desktop.yml` packages on a per-OS
   runner matrix on a `desktop-v*` tag and attaches the installers to the release.
   ⏭ remaining: code-signing + macOS notarization (builds are unsigned for now;
   the env hooks are wired, just needs certs).

Try it:

```
binny desktop                    # free loopback port + opens your browser
binny desktop --dir <a decompiled tree>
# (run Ollama/LM Studio for a zero-config local model)
# `binny --serve --serve-addr 127.0.0.1:8899` runs the backend alone (what the Electron shell does)
```

Honest cost of what's left: the engine needs ~no changes; phase 4 (the typed
event layer + session-manager driver) is the real ~1–2 week piece. The current
chat is a direct provider call, not the staged engine — deliberately, so the
offline loop works today.

## 7. Dynamic analysis

**Status.** The first slice is built: scripted emulation runs under QEMU
(user and system) and Renode, each with GDB attached, driven by one tool
(`emulate`) and one crew member (Rig); and scripted Frida runs of an APK in
an Android guest (`frida`). See §7.0. The rest of this section (§7.1 onward)
is the original draft and is still the plan for what is left: live stateful
sessions, network capture.

### 7.0 What ships today

- **Off by default, per session.** `/dynamic on` (TUI and the Desktop chat box)
  turns it on; it is never persisted, and opening another target in Desktop
  turns it back off. `/dynamic user` additionally allows qemu-user in a malware
  session (see isolation below). `/dynamic android` allows what `on` does plus
  Android runs of an APK. `/dynamic off` returns to static only.
- **One tool, `emulate`** (`internal/agent/dynamic_tools.go`), BIN projects
  only. One call is one run from a cold start: the emulator boots stopped at
  its GDB stub, the GDB script runs under a time limit, everything is torn
  down. Nothing carries over between calls.

  | Backend | For | Needs |
  |---|---|---|
  | `qemu-user` | one Linux ELF of any arch | `arch`; `sysroot` for dynamic linking (a carved firmware root, or a bundled cross libc); `args` / `env` / `stdin_file` |
  | `qemu-system` | kernels, bootloaders, whole firmware images | `arch`, `qemu_args` (machine + how the image loads) |
  | `renode` | bare-metal MCU firmware | `resc` (machine, platform description, image load) |

- **Evidence.** Each run keeps `driver.sh`, `gdb.cmd`, `gdb.log` and the
  console log in `dyn/run-NNN` in the workspace, so a run can be re-read or
  re-run by hand. Findings cite the run directory.
- **Rig** (`internal/agent/crew.go`) takes one claim the crew inferred, sets a
  breakpoint at the address static analysis gave, and records what the run
  showed. It is never part of an auto-assembled crew.
- **Image.** `openbin/binny-dynamic:1`, built from `sandbox/dynamic/`
  (`docker build -t openbin/binny-dynamic:1 sandbox/dynamic`, about 1.2 GB).
  Separate from the extraction image, which still never runs anything.

- **`frida`, for APK projects** (`internal/agent/frida_tools.go`,
  `internal/sandbox/android.go`). One call is one run from a cold start: a
  fresh Android 11 guest boots (the Android Emulator: x86_64, rooted, ARM
  libraries translated), frida-server is started in it, the APK is installed
  and launched with the caller's Frida script loaded, the scripted `inputs`
  are played, and the guest is thrown away.

  | Field | What it does |
  |---|---|
  | `script` | Frida JavaScript (Frida 16, `Java` built in); `send()` and `console.log()` land in `frida.log`; `send('BINNY_DONE')` ends the run early |
  | `inputs` | drive the app in order: `sleep N`, `ui` (screen elements with tap coordinates), `tap`, `swipe`, `text`, `keyevent`, `start PKG/.Activity`, `monkey N`, `shell CMD` (root shell in the guest) |
  | `launch` | `spawn` (default: hooks in place before any app code) or `attach` |
  | `target` / `package` | another APK under `/work`, or which package to hook |

  Each run keeps `android_run.py` (the driver), `run.json`, `frida.js`,
  `frida.log`, `android.log` (timeline and inputs) and `logcat.log` in
  `dyn/run-NNN`. Booting takes about a minute per run.
- **Android image.** `openbin/binny-android:1`, built from `sandbox/android/`
  (`docker build -t openbin/binny-android:1 sandbox/android`, several GB). It
  contains the Android SDK emulator and a Google system image: building it
  accepts the Android SDK licences, and the result may not be redistributed,
  so it is built locally and never published. Needs a Linux host with
  `/dev/kvm`.

**Isolation of an Android run** (`internal/sandbox/android.go`):

- The APK and the Frida script only ever run inside the guest, a KVM virtual
  machine with its own kernel.
- The container keeps the hardening below (offline, non-root, read-only
  rootfs, no capabilities) and adds one thing: `/dev/kvm`. That exposes the
  host's KVM interface to the container, which is why Android runs have their
  own opt-in instead of riding on `/dynamic on`.
- The run is described by `run.json` and read by a fixed driver; nothing the
  model supplies becomes part of a command line in the container. `inputs`
  are commands for the guest.
- The guest's disks live on an anonymous volume deleted with the container.

**Isolation** (`internal/sandbox/dynamic.go`):

- Same hardening as the static tier: `--network none`, non-root, read-only
  rootfs, no capabilities, `no-new-privileges`, CPU / memory / pids limits.
- The sample is never executed natively. The command line is built in Go from
  structured fields, every value shell-quoted; the model cannot pass a shell
  command, and the GDB script may not use `shell`, `python`, `source`, `run`,
  `start`, `attach` or `target`, any abbreviation of them, or a command that
  runs another one from its arguments (`alias`, `with`, `server`,
  `interpreter-exec`, `thread apply ... shell`).
- The workspace is mounted read-only for the run; only `dyn/run-NNN` is
  writable.
- The container is named and killed on timeout or Stop.
- `qemu-user` is **not** an isolation boundary: the guest's syscalls go to the
  container's kernel, so the container alone is the boundary. That is why it
  needs `/dynamic user` in a malware session. `qemu-system` and Renode emulate
  the whole machine.

**Watching it happen: the Console.** BINNY Desktop has a log dock under the
chat (**Console** in the menu, `/console`, or Ctrl+`). It shows
what the backend is doing underneath the conversation, live:

| Source | What it shows |
|---|---|
| Mission | each crew step starting, finishing or being skipped (and why) |
| Model | every LLM request and how it came back: stop reason, tokens, time, the tools it asked for, or the provider's error |
| Tools | every tool call with its arguments, duration and result size; failures in red. **Verbose** adds the text each tool returned |
| Sandbox | each static `run` command with its stdout, stderr and exit code |
| Emulator | a dynamic run as it is written: the GDB script, then `gdb.log`, the emulator's console and the guest's serial port line by line; for an Android run, the Frida script, the run's timeline and what the script reports |
| Server | the backend's own log (decompile, analyze, startup) |

Lines carry the crew member that caused them. The dock filters by source,
follows the tail until you scroll up, and can be copied or cleared. It is
diagnostics only: nothing in it is sent to the model or saved, the backend keeps
the newest 5000 lines in memory (`internal/serve/console.go`, `GET /api/console`
as SSE), and it is empty again after a restart. The TUI has no equivalent yet.

**Known limits.**

- Scripted, not interactive: every run restarts the target, which is slow for
  firmware that takes long to boot.
- No network at all, so no C2 capture yet (§7.2 tshark / fake-net).
- Parity cannot re-read a run directory (it has read tools only), so a finding
  that rests on a run is checked against its static evidence only.
- Renode platforms that fetch SVD files try to download them and fail offline;
  the run continues without register names.
- No Windows guests: a PE cannot be run.
- Android: one guest (Android 11, x86_64). Hooks inside ARM-only native
  libraries are unreliable because that code is translated; Java-level hooks
  are unaffected. Split APKs / XAPK bundles are not installed. The guest is
  offline and is recognisably an emulator, so an app that checks for either
  needs the check hooked. Linux hosts with KVM only.

End-to-end tests against the real image:
`sh internal/sandbox/testdata/dynamic/build.sh <dir>` builds the two test
targets, then
`BINNY_DYNAMIC_TEST_DIR=<dir> go test ./internal/sandbox -run Emulate -v`.
For Android, with any harmless APK that has a launcher activity:
`BINNY_ANDROID_TEST_APK=<apk> go test ./internal/sandbox -run FridaEndToEnd -v -timeout 20m`.

### 7.1 Two new primitives

- **`DynamicTarget`** — a live, stateful handle to a running debuggee/emulator,
  owned by a session manager. One interface, swappable backends (same pattern as
  `sourceTree` in `source.go`: `remote`/`local`/`cached`). Backends: `gdb`,
  `qemu`, `android-emulator`, `renode`.
- **Detonation sandbox** — isolation + snapshots + controllable network. The
  hard, safety-critical part (see risks).

### 7.2 Backends

| Backend | Role | Control surface | Priority |
|---------|------|-----------------|----------|
| GDB | live-debug native binaries (breakpoints, regs, mem, step) | GDB/MI | 1 (first win; pairs with Ghidra) |
| tshark/dumpcap | passive network capture during a run (C2/exfil IOCs) | CLI + TLS mitm | 2 (cheap, high value) |
| QEMU | cross-arch emulation + full-system sandbox VM | `-s -S` gdbstub (+ GDB) | 3 (sandbox backbone) |
| Android emulator | dynamic APK (install/drive/hook/logcat/net) | AVD + Frida | 4 (completes APK story) |
| Renode | embedded/IoT firmware emulation | monitor/robot + GDB | 5 (niche) |

Composition: **execution backend** (QEMU/emulator/Renode) + **instrumentation**
(GDB-MI / Frida) + **passive observation** (tshark / strace / logcat).

### 7.3 Pipeline shape

Dynamic slots into the existing engine as a **verification stage**:

```
triage → investigate (static) → [dynamic verification] → synthesize → review
```

- Static produces a **hypothesis** ("input-controlled loop into fixed buffer —
  overflow suspected, reachability unproven").
- Dynamic **proves it**: feed the input under QEMU+GDB, observe the crash, capture
  register/stack state; or detonate the sample and capture real C2 packets.
- Synthesize with **both** static and runtime evidence.

This upgrades the vuln framework's weakest column: `reachability=proven` stops
meaning "I traced the calls" and starts meaning "**I ran it and it crashed, here's
the state.**" CVE-grade evidence.

Safety gate: dynamic actions are destructive, so the agent *proposes* them and the
user confirms at a **`Checkpoint`** (mechanism already in the engine).

### 7.4 Risks (where the real cost is)

1. **Executing hostile code** — isolation is non-negotiable (VM snapshots, no host
   network, contained bridge, kill-switch). #1 responsibility.
2. **Network tension with "offline"** — malware wants to phone home; need
   *controllable* network (INetSim/FakeNet or mitm) to observe without real egress.
3. **Anti-analysis** — malware detects emulators/debuggers; cat-and-mouse, not
   magic.

### 7.5 Sequence

GDB (native) → tshark capture → QEMU+gdbstub → Android emulator+Frida → Renode.

## 8. Connected mode — login + cloud project picker ✅

Local-only was the testing gap ("I can't even log in and pick my projects").
Connected mode closes it while keeping local-first the default.

### 8.1 Login (browser device flow, no terminal)

BINNY shares the openbin CLI's credentials (`~/.config/openbin/credentials.json`),
but the desktop can't tell a user to go run `openbin login`. So the OAuth 2.0
device authorization grant (RFC 8628) — the same flow the CLI uses — is ported
into `internal/auth/login.go`:

- `auth.StartDeviceLogin(ep)` → `{user_code, verification_uri_complete}`.
- `auth.(*DeviceLogin).Poll(ctx, ep)` → polls the token endpoint, saves the
  tokens to the shared file, returns the `Account` (email/username from the JWT).
- `auth.Status(ep)` / `auth.Logout()` for the UI. `config.DeviceAuthEndpoint()`
  is the new Keycloak URL.

A login done in the desktop also works for the CLI/TUI, and vice-versa.

### 8.2 Routes (`internal/serve/connected.go`)

```
GET  /api/auth/status   who's logged in (refreshes a stale-but-valid session)
POST /api/auth/login    SSE device flow: {code …} then {done, account} | {error}
POST /api/auth/logout   forget stored credentials
GET  /api/projects      the user's backend projects (openable = APK or BIN, ready)
POST /api/project/open  SSE: fetch → (APK) swap tree {ready,root} | (BIN) load
                        analysis {ready,summary} | {error}
```

Opening an **APK** reuses the cached-remote-source path
(`tools.PrefetchSourceTree` → `store.RemoteTreeDir(id)/src`) and the same
`setDir` swap GUI decompile uses — so `/api/files`, `/api/file`, `/api/chat` and
findings work against it unchanged. A re-open of a cached project is instant.

Opening a **binary** (BIN) has no source tree — see §8.4.

The served `server` tracks the backing project id (`curPID`) and, for binaries,
the analysis tool registry (`curReg`); both are surfaced at `/api/health`
(`projectId`, `binary`).

### 8.3 Frontend

**Cloud projects** in the menu opens a modal: signed out → "Sign in with
your browser" (opens the verification URL, shows the short code, waits); signed
in → the account line + a list of your projects. APK and binary projects are
openable; scripts/zips are shown disabled. Picking an APK streams open-progress
and swaps Explorer to the cloud tree; picking a binary loads its analysis and
drops you straight into chat (Explorer notes there's no tree). Local analysis
(drop an APK) still needs no login.

### 8.4 Binary projects — chat over the Ghidra analysis ✅

Binaries have no browsable tree (they're one analysis blob: functions with
decompiled C, strings, imports/exports, symbols, xrefs — see the Ghidra recon in
§7). That fits the chat-first design perfectly: there's nothing to browse, so the
**agent is the whole surface**. Opening a BIN builds a `tools.NewToolbox(client,
project)` + `Registry` and calls `tb.RegisterRead(reg)`, which registers the real
binary tool set (`list_functions`, `get_function`, `get_strings`, `get_imports`,
`get_exports`, `xrefs`, `reachability`, `search`, …) — the **same tools the TUI
uses**, not reimplementations. `handleOpenProject` runs `get_metadata` once to
load+cache the blob and returns it as the open summary.

The serve chat agent (`agent.go`) is now registry-aware: `record_finding` is
always offered; when `s.reg()` is set it exposes `reg.Defs()` and dispatches
calls through `reg.Run()`; otherwise it falls back to the read-only tree tools.
So "open a cloud binary and interrogate it" works today — fully through the
existing toolbox. The blob is cached (`store.SaveRemote`), so re-opens are
instant and work offline after the first fetch.

Alongside the chat there's a read-only **Binary panel** (a drawer): a function
list, strings, and imports (filterable), plus a decompiled-C viewer — click a
function to see its Ghidra pseudocode + disassembly in the Code drawer. It reads
the same cached analysis via `/api/bin/analysis` + `/api/bin/function`
(`binpanel.go`), straight from the stored toolbox (`Toolbox.Analysis()`), with no
agent loop. It auto-opens on a binary and is restored on reload.

### 8.5 Local binary import ✅

The ＋ button is now **＋ Open** and takes any file: drag in or pick an `.apk`
(→ JADX, §8.2) or any binary (`.exe`/`.elf`/Mach-O → Ghidra). `POST /api/analyze`
(`internal/serve/binary.go`) mirrors the APK decompile but for binaries —
`archdetect.Detect` → `ghidra.Analyze` → `api.ParseAnalysis` → `store.Save`,
then builds a local `api.Project` (`local:<sha12>`, kind BIN) and enters the same
binary chat mode as a cloud BIN. Cached by sha256, so re-dropping is instant. The
whole thing is **offline**: a local binary's analysis blob is read straight from
the store, so the toolbox needs no backend client (`NewToolbox(nil, project)`).
Raw/firmware images (no ELF/PE/Mach-O header) are handled too: the backend first
tries `archdetect.DetectFirmware` (uImage / embedded ELF / opcode census); only
if that fails does it emit a `need_processor` event, and the GUI shows a processor
picker (`archdetect.RawCandidates`) and resubmits with the chosen Ghidra language
id (recorded in the cache meta, raw-binary loader).

Scope note: **SCRIPT/zip projects don't open in the desktop** — unlike APKs they
aren't extracted into the backend's `srcDir` and `source-bundle` is APK-only, so
the client has no browsable tree or bundle to pull. That's a backend limitation,
not a desktop one; the picker shows them disabled and the open route returns a
clear "can't be opened yet" message.

## 9. Raw firmware: load base + string xrefs

A raw image (no ELF/PE/Mach-O header) is loaded by Ghidra's `BinaryLoader`,
which defaults to file offset 0. That is wrong for anything linked to run at a
high virtual address — the common case for a kernel (MIPS KSEG0 `0x80000000`,
many ARM kernels at `0x80000000`/`0xC0000000`). Every absolute pointer in the
code then lands past the end of the mapped image, so Ghidra resolves **no**
string/data xrefs: the decompiler prints bare address constants instead of the
string, and string→code navigation is impossible (the classic "stripped
firmware, can't find the parser" wall).

Fix (three parts):

- **Base detection** — `archdetect.DetectBase` (internal/archdetect/basedetect.go)
  recovers the load base without Ghidra, basefind-style: at the true base a
  pointer word that points at a string equals `base + stringOffset`, so every
  string-pointer votes for the same base and it wins by a landslide. All three
  raw-image paths (TUI, desktop `internal/serve/binary.go`, agent
  `internal/agent/decompile_tool.go`) call it and pass `ghidra.Request.ImageBase`.
- **Worker** — the default worker image (`openbin/ghidra-worker:8`, built from
  `platform/ghidra-worker/`) takes an `image_base` form field → `-loader-baseAddr`,
  and `extract.py` emits `string_refs` (each string's address + the functions
  that reference it). No manual image build or `OPENBIN_GHIDRA_IMAGE` override is
  needed — `ghidra.Request.ImageBase` carries the base to the worker.
- **Tooling** — `api.StringRef` carries the pivot; the agent gets a
  `find_string_xrefs` tool and the `search` tool annotates each string hit with
  the functions that use it.

Run it (raw firmware needs a Docker/Colima VM with ≥8 GB):

    colima start --memory 8 --cpu 4         # or Docker Desktop ≥ 8 GB
    ./run.sh

The worker's JVM heap is runtime-tunable (`MAXMEM`, default 2G). Loading a raw
image at its real base makes the decompiler resolve thousands of pointers, so
JVM heap + the native decompiler processes + OS must fit or the kernel OOM-kills
analyzeHeadless (`exited 137`). BINNY therefore sets `MAXMEM=4G` automatically
whenever it passes an `ImageBase` (raw image) — and only then, so analyzing an
ordinary binary on a modest laptop still runs at 2G. Override with
`BINNY_WORKER_HEAP` (e.g. `6G` on a 12 GB VM for a faster run with fewer stubbed
bodies).

Budget: loading at the real base resolves thousands of pointers, so the
decompiled output is much larger and slower to serialize. `ghidra.Analyze`
reserves a bigger tail (`BINNY_EXTRACT_TAIL_MARGIN`, default 1200s) out of the
total (`BINNY_ANALYZE_TIMEOUT`, default 3600s) so `extract.py` always writes a
(possibly partial) `result.json` with full `string_refs` before the hard kill;
`main.py` also salvages a partial result if the subprocess is killed anyway.
String xrefs come from auto-analysis (~4 min on the sample kernel), not from
decompilation, so they are present even when some function bodies are stubbed.
