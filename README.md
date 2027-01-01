<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/binny-on-dark.png">
    <img src="docs/binny-on-light.png" width="160" alt="BINNY, the OpenBin mascot: a smiling file with bits rising off it">
  </picture>
</p>

<h1 align="center">BINNY</h1>

<p align="center">
  <b>An open source agent harness for reverse engineering.</b><br>
  Plug in any model, point it at a binary, and a crew of specialist agents works through the code with real tools and hands you a report to review.
</p>

<p align="center">
  <a href="https://github.com/openbin-ai/binny/releases/latest"><img src="https://img.shields.io/github/v/release/openbin-ai/binny?label=release&color=2ea043" alt="Latest release"></a>
  <a href="https://github.com/openbin-ai/binny/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/openbin-ai/binny/release.yml?label=build" alt="Release build status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="License: AGPL-3.0-or-later"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/openbin-ai/binny" alt="Go version"></a>
  <img src="https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-lightgrey" alt="Platforms: Linux, macOS, Windows">
  <a href="https://github.com/openbin-ai/binny/stargazers"><img src="https://img.shields.io/github/stars/openbin-ai/binny?style=flat&color=e3b341" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="https://openbin.ai/#binny"><b>Website</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#meet-the-crew"><b>The crew</b></a> ·
  <a href="#binny-desktop"><b>Desktop</b></a> ·
  <a href="#dynamic-analysis"><b>Dynamic analysis</b></a> ·
  <a href="#plugins"><b>Plugins</b></a> ·
  <a href="#models"><b>Models</b></a> ·
  <a href="#commands"><b>Commands</b></a> ·
  <a href="https://github.com/openbin-ai/binny/releases"><b>Releases</b></a> ·
  <a href="https://github.com/openbin-ai/binny/issues"><b>Issues</b></a>
</p>

---

BINNY is the harness, not the model. It brings the tools (decompiled functions, strings, imports, data, a sealed sandbox, local Ghidra and JADX, emulators and Frida), the playbooks, the crew, the budgets, the checkpoints and the report format. The model is whatever you plug in: Claude, GPT, DeepSeek, Qwen, Kimi, Gemini, Bedrock, or a local model through Ollama or LM Studio.

BINNY opens one of your [OpenBin](https://openbin.ai) or [OpenAPK](https://openapk.ai) projects, or decompiles a file on your disk, and works through the decompiled code. Every step is a tool call you can watch: it lists functions, reads decompilations, pulls strings, imports and data, runs scripts in a sealed sandbox, and records findings as it goes. Every finding has to point at evidence, or it is refused. The draft lands on the project report for you to check before anything is published.

It runs on your own model key, or on a local model. Nothing about your sample goes to us unless you put it in a project.

## Highlights

- **Any model.** Nine providers preconfigured, plus any OpenAI-compatible endpoint. Local models need no key.
- **A crew, not one agent.** Eight named specialists with their own tools, arranged into missions you can save, edit and rerun.
- **Evidence or it didn't happen.** Findings without an evidence reference are refused, and Parity re-checks each one before the report.
- **Terminal and Desktop.** The same engine in a TUI and in a graphical shell in your browser.
- **Local decompile.** Ghidra for binaries and firmware, JADX for APKs, on your machine. Nothing is uploaded.
- **Dynamic analysis, opt-in.** QEMU or Renode with GDB for binaries; a real Android guest with Frida for APKs.
- **Plugins.** Add hardware and tools BINNY has no built-in support for, or write your own. Anything that writes or transmits asks you before every call.
- **Your skills.** `SKILL.md` folders already installed for Claude Code, Codex and other agents work here too.

## Contents

- [Install](#install)
- [Meet the crew](#meet-the-crew)
- [Missions](#missions)
- [BINNY Desktop](#binny-desktop)
- [What it does](#what-it-does)
- [Dynamic analysis](#dynamic-analysis)
- [Plugins](#plugins)
- [Models](#models)
- [Commands](#commands)
- [Requirements](#requirements)
- [Build from source](#build-from-source)
- [Contributing](#contributing)
- [License](#license)

## Install

macOS and Linux:

```sh
curl -fsSL https://openbin.ai/install-binny.sh | sh
```

Windows (PowerShell):

```powershell
irm https://openbin.ai/install-binny.ps1 | iex
```

Then:

```sh
openbin login   # once; BINNY reuses the openbin CLI's sign-in
binny           # pick a project, set a key, go
binny desktop   # or the graphical BINNY Desktop, opened in your browser
binny update    # later: update in place to the latest release
```

Prebuilt binaries for every platform are on the [releases page](https://github.com/openbin-ai/binny/releases/latest). Signing in is only needed for OpenBin and OpenAPK projects; a file on your disk works without it.

## Meet the crew

BINNY is the captain. It triages the sample, hands out the tasking and writes the report. The work in between is done by a crew of specialists, each with its own role and a tool set limited to that role.

<table>
  <tr>
    <td align="center" width="25%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/binny-on-dark.png">
        <img src="docs/binny-on-light.png" width="80" alt="BINNY">
      </picture><br>
      <b>BINNY</b><br>
      <sub><i>Captain</i></sub><br>
      <sub>Triages the sample, hands out the tasking, writes the report.</sub>
    </td>
    <td align="center" width="25%">
      <img src="internal/serve/web/crew/siggy.png" width="96" alt="Siggy, a magnifying glass"><br>
      <b>Siggy</b><br>
      <sub><i>Lookout</i></sub><br>
      <sub>First wide sweep of metadata, imports and strings. Says what kind of thing this is and where to look.</sub>
    </td>
    <td align="center" width="25%">
      <img src="internal/serve/web/crew/twine.png" width="96" alt="Twine, a spool of thread"><br>
      <b>Twine</b><br>
      <sub><i>String and IOC hunter</i></sub><br>
      <sub>Pulls every host, path, key and mutex out of the strings and data, each tied to where it came from.</sub>
    </td>
    <td align="center" width="25%">
      <img src="internal/serve/web/crew/trace.png" width="96" alt="Trace, a compass"><br>
      <b>Trace</b><br>
      <sub><i>Navigator</i></sub><br>
      <sub>Reads code and proves call paths hop by hop, from entry point to sink.</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="internal/serve/web/crew/hex.png" width="96" alt="Hex, a hex nut"><br>
      <b>Hex</b><br>
      <sub><i>Engineer</i></sub><br>
      <sub>Crypto, encoded config and packing. Finds the routine and the key, then recovers the plaintext in the sandbox.</sub>
    </td>
    <td align="center">
      <img src="internal/serve/web/crew/dex.png" width="96" alt="Dex, a red Android devil"><br>
      <b>Dex</b><br>
      <sub><i>Android specialist</i></sub><br>
      <sub>The lead on an APK. Starts at the manifest and follows components, intents and permissions.</sub>
    </td>
    <td align="center">
      <img src="internal/serve/web/crew/rig.png" width="96" alt="Rig, a pulley block and hook"><br>
      <b>Rig</b><br>
      <sub><i>Rigger</i></sub><br>
      <sub>Runs the sample under QEMU, Renode or Android with Frida to prove or refute what the crew inferred. Only sails when you turn dynamic analysis on.</sub>
    </td>
    <td align="center">
      <img src="internal/serve/web/crew/parity.png" width="96" alt="Parity, a light bulb"><br>
      <b>Parity</b><br>
      <sub><i>Skeptic</i></sub><br>
      <sub>Finds nothing new. Re-reads the evidence behind each finding and confirms, downgrades or rejects it before the report.</sub>
    </td>
  </tr>
</table>

The crew shares one notebook and one set of findings. When a member finishes it hands back a short debrief, and can leave a lead for a crewmate (a handoff), which that crewmate sees as a lead and never as evidence. `/crew` shows who is working, on what, and what each has spent.

## Missions

A mission is a saved pipeline: which crew members run, in what order, with what tasking, and where the run pauses for you.

- **`/investigate` runs the default mission.** After triage, BINNY assembles the crew from whoever owns the objectives the playbooks picked, then Parity verifies. Rig is never added automatically.
- **`/mission <name>` runs a saved one.** `/missions` lists them, `/mission solo` is BINNY alone (the classic single-agent run), and `/mission save <name>` keeps the current run as a mission. They live in `~/.config/binny/missions/`.
- **Tasking.** Give the whole mission, or one crew member, its own instructions. Tasking is a hint: it never overrides the evidence rule.
- **Checkpoints.** Place a gate between two steps and the run pauses there until you `/continue`. `/skip` ends the member at work and moves on.
- **Parallel steps.** Members of a group run at the same time when the provider allows it.
- **A different model per step.** For example, run Parity on another provider than the finders.
- **Parity is removable.** Drop it from a mission and the draft is labelled "unverified".
- **Experience.** Opt-in method notes that build up across runs, scoped by target type and role. The crew proposes lessons; nothing is saved until you keep it with `/experience`. Notes about a specific sample (an indicator, a hash, an address) are refused.

In Desktop, the Mission button opens the same thing as an editor and a live run view.

## BINNY Desktop

The same engine with a graphical shell. `binny desktop` starts it on a loopback port and opens it in your browser; nothing else to install.

```sh
binny desktop                      # drop an APK or binary, or sign in and open a project
binny desktop --dir ./decompiled   # start on a decompiled tree you already have
```

What's in it:

- **Explorer and Code panes** for decompiled sources, and a **Binary panel** (functions, strings, imports, decompiled C) for Ghidra projects.
- **Chat** with the agent that shows every tool call, with a Stop button, the `/` commands, and `@name` to address a crew member directly.
- **Mission editor and run view**: arrange the crew, add checkpoints and tasking, watch each step, review Experience.
- **Findings drawer**, where each finding opens the function or file it is about, plus **Highlights**, **Artifacts** (decryptors, PoCs, YARA rules) and a **Report drawer**.
- **A live console** for dynamic runs.
- **Cloud**: sign in to open a project from your OpenBin or OpenAPK account. `Save to project` (or asking BINNY to push) writes the draft report to that project, and highlights land on its Highlights board.
- **Models**: local models work the same as in the terminal, and you can add custom models and endpoints or enter a key in the app.

A standalone app with its own window (Electron, `desktop/`) is built from the same backend; installers are attached to the `desktop-v*` releases.

## What it does

**Investigate.** `/investigate` starts the full loop. Triage classifies the sample against the STIX 2.1 malware vocabulary, picks the matching playbooks, then the crew investigates function by function until the budget or the evidence runs out, and BINNY writes the draft. `/mode malware` and `/mode vuln` switch the lens between a malware analysis report and a vulnerability research report; `/focus` scopes a vulnerability hunt to classes such as memory, auth or crypto.

**Three ways to run it.** `/autonomy autonomous` runs to a finished draft with no stops. `supervised` pauses at phase boundaries and whenever BINNY is unsure, and asks you. `collaborative` adds a short interview before the write-up: audience, depth, framing.

**Direct and ask.** `/start` is direct mode: just talk to BINNY and it uses its tools as you direct. `/ask` skips the pipeline: pick up a project at its current state and question it, verify a claim in an existing report, inspect one function, or build a defensive proof of concept such as a config decryptor. An existing report is treated as claims to check, not facts.

**Tools, not vibes.** Read tools work on the project's analysis: metadata, function list, decompiled function, strings, imports, exports, data symbols, raw data reads. Android projects get their own set: the parsed manifest (permissions, exported components, intent filters), code search, find definition / find usages, and file listing and reads; the native-only tools are not offered there. `/sample <path>` attaches the raw binary and unlocks extraction. The sandbox `run` tool executes scripts in a Docker container with no network, a read-only root, a read-only sample mount, dropped capabilities and CPU, memory and pid limits. `/work` is a persistent workspace that survives between sessions.

**Skills you already have.** BINNY picks up the agent skills installed on your machine: any folder holding a `SKILL.md` (the format Claude Code, Codex and other agents share) under `.claude/skills`, `.agents/skills`, `.codex/skills` or `.binny/skills` where you started BINNY, `~/.config/binny/skills`, `~/.claude/skills`, `~/.agents/skills`, `~/.codex/skills`, Claude Code plugins, and any folder listed in `BINNY_SKILLS_PATH`. `/skill` lists them, `/skill <name>` switches one on for BINNY and the whole crew, `/skill off` switches them off. Nothing is loaded until you switch it on, a skill never outranks BINNY's own evidence and safety rules, and the choice lasts for the session. Skills are written for general-purpose agents: BINNY follows the written method with its own tools, and cannot run scripts or open extra files that ship in a skill's folder.

**Local decompile.** `/decompile <path> [processor]` runs Ghidra on your machine and keeps the result on disk. Nothing is uploaded. Raw firmware takes a Ghidra processor ID such as `ARM:LE:32:v7`. Point it at an `.apk` or `.xapk` and it runs JADX instead, with the same worker image as `openbin apk` (the image cache is shared with the openbin CLI); every Android tool then reads the decompiled tree from disk. `/upload` turns that local APK into an OpenAPK project without decompiling again. Multi-sample projects (dropper plus payloads, firmware revisions) are handled with `/samples` and `/switch`.

**Resume.** Sessions auto-save after every step. Reopen a project marked resumable and BINNY continues where it stopped.

**Report.** `/draft` shows the draft, `/findings` the recorded findings, IOCs, classification and coverage. `/save` pushes the draft to the project report as a draft for you to review.

## Dynamic analysis

Everything above is static: the sample is read, never run. Dynamic analysis is a separate capability that you turn on per session with `/dynamic`. It is off at the start of every session and is never remembered.

When it is on, Rig takes one claim the crew inferred statically (a path that is reached, a buffer after it is decrypted, a crash on crafted input, a URL a method returns) and runs the sample to prove or refute it.

| Target | Runs under | Instrumented with | Turn it on | Image to build |
| --- | --- | --- | --- | --- |
| A Linux program, any architecture | `qemu-user` | GDB script | `/dynamic on` | `openbin/binny-dynamic` |
| A kernel, bootloader or firmware image | `qemu-system` | GDB script | `/dynamic on` | `openbin/binny-dynamic` |
| Bare-metal MCU firmware | Renode | GDB script | `/dynamic on` | `openbin/binny-dynamic` |
| An APK | Android Emulator (Android 11, x86_64, rooted, ARM code translated) | Frida script | `/dynamic android` | `openbin/binny-android` |

How a run works:

- **One call is one cold run.** A fresh emulator or Android guest boots, the script runs under a time limit, and everything is thrown away. Nothing carries over between runs.
- **The model writes the script.** GDB commands for a binary, Frida JavaScript for an APK, from the addresses, classes and methods the decompiled code names. For an APK it also scripts the inputs: taps, text, a screen dump with coordinates, starting a component, sending a broadcast, a root shell in the guest.
- **Offline and contained.** Runs happen in their own container with no network, a read-only root, no capabilities and a non-root user. An APK only ever runs inside the Android guest, which is a virtual machine.
- **Reproducible evidence.** Each run keeps its driver, script and logs under `dyn/run-NNN` in the workspace, and findings cite that directory.

Build the images once:

```sh
docker build -t openbin/binny-dynamic:1 sandbox/dynamic   # QEMU, Renode, GDB (about 1.2 GB)
docker build -t openbin/binny-android:1 sandbox/android   # Android Emulator + Frida (several GB)
```

The Android image needs a Linux host with KVM (`/dev/kvm`). It contains the Android SDK emulator and a Google system image: building it accepts the Android SDK licences, and the result may not be redistributed, so it is built locally and never published.

Good to know for Android runs: the guest has no network, so hook where a request is built and not where the response arrives; hooks in ARM-only native libraries are unreliable because that code is translated; and a split APK or XAPK has to be unpacked to its base APK first. More detail is in [docs/DESKTOP.md](docs/DESKTOP.md) §7.

## Plugins

A plugin gives BINNY new tools, such as a radio or a debug probe, and sometimes a new crew member to work them. Plugins are free, and anyone can publish one on openbin.ai.

```sh
binny plugin search nfc      # look through the plugins on openbin.ai
binny plugin info <id>       # what one does, and its versions
binny plugin install <id>    # download it, see what it can do, and choose whether to switch it on
binny plugin update          # check for newer versions
```

`/plugin` does the same in the terminal UI, and Desktop has a **Plugins** window. Two plugins are in this repository, both for Linux and both read-only: [Flipper Zero](plugins/flipper) and [Tigard](plugins/tigard). From a clone, `binny plugin install ./plugins/flipper` installs one.

**A plugin is a program that runs on your computer with your access**, so only switch on ones you trust. To help you decide:

- Nothing runs until you switch it on, and it switches off again if its files change.
- Tools marked `write` or `transmit` ask before every call and show exactly what would be sent. There is no "always allow".
- OpenBin reviews each version before listing it, and BINNY checks that what it downloads is what was published. Neither proves that a plugin is safe.

### Write your own

Paste this into Claude Code, Codex, Cursor or another coding agent:

```
Build a BINNY plugin by following these instructions:
https://openbin.ai/binny-plugin.md
```

Or start from a small working plugin yourself:

```sh
binny plugin new my-device         # makes ./my-device
binny plugin test ./my-device      # starts it and checks its tools
binny plugin publish ./my-device   # sends it to OpenBin for review
```

The `.bar` format, the trust rules and publishing are described in [docs/PLUGINS.md](docs/PLUGINS.md).

## Models

Bring your own key. `/key` stores a key locally, `/model` switches, `/models` lists what is configured. `/endpoint <url>` points a provider at another host, for example a gateway that fronts the Claude Messages API on your own domain. Config lives in `~/.config/binny/config.json`.

| Provider | Kind | Key |
| --- | --- | --- |
| Anthropic (Claude) | native | yours |
| OpenAI (GPT) | native | yours |
| DeepSeek, Qwen, Kimi, Gemini | OpenAI-compatible | yours |
| Amazon Bedrock | native | your AWS credentials |
| Ollama, LM Studio | local | none |
| llama.cpp, vLLM, any gateway | OpenAI-compatible, via `/endpoint` | as needed |

### Local models

Ollama and LM Studio are preconfigured and need no key. Start the server, pick `ollama` or `lmstudio` in setup (or `/model ollama`), and BINNY lists the models you have pulled. llama.cpp (`llama-server`) and vLLM work the same way: `/endpoint ollama http://localhost:8080/v1`.

Two things matter for a local model:

- It must support tool calling. qwen3, gpt-oss, llama3.1 and newer, mistral-nemo and devstral do; most small instruct models do not.
- The context window must be big enough. Ollama defaults to 4k, which is too small for decompiled code; run it with `OLLAMA_CONTEXT_LENGTH=32768` or set `num_ctx` in a Modelfile. BINNY compacts history earlier for local providers (`contextTokens` in config.json) so the tool list stays in the window.

## Commands

Type `/` in the prompt for the palette, or `/help` for the full list.

| Command | What it does |
| --- | --- |
| **Run** | |
| `/investigate` | autopilot: triage, playbooks, crew, draft report |
| `/start` | direct mode: just talk to BINNY and it uses its tools as you direct |
| `/ask` | Q&A mode on the current project |
| `/autonomy <mode>` | autonomous, supervised or collaborative |
| `/mode malware\|vuln` | analysis lens |
| `/focus` | vuln only: scope the hunt to classes (memory, auth, crypto, …) |
| `/continue`, `/stop` | resume from a checkpoint; stop early and write up now |
| **Crew and missions** | |
| `/crew` | who is working, on what, and what each has spent |
| `/missions`, `/mission <name>` | list saved missions; run one (`solo` = BINNY alone, `save <name>` keeps this run) |
| `/skip` | end the crew member at work and move the mission on |
| `/experience` | review the crew's method notes; keep lessons from this run |
| `/skill [name \| off [name]]` | list installed agent skills (`SKILL.md` folders) and switch one on for this session |
| `/plugin [search \| install \| on \| off \| update …]` | find, install and manage [plugins](#plugins) |
| `/dynamic [on\|user\|android\|off]` | let the crew run the sample under QEMU / Renode with GDB, or an APK in Android with Frida (off by default) |
| **Samples** | |
| `/sample <path>` | attach the raw binary (enables extraction) |
| `/decompile <path> [proc]` | local decompile, kept on disk (Ghidra for binaries, JADX for APKs) |
| `/upload` | create an OpenAPK project from the attached local APK |
| `/samples`, `/switch` | multi-sample projects |
| `/workspace [path]` | persistent sandbox workspace mounted at `/work` |
| `/intel` | record analyst intel for this sample |
| `/refresh` | drop this project's cached analysis and fetch it again |
| **Report** | |
| `/draft`, `/findings`, `/save` | show the draft; show findings, IOCs and coverage; push the draft to the project |
| **Session** | |
| `/model`, `/models`, `/key`, `/endpoint` | providers |
| `/budget [n]` | per-project token budget |
| `/status`, `/settings`, `/project` | session state, settings, project picker |
| `/help`, `/quit` | all commands; exit |

## Requirements

| For | You need |
| --- | --- |
| BINNY itself | nothing: one static binary for Linux, macOS or Windows |
| A model | an API key for a provider, or a local model server (Ollama, LM Studio) |
| OpenBin / OpenAPK projects | the `openbin` CLI, signed in once |
| `/decompile` and the sandbox `run` tool | Docker |
| A plugin | whatever its page lists; the two in this repository need Linux and Python 3, and Tigard also needs `flashrom` |
| `/dynamic on` | Docker and the `openbin/binny-dynamic` image |
| `/dynamic android` | a Linux host with KVM, Docker and the `openbin/binny-android` image |

## Build from source

Go 1.22 or newer for a release build; the module itself compiles on Go 1.18.

```sh
git clone https://github.com/openbin-ai/binny.git
cd binny
go build -o binny .
go test ./...
```

Releases are cut by tagging `v*` (see [`.github/workflows/release.yml`](.github/workflows/release.yml)) or with `scripts/release-local.sh <tag>`. The workflow cross-compiles for Linux, macOS and Windows, and the binaries are mirrored to [`openbin-ai/binny-releases`](https://github.com/openbin-ai/binny-releases), which the installers and `binny update` read from.

Design notes: [docs/CREW.md](docs/CREW.md) (the crew, missions and experience) and [docs/DESKTOP.md](docs/DESKTOP.md) (Desktop and dynamic analysis).

## Contributing

Pull requests are welcome, and so are [bug reports and ideas](https://github.com/openbin-ai/binny/issues). Contributors must sign the [Contributor License Agreement](CLA.md) once; it lets the project stay AGPL while OpenBin can offer the same code under a commercial licence to teams that cannot use AGPL. The CLA Assistant bot will prompt you on your first pull request.

## License

BINNY is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). The platform BINNY talks to is [openbin-ai/platform](https://github.com/openbin-ai/platform), under the same licence.

<p align="center">
  <sub>Part of <a href="https://openbin.ai">OpenBin</a> · <a href="https://openapk.ai">OpenAPK</a> · <a href="https://openbin.ai/#binny">openbin.ai/#binny</a></sub>
</p>
