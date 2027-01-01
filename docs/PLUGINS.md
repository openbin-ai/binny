# Plugins

A plugin teaches BINNY to use something it has no built-in support for. Two are in this repository: [Flipper Zero](../plugins/flipper) and [Tigard](../plugins/tigard). Both only read and listen, and run on Linux. With a WiFi board running [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) on the Flipper, `@flip what WiFi is around?` runs a fresh listen-only scan.

## Using one

```
binny plugin search nfc         # look through the plugins on openbin.ai
binny plugin info flipper       # what one does, and its versions
binny plugin install flipper    # downloads it, shows what it can do, and asks
```

`/plugin` does the same in the terminal UI and in BINNY Desktop. In Desktop, **Plugins** in the left menu lists what you have, and its **openbin.ai** tab lists what you can get.

To install from a file, give its path: `binny plugin install ./flipper-0.2.0.bar`. A plugin folder works too (`./my-plugin`). A bare name always means openbin.ai, whatever is in the current folder.

`binny plugin update` checks the plugins that came from openbin.ai. `binny plugin update flipper` installs the newest version, says what it can do that the old one couldn't, and asks again before it runs. If openbin.ai took a plugin down, the check says why and switches it off. BINNY never checks on its own.

In the terminal UI, switch a plugin on before opening a project: a running session keeps the tools it started with.

### Your own icon

A plugin shows an icon, and so does its crew member. To use your own picture (PNG, JPEG, GIF or WebP, up to 512 KB), press **Upload icon…** in the Plugins window, or run:

```
binny plugin icon flipper ~/Pictures/dolphin.png
binny plugin icon flipper reset            # back to the one it ships with
```

Your icon is kept outside the plugin's files, so choosing one doesn't switch the plugin off, and it stays when you install a newer version. Removing the plugin removes it.

A plugin can bring a crew member. `@flip what's saved on my Flipper?` works in Desktop with no project open.

## Trust

**A plugin is a program that runs on your computer with your access.** BINNY can't stop it from doing more than it says, so only switch on plugins whose author you trust. What BINNY does do:

- Nothing runs until you switch it on. If its files change, or you install another version, it is off until you do so again.
- It doesn't get BINNY's environment variables, where LLM keys may be. It could still read files you can read.
- Tools marked `write` or `transmit` ask you before every single call, and show exactly what would be sent. There is no "always allow". With nobody to ask, those tools aren't offered to the model.
- A plugin's crew member can use the plugin's own tools and the ones that only read the open target. It can't ask for the sandbox or the report.
- A download from openbin.ai must match its published checksum, name and version. That shows it arrived as published. It doesn't show that it is safe.
- Tools the server offers but `plugin.json` doesn't list are ignored.
- The access level is the author's word: a tool marked `read` runs without asking, whatever it really does. OpenBin reviews each version before listing it, which lowers that risk but doesn't remove it. Read the code if it matters.

## Writing one

To have a coding agent write it, paste this into Claude Code, Codex, Cursor or similar:

```
Build a BINNY plugin by following these instructions:
https://openbin.ai/binny-plugin.md
```

To write it yourself:

```
binny plugin new my-device              # a small working plugin in ./my-device
binny plugin test ./my-device           # starts it, compares its tools with plugin.json
binny plugin test ./my-device read_note # runs one tool; add JSON for its arguments
binny plugin check ./my-device          # checks the files without running anything
binny plugin install ./my-device        # try it with BINNY itself
```

`test` runs the plugin's code without installing it. You typed the call, so it doesn't ask before a `write` or `transmit` tool.

The generated plugin is Python and uses only the standard library. `server/binny_plugin.py` handles MCP, stopping and serial ports. Any language works: the server is a program that speaks MCP over stdio.

## The .bar format

A `.bar` file is a zip of this folder:

```
plugin.json              required
server/                  an MCP server that talks over stdio, in any language
skills/<name>/SKILL.md   optional: how to use the tools well
agent.json               optional: a crew member
README.md                optional: the plugin's page on openbin.ai, up to 64 KB
```

`plugin.json`:

| Field | Meaning |
|---|---|
| `format` | `1` |
| `id` | 2-31 characters: lower-case letters, digits and `-`. Tools are named `<id>_<tool>`, with `-` turned into `_` |
| `name`, `description` | shown to the user |
| `version` | `1.2.3` or `1.2.3-beta.1` ([semver](https://semver.org), without build metadata) |
| `author`, `license`, `homepage` | optional; `homepage` must be `https://` |
| `keywords` | optional: up to 8, for search |
| `icon` | optional: a `.png`, `.jpg`, `.gif` or `.webp` inside the plugin, up to 512 KB. SVG isn't accepted |
| `minBinny` | optional: the oldest BINNY it works with, such as `0.3.0` |
| `permissions` | plain sentences saying what it touches, shown before it is switched on |
| `platforms` | `linux`, `darwin`, `windows`; leave out for any |
| `requires` | programs that must be installed |
| `devices` | USB ids, such as `{"usb": "0483:5740", "product": "Flipper", "name": "Flipper Zero"}` |
| `server` | `command` and `args`. `${PLUGIN_DIR}` in `args` is the plugin's folder |
| `tools` | every tool, with `access` (`read`, `write` or `transmit`) and an optional `timeoutSec` (default 60) |

`agent.json` has `id`, `name`, `title`, `blurb`, `job` and `defaultTask`, and optionally `accent`, `voice` and `readTools` (the built-in read tools the member also needs).

Rules every reader of the format applies:

- A field the format doesn't have, a field written twice, or one in the wrong case is an error. Otherwise two programs could read two different plugins from one file.
- At most 2000 files and 64 MB unpacked. openbin.ai takes `.bar` files up to 16 MB.
- File names must work on Linux, macOS and Windows, and no two may differ only in case. Links aren't allowed.
- `binny plugin pack` leaves out hidden files and Python caches. The same files always give the same bytes, so anyone can rebuild a `.bar` and compare checksums.

The server starts in its own data folder, also given as `BINNY_PLUGIN_DATA`. Write files there: changing the plugin's own folder switches it off. When the user presses Stop or a call times out, BINNY closes the server's input and ends it, so end any program you started when that happens.

Choose the access level by what a tool does, not by what it is for: `read` changes nothing, `write` changes the device or what is stored on it, `transmit` sends something over the air.

Treat arguments as hostile. They come from a model that has been reading malware, so check anything that ends up in a command line.

Test against a real device with:

```
BINNY_PLUGIN_HW='flipper device_info {}' go test ./internal/plugin -run Hardware -v
```

## Publishing

```
openbin login
binny plugin publish ./my-device
```

It lists every file that would be sent and asks first. OpenBin reviews each version before it is listed. Your first submission claims the id for your account. A published version can't be replaced: raise `version` and publish again. If you find a problem in one, withdraw it on your plugins page at app.openbin.ai.
