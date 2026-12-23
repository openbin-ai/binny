# Plugins

A plugin teaches BINNY to use something it has no built-in support for. Two are in this repository: [Flipper Zero](../plugins/flipper) and [Tigard](../plugins/tigard). Both only read and listen, and run on Linux. With a WiFi board running [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) on the Flipper, `@flip what WiFi is around?` runs a fresh listen-only scan.

## Using one

```
binny plugin pack plugins/flipper          # makes flipper-0.2.0.bar
binny plugin install flipper-0.2.0.bar     # copies it in; it stays off
binny plugin on flipper                    # shows what it can do, then asks
```

`/plugin` does the same in the terminal UI and in BINNY Desktop. In Desktop, **Plugins** in the left menu lists them with their icons and switches them on and off.

### Your own icon

A plugin shows an icon, and so does its crew member. To use your own picture (PNG, JPEG, GIF or WebP, up to 512 KB), press **Upload icon…** in the Plugins window, or run:

```
binny plugin icon flipper ~/Pictures/dolphin.png
binny plugin icon flipper reset            # back to the one it ships with
```

Your icon is kept outside the plugin's files, so choosing one doesn't switch the plugin off, and it stays when you install a newer version. Removing the plugin removes it. In the terminal UI, switch a plugin on before opening a project: a running session keeps the tools it started with.

A plugin can bring a crew member. `@flip what's saved on my Flipper?` works in Desktop with no project open.

## Trust

**A plugin is a program that runs on your computer with your access.** BINNY can't stop it from doing more than it says, so only switch on plugins whose author you trust. What BINNY does do:

- Nothing runs until you switch it on. If its files change, or you install another version, it is off until you do so again.
- It doesn't get BINNY's environment variables, where LLM keys may be. It could still read files you can read.
- Tools marked `write` or `transmit` are not given to the model. Nothing in BINNY asks you before a single tool call yet, and that has to exist first.
- Tools the server offers but `plugin.json` doesn't list are ignored.
- The access level is the author's word. Read the code if it matters.

## Writing one

A `.bar` file is a zip of this folder:

```
plugin.json              required
server/                  an MCP server that talks over stdio, in any language
skills/<name>/SKILL.md   optional: how to use the tools well
agent.json               optional: a crew member
```

`plugin.json`:

| Field | Meaning |
|---|---|
| `format` | `1` |
| `id` | lower-case letters, digits and `-`. Tools are named `<id>_<tool>` |
| `name`, `version`, `description`, `author` | shown to the user |
| `icon` | optional: a `.png`, `.jpg`, `.gif` or `.webp` inside the plugin, up to 512 KB. SVG isn't accepted |
| `permissions` | plain sentences saying what it touches, shown before it is switched on |
| `platforms` | `linux`, `darwin`, `windows`; leave out for any |
| `requires` | programs that must be installed |
| `devices` | USB ids, such as `{"usb": "0483:5740", "product": "Flipper", "name": "Flipper Zero"}` |
| `server` | `command` and `args`. `${PLUGIN_DIR}` in `args` is the plugin's folder |
| `tools` | every tool, with `access` (`read`, `write` or `transmit`) and an optional `timeoutSec` (default 60) |

The server starts in its own data folder, also given as `BINNY_PLUGIN_DATA`. Write files there: changing the plugin's own folder switches it off. When the user presses Stop or a call times out, BINNY closes the server's input and ends it, so end any program you started when that happens.

For Python, copy [`binny_plugin.py`](../plugins/flipper/server/binny_plugin.py): it handles MCP, stopping, and serial ports using only the standard library.

Treat arguments as hostile. They come from a model that has been reading malware, so check anything that ends up in a command line.

Test against a real device with:

```
BINNY_PLUGIN_HW='flipper device_info {}' go test ./internal/plugin -run Hardware -v
```
