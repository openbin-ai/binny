"""Flipper Zero over USB: reads and listens, never transmits. Talks to the stock
command line, so it works without an app or a custom build. wifi_scan also needs
a firmware with the `js` command and a WiFi board running ESP32 Marauder."""
import glob
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from binny_plugin import Serial, Server, ToolError, printable  # noqa: E402

srv = Server("flipper")
PROMPT = b"\r\n>: "
CAPTURES = {"subghz": ".sub", "nfc": ".nfc", "lfrfid": ".rfid", "infrared": ".ir", "ibutton": ".ibtn"}
MAX_FILE = 1 << 20
MAX_TEXT = 16000

# The WiFi board hangs off the Flipper's own serial pins, which only code on the
# Flipper can reach. This is that code. It is fixed: the one thing a caller picks
# is how long it listens. scanall only receives; Marauder's attacks are not here.
SCAN_PATH = "/ext/.binny_wifi_scan.js"
SCAN_JS = """let serial = require("serial");
serial.setup("usart", 115200);
function drain(ticks) {
  for (let i = 0; i < ticks; i++) {
    delay(100);
    let d = serial.readAny(0);
    while (d !== undefined) { print("[[" + d + "]]"); d = serial.readAny(0); }
  }
}
serial.write("stopscan\\n"); drain(8);
serial.write("scanall\\n"); drain(%d);
serial.write("stopscan\\n"); drain(8);
serial.end();
"""


class Flipper(Serial):
    def __init__(self):
        ports = sorted(glob.glob("/dev/serial/by-id/usb-Flipper_Devices_Inc._*"))
        if not ports:
            raise ToolError("no Flipper Zero found — plug it in with a USB data cable, unlock it, and close qFlipper")
        super().__init__(ports[0], 115200)
        try:
            self.write(b"\r")
            try:
                self.until(PROMPT, 3)
            except ToolError:
                # A scan that was stopped halfway may still be running there.
                self.write(b"\x03\r")
                self.until(PROMPT, 5)
            while self.read(0.2):  # the welcome banner ends in a prompt of its own
                pass
        except BaseException:
            os.close(self.fd)
            raise

    def until(self, token, seconds=10):
        out, end = b"", time.monotonic() + seconds
        while not out.endswith(token):
            if time.monotonic() > end:
                raise ToolError("the Flipper didn't answer — is an app open on it, or is it locked?")
            out += self.read(0.5, 1)
        return out[:-len(token)]

    def command(self, line, seconds=10):
        self.write(line.encode("ascii") + b"\r")
        self.until(b"\r\n")  # its echo of the command
        out = self.until(PROMPT, seconds).decode("utf-8", "replace").replace("\r\n", "\n").strip()
        if "Storage error" in out:
            raise ToolError(out)
        return out

    def listing(self, path):
        for line in self.command("storage list " + quoted(path)).split("\n"):
            m = re.match(r"\s*\[([DF])\] (.*?)(?: (\d+)b)?$", line)
            if m:
                yield m.group(1) == "D", m.group(2), int(m.group(3) or 0)

    def remove(self, path):
        try:
            self.command("storage remove " + quoted(path))
        except ToolError:
            pass  # it wasn't there

    def run_script(self, path, source, seconds):
        """Run JavaScript on the Flipper from a temporary file; returns what it printed."""
        data = source.encode("ascii")
        self.remove(path)  # write_chunk appends, and a stopped run can leave one behind
        try:
            self.write(("storage write_chunk %s %d\r" % (quoted(path), len(data))).encode("ascii"))
            self.until(b"Ready\r\n")
            self.write(data)
            self.until(PROMPT)
            return self.command("js " + path, seconds)
        finally:
            self.remove(path)

    def size(self, path):
        m = re.search(r"File, size: (\d+)", self.command("storage stat " + quoted(path)))
        if not m:
            raise ToolError(path + " is not a file")
        return int(m.group(1))

    def contents(self, path):
        size = self.size(path)
        if size > MAX_FILE:
            raise ToolError("%s is %d bytes; this reads files up to %d" % (path, size, MAX_FILE))
        self.write(("storage read_chunks %s 512\r" % quoted(path)).encode("ascii"))
        self.until(b"\r\n")
        head = self.until(b"\r\n")
        m = re.match(rb"Size: (\d+)", head)
        if not m:
            raise ToolError("couldn't read %s: %s" % (path, printable(head)))
        left, out = int(m.group(1)), bytearray()
        while left:
            self.until(b"Ready?\r\n")
            self.write(b"y")
            want = min(512, left)
            while want:
                got = self.read(5, want)
                if not got:
                    raise ToolError("the Flipper stopped sending %s" % path)
                out += got
                want -= len(got)
                left -= len(got)
        self.until(PROMPT)
        return bytes(out)


def quoted(path):
    # The path goes into a command line. Only plain SD-card paths get through:
    # a line break or a quote could otherwise smuggle in another command.
    if not re.fullmatch(r"/ext(/[^\x00-\x1f\x7f\"\\/]+)*/?", path) or not path.isascii() or "/../" in path + "/":
        raise ToolError("path must be a plain path on the SD card, such as /ext/subghz")
    return '"%s"' % (path.rstrip("/"))


@srv.tool("device_info", "Firmware, hardware, region, radio and battery details of the connected Flipper Zero.")
def device_info():
    with Flipper() as f:
        keep = ("hardware.model", "hardware.region", "firmware.version", "firmware.origin", "firmware.branch",
                "firmware.build", "firmware.api", "radio.alive", "radio.mode", "charge.", "battery.")
        lines = f.command("info device").split("\n") + f.command("info power").split("\n")
        picked = [re.sub(r"\s+:", ":", line) for line in lines if line.startswith(keep)]
        return "\n".join(picked + ["", "SD card:", f.command("storage info /ext")])


@srv.tool("list_captures", "Every signal and tag saved on the SD card: sub-GHz, NFC, 125 kHz RFID, infrared and iButton files, with sizes.")
def list_captures():
    out = []
    with Flipper() as f:
        for folder, ext in CAPTURES.items():
            todo, seen = ["/ext/" + folder], 0
            while todo and seen < 60:
                path = todo.pop(0)
                seen += 1
                try:
                    entries = list(f.listing(path))
                except ToolError:
                    continue  # the folder isn't there
                for is_dir, name, size in entries:
                    if is_dir and name != "assets" and not name.startswith("."):
                        todo.append(path + "/" + name)
                    elif name.lower().endswith(ext):
                        out.append("%s/%s  %d bytes" % (path, name, size))
    return "\n".join(out) or "No saved captures on the SD card."


@srv.tool("list_files", "List one folder on the Flipper's SD card.",
          {"path": {"type": "string", "description": "Folder, starting with /ext (the SD card). Default /ext."}})
def list_files(path="/ext"):
    with Flipper() as f:
        rows = ["%s%s" % (n, "/" if d else "  %d bytes" % s) for d, n, s in f.listing(path)]
    return "\n".join(rows) or "Empty folder."


@srv.tool("read_file", "Read a file from the Flipper's SD card. Text comes back as text, anything else as hex. "
                       "For a raw sub-GHz recording use summarize_subghz first: the raw timings are long.",
          {"path": {"type": "string", "description": "File, starting with /ext."},
           "offset": {"type": "integer", "description": "Byte to start at. Default 0."}}, ["path"])
def read_file(path, offset=0):
    with Flipper() as f:
        data = f.contents(path)
    part = data[max(0, offset):]
    if b"\x00" in data[:1024]:
        part = part[:4096]
        text = "\n".join("%06x  %s" % (max(0, offset) + i, part[i:i + 16].hex(" ")) for i in range(0, len(part), 16))
    else:
        part = part[:MAX_TEXT]
        text = part.decode("utf-8", "replace")
    end = max(0, offset) + len(part)
    more = "" if end >= len(data) else "\n[%d of %d bytes; continue with offset=%d]" % (end, len(data), end)
    return "%s (%d bytes)\n%s%s" % (path, len(data), text, more)


@srv.tool("summarize_subghz", "Summarize a saved .sub file: frequency, modulation and protocol, and for a raw recording "
                              "the pulse timings, the likely symbol lengths and the start of each burst.",
          {"path": {"type": "string", "description": "A .sub file, starting with /ext."}}, ["path"])
def summarize_subghz(path):
    with Flipper() as f:
        text = f.contents(path).decode("utf-8", "replace")
    head, raw = [], []
    for line in text.splitlines():
        if line.startswith("RAW_Data:"):
            raw += [int(n) for n in re.findall(r"-?\d+", line[9:])]
        elif line.strip():
            head.append(line.strip())
    if not raw:
        return "\n".join(head)
    return "\n".join(head + [""] + summarize_pulses(raw))


@srv.tool("wifi_scan", "Listen for nearby 2.4 GHz WiFi networks with the WiFi board on the Flipper (needs ESP32 Marauder on it). "
                       "Receive-only. Returns signal strength, channel, BSSID and name, strongest first.",
          {"seconds": {"type": "integer", "minimum": 5, "maximum": 45, "description": "How long to listen. Default 20; shorter scans miss channels."}})
def wifi_scan(seconds=20):
    seconds = max(5, min(45, int(seconds)))
    with Flipper() as f:
        if "No application is running" not in f.command("loader info"):
            raise ToolError("an app is open on the Flipper — close it (press Back until you see the home screen) and try again")
        out = f.run_script(SCAN_PATH, SCAN_JS % (seconds * 10), seconds + 25)
    if "Running script" not in out:
        raise ToolError("this Flipper's firmware can't run scripts from its command line: " + out[:300])
    text = "".join(re.findall(r"\[\[(.*?)\]\] ?(?:\n|$)", out, re.S))
    if "scanall" not in text:
        raise ToolError("the WiFi board didn't answer. Check that it is seated firmly and has ESP32 Marauder on it. "
                        "The Flipper said: " + out[-300:])
    return networks(text, seconds)


def networks(text, seconds):
    """The access points in Marauder's scanall output."""
    found = {}
    for line in text.replace("\r", "").split("\n"):
        m = re.match(r"(?:> )?(-\d+) Ch: (\d+) ([0-9a-f:]{17}) ESSID: (.*?)(?: [0-9A-F]{2} [0-9A-F]{2})? *$", line)
        if not m:
            continue  # client devices and the board's own messages
        rssi, bssid, name = int(m.group(1)), m.group(3), m.group(4).strip()
        if bssid not in found or rssi > found[bssid][0]:
            found[bssid] = (rssi, int(m.group(2)), "(hidden)" if name in ("", bssid) else name)
    if not found:
        return "The board listened for %d seconds and heard no 2.4 GHz networks." % seconds
    rows = ["%4d dBm  ch %-2d  %s  %s" % (r, ch, b, json.dumps(n, ensure_ascii=False) if n != "(hidden)" else n)
            for b, (r, ch, n) in sorted(found.items(), key=lambda kv: -kv[1][0])]
    return "%d access points heard in %d seconds (2.4 GHz only):\n%s" % (len(rows), seconds, "\n".join(rows))


def summarize_pulses(raw):
    """raw: microseconds, positive = carrier on, negative = off."""
    out = ["Raw recording: %d pulses, %.1f ms in total." % (len(raw), sum(map(abs, raw)) / 1000)]
    for label, side in (("on", [n for n in raw if n > 0]), ("off", [-n for n in raw if n < 0])):
        groups = []  # lengths within 25% of each other belong together
        for n in sorted(side):
            if groups and n <= groups[-1][0] * 1.25:
                groups[-1].append(n)
            else:
                groups.append([n])
        top = sorted(groups, key=len, reverse=True)[:5]
        out.append("Carrier %s: " % label + (", ".join("~%d us x%d" % (g[len(g) // 2], len(g)) for g in top) or "none"))
    bursts, cur = [], []
    for n in raw:
        if n <= -5000:  # a long silence ends a burst
            bursts.append(cur)
            cur = []
        else:
            cur.append(n)
    bursts = [b for b in bursts + [cur] if len(b) >= 16]
    out.append("Bursts of 16 or more pulses (split at 5 ms of silence): %d" % len(bursts))
    for i, b in enumerate(bursts[:6]):
        out.append("  %d: %d pulses, starts %s" % (i + 1, len(b), " ".join(map(str, b[:40]))))
    return out


if __name__ == "__main__":
    srv.run()
