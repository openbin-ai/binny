"""Tigard: UART listening and SPI flash reading. Nothing here writes to a target."""
import glob
import hashlib
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from binny_plugin import Serial, Server, ToolError, printable  # noqa: E402

srv = Server("tigard")
DATA = os.environ.get("BINNY_PLUGIN_DATA") or os.getcwd()
BAUDS = (115200, 9600, 57600, 38400, 19200, 921600, 230400, 460800)
# Channel B of the FT2232H; 60 MHz / 10 = 6 MHz, slow enough for clip leads.
PROGRAMMER = "ft2232_spi:type=2232H,port=B,divisor=10"


def uart_port():
    ports = sorted(glob.glob("/dev/serial/by-id/usb-SecuringHardware.com_Tigard*-if00-port0"))
    if not ports:
        raise ToolError("no Tigard found — plug it in with a USB data cable")
    return ports[0]


@srv.tool("status", "Is the Tigard connected, and can this computer use it? Run this first.")
def status():
    port = uart_port()
    out = ["Tigard connected: " + os.path.basename(port)]
    out.append("UART: " + ("ready" if os.access(port, os.R_OK | os.W_OK)
                           else "no permission — add your user to the 'dialout' group, then log in again"))
    node = usb_node()
    if node and not os.access(node, os.R_OK | os.W_OK):
        out.append("SPI flash: no permission — unplug the Tigard and plug it back in; if that doesn't help, "
                   "check that flashrom's udev rules are installed and your user is in the 'plugdev' group")
    else:
        out.append("SPI flash: ready")
    out.append("BINNY can't read the voltage switch or see the wiring: ask the analyst about both.")
    return "\n".join(out)


def usb_node():
    for d in glob.glob("/sys/bus/usb/devices/*"):
        try:
            with open(d + "/product") as f:
                if not f.read().startswith("Tigard"):
                    continue
            with open(d + "/busnum") as b, open(d + "/devnum") as n:
                return "/dev/bus/usb/%03d/%03d" % (int(b.read()), int(n.read()))
        except OSError:
            continue
    return None


@srv.tool("uart_listen", "Listen on the Tigard's UART and return what the target prints. Sends nothing. "
                         "Ask the analyst to power-cycle the target once listening starts, to catch its boot log.",
          {"baud": {"type": "integer", "description": "Speed, usually 115200. Use uart_detect_baud if unsure."},
           "seconds": {"type": "integer", "description": "How long to listen, 1-120. Default 15."}})
def uart_listen(baud=115200, seconds=15):
    seconds = max(1, min(120, seconds))
    with Serial(uart_port(), baud) as s:
        data = s.read(seconds, 200000)
    if not data:
        return ("Nothing arrived in %d seconds at %d baud. Usual causes: the target printed nothing in that time, "
                "its TX isn't wired to the Tigard's RX, ground isn't connected, or the voltage switch is wrong." % (seconds, baud))
    name = os.path.join(DATA, time.strftime("uart-%Y%m%d-%H%M%S.log"))
    with open(name, "wb") as f:
        f.write(data)
    text = printable(data)
    if len(text) > 16000:
        text = text[:8000] + "\n[... middle left out, the full log is in the file ...]\n" + text[-8000:]
    note = "" if score(data) > 0.8 else "\nMuch of this is unreadable: the speed is probably wrong. Try uart_detect_baud."
    return "%d bytes at %d baud, saved to %s%s\n\n%s" % (len(data), baud, name, note, text)


def score(data):
    """Share of bytes that look like console text."""
    return sum(b in (9, 10, 13, 27) or 32 <= b < 127 for b in data) / len(data) if data else 0.0


@srv.tool("uart_detect_baud", "Find the UART speed by listening at the common ones. The target has to be printing the "
                              "whole time, so have the analyst reboot it repeatedly, or keep it busy.",
          {"seconds_each": {"type": "integer", "description": "Seconds per speed, 1-10. Default 4 (8 speeds)."}})
def uart_detect_baud(seconds_each=4):
    seconds_each = max(1, min(10, seconds_each))
    rows, best = [], (0.0, 0, 0)
    for baud in BAUDS:
        with Serial(uart_port(), baud) as s:
            data = s.read(seconds_each, 20000)
        rows.append("%7d: %5d bytes, %3d%% readable  %s" % (baud, len(data), score(data) * 100, printable(data[:40]).replace("\n", " ")))
        if len(data) >= 16:
            best = max(best, (score(data), len(data), baud))
    if best[0] > 0.9:
        verdict = "Most likely %d baud." % best[2]
    elif any(not r.split(":")[1].strip().startswith("0 ") for r in rows):
        verdict = "Data arrived, but no speed gave readable text. The target may use an unusual speed, or not be a text console."
    else:
        verdict = "Nothing arrived at any speed: check the wiring, the voltage switch, and that the target is printing."
    return verdict + "\n" + "\n".join(rows)


def flashrom(args, timeout):
    uart_port()  # a clear message when the Tigard isn't there
    code, out = srv.run_program(["flashrom", "-p", PROGRAMMER] + args, timeout)
    if "Unable to open FTDI device" in out:
        raise ToolError("this computer can't open the Tigard for SPI. Unplug it and plug it back in, then try again; "
                        "if it still fails, run the status tool. (%s)" % out.strip().splitlines()[-2])
    return code, out


def found(out):
    return re.findall(r'Found (.+?) flash chip "([^"]+)" \((\d+) kB', out)


NO_CHIP = ("No flash chip answered. Usual causes: the clip isn't seated or is on backwards (pin 1 is marked by a dot), "
           "the voltage switch is wrong, or the rest of the board is holding the bus — a chip read in place often "
           "needs the board's processor held in reset, or the chip lifted off.")


@srv.tool("flash_id", "Identify the SPI flash chip connected to the Tigard. Reads only. "
                      "Confirm the voltage switch with the analyst BEFORE calling this.")
def flash_id():
    _, out = flashrom([], 120)
    chips = found(out)
    if not chips:
        return NO_CHIP + "\n\nflashrom said:\n" + out.strip()[-1500:]
    rows = ["%s %s, %s kB" % c for c in chips]
    if len(rows) > 1:
        rows.append("These share one ID. Read the marking on the chip and pass that name as `chip` to flash_dump.")
    return "\n".join(rows)


@srv.tool("flash_dump", "Copy the whole SPI flash chip to a file on this computer. Reads it twice and compares, so a bad "
                        "connection is caught. Reads only. Confirm the voltage switch with the analyst BEFORE calling this.",
          {"chip": {"type": "string", "description": "Chip name as flash_id gave it. Needed only when it listed several."}})
def flash_dump(chip=""):
    if chip and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._/()-]{0,80}", chip):
        raise ToolError("that isn't a chip name from flash_id")
    pick = ["-c", chip] if chip else []
    base = os.path.join(DATA, time.strftime("flash-%Y%m%d-%H%M%S"))
    sums = []
    for part in (base + ".bin", base + ".second"):
        code, out = flashrom(pick + ["-r", part], 1500)
        if not found(out):
            raise ToolError(NO_CHIP)
        if code != 0 or not os.path.exists(part):
            raise ToolError("the read failed. flashrom said:\n" + out.strip()[-1500:])
        with open(part, "rb") as f:
            data = f.read()
        sums.append(hashlib.sha256(data).hexdigest())
    if sums[0] != sums[1]:
        raise ToolError("two reads of the chip gave different data, so neither can be trusted. Reseat the clip, shorten the "
                        "wires and try again. Both are kept: %s.bin and %s.second" % (base, base))
    os.remove(base + ".second")
    note = ""
    if len(set(data)) == 1:
        note = "\nWARNING: every byte is 0x%02x. That is an empty chip or a bad connection, not firmware." % data[0]
    return ("Saved %s.bin\n%d bytes, SHA-256 %s\nTwo reads matched.%s\n"
            "To analyze it, the analyst can attach that file with /sample." % (base, len(data), sums[0], note))


if __name__ == "__main__":
    srv.run()
