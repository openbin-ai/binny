"""What a BINNY plugin server needs: MCP over stdio, and a serial port.

Standard library only. Copy this file into your plugin's server/ folder (the
bundled plugins each carry the same copy).

    srv = Server("my-device")

    @srv.tool("read_thing", "What it does.", {"n": {"type": "integer"}})
    def read_thing(n=1):
        return "text for the model"      # raise ToolError("why") to fail

    srv.run()
"""
import json
import os
import queue
import select
import subprocess
import sys
import threading
import time


class ToolError(Exception):
    """A failure the model should read."""


class Server:
    def __init__(self, name, version="0.1.0"):
        self.info = {"name": name, "version": version}
        self.tools = {}
        self.out = threading.Lock()
        self.children = set()

    def tool(self, name, description, properties=None, required=()):
        schema = {"type": "object", "properties": properties or {}, "additionalProperties": False}
        if required:
            schema["required"] = list(required)

        def register(fn):
            self.tools[name] = (fn, {"name": name, "description": description, "inputSchema": schema})
            return fn
        return register

    def run_program(self, argv, timeout):
        """Run a program and return (exit code, output). It is killed if BINNY stops the plugin."""
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.children.add(p)
        try:
            out, _ = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            raise ToolError("%s did not finish in %d seconds" % (argv[0], timeout))
        finally:
            self.children.discard(p)
        return p.returncode, out.decode("utf-8", "replace")

    def run(self):
        # Calls run one at a time on a worker, so this thread always notices
        # BINNY closing our input — that is how it says stop.
        calls = queue.Queue()
        threading.Thread(target=self._work, args=(calls,), daemon=True).start()
        for line in sys.stdin.buffer:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict) and "method" in msg and "id" in msg:
                calls.put(msg)
        for p in list(self.children):
            p.kill()
        os._exit(0)

    def _work(self, calls):
        while True:
            msg = calls.get()
            reply = {"jsonrpc": "2.0", "id": msg["id"]}
            try:
                reply["result"] = self._handle(msg["method"], msg.get("params") or {})
            except LookupError as e:
                reply["error"] = {"code": -32601, "message": str(e)}
            with self.out:
                sys.stdout.write(json.dumps(reply) + "\n")
                sys.stdout.flush()

    def _handle(self, method, params):
        if method == "initialize":
            return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}}, "serverInfo": self.info}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [t[1] for t in self.tools.values()]}
        if method == "tools/call" and params.get("name") in self.tools:
            fn = self.tools[params["name"]][0]
            try:
                return self._text(fn(**(params.get("arguments") or {})))
            except ToolError as e:
                return self._text(str(e), True)
            except Exception as e:  # a bug or bad arguments: report it, keep serving
                return self._text("%s: %s" % (type(e).__name__, e), True)
        raise LookupError("unknown method or tool")

    @staticmethod
    def _text(text, error=False):
        return {"content": [{"type": "text", "text": text}], "isError": error}


class Serial:
    """A raw 8N1 serial port (Linux)."""

    def __init__(self, path, baud):
        import fcntl
        import termios
        speed = getattr(termios, "B%d" % baud, None)
        if speed is None:
            raise ToolError("this computer doesn't support %d baud" % baud)
        try:
            self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except PermissionError:
            raise ToolError("no permission to open %s — add your user to the 'dialout' group, then log in again" % path)
        except OSError as e:
            raise ToolError("can't open %s: %s" % (path, e.strerror))
        try:
            fcntl.ioctl(self.fd, termios.TIOCEXCL)
            a = termios.tcgetattr(self.fd)
            a[0] = a[1] = a[3] = 0
            a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            a[4] = a[5] = speed
            a[6][termios.VMIN] = a[6][termios.VTIME] = 0
            termios.tcsetattr(self.fd, termios.TCSANOW, a)
            termios.tcflush(self.fd, termios.TCIOFLUSH)
        except Exception:
            os.close(self.fd)
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def write(self, data):
        while data:
            select.select([], [self.fd], [], 5)
            data = data[os.write(self.fd, data):]

    def read(self, seconds, limit=1 << 20):
        """Whatever arrives within seconds (or until limit bytes)."""
        out, end = bytearray(), time.monotonic() + seconds
        while len(out) < limit:
            left = end - time.monotonic()
            if left <= 0 or not select.select([self.fd], [], [], left)[0]:
                break
            try:
                data = os.read(self.fd, min(4096, limit - len(out)))
            except BlockingIOError:
                continue
            except OSError:
                raise ToolError("the device was unplugged")
            if not data:
                raise ToolError("the device was unplugged")
            out += data
        return bytes(out)


def printable(data):
    """Device bytes as text: line breaks kept, anything unprintable as \\xNN."""
    text = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return "".join(chr(b) if b in (9, 10) or 32 <= b < 127 else "\\x%02x" % b for b in text)
