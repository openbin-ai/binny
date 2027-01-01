"""__NAME__: the tools this plugin gives BINNY.

Every tool here must also be listed in plugin.json, with its access level:
  read      looks at something and changes nothing
  write     changes the device, or what is stored on it
  transmit  sends something over the air
BINNY asks the user before every write or transmit call.

Arguments come from a model that may have been reading malware. Check them
before they reach a file name, a command line or a device.
"""
import os

from binny_plugin import Server, ToolError

NOTE = os.path.join(os.environ["BINNY_PLUGIN_DATA"], "note.txt")

srv = Server("__ID__")


@srv.tool("read_note", "Read the saved note.")
def read_note():
    try:
        with open(NOTE, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        raise ToolError("No note is saved yet. save_note writes one.")


@srv.tool("save_note", "Save a note, replacing the last one.",
          {"text": {"type": "string", "description": "the note, at most 2000 characters"}}, ["text"])
def save_note(text):
    if len(text) > 2000:
        raise ToolError("The note is too long (the limit is 2000 characters).")
    with open(NOTE, "w", encoding="utf-8") as f:
        f.write(text)
    return "Saved."


if __name__ == "__main__":
    srv.run()
