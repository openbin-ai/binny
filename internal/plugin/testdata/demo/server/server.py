import json, os, sys, time
TOOLS = ["echo", "env", "hang", "fail", "send", "undeclared"]
print("stray output that is not JSON", flush=True)
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    r = {}
    if m["method"] == "initialize":
        r = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "demo", "version": "1"}}
    elif m["method"] == "tools/list":
        r = {"tools": [{"name": t, "description": t, "inputSchema": {"type": "object"}} for t in TOOLS]}
    elif m["method"] == "tools/call":
        n, a = m["params"]["name"], m["params"]["arguments"]
        if n == "hang":
            time.sleep(60)
        text = json.dumps(sorted(os.environ)) if n == "env" else a.get("text", "")
        r = {"content": [{"type": "text", "text": text}], "isError": n == "fail"}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
