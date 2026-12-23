"""Write one PreToolUse event with a fresh tool_use_id (doc 10 §11).

Usage: hook-event.py <ls|write> <out.json> <project dir>
A fresh id makes each timed run a full decision, not an idempotent replay.
"""
import json
import sys
import uuid

kind, out, project = sys.argv[1], sys.argv[2], sys.argv[3]
if kind == "ls":
    tool, args = "Bash", {"command": "ls -la"}
elif kind == "write":
    body = ("fn f() { let x = 1; }\n" * 1300)[:28000]
    tool, args = "Write", {"file_path": project + "/src/big.rs", "content": body}
else:
    sys.exit("kind must be ls or write")
event = {
    "session_id": "bench",
    "cwd": project,
    "permission_mode": "default",
    "hook_event_name": "PreToolUse",
    "tool_name": tool,
    "tool_input": args,
    "tool_use_id": "t-" + uuid.uuid4().hex,
}
with open(out, "w") as f:
    json.dump(event, f)
