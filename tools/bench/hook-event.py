"""Write one PreToolUse event with a fresh tool_use_id (doc 10 §11).

Usage: hook-event.py <ls|write|script> <out.json> <project dir>
A fresh id makes each timed run a full decision, not an idempotent replay.
`script` runs a 32 KB build script the hook reads and parses (doc 22 S17);
the file is the same each run, so it measures the read, hash and parse.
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
elif kind == "script":
    step = 'if [ -d "build/$i" ]; then rm -rf "build/$i"; fi\ncargo build -p "crate-$i" --release\necho "built $i"\n'
    body = "#!/usr/bin/env bash\nset -euo pipefail\n"
    i = 0
    while len(body) < 32000:
        body += step.replace("$i", str(i))
        i += 1
    with open(project + "/build.sh", "w") as f:
        f.write(body[:32768])
    tool, args = "Bash", {"command": "bash build.sh"}
else:
    sys.exit("kind must be ls, write or script")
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
