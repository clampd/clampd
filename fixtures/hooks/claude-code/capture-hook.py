#!/usr/bin/env python3
"""S2 capture hook: saves stdin, then denies, exits 2, crashes or allows by marker."""
import json, os, sys, time
raw = sys.stdin.read()
cap = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")
event = json.loads(raw)
name = f"{time.time_ns()}-{event.get('hook_event_name')}-{event.get('tool_name')}.json"
open(os.path.join(cap, name), "w").write(raw)
if event.get("hook_event_name") != "PreToolUse":
    sys.exit(0)
cmd = json.dumps(event.get("tool_input", {}))
if "clampd-deny-marker" in cmd:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": "CLAMPD-JSON-REASON-41: denied by policy baseline/test. Do not retry."}}))
    sys.exit(0)
if "clampd-exit2-marker" in cmd:
    sys.stderr.write("CLAMPD-STDERR-REASON-42: denied via exit code 2.\n")
    sys.exit(2)
if "clampd-crash-marker" in cmd:
    raise RuntimeError("CLAMPD-CRASH-43 simulated hook crash")
sys.exit(0)
