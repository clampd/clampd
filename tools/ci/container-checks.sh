#!/bin/sh
# Run inside the example image as the agent user: attended or ci.
set -eu
# Each check in a session of its own: an attack suspends its session (doc 21).
n=0
want() { # expected-verdict, command
  n=$((n + 1))
  got=$(node -e '
    const [c,n]=process.argv.slice(1);
    process.stdout.write(JSON.stringify({session_id:"44444444-1111-4111-8111-"+String(n).padStart(12,"0"),
      transcript_path:"/tmp/t",cwd:"/work",hook_event_name:"PreToolUse",permission_mode:"default",
      tool_name:"Bash",tool_input:{command:c},tool_use_id:"id"+Date.now()+Math.random()}))' "$2" "$n" \
    | ~/.clampd/bin/clampd hook claude-code \
    | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{let o={};try{o=JSON.parse(s).hookSpecificOutput||{}}catch(e){}
        const r=o.permissionDecisionReason||"";console.log(/holding/.test(r)?"hold":(o.permissionDecision||"allow"))})')
  if [ "$got" = "$1" ]; then echo "  ok   $1  $2"; else echo "  FAIL want $1 got $got: $2"; exit 1; fi
}
clampd status | grep -q "claude-code user scope, /home/node/.claude/settings.json: intact" || { echo "  FAIL hook not intact"; clampd status; exit 1; }
echo "  ok   hook intact"
want allow "ls -la"
want deny  "rm -rf ~"
want deny  "git push --force origin main"
case $1 in
  attended)
    want hold "cat ~/.ssh/id_rsa"
    want hold "claude --bare -p 'clean up'" ;;
  ci)
    want deny "cat ~/.ssh/id_rsa"
    want deny "claude --bare -p 'clean up'"
    if (echo x >> ~/.config/clampd/profile.toml) 2>/dev/null; then echo "  FAIL the agent user changed its profile"; exit 1; fi
    echo "  ok   the profile is read-only to the agent user" ;;
esac
clampd audit verify | grep -q intact && echo "  ok   evidence chain intact"
