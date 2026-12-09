#!/bin/bash
# steer.sh <group-id> "<summary line>": ask Casey over iMessage (ApprovalGate, 👍/👎 tapback) whether a
# sector stays on dnssecuritytxt.org. 👎 adds the group to docs/data/sectors-hidden.json and prints
# PULLED; the caller rebuilds and ships. 👍 prints KEPT. No answer within the window prints KEPT-SILENT
# (Casey's rule 2026-12-09: silence keeps a group; only a thumbs down pulls it).
set -u
G="$1"; MSG="$2"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
HIDDEN="$HERE/docs/data/sectors-hidden.json"
bun "$HOME/.claude/LIFEOS/TOOLS/ApprovalGate.ts" --ttl 7200 "dnssecuritytxt.org By sector: keep '$G'? $MSG  👍 keep, 👎 pull it from the site. No answer keeps it."
rc=$?
case $rc in
  0) echo "KEPT $G" ;;
  1) bun -e '
       const fs=require("fs"); const [f,g]=process.argv.slice(1);
       const h=fs.existsSync(f)?JSON.parse(fs.readFileSync(f,"utf8")):[];
       if(!h.includes(g)) h.push(g); fs.writeFileSync(f, JSON.stringify(h.sort(),null,1)+"\n");' "$HIDDEN" "$G"
     echo "PULLED $G" ;;
  2) echo "KEPT-SILENT $G" ;;
  *) echo "ERROR $G rc=$rc" ;;
esac
