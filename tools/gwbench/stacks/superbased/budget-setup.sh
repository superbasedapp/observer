#!/usr/bin/env bash
# budget-setup.sh CAP_TOKENS: for one F1 repeat, create a fresh member with
# a fresh hard daily token cap and mint it a key. Prints
# {key,key_id,cap_tokens,note} for `gwbench budget -setup-cmd` (the key is a
# throwaway on a throwaway org and is never written to disk).
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
cap=${1:?cap tokens}
st="$GWB_STATE/superbased"
B=http://127.0.0.1:18443
jar="$st/jar"
api() { curl -sf -b "$jar" -H "Origin: $B" -H 'Content-Type: application/json' "$@"; }
email="f1-$(date +%s%N)@example.com"
SB_BIN=${SB_BIN:-$GWB_STATE/sbbin} docker compose -f "$here/compose.yaml" run --rm -T api /opt/sb/observer-org users create "$email" --kind developer --config /state/config.toml >/dev/null 2>&1
uid=$(api $B/api/org/members | python3 -c 'import json,sys; e=sys.argv[1]; print([m["user_id"] for m in json.load(sys.stdin)["members"] if m["email"]==e][0])' "$email")
api -d '{"scope":"member","scope_id":"'"$uid"'","cap_tokens":'"$cap"',"enforcement":"hard","period":"calendar_day"}' $B/api/org/budgets >/dev/null
api -d '{"user_id":"'"$uid"'","label":"gwbench-f1"}' $B/api/org/ai-gateway/keys | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(json.dumps({"key":d["plaintext"],"key_id":d["key_id"],"cap_tokens":int(sys.argv[1]),"note":"member daily hard cap_tokens, strict reservation"}))' "$cap"
