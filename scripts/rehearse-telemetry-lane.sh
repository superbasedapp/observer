#!/usr/bin/env bash
# rehearse-telemetry-lane.sh - rehearse the v1.49.2 cloud roll with the
# usage-telemetry lane, on a throwaway postgres:16 (a dev box only).
#
#   1. v1.49.1 migrate: what production holds (schema 168, fork steps
#      F001-F005, the telemetry kill switch engaged).
#   2. rel/v1.49.2 without the lane: migrate and serve (the lane-off baseline).
#   3. the lane tip's migrate (fork step F006).
#   4. the lane tip's serve with the lane off, compared route by route with 2.
#   5. the lane on with the kill switch still engaged: the pause holds (a
#      consented client creates no install and sends no batch).
#   6. the kill switch released: two throwaway Observer clients end to end
#      (exchange, ingest, consent ceiling, link, view token, person-scoped
#      reads, /me/telemetry/), then the switch engaged again (no batch).
#   7. the staff Telemetry screen through its operator verbs.
#   8. rollback: the lane back off on the migrated store, then v1.49.1 serve,
#      schema-check and migrate on it, and a delete through v1.49.1 of an
#      install that holds F006 rows.
#   9. a client delete with the lane on.
#
# Usage: scripts/rehearse-telemetry-lane.sh <bin-dir>
#   <bin-dir> holds cloud-up (observer-cloud built at v1.49.1), cloud-rel
#   (observer-cloud built at the rel/v1.49.2 commit the lane merged into),
#   cloud-fork and observer (both built from the lane tip). Loopback ports
#   25491 and 28491-28495, below Linux's ephemeral range (32768-60999) so an
#   outbound connection elsewhere on the box cannot hold one. PGIMAGE overrides the image (default postgres:16;
#   mirror.gcr.io/library/postgres:16 is the same image when Docker Hub
#   rate-limits).
# Secrets: the PG password and the tenant-context key are random, live in
# 0600 files under the work dir and are never printed; the view token and
# link code go to files under $W only.
# Prints PASS/FAIL lines and "RESULT: n passed, m failed"; removes the
# container it made; leaves its logs in a fresh directory under ~/.cache.
set -uo pipefail
B=${1:?usage: $0 <bin-dir>}
for b in cloud-up cloud-rel cloud-fork observer; do
  [ -x "$B/$b" ] || { echo "missing $B/$b"; exit 2; }
done
IMG=${PGIMAGE:-postgres:16}
mkdir -p "$HOME/.cache/telpar-rh"
W=$(mktemp -d "$HOME/.cache/telpar-rh/run.XXXXXX")
PG=telpar-rh-pg-$$
PORT=25491
API=28491     # the lane tip
UPAPI=28492   # v1.49.1
RELAPI=28495  # rel/v1.49.2 without the lane
OBSP=28493    # client daemons' proxy port (one client runs at a time)
# Every client and probe here shares 127.0.0.1, so the per-IP window on the
# unauthenticated surface (default 60 a minute, shared through the store) is
# raised for every serve below, the same on each binary. The per-install
# telemetry window stays at its default.
RLIP=${SBCI_RATELIMIT_IP:-100000}
( umask 077; head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$W/pgpw" )
PW=$(cat "$W/pgpw")
echo "== work dir $W"
# The tenant-context HMAC key: random, in a 0600 file, never printed. The
# same key is in force on every migrate and serve below (as on production).
( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$W/tck" )
export SBCI_TENANT_CONTEXT_KEY_FILE="$W/tck"
unset SBCI_TENANT_CONTEXT_KEY
SPID=""; OPID=""
cleanup() {
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  [ -n "$OPID" ] && kill "$OPID" 2>/dev/null
  docker rm -f "$PG" >/dev/null 2>&1
}
trap cleanup EXIT
PASS=0; FAILN=0
ok() { echo "PASS: $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $*"; FAILN=$((FAILN+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
sql() { docker exec "$PG" psql -U postgres -d sbci -Atc "$1"; }
regnull() { sql "select to_regclass('$1') is null"; }
dsn() { echo "postgres://$1:$PW@127.0.0.1:$PORT/sbci?sslmode=disable"; }
cnt() { sql "select count(*) from $1"; }
stopdaemons() { # observer processes whose HOME is one of this run's client HOMEs, by pid
  for p in $(pgrep -u "$(id -u)" -x observer); do
    if tr '\0' '\n' </proc/$p/environ 2>/dev/null | grep -q "^HOME=$W/home"; then echo "   stopping client daemon pid $p"; kill "$p"; fi
  done
}
stopserve() { if [ -n "$SPID" ]; then kill "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; SPID=""; fi; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
waitup() { for _ in $(seq 60); do [ "$(code "http://127.0.0.1:$1/healthz")" = 200 ] && return 0; sleep 0.5; done; return 1; }
killswitch() { # $1 on|off
  SBCI_PG_DSN=$(dsn postgres) "$B/cloud-fork" kill-switch "$1" --telemetry --yes --reason "telemetry lane rehearsal" >>"$W/killswitch.log" 2>&1
}
ksactive() { sql "select active from kill_switches where scope='global' and key='telemetry'"; }
ledger() { sql "select string_agg(version::text, ',' order by version) from sbci_fork_migrations"; }

echo "== $IMG $PG on 127.0.0.1:$PORT"
docker run -d --name "$PG" --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=sbci \
  -p "127.0.0.1:$PORT:5432" "$IMG" >/dev/null || { echo "docker run failed"; exit 2; }
for _ in $(seq 60); do docker exec "$PG" pg_isready -q -d sbci 2>/dev/null && break; sleep 1; done
sleep 2

echo "== 1. v1.49.1 migrate (what production holds)"
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-up" migrate >"$W/mig-up.log" 2>&1; echo "   exit $?"; tail -1 "$W/mig-up.log"
check "v1.49.1 schema version 168" '[ "$(sql "select max(version) from sbci_migrations")" = 168 ]'
check "v1.49.1 fork ledger holds F001-F005" '[ "$(ledger)" = "1,2,3,4,5" ]'
check "F005 RLS forced on telemetry_installs" '[ "$(sql "select relforcerowsecurity from pg_class where relname = '"'"'telemetry_installs'"'"'")" = t ]'
check "no F006 objects yet" '[ "$(regnull telemetry_link_groups)" = t ] && [ "$(regnull telemetry_view_tokens)" = t ]'
check "the telemetry kill switch is engaged (F001 seed)" '[ "$(ksactive)" = t ]'
sql "CREATE ROLE telpar_api LOGIN PASSWORD '$PW' IN ROLE sbci_api; CREATE ROLE telpar_staff LOGIN PASSWORD '$PW' IN ROLE sbci_staff;" >/dev/null
echo "   logins: telpar_api (sbci_api), telpar_staff (sbci_staff)"

# Every route the telemetry lane touches (its seven device routes, mounted
# with the lane off as in v1.49.1, and every route only the lane mounts),
# plus neighbours. probe prints "METHOD PATH CODE"; probebody the body of the
# routes whose answer carries no nonce or time.
DEVICE="GET /v1/telemetry/config|POST /v1/telemetry/exchange|POST /v1/telemetry/ingest|POST /v1/telemetry/consent|GET /v1/telemetry/me|DELETE /v1/telemetry/me|POST /v1/telemetry/revoke"
LANE="GET /v1/telemetry/link|POST /v1/telemetry/link|POST /v1/telemetry/link/join|DELETE /v1/telemetry/link|DELETE /v1/telemetry/link/machines/inst-0123456789ab|POST /v1/link/view|GET /v1/telemetry/view-tokens|POST /v1/telemetry/view-tokens|DELETE /v1/telemetry/view-tokens|DELETE /v1/telemetry/view-tokens/0123456789ab|GET /v1/me/telemetry/scope|GET /v1/me/telemetry/overview|GET /v1/me/telemetry/models|GET /v1/me/telemetry/errors|GET /v1/me/telemetry/events|GET /v1/me/telemetry/compare|GET /v1/me/telemetry/export|GET /v1/me/telemetry/tokens|DELETE /v1/me/telemetry/tokens/0123456789ab|DELETE /v1/me/telemetry/token|GET /me/telemetry/|GET /me/telemetry/guide/|GET /machines/"
OTHER="GET /healthz|GET /v1/auth/nonce|GET /portal/|GET /v1/me|GET /nope"
ROUTES="$DEVICE|$LANE|$OTHER"
probe() { # $1 port
  IFS='|'; for r in $ROUTES; do m=${r%% *}; p=${r#* }; echo "$r $(code -X "$m" "http://127.0.0.1:$1$p")"; done; unset IFS
}
# nocv masks the config's contract_version: the lane tip advertises
# contract 1.4.0 (counter bounds, v1.49.2 review S1) where rel says 1.3.0.
# The envelope version stays v1, and no node reads the server's value.
nocv() { sed -E 's/"contract_version":"[^"]*"/"contract_version":"*"/' "$1"; }
probebody() { # $1 port
  for r in "GET /v1/telemetry/config" "POST /v1/telemetry/exchange" "POST /v1/telemetry/ingest" "GET /v1/telemetry/me" "DELETE /v1/telemetry/me" "POST /v1/telemetry/revoke" "POST /v1/telemetry/consent"; do
    m=${r%% *}; p=${r#* }; echo "$r $(curl -s -X "$m" "http://127.0.0.1:$1$p")"
  done
}
serve() { # $1 binary $2 port $3 lane
  SBCI_PG_DSN=$(dsn postgres) SBCI_API_PG_DSN=$(dsn telpar_api) SBCI_LISTEN=127.0.0.1:$2 \
  SBCI_EXTERNAL_BASE_URL=http://127.0.0.1:$2 SBCI_PORTAL_SECURE=1 SBCI_TELEMETRY_LANE=$3 OBSERVER_TELEMETRY=off \
  SBCI_RATELIMIT_IP=$RLIP \
    "$1" serve >>"$W/serve-$(basename "$1")-$3.log" 2>&1 &
  SPID=$!
}
serve "$B/cloud-up" "$UPAPI" 0; waitup "$UPAPI" || bad "v1.49.1 serve did not come up"
probe "$UPAPI" >"$W/probe-up.txt"; probebody "$UPAPI" >"$W/body-up.txt"; stopserve

echo "== 2. rel/v1.49.2 without the lane: migrate and serve (the lane-off baseline)"
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-rel" migrate >"$W/mig-rel.log" 2>&1; echo "   exit $?"; tail -1 "$W/mig-rel.log"
check "rel schema version 171, fork ledger still F001-F005" '[ "$(sql "select max(version) from sbci_migrations")" = 171 ] && [ "$(cnt sbci_fork_migrations)" = 5 ]'
serve "$B/cloud-rel" "$RELAPI" 0; waitup "$RELAPI" || bad "rel serve did not come up"
probe "$RELAPI" >"$W/probe-rel.txt"; probebody "$RELAPI" >"$W/body-rel.txt"; stopserve

echo "== 3. lane tip migrate (fork step F006)"
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-fork" migrate >"$W/mig-fork.log" 2>&1; echo "   exit $?"; tail -1 "$W/mig-fork.log"
sql "select version, label from sbci_fork_migrations order by version" | sed 's/^/   ledger /'
check "fork ledger holds F001-F006" '[ "$(ledger)" = "1,2,3,4,5,6" ]'
check "schema version still 171" '[ "$(sql "select max(version) from sbci_migrations")" = 171 ]'
check "F006 tables exist with RLS forced" '[ "$(sql "select count(*) from pg_class where relname in ('"'"'telemetry_link_groups'"'"','"'"'telemetry_link_members'"'"','"'"'telemetry_view_tokens'"'"') and relrowsecurity and relforcerowsecurity")" = 3 ]'
check "F005's install policies are unchanged (one per F005 table)" '[ "$(sql "select count(*) from pg_policy p join pg_class c on c.oid = p.polrelid where p.polname = c.relname || '"'"'_install'"'"' and c.relname in ('"'"'telemetry_installs'"'"','"'"'telemetry_tokens'"'"','"'"'telemetry_pop_replay'"'"','"'"'telemetry_batches'"'"','"'"'telemetry_events'"'"','"'"'telemetry_quarantine'"'"')")" = 6 ]'
check "the kill switch is still engaged after the migration" '[ "$(ksactive)" = t ]'
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-fork" migrate >"$W/mig-fork2.log" 2>&1
check "a second lane-tip migrate is a no-op" '[ "$(cnt sbci_fork_migrations)" = 6 ]'

echo "== 4. lane off: the lane tip against rel/v1.49.2, route by route"
serve "$B/cloud-fork" "$API" 0; waitup "$API" || bad "lane tip serve lane=0 did not come up"
probe "$API" >"$W/probe-fork0.txt"; probebody "$API" >"$W/body-fork0.txt"; stopserve
paste -d'|' "$W/probe-rel.txt" "$W/probe-fork0.txt" "$W/probe-up.txt" | awk -F'|' '{split($1,a," "); split($2,b," "); split($3,c," "); printf "   %-52s rel %s  lane-tip(lane=0) %s  v1.49.1 %s\n", a[1]" "a[2], a[3], b[3], c[3]}'
check "lane=0 answers every probed route with rel's status code" '! grep -q " 000$" "$W/probe-rel.txt" && diff -q "$W/probe-rel.txt" "$W/probe-fork0.txt" >/dev/null'
check "lane=0 device routes answer rel's bodies byte for byte, contract_version aside" 'diff -q <(nocv "$W/body-rel.txt") <(nocv "$W/body-fork0.txt") >/dev/null'
check "lane=0: the one body difference is the config's contract_version, 1.3.0 to 1.4.0" '[ "$(diff "$W/body-rel.txt" "$W/body-fork0.txt" | grep -c "^[<>]")" = 2 ] && grep "^GET /v1/telemetry/config " "$W/body-rel.txt" | grep -q "\"contract_version\":\"1.3.0\"" && grep "^GET /v1/telemetry/config " "$W/body-fork0.txt" | grep -q "\"contract_version\":\"1.4.0\""'
check "lane=0 lane-only routes all 404" '[ "$(grep -cE "/link|/view-tokens|/me/telemetry|/machines/" "$W/probe-fork0.txt")" = "$(grep -E "/link|/view-tokens|/me/telemetry|/machines/" "$W/probe-fork0.txt" | grep -c " 404$")" ]'
check "lane=0 device routes are mounted (none 404)" '! grep -E "^(GET|POST|DELETE) /v1/telemetry/(config|exchange|ingest|consent|me|revoke) " "$W/probe-fork0.txt" | grep -q " 404$"'
diff "$W/body-rel.txt" "$W/body-fork0.txt" >"$W/body-diff.txt" 2>&1 || sed 's/^/   body diff /' "$W/body-diff.txt" | head -10

echo "== 5. lane on, kill switch engaged (the production roll): the pause holds"
serve "$B/cloud-fork" "$API" 1; waitup "$API" || bad "lane tip serve lane=1 did not come up"
check "paused: config max_tier off" 'curl -s http://127.0.0.1:$API/v1/telemetry/config | grep -q "\"max_tier\":\"off\""'
OBS_HOME=""
obs() { HOME="$OBS_HOME" OBSERVER_CROSSMOUNT_DISABLE=1 OBSERVER_TELEMETRY_ENDPOINT="http://127.0.0.1:$API" "$B/observer" "$@"; }
obsup() { HOME="$OBS_HOME" OBSERVER_CROSSMOUNT_DISABLE=1 OBSERVER_TELEMETRY_ENDPOINT="http://127.0.0.1:$UPAPI" "$B/observer" "$@"; }
newclient() { # $1 name
  OBS_HOME="$W/home-$1"; mkdir -p "$OBS_HOME"
  obs config set --yes telemetry.batch_interval_seconds 5 >"$W/$1-config.txt" 2>&1
  obs telemetry consent baseline >"$W/$1-consent.txt" 2>&1
}
rundaemon() { # $1 name $2 seconds $3 condition (eval'd each second)
  obs start --no-dashboard --no-open --port "$OBSP" >>"$W/$1-observer.log" 2>&1 &
  OPID=$!
  for _ in $(seq "$2"); do eval "$3" && break; sleep 1; done
  kill "$OPID" 2>/dev/null; wait "$OPID" 2>/dev/null; OPID=""
  stopdaemons
}
# The explicit test clients: telemetry stays on (OBSERVER_TELEMETRY unset) and
# they point only at the local test server.
unset OBSERVER_TELEMETRY
newclient a
check "client a: endpoint is the local server" 'obs telemetry show 2>&1 | grep -q "127.0.0.1:$API"'
rundaemon a 25 '[ "$(cnt telemetry_installs)" -gt 0 ]'
check "paused: the client's consent sync was refused 503 telemetry_paused" 'grep -q telemetry_paused "$W/a-consent.txt"'
check "paused: the client's daemon read max_tier off and sent nothing" 'grep -q "not accepting usage telemetry right now" "$W/a-observer.log"'
check "paused, lane on: a consented client created no install" '[ "$(cnt telemetry_installs)" = 0 ]'
check "paused, lane on: no batch accepted" '[ "$(cnt telemetry_batches)" = 0 ] && [ "$(cnt telemetry_events)" = 0 ]'
obs telemetry show >"$W/a-show-paused.txt" 2>&1

echo "== 6. kill switch released: the lane end to end"
killswitch off
check "kill switch released" '[ "$(ksactive)" = f ]'
check "config max_tier baseline, features link,view" 'C=$(curl -s http://127.0.0.1:$API/v1/telemetry/config); echo "$C" | grep -q "\"max_tier\":\"baseline\"" && echo "$C" | grep -q "\"features\":\[\"link\",\"view\"\]"'
rundaemon a 90 '[ "$(cnt telemetry_events)" -gt 0 ]'
IID=$(sql "select install_id from telemetry_installs order by created_at desc limit 1")
echo "   install a $IID: batches=$(cnt telemetry_batches) events=$(cnt telemetry_events) quarantined=$(cnt telemetry_quarantine)"
check "exchange made an install" '[ -n "$IID" ]'
check "ingest landed events, none quarantined" '[ "$(cnt telemetry_events)" -gt 0 ] && [ "$(cnt telemetry_quarantine)" = 0 ]'
obs telemetry data >"$W/a-data.json" 2>&1
check "telemetry data reads the install back" '[ -n "$IID" ] && grep -q "$IID" "$W/a-data.json"'
obs telemetry consent enrichment >"$W/a-consent-high.txt" 2>&1
check "consent above the ceiling refused (tier_above_ceiling)" 'grep -q tier_above_ceiling "$W/a-consent-high.txt"'
obs telemetry consent baseline >/dev/null 2>&1
obs telemetry link new >"$W/a-link.txt" 2>&1
LCODE=$(grep -o 'sbl-[A-Z0-9-]*' "$W/a-link.txt" | head -1)
check "link new issued a code" '[ -n "$LCODE" ]'
check "/v1/link/view with the code: 200" '[ "$(code -X POST -H "Content-Type: application/json" -d "{\"code\":\"$LCODE\"}" http://127.0.0.1:$API/v1/link/view)" = 200 ]'
check "/v1/link/view with a wrong code: 404" '[ "$(code -X POST -H "Content-Type: application/json" -d "{\"code\":\"sbl-AAAA-AAAA-AAAA-AAAA\"}" http://127.0.0.1:$API/v1/link/view)" = 404 ]'
A_HOME=$OBS_HOME
newclient b
rundaemon b 90 '[ "$(cnt telemetry_installs)" -gt 1 ]'
IIDB=$(sql "select install_id from telemetry_installs where install_id <> '$IID' order by created_at desc limit 1")
check "client b: a second install" '[ -n "$IIDB" ]'
obs telemetry link join "$LCODE" >"$W/b-join.txt" 2>&1
check "client b joined a's link group" '[ "$(sql "select count(distinct group_id) from telemetry_link_members")" = 1 ] && [ "$(cnt telemetry_link_members)" = 2 ]'
obs telemetry view-token create --ttl 1h >"$W/b-vt.txt" 2>&1
check "client b minted a view token" '[ -n "$IIDB" ] && [ "$(sql "select count(*) from telemetry_view_tokens where install_id = '"'"'$IIDB'"'"'")" = 1 ]'
B_HOME=$OBS_HOME
OBS_HOME=$A_HOME
obs telemetry view-token create --ttl 1h --group >"$W/a-vt.txt" 2>&1
VTOK=$(grep -o 'sbv-[A-Za-z0-9]*' "$W/a-vt.txt" | head -1)
check "client a: a group view token" '[ -n "$VTOK" ]'
for p in scope overview models errors events compare tokens; do
  check "/v1/me/telemetry/$p with the token: 200" '[ "$(code -H "Authorization: Bearer $VTOK" http://127.0.0.1:$API/v1/me/telemetry/$p)" = 200 ]'
done
check "the group token's scope names both installs" '[ -n "$IID" ] && [ -n "$IIDB" ] && S=$(curl -s -H "Authorization: Bearer $VTOK" http://127.0.0.1:$API/v1/me/telemetry/scope); echo "$S" | grep -q "$IID" && echo "$S" | grep -q "$IIDB"'
check "/me/telemetry/ page 200 with strict CSP" 'curl -sI http://127.0.0.1:$API/me/telemetry/ | grep -qi "content-security-policy: default-src .self."'
check "/me/telemetry/guide/ 200" '[ "$(code http://127.0.0.1:$API/me/telemetry/guide/)" = 200 ]'
check "/machines/ 200" '[ "$(code http://127.0.0.1:$API/machines/)" = 200 ]'
check "a wrong token is 401" '[ "$(code -H "Authorization: Bearer sbv-0000000000000000000000000000000000000000000000000000" http://127.0.0.1:$API/v1/me/telemetry/scope)" = 401 ]'
check "the sbci_api role reads no telemetry row with no context" '[ "$(docker exec "$PG" psql -U postgres -d sbci -Atc "SET ROLE telpar_api; SELECT (SELECT count(*) FROM telemetry_installs) + (SELECT count(*) FROM telemetry_link_members) + (SELECT count(*) FROM telemetry_view_tokens) + (SELECT count(*) FROM telemetry_link_groups) + (SELECT count(*) FROM telemetry_events)" 2>/dev/null | tail -1)" = 0 ]'
echo "== 6b. the switch engaged again with the lane on: no batch accepted"
killswitch on
BATCHES=$(cnt telemetry_batches); INSTALLS=$(cnt telemetry_installs)
rundaemon a 20 'false'
check "re-paused: no new batch from an existing install" '[ "$(cnt telemetry_batches)" = "$BATCHES" ]'
newclient c
rundaemon c 20 '[ "$(cnt telemetry_installs)" -gt "$INSTALLS" ]'
check "re-paused: a new consented client created no install" '[ "$(cnt telemetry_installs)" = "$INSTALLS" ]'
check "re-paused: the view token still reads (reads are not paused)" '[ "$(code -H "Authorization: Bearer $VTOK" http://127.0.0.1:$API/v1/me/telemetry/scope)" = 200 ]'
killswitch off
stopserve

echo "== 7. staff Telemetry screen through its operator verbs (sbci_staff login)"
stf() { SBCI_STAFF_PG_DSN=$(dsn telpar_staff) SBCI_STAFF_BASE_URL=http://127.0.0.1:28494 SBCI_TELEMETRY_LANE=${STFLANE:-1} OBSERVER_TELEMETRY=off "$B/cloud-fork" staff "$@"; }
stf telemetry overview >"$W/st-ov.json" 2>"$W/st-ov.err"; echo "   staff telemetry overview exit $?"; head -c 300 "$W/st-ov.err"
check "staff overview counts the installs" 'python3 -c "import json,sys; sys.exit(0 if json.load(open(\"$W/st-ov.json\"))[\"totals\"][\"installs\"]==$(cnt telemetry_installs) else 1)"'
stf telemetry install --install "$IID" >"$W/st-in.json" 2>&1
check "staff install page reads it, with its link group" '[ -n "$IID" ] && [ -n "$IIDB" ] && grep -q "$IID" "$W/st-in.json" && grep -q "$IIDB" "$W/st-in.json"'
check "staff models and errors answer" 'stf telemetry models >/dev/null 2>&1 && stf telemetry errors >/dev/null 2>&1'
STFLANE=0 stf telemetry overview >/dev/null 2>&1; rc=$?
check "staff telemetry verb fails with the lane off" '[ $rc -ne 0 ]'
check "sbci_staff cannot read device keys" '! docker exec "$PG" psql -U postgres -d sbci -Atc "SET ROLE telpar_staff; SELECT public_key FROM telemetry_installs" >/dev/null 2>&1'
check "sbci_staff cannot read view-token hashes" '! docker exec "$PG" psql -U postgres -d sbci -Atc "SET ROLE telpar_staff; SELECT token_hash FROM telemetry_view_tokens" >/dev/null 2>&1'

echo "== 8. rollback"
echo "   8a. the lane back off on the store that holds lane data (kill switch released)"
check "the kill switch is released for 8a" '[ "$(ksactive)" = f ]'
serve "$B/cloud-rel" "$RELAPI" 0; waitup "$RELAPI" || bad "rel serve (8a) did not come up"
probebody "$RELAPI" >"$W/body-rel-open.txt"; stopserve
serve "$B/cloud-fork" "$API" 0; waitup "$API" || bad "lane tip serve lane=0 (rollback) did not come up"
probe "$API" >"$W/probe-fork0-after.txt"; probebody "$API" >"$W/body-fork0-open.txt"; stopserve
check "lane=0 on the lane's data answers as rel did" 'diff -q "$W/probe-rel.txt" "$W/probe-fork0-after.txt" >/dev/null'
check "lane=0, switch released: device routes answer rel's bodies byte for byte, contract_version aside" 'diff -q <(nocv "$W/body-rel-open.txt") <(nocv "$W/body-fork0-open.txt") >/dev/null'
check "lane=0, switch released: config max_tier deep, no features (as before the lane)" 'grep "^GET /v1/telemetry/config " "$W/body-fork0-open.txt" | grep -q "\"max_tier\":\"deep\"" && ! grep "^GET /v1/telemetry/config " "$W/body-fork0-open.txt" | grep -q features'
echo "   8b. v1.49.1 on the migrated store"
serve "$B/cloud-up" "$UPAPI" 0
if waitup "$UPAPI"; then ok "v1.49.1 serve starts and /healthz 200 on the migrated store"; else bad "v1.49.1 serve on the migrated store"; tail -5 "$W/serve-cloud-up-0.log"; fi
probe "$UPAPI" >"$W/probe-up-after.txt"
check "v1.49.1 answers as before the migration" '! grep -q " 000$" "$W/probe-up-after.txt" && diff -q "$W/probe-up.txt" "$W/probe-up-after.txt" >/dev/null'
OBS_HOME=$B_HOME
[ -n "$IIDB" ] && sql "select (select count(*) from telemetry_link_members where install_id = '$IIDB') || '|' || (select count(*) from telemetry_view_tokens where install_id = '$IIDB')" >"$W/b-rows-before"
echo "   install b before the v1.49.1 delete: link members|view tokens = $(cat "$W/b-rows-before" 2>/dev/null)"
obsup telemetry delete --yes >"$W/b-del-up.txt" 2>&1
check "v1.49.1 deletes an install that holds F006 rows (membership and view token cascade)" '[ -n "$IIDB" ] && [ "$(cat "$W/b-rows-before")" = "1|1" ] && [ "$(sql "select count(*) from telemetry_installs where install_id = '"'"'$IIDB'"'"'")" = 0 ] && [ "$(sql "select count(*) from telemetry_link_members where install_id = '"'"'$IIDB'"'"'")" = 0 ] && [ "$(sql "select count(*) from telemetry_view_tokens where install_id = '"'"'$IIDB'"'"'")" = 0 ]'
stopserve
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-up" schema-check >"$W/sc-after.txt" 2>&1; rc=$?
echo "   v1.49.1 schema-check on the migrated store: exit $rc ($(tail -1 "$W/sc-after.txt"))"
check "v1.49.1 schema-check exit 3: AHEAD by rel's own 0169-0171 (the fork track is not counted)" '[ $rc = 3 ]'
SBCI_PG_DSN=$(dsn postgres) "$B/cloud-up" migrate >"$W/mig-up2.log" 2>&1
check "v1.49.1 migrate leaves schema 171 and the six fork steps" '[ "$(cnt sbci_fork_migrations)" = 6 ] && [ "$(sql "select max(version) from sbci_migrations")" = 171 ] && [ "$(regnull telemetry_link_groups)" = f ]'

echo "== 9. client delete (lane on)"
serve "$B/cloud-fork" "$API" 1; waitup "$API"
OBS_HOME=$A_HOME
obs telemetry delete --yes >"$W/a-del.txt" 2>&1
check "telemetry delete removed the install, its link group and view tokens" '[ "$(cnt telemetry_installs)" = 0 ] && [ "$(cnt telemetry_view_tokens)" = 0 ] && [ "$(cnt telemetry_link_groups)" = 0 ] && [ "$(cnt telemetry_link_members)" = 0 ]'
check "the deleted install's view token no longer reads" '[ "$(code -H "Authorization: Bearer $VTOK" http://127.0.0.1:$API/v1/me/telemetry/scope)" = 401 ]'
stopserve

echo "== teardown"
stopdaemons
docker rm -f "$PG" >/dev/null && echo "   removed $PG"
echo "   work dir left at $W (throwaway logs; no live secret once the container is gone)"
echo "RESULT: $PASS passed, $FAILN failed"
[ "$FAILN" = 0 ]
