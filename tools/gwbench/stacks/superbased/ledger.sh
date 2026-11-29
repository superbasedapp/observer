#!/usr/bin/env bash
# ledger.sh: what the gateway booked for GWBENCH_KEY_ID, read from its own
# reservation table: settled actual tokens and dollars, and reservations
# still open after the settle wait. At the base commit the gateway leaves
# gw_reservation.key_id empty, so rows are matched by the key's user
# (gw_virtual_key.user_id); every F1 repeat mints a fresh member, so the
# user's rows are exactly that key's rows.
source "$(dirname "$0")/../lib.sh"
: "${GWBENCH_KEY_ID:?}"
docker exec gwb-superbased-pg-1 psql -U postgres -h 127.0.0.1 -p 55432 -d sb_data -Atc \
  "select json_build_object('known',true,'spent_tokens',coalesce(sum(actual_tokens) filter (where settled=1),0),'spent_usd',coalesce(sum(actual_usd) filter (where settled=1),0),'open_reservations',count(*) filter (where settled=0)) from gw_reservation where user_id=(select user_id from gw_virtual_key where key_id='$GWBENCH_KEY_ID')"
