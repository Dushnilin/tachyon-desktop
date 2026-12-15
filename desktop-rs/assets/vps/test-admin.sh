#!/usr/bin/env bash
# Offline fixture: only fake service controller and HTTPS. Never bind a port.
set -Eeuo pipefail
source <(sed '/^mode=deploy$/,$d' deploy.sh)
source admin.sh
root=$(mktemp -d)
cfg=$root/config web=$root/web cert=$root/cert stage=$root ip=8.8.4.4
mkdir -p "$cfg" "$web/sub" "$cert"
core=${TEST_CORE:?use an isolated Linux test environment}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture -addext "subjectAltName=IP:$ip" -keyout "$cert/privkey.pem" -out "$cert/fullchain.pem" 2>/dev/null
"$core" generate reality-keypair > "$stage/keys"
openssl rand -hex 24 > "$stage/hy"
render_payload /ws/test /xhttp/test 0102030405060708 "$stage/keys" \
    "$(</proc/sys/kernel/random/uuid)" "$(</proc/sys/kernel/random/uuid)" \
    "$(</proc/sys/kernel/random/uuid)" "$(</proc/sys/kernel/random/uuid)" "$stage/hy"
cp "$root/core.json" "$root/client-four.uris" "$cfg/"
restart_checked() { if [[ -e $root/fail ]]; then unlink "$root/fail"; return 1; fi; }
curl() { local line; read -r line; local id=${line##*/}; cat "$web/sub/${id%\"}"; }
run() ( set -e; trap cleanup EXIT; admin "$1" "$2" )
run add Alice > "$root/response"
[[ $(roster) == Alice ]]
token=$(guest_token "$cfg/core.json" Alice)
base64 -d "$web/sub/$token" > "$root/guest"
[[ $(wc -l < "$root/guest") == 4 ]]
for id in $(jq -r '.inbounds[:4][].users[0].uuid' "$cfg/core.json"); do
    if grep -Fq "$id" "$root/guest"; then exit 1; fi
done
run issue Alice | cmp - "$root/response"
run add Bob >/dev/null
[[ $(roster) == Alice,Bob ]]
run revoke Alice
[[ ! -e $web/sub/$token && $(roster) == Bob ]]
run revoke Bob
[[ -z $(roster) ]]
touch "$root/fail"
set +e
run add MustRollback >/dev/null
rc=$?
set -e
[[ $rc != 0 && -z $(roster) && ! -d $cfg/.admin-pending ]]
run restore Alice,Bob
[[ $(roster) == Alice,Bob && $(guest_token "$cfg/core.json" Alice) != "$token" ]]
pending=$cfg/.admin-pending
mkdir "$pending"
cp "$cfg/core.json" "$pending/old.json"
touch "$pending/added" "$pending/removed"
cp "$root/core.json" "$cfg/core.json"
run issue Bob >/dev/null
[[ $(roster) == Alice,Bob && ! -d $pending ]]
set +e
run add Alice >/dev/null
duplicate=$?
run restore Eve >/dev/null
nonempty=$?
set -e
[[ $duplicate != 0 && $nonempty != 0 && $(roster) == Alice,Bob ]]
run update none | grep -Fx 'VPS_DONE current'
printf 'PASS: owner isolation, 2 guests, revoke, rollback, migration, interruption, duplicates, current version\n'
