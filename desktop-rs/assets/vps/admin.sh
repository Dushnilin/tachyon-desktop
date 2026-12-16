# Included after deploy.sh's function definitions. SSH passes no secrets in argv.
# The first four inbound slots belong to the v1 template. The owner is always
# index zero. Guests never get the owner's Hysteria2 emergency credential.
valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,30}$ ]]; }

roster() {
    jq -er '.inbounds[0].users[1:] | map(.name | ltrimstr("guest-")) | join(",")' "$cfg/core.json"
}

validate_layout() {
    jq -e '
      [.inbounds[].tag] == ["vless-ws","vless-reality-xhttp","tewfai-tcp","tewfai-quic","hysteria2-backup"] and
      (.inbounds[0].users[1:] | map(.name)) as $names |
      ($names|length)<=32 and ($names|unique|length)==($names|length) and
      all($names[];test("^guest-[A-Za-z0-9][A-Za-z0-9_-]{0,30}$")) and
      all(.inbounds[:4][]; (.users|length)>0 and [.users[1:][].name]==$names and
        all(.users[]; .uuid|test("^[0-9a-f-]{36}$")))' "$1" >/dev/null
}

guest_token() {
    jq -er --arg name "guest-$2" '.inbounds[0].users[] | select(.name==$name) | .uuid' "$1" |
        sha256sum | cut -c1-48
}

render_guest() {
    local config=$1 name=$2
    jq -er --arg name "guest-$name" --rawfile lines "$cfg/client-four.uris" '
      .inbounds as $ins |
      ($lines|split("\n")|map(select(length>0))) as $uris |
      if ($uris|length)!=4 then error("template") else
        range(4) as $line |
        ([1,0,2,3][$line]) as $i |
        ($ins[$i].users[]|select(.name==$name)|.uuid) as $id |
        ($ins[$i].users[0].uuid) as $owner |
        if ($uris[$line]|contains("://" + $owner + "@")) then
          $uris[$line]|split($owner)|join($id)
        else error("owner mismatch") end
      end' "$config"
}

add_guest() {
    local name=$1
    valid_name "$name" || die 'Invalid account name'
    jq -e --arg name "guest-$name" 'all(.inbounds[0].users[];.name!=$name)' "$stage/new.json" >/dev/null
    for _ in {1..4}; do cat /proc/sys/kernel/random/uuid; done > "$stage/ids"
    jq --rawfile ids "$stage/ids" --arg name "guest-$name" '
        reduce range(4) as $i (.;
          .inbounds[$i].users += [{name:$name, uuid:($ids|split("\n"))[$i]}])' \
        "$stage/new.json" > "$stage/edit"
    mv "$stage/edit" "$stage/new.json"
}

check_config() {
    jq --arg cert "$cert/fullchain.pem" --arg key "$cert/privkey.pem" '
      walk(if type=="object" and has("certificate_path") and has("key_path")
           then .certificate_path=$cert|.key_path=$key else . end)' "$1" > "$stage/check.json"
    "$2" check -c "$stage/check.json" >/dev/null
}

restart_checked() {
    systemctl restart "$unit" || return 1
    for _ in {1..12}; do
        if installation_health; then return 0; fi
        sleep 1
    done
    return 1
}

# On interruption before commit, the next admin request restores the old files.
rollback_admin() {
    local token
    [[ -d $cfg/.admin-pending ]] || return 0
    local journal=$cfg/.admin-pending
    if [[ -f $journal/binary ]]; then
        install -m 0755 "$journal/binary" "$core.rollback"
        mv -Tf "$core.rollback" "$core"
    fi
    install -m 0600 "$journal/old.json" "$cfg/.restore"
    mv -Tf "$cfg/.restore" "$cfg/core.json"
    while read -r token; do
        [[ $token =~ ^[0-9a-f]{48}$ ]] || die 'Bad transaction'
        rm -f -- "$web/sub/$token"
    done < "$journal/added"
    if [[ -s $journal/removed ]]; then
        token=$(<"$journal/removed")
        [[ $token =~ ^[0-9a-f]{48}$ ]] || die 'Bad transaction'
        install -m 0640 -g www-data "$journal/feed" "$web/sub/$token"
    fi
    restart_checked || die 'Rollback pending'
    mv -T "$journal" "$stage/rolled-back"
    find "$stage/rolled-back" -maxdepth 1 -type f -delete
    rmdir "$stage/rolled-back"
}

commit_admin() {
    local token
    # Stage transaction and commit marker on the same filesystem as core.json.
    cp "$cfg/core.json" "$stage/old.json"
    mv -T "$stage" "$cfg/.admin-pending"
    stage=
    local txn=$cfg/.admin-pending
    trap 'trap - ERR; stage=$(mktemp -d "$cfg/.repair.XXXXXXXX"); rollback_admin; exit 1' ERR
    if [[ -f $txn/candidate ]]; then
        install -m 0755 "$txn/candidate" "$core.next"
        mv -Tf "$core.next" "$core"
    fi
    install -m 0600 "$txn/new.json" "$cfg/.config-next"
    mv -Tf "$cfg/.config-next" "$cfg/core.json"
    restart_checked
    while read -r token; do
        install -m 0640 -g www-data "$txn/$token" "$web/.feed-next"
        mv -Tf "$web/.feed-next" "$web/sub/$token"
        printf 'url = "https://%s/sub/%s"\n' "$ip" "$token" |
            curl --noproxy '*' -fsS --max-time 10 -K - | cmp -s - "$txn/$token"
    done < "$txn/added"
    if [[ -s $txn/removed ]]; then
        token=$(<"$txn/removed")
        rm -f -- "$web/sub/$token"
    fi
    local completed
    completed=$(mktemp -d "$cfg/.committed.XXXXXXXX")
    mv -T "$txn" "$completed"
    trap - ERR
    stage=$completed
}
update_candidate() {
    local asset=tachyon-core-linux-amd64-$version current
    current=$("$core" version | awk 'NR==1 {print $2}')
    [[ $current =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Unsupported source version'
    [[ $current != "${version#v}" ]] || return 0
    [[ $(printf '%s\n' "$current" "${version#v}" | sort -V | tail -1) == "${version#v}" ]] || die 'Downgrade refused'
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 120 \
        "https://github.com/Dushnilin/tachyon-core/releases/download/$version/$asset.tar.gz" -o "$stage/archive"
    printf '%s  %s\n' "$digest" "$stage/archive" | sha256sum --check --status
    tar -xOzf "$stage/archive" "./$asset" > "$stage/candidate"
    chmod 0700 "$stage/candidate"
    check_config "$stage/new.json" "$stage/candidate"
    cp "$core" "$stage/binary"
}

enable_usage() {
    # Never overwrite an existing controller. The config is a root-only credential.
    if jq -e '.experimental.clash_api != null' "$stage/new.json" >/dev/null; then return; fi
    openssl rand -hex 32 > "$stage/api-key"
    jq --rawfile key "$stage/api-key" '
      .experimental.clash_api = {external_controller:"127.0.0.1:29090",secret:($key|rtrimstr("\n"))}
    ' "$stage/new.json" > "$stage/edit"
    mv "$stage/edit" "$stage/new.json"
    unlink "$stage/api-key"
}

usage_rows() {
    jq -er --slurpfile config "$cfg/core.json" '
      .users as $users | $config[0].inbounds[0].users[1:][] |
      .name as $name | $users[$name] |
      select((.down|type) == "number" and (.up|type) == "number") |
      "VPS_USAGE \($name|ltrimstr("guest-")) \(.down) \(.up)"' |
      grep -E '^VPS_USAGE [A-Za-z0-9_-]+ [0-9]+ [0-9]+$' | sort -u
}

read_usage() {
    local pid
    pid=$(systemctl show -p MainPID --value "$unit") || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    ss -Hlnpt 'sport = :29090' | grep -F '127.0.0.1:29090 ' | grep -F "pid=$pid," >/dev/null || return 1
    jq -er '.experimental.clash_api | select(.external_controller=="127.0.0.1:29090") |
       .secret | select(test("^[a-f0-9]{64}$")) | "Authorization: Bearer " + .' "$cfg/core.json" |
      curl -q --noproxy '*' -fsS --max-time 3 -H @- http://127.0.0.1:29090/tachyon/stats |
      usage_rows
}

admin() {
    local action=$1 arg=$2 name token iface list
    stage=$(mktemp -d "$cfg/.admin.XXXXXXXX")
    rollback_admin
    validate_layout "$cfg/core.json"
    cp "$cfg/core.json" "$stage/new.json"
    : > "$stage/added"
    : > "$stage/removed"
    case "$action" in
      list)
        printf 'VPS_NAMES %s\n' "$(roster)"
        read_usage 2>/dev/null || true
        printf 'VPS_CORE %s\n' "$("$core" version | awk 'NR==1 {print $2}')"
        iface=$(ip -o -4 addr show scope global | awk -v ip="$ip" '{split($4,a,"/");if(a[1]==ip){print $2;exit}}')
        iface=${iface%%@*}
        if [[ $iface =~ ^[a-zA-Z0-9_.-]+$ && -r /sys/class/net/$iface/statistics/rx_bytes ]]; then
            printf 'VPS_BYTES %s %s\n' "$(<"/sys/class/net/$iface/statistics/rx_bytes")" "$(<"/sys/class/net/$iface/statistics/tx_bytes")"
        fi
        return 0 ;;
      issue|revoke)
        valid_name "$arg" || die 'Invalid account'
        token=$(guest_token "$cfg/core.json" "$arg")
        [[ -s $web/sub/$token ]] || die 'Guest feed missing'
        if [[ $action == issue ]]; then
            printf 'VPS_GUEST https://%s/sub/%s\n' "$ip" "$token"
            return 0
        fi
        cp "$web/sub/$token" "$stage/feed"
        printf '%s\n' "$token" > "$stage/removed"
        jq --arg name "guest-$arg" 'reduce range(4) as $i (.; .inbounds[$i].users |= map(select(.name!=$name)))' "$cfg/core.json" > "$stage/new.json"
        ;;
      add|restore)
        enable_usage
        if [[ $action == add ]]; then valid_name "$arg" || die 'Invalid account'
        else [[ -z $(roster) ]] || die 'Restore requires empty roster'; fi
        [[ $arg =~ ^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$ ]] || die 'Bad roster'
        IFS=, read -ra list <<< "$arg"
        (( ${#list[@]} <= 32 )) || die 'Too many accounts'
        for name in "${list[@]}"; do
            add_guest "$name"
            token=$(guest_token "$stage/new.json" "$name")
            [[ ! -e $web/sub/$token ]] || die 'Collision'
            render_guest "$stage/new.json" "$name" > "$stage/guest.uris"
            "$core" subscription parse < "$stage/guest.uris" |
                jq -e --arg ip "$ip" 'length==4 and all(.[];.server==$ip)' >/dev/null
            base64 -w0 < "$stage/guest.uris" > "$stage/$token"
            printf '%s\n' "$token" >> "$stage/added"
        done ;;
      update)
        update_candidate
        if [[ ! -f $stage/candidate ]]; then printf 'VPS_DONE current\n'; return 0; fi ;;
      *) die 'Unsupported operation' ;;
    esac
    validate_layout "$stage/new.json"
    check_config "$stage/new.json" "$core"
    commit_admin
    if [[ $action == add ]]; then printf 'VPS_GUEST https://%s/sub/%s\n' "$ip" "$token"
    else printf 'VPS_DONE ok\n'; fi
}
