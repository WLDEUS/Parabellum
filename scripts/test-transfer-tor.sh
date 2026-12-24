#!/usr/bin/env bash
# Test a whole file transfer and the SOCKS proxy of the Tor mode (crates/pb-transfer) over a private Tor network on this machine: 3 directory
# authorities and 6 relays, all on 127.0.0.1. Nothing leaves the machine. About two minutes, build excluded.
# Usage: scripts/test-transfer-tor.sh
#   PB_TEST_TOR_PORT=25000   first of the 110 or so ports used
# Needs `tor` and `tor-gencert` (Debian/Ubuntu: apt install tor; macOS: brew install tor).
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

readonly AUTHORITIES=3 RELAYS=6
readonly TESTS=(transfer_over_a_private_tor_network proxy_over_a_private_tor_network)
base=${PB_TEST_TOR_PORT:-25000}

for tool in tor tor-gencert cargo; do
    command -v "$tool" >/dev/null 2>&1 ||
        { echo "erreur : $tool est introuvable (tor et tor-gencert viennent du paquet « tor »)" >&2; exit 1; }
done
if ! [[ "$base" =~ ^[1-9][0-9]{3,4}$ ]] || ((base < 1024 || base > 65000)); then
    echo "erreur : PB_TEST_TOR_PORT doit être un port entre 1024 et 65000" >&2
    exit 1
fi

cd "$PB_REPO_ROOT"
echo "==> compilation des tests"
cargo test --locked -p pb-transfer --features test-network --test private_tor --no-run

net=$(mktemp -d "${TMPDIR:-/tmp}/pb-tor.XXXXXX")
# Only the processes started below: their pid files are in our own folder.
cleanup() {
    local file pid
    for file in "$net"/*/pid; do
        [[ -f "$file" ]] || continue
        pid=$(<"$file")
        [[ "$pid" =~ ^[0-9]+$ ]] && kill -KILL "$pid" 2>/dev/null || true
    done
    rm -rf "$net"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "==> réseau Tor privé (ports $((base + 1)) à $((base + 100 + AUTHORITIES)))"
touch "$net/empty"
directory=""
for ((i = 1; i <= AUTHORITIES; i++)); do
    node="$net/a$i" or_port=$((base + i)) dir_port=$((base + 100 + i))
    mkdir -p "$node/keys"
    chmod 700 "$node" "$node/keys"
    echo test | tor-gencert --create-identity-key --passphrase-fd 0 -m 12 -a "127.0.0.1:$dir_port" \
        -i "$node/keys/authority_identity_key" -s "$node/keys/authority_signing_key" \
        -c "$node/keys/authority_certificate" >"$node/gencert.log" 2>&1 ||
        { cat "$node/gencert.log" >&2; exit 1; }
    v3=$(awk '/^fingerprint/ { print $2 }' "$node/keys/authority_certificate")
    # A relay only prints its fingerprint once an authority is named: any will do.
    zero=0000000000000000000000000000000000000000
    rsa=$(tor --quiet --list-fingerprint -f "$net/empty" --DataDirectory "$node" --ORPort "$or_port" \
        --Nickname "a$i" --DirAuthority "x orport=1 v3ident=$zero 127.0.0.1:1 $zero" |
        awk '{ $1 = ""; gsub(/ /, ""); print }')
    directory+="DirAuthority a$i orport=$or_port no-v2 v3ident=$v3 127.0.0.1:$dir_port $rsa"$'\n'
    echo "$v3 $rsa $or_port" >>"$net/auths"
done

# write_torrc NAME OR_PORT EXTRA
write_torrc() {
    local node="$net/$1"
    mkdir -p "$node"
    chmod 700 "$node"
    cat >"$node/torrc" <<EOF
TestingTorNetwork 1
DataDirectory $node
Nickname $1
ORPort 127.0.0.1:$2 IPv4Only
Address 127.0.0.1
SocksPort 0
AssumeReachable 1
EnforceDistinctSubnets 0
ExitPolicy reject *:*
PidFile $node/pid
Log notice file $node/log
RunAsDaemon 1
$directory
$3
EOF
}
for ((i = 1; i <= AUTHORITIES; i++)); do
    write_torrc "a$i" $((base + i)) "DirPort 127.0.0.1:$((base + 100 + i))
AuthoritativeDirectory 1
V3AuthoritativeDirectory 1
ContactInfo none
TestingV3AuthInitialVotingInterval 20
TestingV3AuthInitialVoteDelay 4
TestingV3AuthInitialDistDelay 4
V3AuthVotingInterval 20
V3AuthVoteDelay 4
V3AuthDistDelay 4
TestingDirAuthVoteGuard *
TestingDirAuthVoteHSDir *
TestingMinExitFlagThreshold 0
MinUptimeHidServDirectoryV2 0"
done
for ((i = 1; i <= RELAYS; i++)); do
    write_torrc "r$i" $((base + 10 + i)) ""
done
for torrc in "$net"/*/torrc; do
    tor -f "$torrc" --quiet ||
        { echo "erreur : tor ne démarre pas (port déjà pris ? voir PB_TEST_TOR_PORT)" >&2
            cat "${torrc%torrc}log" >&2 || true
            exit 1; }
done

echo "==> attente de l'annuaire du réseau (30 s environ)"
# usable_relays FILE: relays a client may enter by and that store onion addresses.
usable_relays() { grep -c '^s .*Guard.*HSDir.*Running' "$1" 2>/dev/null || true; }
deadline=$((SECONDS + 120))
for node in "$net"/a?; do
    until [[ "$(usable_relays "$node/cached-microdesc-consensus")" == $((AUTHORITIES + RELAYS)) ]]; do
        ((SECONDS < deadline)) ||
            { echo "erreur : pas d'annuaire complet après 2 minutes" >&2; tail -n 5 "$net"/a*/log >&2; exit 1; }
        sleep 1
    done
done

for test in "${TESTS[@]}"; do
    echo "==> $test"
    PB_TEST_TOR_NET="$net" cargo test --locked -p pb-transfer --features test-network --test private_tor -- \
        --ignored --nocapture --exact "$test"
done
