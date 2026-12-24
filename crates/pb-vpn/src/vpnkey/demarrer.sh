#!/bin/sh
# Cle VPN Parabellum : partage la connexion Internet de cet ordinateur avec le proprietaire de la cle.
# Parabellum VPN key: shares this computer's Internet connection with the owner of the key.
# Rien n'est installe. Tout s'arrete quand la fenetre est fermee ou la cle retiree.
# Nothing is installed. Everything stops when the window is closed or the key is removed.
# (Le script est lu en entier avant de demarrer : la cle peut etre retiree a tout moment.)
main() {
    set -u
    umask 077
    PATH=/usr/bin:/bin:/usr/sbin:/sbin
    export PATH
    unset SSH_ASKPASS SSH_ASKPASS_REQUIRE SSH_AUTH_SOCK SSH_AGENT_PID
    here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || exit 1
    data="$here/donnees"
    cd / || exit 1
    for tool in ssh ssh-agent ssh-add mktemp; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Outil manquant / missing tool: $tool (OpenSSH)"
            exit 1
        fi
    done
    cat <<'TEXT'

  CLE VPN PARABELLUM / PARABELLUM VPN KEY

  Si vous continuez, le proprietaire de cette cle naviguera sur Internet a travers
  cet ordinateur : ses visites apparaitront comme venant de votre connexion. Il
  pourra aussi joindre les appareils de votre reseau local, et les services de cet
  ordinateur, meme ceux qui n'ecoutent que sur localhost.
  N'acceptez que si vous le connaissez et si cet ordinateur est a vous.

  If you continue, the owner of this key will browse the Internet through this
  computer: their visits will appear to come from your connection. They will also
  be able to reach devices on your local network, and the services of this
  computer, even those listening only on localhost.
  Accept only if you know them and this computer is yours.

  Pour arreter : Ctrl-C, fermer cette fenetre, ou retirer la cle.
  To stop: Ctrl-C, close this window, or remove the key.

TEXT
    printf '  Tapez oui pour demarrer / type yes to start: '
    read -r answer || exit 1
    case $answer in
        oui | OUI | Oui | yes | YES | Yes) ;;
        *)
            echo "  Rien n'a ete demarre. / Nothing was started."
            exit 0
            ;;
    esac

    # 1 : cle a usage unique, plus aucun essai apres une connexion reussie. / one-time key, no retry after it.
    once=@UNE_FOIS@
    tunnel=''
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/cle-vpn.XXXXXX") || exit 1
    trap cleanup EXIT
    trap 'exit 130' HUP INT TERM
    cp -- "$data/cle" "$data/cle.pub" "$data/hote" "$tmp/" || exit 1
    chmod 600 "$tmp/cle" "$tmp/cle.pub" "$tmp/hote"
    eval "$(ssh-agent -s -a "$tmp/agent")" >/dev/null || exit 1
    echo
    echo "  Code de la cle / key passphrase:"
    if ! ssh-add -q "$tmp/cle"; then
        echo "  Code refuse. / Wrong passphrase."
        exit 1
    fi
    rm -f -- "$tmp/cle"

    echo "  Connexion en cours... / Connecting..."
    while [ -f "$data/cle" ]; do
        # shellcheck disable=SC2043
        for target in @ADRESSES@; do
            try "${target%@*}" "${target##*@}"
            if [ "$once" = 1 ] && [ -f "$tmp/connecte" ]; then
                echo "  Cle a usage unique : elle a servi. Demandez-en une autre pour recommencer."
                echo "  One-time key: it has been used. Ask for another one to start again."
                exit 0
            fi
        done
        pause 5
    done
    echo "  Cle retiree : partage arrete. / Key removed: sharing stopped."
}

# try <host> <port>: one connection, watched until it ends or the key is removed.
try() {
    [ -f "$data/cle" ] || return 0
    PB_CONNECTED="$tmp/connecte" ssh -N -T -F /dev/null \
        -i "$tmp/cle.pub" -o IdentitiesOnly=yes -o "IdentityAgent=$tmp/agent" \
        -o PreferredAuthentications=publickey \
        -o "UserKnownHostsFile=$tmp/hote" -o "GlobalKnownHostsFile=$tmp/hote" \
        -o HostKeyAlias=parabellum -o StrictHostKeyChecking=yes -o CheckHostIP=no \
        -o UpdateHostKeys=no -o ControlPath=none -o ForwardAgent=no -o ForwardX11=no \
        -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
        -o ExitOnForwardFailure=yes -o LogLevel=ERROR \
        -o PermitLocalCommand=yes \
        -o 'LocalCommand=echo "  Partage actif. / Sharing is on. (Ctrl-C : arreter / stop)"; echo 1 >"$PB_CONNECTED"' \
        -R 127.0.0.1:@PORT_PROXY@ -p "$2" -l @COMPTE@ -- "$1" </dev/null &
    tunnel=$!
    while kill -0 "$tunnel" 2>/dev/null; do
        if [ ! -f "$data/cle" ]; then
            kill "$tunnel" 2>/dev/null
            break
        fi
        sleep 2
    done
    wait "$tunnel" 2>/dev/null
    tunnel=''
}

pause() {
    left=$1
    while [ "$left" -gt 0 ] && [ -f "$data/cle" ]; do
        sleep 1
        left=$((left - 1))
    done
}

# shellcheck disable=SC2317
cleanup() {
    trap '' HUP INT TERM
    [ -n "$tunnel" ] && kill "$tunnel" 2>/dev/null
    [ -n "${SSH_AGENT_PID:-}" ] && kill "$SSH_AGENT_PID" 2>/dev/null
    rm -rf -- "$tmp"
    echo "  Partage arrete, rien ne reste sur cet ordinateur. / Sharing stopped, nothing is left here."
}

main "$@"; exit
