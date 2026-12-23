#!/bin/sh
# Cle invite Parabellum : navigue dans une fenetre a part, a travers le Mac du proprietaire de la cle.
# Parabellum guest key: browses in a separate window, through the Mac of the owner of the key.
# Rien n'est installe, aucun reglage n'est change. / Nothing is installed, no setting is changed.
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
    for tool in ssh ssh-agent ssh-add mktemp od; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Outil manquant / missing tool: $tool"
            exit 1
        fi
    done
    cat <<'TEXT'

  CLE INVITE PARABELLUM / PARABELLUM GUEST KEY

  Si vous continuez, une fenetre de navigateur a part va s'ouvrir. Votre navigation
  dans cette fenetre passera par l'ordinateur du proprietaire de la cle, qui verra
  les sites visites. Le reste de cet ordinateur n'est pas concerne.
  Cette cle ne sert qu'une fois.

  If you continue, a separate browser window will open. Your browsing in that window
  will go through the computer of the owner of the key, who will see the sites you
  visit. Nothing else on this computer is concerned.
  This key works only once.

  Pour arreter : quitter ce navigateur, Ctrl-C ici, ou retirer la cle.
  To stop: quit that browser, press Ctrl-C here, or remove the key.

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

    tunnel=''
    browser=''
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
            # Un port occupe ferait echouer la seule connexion possible. / A busy port would waste the only login.
            free_port
            try "${target%@*}" "${target##*@}"
            if [ -f "$tmp/connecte" ]; then
                echo "  Cle utilisee : demandez-en une autre pour recommencer."
                echo "  Key used: ask for another one to start again."
                exit 0
            fi
        done
        pause 5
    done
    echo "  Cle retiree. / Key removed."
}

# free_port: sets $port to a random local port nobody uses.
free_port() {
    while :; do
        port=$((20000 + $(od -An -N2 -tu2 /dev/urandom) % 12000))
        if [ -r /proc/net/tcp ]; then
            cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -q ":$(printf '%04X' "$port") " || return 0
        else
            netstat -an 2>/dev/null | grep -q "[.:]$port " || return 0
        fi
    done
}

# try <host> <port>: one connection, watched until it ends, the browser is closed or the key is removed.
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
        -o PermitLocalCommand=yes -o 'LocalCommand=echo 1 >"$PB_CONNECTED"' \
        -L "127.0.0.1:$port:127.0.0.1:@PORT_INVITE@" -p "$2" -l @COMPTE@ -- "$1" </dev/null &
    tunnel=$!
    opened=''
    while kill -0 "$tunnel" 2>/dev/null && [ -f "$data/cle" ]; do
        if [ -z "$opened" ] && [ -f "$tmp/connecte" ]; then
            opened=1
            echo "  Connecte. / Connected. (Ctrl-C : arreter / stop)"
            browse
        fi
        if [ -n "$browser" ] && ! kill -0 "$browser" 2>/dev/null; then
            browser=''
            echo "  Navigateur ferme. / Browser closed."
            break
        fi
        sleep 1
    done
    kill "$tunnel" 2>/dev/null
    wait "$tunnel" 2>/dev/null
    tunnel=''
}

# browse: opens the first browser that starts, always with a new profile in $tmp, never the usual one.
browse() {
    for app in "/Applications" "${HOME:-/nonexistent}/Applications"; do
        open_chromium "$app/Google Chrome.app/Contents/MacOS/Google Chrome" && return 0
        open_chromium "$app/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" && return 0
        open_chromium "$app/Brave Browser.app/Contents/MacOS/Brave Browser" && return 0
        open_chromium "$app/Chromium.app/Contents/MacOS/Chromium" && return 0
    done
    for name in google-chrome google-chrome-stable microsoft-edge microsoft-edge-stable \
        brave-browser chromium chromium-browser; do
        path=$(command -v "$name" 2>/dev/null) && open_chromium "$path" && return 0
    done
    for app in "/Applications" "${HOME:-/nonexistent}/Applications"; do
        open_firefox "$app/Firefox.app/Contents/MacOS/firefox" && return 0
    done
    path=$(command -v firefox 2>/dev/null) && open_firefox "$path" && return 0
    cat <<TEXT

  Aucun navigateur n'a pu etre ouvert. Reglez vous-meme un navigateur a part :
  No browser could be opened. Set up a separate browser yourself:

      SOCKS5   127.0.0.1   port $port   (DNS a travers le mandataire / DNS through the proxy)

TEXT
    return 0
}

# usable <program>: an executable that is not a snap, which could neither read nor leave its profile in $tmp.
usable() {
    [ -x "$1" ] && ! head -c 4096 "$1" 2>/dev/null | grep -aq '/snap/'
}

new_profile() {
    profile="$tmp/profil"
    rm -rf -- "$profile"
    mkdir "$profile"
}

# (Not named after the programs: `command -v` would find the functions.)
open_chromium() {
    usable "$1" && new_profile || return 1
    start "$1" "--user-data-dir=$profile" "--proxy-server=socks5://127.0.0.1:$port" \
        '--proxy-bypass-list=<-loopback>' \
        '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1' \
        --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic \
        --no-first-run --no-default-browser-check --disable-sync --disable-background-networking \
        --use-mock-keychain --password-store=basic about:blank
}

open_firefox() {
    usable "$1" && new_profile || return 1
    cat >"$profile/user.js" <<TEXT || return 1
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "127.0.0.1");
user_pref("network.proxy.socks_port", $port);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.proxy.socks5_remote_dns", true);
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.proxy.allow_hijacking_localhost", true);
user_pref("network.proxy.failover_direct", false);
user_pref("network.trr.mode", 5);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.http.http3.enable", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("media.peerconnection.enabled", false);
user_pref("browser.startup.page", 0);
user_pref("browser.startup.homepage", "about:blank");
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
TEXT
    start "$1" -no-remote -profile "$profile" about:blank
}

# start <program> <arguments>: false when it ends at once (no display, refused options).
start() {
    "$@" </dev/null >/dev/null 2>&1 &
    browser=$!
    for _ in 1 2 3; do
        sleep 1
        if ! kill -0 "$browser" 2>/dev/null; then
            browser=''
            return 1
        fi
    done
    echo "  Navigateur ouvert : seule cette fenetre passe par le Mac."
    echo "  Browser opened: only that window goes through the Mac."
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
    if [ -n "$browser" ]; then
        kill "$browser" 2>/dev/null
        for _ in 1 2 3 4 5; do
            kill -0 "$browser" 2>/dev/null || break
            sleep 1
        done
        kill -9 "$browser" 2>/dev/null
    fi
    [ -n "$tunnel" ] && kill "$tunnel" 2>/dev/null
    [ -n "${SSH_AGENT_PID:-}" ] && kill "$SSH_AGENT_PID" 2>/dev/null
    # Les derniers processus du navigateur peuvent encore ecrire. / The browser's last processes may still write.
    for _ in 1 2 3 4 5; do
        rm -rf -- "$tmp" 2>/dev/null && [ ! -e "$tmp" ] && break
        sleep 1
    done
    if [ -e "$tmp" ]; then
        echo "  A effacer vous-meme / please delete: $tmp"
    else
        echo "  Termine, le profil temporaire est efface. / Done, the temporary profile is erased."
    fi
}

main "$@"; exit
