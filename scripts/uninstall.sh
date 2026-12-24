#!/bin/bash
# Uninstall Parabellum.
#
# Usage: sudo uninstall.sh [--purge] [--yes]
#   --purge   also delete state/ (alert history), config.toml and logs; the quarantine is MOVED to
#             /Users/Shared/Parabellum-quarantine-<date> (root only), never deleted
#   --yes     do not ask for confirmation
#
# Installed as "/Library/Application Support/Parabellum/bin/uninstall.sh" (also: `make uninstall`).
# Order matters: DNS is handed back first (never leave the Mac without working DNS), then the
# daemon and the menu bar app are stopped, then files are removed.
# Third-party components (ClamAV, osquery, LuLu, BlockBlock) are NOT removed: instructions are printed.
# Compatible with macOS /bin/bash 3.2.
set -euo pipefail
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

readonly ROOT="/Library/Application Support/Parabellum"
readonly BIN="$ROOT/bin"
readonly LOG_DIR="/Library/Logs/Parabellum"
readonly APP="/Applications/Parabellum.app"
readonly CLI_LINK="/usr/local/bin/parabellum"
readonly SOCKET="/var/run/parabellum.sock"
readonly DAEMON_LABEL="com.wldeus.parabellum.daemon"
readonly UI_LABEL="com.wldeus.parabellum.ui"
readonly DAEMON_PLIST="/Library/LaunchDaemons/$DAEMON_LABEL.plist"
readonly AGENT_PLIST="/Library/LaunchAgents/$UI_LABEL.plist"
readonly PKG_ID="com.wldeus.parabellum.pkg"
readonly BUNDLE_ID="com.wldeus.parabellum"

purge=0
assume_yes=0
orig_args="$*"

say() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'attention : %s\n' "$*" >&2; }
die() {
    printf 'erreur : %s\n' "$*" >&2
    exit 1
}

while (($# > 0)); do
    case "$1" in
        --purge) purge=1 ;;
        -y | --yes) assume_yes=1 ;;
        -h | --help)
            /usr/bin/awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"
            exit 0
            ;;
        *) die "option inconnue : $1 (voir --help)" ;;
    esac
    shift
done

[[ "$(/usr/bin/uname -s)" == "Darwin" ]] || die "macOS uniquement."
[[ "$(/usr/bin/id -u)" == "0" ]] || die "à lancer en root : sudo \"$0\" $orig_args"

if ((assume_yes == 0)) && [[ -t 0 ]]; then
    if ((purge == 1)); then
        printf 'Désinstaller Parabellum ET effacer historique, config et journaux (quarantaine déplacée) ? [o/N] '
    else
        printf 'Désinstaller Parabellum (quarantaine, historique et config conservés) ? [o/N] '
    fi
    answer=""
    read -r answer || true
    case "$answer" in
        o | O | oui | Oui | OUI | y | Y | yes) ;;
        *)
            echo "Annulé."
            exit 0
            ;;
    esac
fi

# Run "$@" with a time limit (macOS has no timeout(1)). Returns 124 on timeout.
run_with_timeout() {
    local secs="$1" ticks=0 pid rc=0
    shift
    "$@" </dev/null &
    pid=$!
    while /bin/kill -0 "$pid" 2>/dev/null; do
        if ((ticks >= secs * 10)); then
            /bin/kill -TERM "$pid" 2>/dev/null || true
            /bin/sleep 1
            /bin/kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            return 124
        fi
        /bin/sleep 0.1
        ticks=$((ticks + 1))
    done
    wait "$pid" || rc=$?
    return "$rc"
}

console_user="$(/usr/bin/stat -f %Su /dev/console 2>/dev/null || true)"
console_uid=""
case "$console_user" in
    "" | root | loginwindow | _mbsetupuser) console_user="" ;;
    *) console_uid="$(/usr/bin/id -u "$console_user" 2>/dev/null || true)" ;;
esac

work="$(/usr/bin/mktemp -d /tmp/parabellum-uninstall.XXXXXX)"
trap '/bin/rm -rf "$work"' EXIT

# Keep a private copy of restore-dns.sh: bin/ is deleted below.
script_dir="$(cd "$(/usr/bin/dirname "$0")" && pwd -P)"
restore_dns=""
for candidate in "$script_dir/restore-dns.sh" "$BIN/restore-dns.sh"; do
    if [[ -f "$candidate" ]]; then
        /bin/cp "$candidate" "$work/restore-dns.sh"
        /bin/chmod 0700 "$work/restore-dns.sh"
        restore_dns="$work/restore-dns.sh"
        break
    fi
done

# 1. DNS: ask the daemon to put the original servers back.
say "Désactivation du blocage DNS"
cli=""
for candidate in "$BIN/parabellum" "$CLI_LINK"; do
    if [[ -x "$candidate" ]]; then
        cli="$candidate"
        break
    fi
done
if [[ -n "$cli" ]]; then
    # Tor mode before the rest: it keeps DNS blocking on. Its rules are also removed below (3b).
    if [[ -f "$ROOT/state/vpn/tor-guard.json" ]]; then
        if run_with_timeout 60 "$cli" tor off >/dev/null; then
            note "parabellum tor off : OK"
        else
            warn "parabellum tor off a échoué : son coupe-circuit sera retiré après l'arrêt du daemon"
        fi
    fi
    # Then travel mode: it put the firewall in stealth / block-all mode, the VPN on "always" with its kill
    # switch, and DNS on; "travel off" (root = administrator) puts back what it changed.
    if run_with_timeout 60 "$cli" travel off >/dev/null; then
        note "parabellum travel off : OK"
    else
        warn "parabellum travel off a échoué : vérifiez le coupe-feu (Réglages Système > Réseau > Coupe-feu)"
    fi
    if run_with_timeout 30 "$cli" dns off; then
        note "parabellum dns off : OK"
    else
        warn "parabellum dns off a échoué (daemon arrêté ?) : restauration de secours après l'arrêt du daemon"
    fi
else
    note "CLI absente : restauration de secours après l'arrêt du daemon"
fi

# ----- Mac identity traces -----
# 1b. Names of the Mac and Bonjour announcements: "identity off" (root = administrator) puts back the values
#     from before. When it fails, print the saved names (the administrator needs them to do it by hand).
identity_state="$ROOT/state/identity.json"
saved_identity() {
    local entry key label value
    for entry in "computer_name:Nom de l'ordinateur" "local_host_name:Nom local" "host_name:Nom d'hôte"; do
        key="${entry%%:*}"
        label="${entry#*:}"
        # Without control characters: this goes to a terminal.
        value="$(/usr/bin/plutil -extract "entries.$key.before" raw -o - "$identity_state" 2>/dev/null |
            LC_ALL=C /usr/bin/tr -d '\000-\037\177' || true)"
        if [[ -n "$value" ]]; then
            note "$label d'avant : $value"
        fi
    done
    if /usr/bin/plutil -extract entries.bonjour json -o - "$identity_state" >/dev/null 2>&1; then
        note "Annonces Bonjour : sudo /usr/bin/defaults delete /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements, puis redémarrez"
    fi
}
if [[ -f "$identity_state" ]]; then
    # Read before "identity off", which erases the record; shown only when it fails.
    identity_before="$(saved_identity || true)"
    if [[ -n "$cli" ]] && run_with_timeout 60 "$cli" --timeout 55 identity off >/dev/null; then
        note "parabellum identity off : OK"
    else
        warn "les noms d'origine du Mac n'ont pas tous été rétablis : remettez-les dans Réglages Système > Général (Informations, et Partage pour le nom local)"
        if [[ -n "$identity_before" ]]; then
            printf '%s\n' "$identity_before"
        fi
    fi
fi

# 2. Stop the menu bar app and the daemon.
say "Arrêt de l'app et du daemon"
if [[ -n "$console_uid" ]]; then
    /bin/launchctl bootout "gui/$console_uid/$UI_LABEL" 2>/dev/null || true
fi
/usr/bin/pkill -x Parabellum 2>/dev/null || true
/bin/launchctl bootout "system/$DAEMON_LABEL" 2>/dev/null || true
# launchd forgets a daemon that is slow to stop without waiting for it: one still running would put the rules of
# the Tor mode back behind us. SIGTERM, 20 s, then SIGKILL (as installer/scripts/preinstall).
daemon_pids() { /usr/bin/pgrep -f "^$BIN/parabellumd( |\$)" 2>/dev/null || true; }
stop_daemons() {
    local waited=0
    /usr/bin/pkill -TERM -f "^$BIN/parabellumd( |\$)" 2>/dev/null || true
    while [[ -n "$(daemon_pids)" ]]; do
        if ((waited == 80)); then
            note "parabellumd n'a pas quitté : arrêt forcé"
            /usr/bin/pkill -KILL -f "^$BIN/parabellumd( |\$)" 2>/dev/null || true
        elif ((waited >= 100)); then
            warn "parabellumd tourne encore : redémarrez le Mac puis relancez la désinstallation"
            return 0
        fi
        /bin/sleep 0.25
        waited=$((waited + 1))
    done
}
stop_daemons
# Helpers the daemon started from its components/ dir (dnscrypt-proxy…), if any survived.
/usr/bin/pkill -f "^$ROOT/components/" 2>/dev/null || true
# The on-demand clamd and the unprivileged scan worker, if a killed daemon left them behind.
/usr/bin/pkill -f "clamd --config-file=/private/var/run/parabellum-clamd/" 2>/dev/null || true
/usr/bin/pkill -f "^$ROOT/bin/parabellumd --scan-worker" 2>/dev/null || true
# Tor mode: its client outlives a killed daemon (its sing-box runs from components/, stopped above).
/usr/bin/pkill -f "^$ROOT/bin/parabellum tor-proxy" 2>/dev/null || true

# 2b. Travel mode, per-user part (applied by the app as the user, which is stopped now): AirDrop goes back
#     to its value from before travel mode if it still has the one travel mode set. Bluetooth can only be
#     switched by the app: say so when travel mode turned it off.
restore_travel_local() {
    [[ -n "$console_user" && -n "$console_uid" ]] || return 0
    local b64 json before applied current bt_before bt_applied
    b64="$(/bin/launchctl asuser "$console_uid" /usr/bin/sudo -u "$console_user" \
        /usr/bin/defaults export "$BUNDLE_ID" - 2>/dev/null |
        /usr/bin/plutil -extract travelLocalSnapshot raw -o - - 2>/dev/null || true)"
    [[ -n "$b64" ]] || return 0
    json="$(printf '%s' "$b64" | /usr/bin/base64 -D 2>/dev/null || true)"
    [[ -n "$json" ]] || return 0
    before="$(printf '%s' "$json" | /usr/bin/plutil -extract before.airdropMode raw -o - - 2>/dev/null || true)"
    applied="$(printf '%s' "$json" | /usr/bin/plutil -extract applied.airdropMode raw -o - - 2>/dev/null || true)"
    case "$before" in
        Off | "Contacts Only" | Everyone) ;;
        *) before="" ;;
    esac
    if [[ -n "$before" && "$before" != "$applied" ]]; then
        current="$(/bin/launchctl asuser "$console_uid" /usr/bin/sudo -u "$console_user" \
            /usr/bin/defaults read com.apple.sharingd DiscoverableMode 2>/dev/null || echo "Contacts Only")"
        if [[ "$current" == "$applied" ]] &&
            /bin/launchctl asuser "$console_uid" /usr/bin/sudo -u "$console_user" \
                /usr/bin/defaults write com.apple.sharingd DiscoverableMode -string "$before"; then
            /bin/launchctl asuser "$console_uid" /usr/bin/sudo -u "$console_user" \
                /usr/bin/killall sharingd 2>/dev/null || true
            note "AirDrop rétabli ($before)"
        fi
    fi
    bt_before="$(printf '%s' "$json" | /usr/bin/plutil -extract before.bluetoothOn raw -o - - 2>/dev/null || true)"
    bt_applied="$(printf '%s' "$json" | /usr/bin/plutil -extract applied.bluetoothOn raw -o - - 2>/dev/null || true)"
    if [[ "$bt_before" == "true" && "$bt_applied" == "false" ]]; then
        warn "le mode Voyage avait coupé le Bluetooth : rallumez-le dans le Centre de contrôle"
    fi
}
restore_travel_local

# 3. DNS fallback: any service still pointing to the local resolver gets its saved servers (or DHCP).
if [[ -n "$restore_dns" ]]; then
    /bin/bash "$restore_dns" --saved "$ROOT/dns/saved-dns.json" ||
        warn "restauration DNS incomplète : vérifiez Réglages Système > Réseau > (service) > DNS"
else
    warn "restore-dns.sh introuvable. Si Internet ne répond plus : networksetup -setdnsservers Wi-Fi Empty"
fi

# 3b. VPN kill switch fallback (the daemon removes it when it stops; a crashed daemon may have left it):
#     flush our pf anchor and release our pf reference (token saved by the daemon).
readonly PF_ANCHOR="com.apple/250.Parabellum"
if [[ -n "$(/sbin/pfctl -a "$PF_ANCHOR" -sr 2>/dev/null || true)" ]]; then
    /sbin/pfctl -a "$PF_ANCHOR" -F all >/dev/null 2>&1 || true
    note "règles du kill switch retirées"
fi
ks_state="$ROOT/state/vpn/killswitch.json"
if [[ -f "$ks_state" ]]; then
    token="$(/usr/bin/plutil -extract token raw -o - "$ks_state" 2>/dev/null || true)"
    case "$token" in
        '' | *[!0-9]*) ;;
        *) /sbin/pfctl -X "$token" >/dev/null 2>&1 || true ;;
    esac
fi

# Panic button: the network cut outlives the daemon, on purpose. Same treatment, in its own anchor. The
# record goes first: a daemon still running (bootout failed) must not repair the cut behind us, nor a
# reinstallation before the next restart bring it back (state/ is kept without --purge).
readonly PF_PANIC_ANCHOR="com.apple/000.ParabellumPanic"
panic_state="$ROOT/state/vpn/netcut.json"
panic_token=""
if [[ -f "$panic_state" ]]; then
    panic_token="$(/usr/bin/plutil -extract token raw -o - "$panic_state" 2>/dev/null || true)"
    /bin/rm -f "$panic_state"
fi
if [[ -n "$(/sbin/pfctl -a "$PF_PANIC_ANCHOR" -sr 2>/dev/null || true)" ]]; then
    if /sbin/pfctl -a "$PF_PANIC_ANCHOR" -F rules >/dev/null 2>&1; then
        note "coupure du bouton panique levée : réseau rétabli"
    else
        warn "le bouton panique a coupé le réseau : redémarrez le Mac pour le rétablir"
    fi
fi
case "$panic_token" in
    '' | *[!0-9]*) ;;
    *) /sbin/pfctl -X "$panic_token" >/dev/null 2>&1 || true ;;
esac

# Tor mode: its rules outlive the daemon too, so that the chosen apps never connect directly. The record goes
# first, as above: a reinstallation would close the network again.
readonly PF_TOR_ANCHOR="com.apple/240.ParabellumTor"
tor_state="$ROOT/state/vpn/tor-guard.json"
tor_token=""
if [[ -f "$tor_state" ]]; then
    tor_token="$(/usr/bin/plutil -extract token raw -o - "$tor_state" 2>/dev/null || true)"
    /bin/rm -f "$tor_state" "$ROOT/state/vpn/tor-guard.pf"
fi
if [[ -n "$(/sbin/pfctl -a "$PF_TOR_ANCHOR" -sr 2>/dev/null || true)" ]]; then
    if /sbin/pfctl -a "$PF_TOR_ANCHOR" -F rules >/dev/null 2>&1; then
        note "coupe-circuit du mode Tor retiré : les apps choisies se connectent de nouveau en direct"
    else
        warn "le coupe-circuit du mode Tor bloque encore Internet : redémarrez le Mac pour le retirer"
    fi
fi
case "$tor_token" in
    '' | *[!0-9]*) ;;
    *) /sbin/pfctl -X "$tor_token" >/dev/null 2>&1 || true ;;
esac

# 3c. Ransomware decoy files (only ours: same name and Parabellum header).
if [[ -n "$console_user" ]]; then
    uhome="$(/usr/bin/dscl . -read "/Users/$console_user" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{ print $2; exit }' || true)"
    if [[ -n "$uhome" && -d "$uhome" ]]; then
        for d in Documents Desktop Pictures; do
            for f in "$uhome/$d/!Parabellum - fichier leurre - ne pas modifier.docx" \
                "$uhome/$d/~Parabellum - fichier leurre - ne pas modifier.pdf"; do
                if [[ -f "$f" && ! -L "$f" ]] && /usr/bin/head -c 24 "$f" 2>/dev/null | /usr/bin/grep -q "PARABELLUM DECOY FILE"; then
                    /bin/rm -f "$f" && note "fichier leurre supprimé : $f"
                fi
            done
        done
    fi
fi

# 4. Remove the program.
say "Suppression des fichiers"
remove() {
    if [[ -e "$1" || -L "$1" ]]; then
        /bin/rm -rf "$1"
        note "supprimé : $1"
    fi
}
remove "$DAEMON_PLIST"
remove "$AGENT_PLIST"
remove "$APP"
# The Finder runs our extension (Contents/PlugIns) as its own process: it outlives the app. Stopped once the
# bundle is gone, so that the Finder cannot start it again. Only processes started from our bundle.
/usr/bin/pkill -f '^/Applications/Parabellum\.app/Contents/' 2>/dev/null || true
# clamd's socket, config and database links (outside our tree so the scan worker can reach it).
remove "/private/var/run/parabellum-clamd"
for d in /private/tmp/parabellum-scan-*; do
    [[ -d "$d" && ! -L "$d" ]] && remove "$d"
done
if [[ -L "$CLI_LINK" ]]; then
    case "$(/usr/bin/readlink "$CLI_LINK")" in
        "$ROOT"/*) remove "$CLI_LINK" ;;
        *) warn "$CLI_LINK ne pointe pas vers Parabellum, laissé en place" ;;
    esac
fi
remove "$SOCKET"
for d in bin db clamav components dns cache tmp tor; do
    remove "$ROOT/$d"
done
if /usr/sbin/pkgutil --forget "$PKG_ID" >/dev/null 2>&1; then
    note "reçu d'installation oublié : $PKG_ID"
fi

# 5. Data.
if ((purge == 1)); then
    say "Purge des données"
    if [[ -d "$ROOT/quarantine" ]] && [[ -n "$(/bin/ls -A "$ROOT/quarantine" 2>/dev/null)" ]]; then
        dest="/Users/Shared/Parabellum-quarantine-$(/bin/date '+%Y%m%d-%H%M%S')"
        /bin/mv "$ROOT/quarantine" "$dest"
        /usr/sbin/chown -R root:wheel "$dest"
        /bin/chmod 0700 "$dest"
        note "quarantaine DÉPLACÉE (pas supprimée) vers : $dest"
        note "fichiers neutralisés, lisibles par root seulement ; supprimez-la vous-même : sudo rm -rf \"$dest\""
    fi
    remove "$ROOT"
    remove "$LOG_DIR"
    if [[ -n "$console_user" ]]; then
        home="$(/usr/bin/dscl . -read "/Users/$console_user" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{ print $2; exit }' || true)"
        if [[ -n "$home" && -d "$home" ]]; then
            remove "$home/Library/Preferences/$BUNDLE_ID.plist"
            remove "$home/Library/Caches/$BUNDLE_ID"
            remove "$home/Library/HTTPStorages/$BUNDLE_ID"
        fi
    fi
else
    say "Données conservées (relancez avec --purge pour les effacer)"
    for keep in "$ROOT/quarantine" "$ROOT/state" "$ROOT/config.toml" "$LOG_DIR"; do
        if [[ -e "$keep" ]]; then
            note "$keep"
        fi
    done
fi

# The network must not stay closed behind us.
if [[ -n "$(/sbin/pfctl -a "$PF_TOR_ANCHOR" -sr 2>/dev/null || true)" ]]; then
    /sbin/pfctl -a "$PF_TOR_ANCHOR" -F rules >/dev/null 2>&1 || true
    if [[ -n "$(/sbin/pfctl -a "$PF_TOR_ANCHOR" -sr 2>/dev/null || true)" ]]; then
        warn "le coupe-circuit du mode Tor bloque encore Internet : redémarrez le Mac pour le retirer"
    fi
fi

# 6. What is left to the user.
cat <<'EOF'

Parabellum est désinstallé. Composants tiers NON supprimés (installés depuis leurs paquets officiels) :

  ClamAV       pkgutil --pkgs | grep -i clamav       -> sudo rm -rf /usr/local/clamav
                                                         puis sudo pkgutil --forget <id trouvé>
  osquery      pkgutil --pkgs | grep -i osquery      -> sudo rm -rf /opt/osquery /var/osquery /usr/local/bin/osqueryi
                                                         puis sudo pkgutil --forget <id trouvé>
  LuLu         relancez l'installeur LuLu (objective-see.org) et choisissez « Uninstall »
  BlockBlock   relancez l'installeur BlockBlock (objective-see.org) et choisissez « Uninstall »

À faire à la main :
  - Réglages Système > Confidentialité et sécurité > Accès complet au disque : retirez « parabellumd ».
  - Réglages Système > Général > Ouverture > Autoriser en arrière-plan : l'entrée Parabellum disparaît
    au prochain redémarrage.
  - uBlock Origin Lite (Chrome / Safari) reste installé : retirez-le depuis le navigateur si besoin.
EOF
