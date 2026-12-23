#!/bin/bash
# Installe, tue, réinstalle et désinstalle le vrai .pkg sur un runner macOS jetable, en vérifiant les DNS
# après chaque étape.
#
# Usage: scripts/ci-install-test.sh <Parabellum-x.y.z.pkg>
#
# DESTRUCTIF : change les DNS, installe un service root, puis efface toutes les données de Parabellum.
# Refuse donc de démarrer hors d'un runner hébergé par GitHub, ou si Parabellum est déjà installé.
#
# Scénario :
#   1. première installation : service joignable, version du paquet, app, EICAR en temps réel et à la demande
#   2. blocage DNS activé : DNS du système sur 127.0.0.1, domaine bloqué, reste d'Internet joignable
#   3. kill -9 du service (bench/acceptance.py kill)
#   4. réinstallation par-dessus : configuration, historique et quarantaine gardés
#   5. mises à jour en panne (service qui s'arrête aussitôt, puis service muet) : retour à la version
#      précédente, qui répond, sans rien perdre
#   6. désinstallation : DNS d'origine, plus de processus ni de fichier du programme, données gardées
#   7. réinstallation, service rendu irréparable, désinstallation --purge : DNS d'origine quand même
#
# Hors de portée d'un runner : accès complet au disque (donc eslogger et les dossiers protégés), veille,
# certificat de signature stable. Le résolveur vient d'une release épinglée par SHA-256, pas du
# gestionnaire de composants (l'API GitHub anonyme est limitée par adresse, partagée entre runners).
# Compatible avec le /bin/bash 3.2 de macOS.
set -euo pipefail
PATH="/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

readonly ROOT="/Library/Application Support/Parabellum"
readonly BIN="$ROOT/bin"
readonly CLI="$BIN/parabellum"
readonly LOG_DIR="/Library/Logs/Parabellum"
readonly APP="/Applications/Parabellum.app"
readonly CLI_LINK="/usr/local/bin/parabellum"
readonly SOCKET="/var/run/parabellum.sock"
readonly DAEMON_LABEL="com.wldeus.parabellum.daemon"
readonly UI_LABEL="com.wldeus.parabellum.ui"
readonly DAEMON_PLIST="/Library/LaunchDaemons/$DAEMON_LABEL.plist"
readonly AGENT_PLIST="/Library/LaunchAgents/$UI_LABEL.plist"
readonly PKG_ID="com.wldeus.parabellum.pkg"

# Signature minisign vérifiée avec DNSCRYPT_MINISIGN_KEY (pb-updater, specs.rs) au moment de l'épinglage.
readonly PROXY_VERSION="2.1.20"
readonly PROXY_SHA256="5fddb05d3920efce121ca70f3f7e4f952f9572dd4c9c699ee28722e82ede9434"
readonly PROXY_URL="https://github.com/DNSCrypt/dnscrypt-proxy/releases/download/$PROXY_VERSION/dnscrypt-proxy-macos_arm64-$PROXY_VERSION.zip"

# DNS fixes posés avant le test : une restauration « en DHCP » au lieu des serveurs d'origine se voit.
readonly TEST_DNS="1.1.1.1 9.9.9.9"
readonly BLOCKED_DOMAIN="example.org"
readonly BROKEN_VERSION="99.0.0"

step_name="préparation"
failures=0
checks=0
finished=0
work=""
main_service=""
main_service_dns=""

step() {
    step_name="$1"
    printf '\n=== %s\n' "$1"
}
ok() {
    checks=$((checks + 1))
    printf '  ok     %s\n' "$1"
}
ko() {
    checks=$((checks + 1))
    failures=$((failures + 1))
    printf '  ÉCHEC  %s\n' "$1"
    printf '::error title=Installation (%s)::%s\n' "$step_name" "$1"
}
die() {
    ko "$1"
    exit 1
}
# check <description> <commande…> : note l'échec et continue.
check() {
    local what="$1"
    shift
    if "$@"; then ok "$what"; else ko "$what"; fi
}
not() { ! "$@"; }
quiet() { "$@" >/dev/null 2>&1; }
# wait_for <secondes> <commande…> : vrai dès que la commande réussit.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    while :; do
        if "$@"; then return 0; fi
        ((SECONDS < end)) || return 1
        sleep 1
    done
}
# limit <secondes> <commande…> : SIGALRM au-delà (macOS n'a pas timeout(1)).
limit() { perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }

cli() { limit 60 sudo "$CLI" "$@" </dev/null; }
root_test() { sudo test "$@"; }

# ----- état du système -----------------------------------------------------------------------------

daemon_pid() {
    sudo launchctl print "system/$DAEMON_LABEL" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'
}
answers() { limit 10 sudo "$CLI" --timeout 5 ping </dev/null >/dev/null 2>&1; }
# Le service répond, avec un autre pid que $1.
answers_as_new() {
    local pid
    pid="$(daemon_pid)"
    [[ -n "$pid" && "$pid" != "$1" ]] && answers
}
running() { pgrep -f "$1" >/dev/null; }
app_loaded() { sudo launchctl print "gui/$(id -u)/$UI_LABEL" >/dev/null 2>&1; }

services() { networksetup -listallnetworkservices | awk 'NR == 1 && /asterisk/ { next } { sub(/^\*/, ""); if (length) print }'; }
service_dns() { networksetup -getdnsservers "$1" 2>/dev/null | awk '/^[0-9A-Fa-f:.]+$/ { printf "%s%s", s, $0; s = " " }'; }
dns_snapshot() {
    local svc
    services | while IFS= read -r svc; do printf '%s\t%s\n' "$svc" "$(service_dns "$svc")"; done
}
dns_is_local() { [[ "$(service_dns "$main_service")" == "127.0.0.1" ]]; }
dns_is_original() { [[ "$(dns_snapshot)" == "$dns_before" ]]; }
# Résolution par le système (pas par un serveur choisi) et connexion réelle. Plusieurs sites : la panne d'un
# seul n'est pas une coupure d'Internet. Chaque échec est écrit, avec sa cause.
internet() {
    local url err
    for url in https://github.com https://www.apple.com https://pypi.org; do
        if err="$(curl -fsS -o /dev/null --max-time 6 "$url" 2>&1)"; then return 0; fi
        printf '         %s : %s\n' "$url" "$err"
    done
    return 1
}
proxy_blocks() {
    local a
    a="$(dig +short +time=3 +tries=1 @127.0.0.1 "$BLOCKED_DOMAIN" A 2>/dev/null)" || return 1
    # Réponse de dnscrypt-proxy : HINFO « locally blocked » (ou 0.0.0.0 selon sa configuration).
    [[ "$a" == "0.0.0.0" || "$a" == *"locally blocked"* ]]
}
proxy_resolves() {
    local a
    a="$(dig +short +time=3 +tries=1 @127.0.0.1 apple.com A 2>/dev/null)" || return 1
    grep -Eq '^[1-9][0-9.]+$' <<<"$a"
}
json_has() { # json_has <texte> <arguments de la CLI…>
    local text="$1" out
    shift
    out="$(cli --json "$@" 2>/dev/null)" || return 1
    grep -Fq -- "$text" <<<"$out"
}

check_dns_on() {
    check "DNS du système sur 127.0.0.1 ($main_service)" wait_for 60 dns_is_local
    check "le résolveur local répond" wait_for 30 proxy_resolves
    check "$BLOCKED_DOMAIN bloqué par le résolveur local" wait_for 10 proxy_blocks
    check "Internet joignable" wait_for 20 internet
}
check_dns_original() {
    check "DNS d'origine sur tous les services réseau" dns_is_original
    check "Internet joignable" wait_for 20 internet
}

# ----- diagnostic et remise en état ----------------------------------------------------------------

diagnose() {
    printf '\n--- diagnostic\n'
    dns_snapshot || true
    pgrep -fl 'parabellum|Parabellum|dnscrypt-proxy' || true
    sudo launchctl print "system/$DAEMON_LABEL" 2>/dev/null | head -n 40 || true
    grep -a 'parabellum' /var/log/install.log | tail -n 40 || true
    sudo sh -c "tail -n 40 '$LOG_DIR'/parabellumd.stderr.log '$LOG_DIR'/parabellumd.log" 2>/dev/null || true
}
# Toujours rendre des DNS au runner : les étapes suivantes (envoi des journaux) ont besoin d'Internet.
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if ((finished == 0 && failures == 0)); then
        ko "arrêt inattendu du script (code $rc)"
    fi
    if ((failures > 0)); then diagnose; fi
    sudo launchctl bootout "system/$DAEMON_LABEL" 2>/dev/null
    sudo pkill -f "^$ROOT/components/" 2>/dev/null
    if [[ -n "$main_service" ]]; then
        # Découpage voulu : un argument par serveur.
        # shellcheck disable=SC2086
        sudo networksetup -setdnsservers "$main_service" ${main_service_dns:-Empty}
    fi
    [[ -z "$work" ]] || sudo rm -rf "$work"
    printf '\n%d vérifications, %d échec(s)\n' "$checks" "$failures"
    ((failures == 0)) || exit 1
    exit 0
}

# ----- actions -------------------------------------------------------------------------------------

install_pkg() {
    local rc=0
    limit 400 sudo installer -pkg "$pkg" -target / || rc=$?
    check "installer(8) réussit (code $rc)" test "$rc" -eq 0
}
# Paquet de mise à jour identique, mais dont le service est remplacé par le script $2 ; version $BROKEN_VERSION.
broken_pkg() { # broken_pkg <paquet produit> <corps du script>
    local out="$1" tree="$work/broken" bin comp i=0
    sudo rm -rf "$tree"
    sudo pkgutil --expand-full "$pkg" "$tree"
    tree="$tree/Parabellum-component.pkg"
    bin="$tree/Payload$BIN/parabellumd"
    sudo test -f "$bin" || die "paquet inattendu : $bin absent"
    printf '#!/bin/sh\n%s\n' "$2" >"$work/parabellumd.sh"
    sudo install -o root -g wheel -m 0755 "$work/parabellumd.sh" "$bin"
    sudo sed -i '' "s/\"version\": \"$version\"/\"version\": \"$BROKEN_VERSION\"/" "$tree/Payload$ROOT/manifest.json"
    sudo grep -Fq "\"$BROKEN_VERSION\"" "$tree/Payload$ROOT/manifest.json" || die "manifest.json : version introuvable"
    # Comme build-pkg.sh : l'app va dans /Applications, jamais « relocalisée » vers la copie dépliée ici.
    comp="$work/component.plist"
    sudo pkgbuild --analyze --root "$tree/Payload" "$comp" >/dev/null
    while sudo plutil -extract "$i" xml1 -o /dev/null "$comp" >/dev/null 2>&1; do
        sudo plutil -replace "$i.BundleIsRelocatable" -bool NO "$comp"
        sudo plutil -replace "$i.BundleIsVersionChecked" -bool NO "$comp"
        i=$((i + 1))
    done
    sudo pkgbuild --root "$tree/Payload" --component-plist "$comp" --scripts "$tree/Scripts" \
        --identifier "$PKG_ID" --version "$BROKEN_VERSION" --install-location / --ownership recommended "$out" >/dev/null
    sudo rm -rf "$work/broken" "$comp"
}
program_hash() {
    sudo sh -c 'cat "$1/bin/parabellumd" "$1/bin/parabellum" "$1/manifest.json" "$2"' sh "$ROOT" "$DAEMON_PLIST" | shasum -a 256
}
# La note est lue puis effacée par le service quand il en fait une alerte : l'une ou l'autre convient.
rollback_reported() {
    [[ "$(sudo head -n 1 "$ROOT/state/update-rolled-back" 2>/dev/null)" == "$BROKEN_VERSION" ]] ||
        json_has "$BROKEN_VERSION" alerts --all
}
check_broken_update() { # check_broken_update <description> <corps du script>
    local before start rc=0
    before="$(program_hash)"
    broken_pkg "$work/broken.pkg" "$2"
    start=$SECONDS
    limit 400 sudo installer -pkg "$work/broken.pkg" -target / || rc=$?
    printf '         %s : installer(8) rend la main après %d s\n' "$1" "$((SECONDS - start))"
    check "$1 : installer(8) signale l'échec" test "$rc" -ne 0
    check "$1 : le service répond" wait_for 10 answers
    check "$1 : version $version de retour" json_has "\"$version\"" ping
    check "$1 : programme identique à celui d'avant" test "$(program_hash)" = "$before"
    check "$1 : signature de l'app valide" codesign --verify --deep --strict "$APP"
    check "$1 : un seul parabellumd" test "$(pgrep -f "^$BIN/parabellumd\$" | wc -l)" -eq 1
    check "$1 : retour arrière signalé" rollback_reported
    check "$1 : copie de secours effacée" not root_test -e "$ROOT/state/rollback"
    check_dns_on
    check_data_kept
}
check_data_kept() {
    check "configuration gardée" json_has "\"$BLOCKED_DOMAIN\"" config get
    check "quarantaine gardée" json_has "$realtime_file" quarantine list
    check "historique des analyses gardé" json_has "$work/eicar.com" jobs
}
check_installed() { # check_installed <ancien pid, ou vide>
    if ! wait_for 60 answers_as_new "$1"; then
        die "le service ne répond pas dans les 60 s qui suivent l'installation"
    fi
    ok "le service répond (pid $(daemon_pid))"
    check "version du service : $version" json_has "\"$version\"" ping
    check "un seul parabellumd" test "$(pgrep -f "^$BIN/parabellumd\$" | wc -l)" -eq 1
    check "reçu du paquet enregistré" quiet pkgutil --pkg-info "$PKG_ID"
    check "signature de l'app valide" codesign --verify --deep --strict "$APP"
    if sudo launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
        check "app lancée dans la session" wait_for 30 running "^$APP/Contents/MacOS/"
    fi
}
install_proxy() {
    local zip="$work/proxy.zip" dir="$ROOT/components/dnscrypt-proxy"
    if [[ ! -f "$zip" ]]; then
        curl -fsSL --retry 5 --retry-all-errors --max-time 120 -o "$zip" "$PROXY_URL"
        echo "$PROXY_SHA256  $zip" | shasum -a 256 -c - >/dev/null || die "dnscrypt-proxy : empreinte inattendue"
        unzip -q -o "$zip" dnscrypt-proxy -d "$work"
    fi
    sudo install -d -o root -g wheel -m 0755 "$dir"
    sudo install -o root -g wheel -m 0755 "$work/dnscrypt-proxy" "$dir/dnscrypt-proxy"
}
# Domaine de test bloqué ; pas d'installation automatique de composants pendant le test.
configure() {
    cli config get >"$work/config.toml"
    sed -e "s/^custom_block = \[\]\$/custom_block = [\"$BLOCKED_DOMAIN\"]/" \
        -e 's/^auto_update_components = true$/auto_update_components = false/' \
        "$work/config.toml" >"$work/new.toml"
    grep -Fqx "custom_block = [\"$BLOCKED_DOMAIN\"]" "$work/new.toml" || die "config.toml : custom_block introuvable"
    grep -Fqx 'auto_update_components = false' "$work/new.toml" || die "config.toml : auto_update_components introuvable"
    cli config set "$work/new.toml"
}
eicar() { python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from pab import eicar; sys.stdout.buffer.write(eicar())' "$repo/bench"; }
scan_finds_eicar() {
    local rc=0
    limit 180 sudo "$CLI" scan --report-only --no-clamav "$work/eicar.com" </dev/null || rc=$?
    ((rc == 1)) # 1 = menace trouvée
}

# Le Finder lance l'extension de l'app quelques secondes après l'app : l'attendre un peu, car c'est elle qui
# survivait à la désinstallation. Son lancement dépend du Finder, donc son absence n'est pas un échec.
await_finder_extension() {
    if wait_for 20 running "^$APP/Contents/PlugIns/"; then
        printf '         extension du Finder en marche\n'
    else
        printf "::warning title=Installation (%s)::extension du Finder pas lancée, son arrêt n'est pas vérifié\\n" "$step_name"
    fi
}

check_program_gone() {
    check "service déchargé de launchd" not quiet sudo launchctl print "system/$DAEMON_LABEL"
    check "app déchargée de launchd" not app_loaded
    check "plus de parabellumd" wait_for 15 not running "$BIN/parabellumd"
    check "plus de dnscrypt-proxy" wait_for 15 not running "$ROOT/components/"
    check "plus d'app ni d'extension en marche" wait_for 15 not running "^$APP/"
    pgrep -fl "^$APP/" || true # nomme ce qui reste
    local f
    for f in "$BIN" "$ROOT/db" "$ROOT/dns" "$ROOT/components" "$APP" "$DAEMON_PLIST" "$AGENT_PLIST" "$SOCKET" \
        /private/var/run/parabellum-clamd; do
        check "supprimé : $f" not root_test -e "$f"
    done
    check "supprimé : $CLI_LINK" not test -L "$CLI_LINK"
    check "reçu du paquet oublié" not quiet pkgutil --pkg-info "$PKG_ID"
}

# ----- garde-fous ----------------------------------------------------------------------------------

if [[ "${GITHUB_ACTIONS:-}" != "true" || "${RUNNER_ENVIRONMENT:-}" != "github-hosted" || "$(uname -s)" != "Darwin" ]]; then
    echo "erreur : ce test efface les données de Parabellum, il ne tourne que sur un runner macOS de GitHub" >&2
    exit 2
fi
if [[ -e "$ROOT" || -e "$APP" || -e "$DAEMON_PLIST" ]]; then
    echo "erreur : Parabellum est déjà installé sur cette machine" >&2
    exit 2
fi
if (($# != 1)) || [[ ! -f "$1" ]]; then
    echo "usage : $0 <Parabellum-x.y.z.pkg>" >&2
    exit 2
fi
pkg="$1"
repo="$(cd "$(dirname "$0")/.." && pwd -P)"
version="$("$repo/scripts/version.sh")"

trap cleanup EXIT
# Hors des dossiers surveillés en temps réel (/private/tmp, dossiers de l'utilisateur).
work="/opt/parabellum-ci-test"
sudo install -d -o "$(id -u)" -m 0755 "$work"

device="$(route -n get default 2>/dev/null | awk '$1 == "interface:" { print $2 }')"
main_service="$(networksetup -listnetworkserviceorder |
    awk -v dev="$device" '/^\([0-9*]+\)/ { sub(/^\([0-9*]+\) /, ""); name = $0 } index($0, "Device: " dev ")") { print name; exit }')"
[[ -n "$main_service" ]] || die "service réseau principal introuvable (interface « $device »)"
main_service_dns="$(service_dns "$main_service")"
# shellcheck disable=SC2086 # un argument par serveur
sudo networksetup -setdnsservers "$main_service" $TEST_DNS
dns_before="$(dns_snapshot)"
printf 'DNS avant le test :\n%s\n' "$dns_before"
wait_for 20 internet || die "pas d'Internet avant même l'installation"

# ----- scénario ------------------------------------------------------------------------------------

step "1. première installation"
install_pkg
check_installed ""
check_dns_original
configure
eicar >"$work/eicar.com"
check "EICAR détecté à la demande" scan_finds_eicar
realtime_file="/private/tmp/pb-ci-$$.com"
eicar >"$realtime_file"
check "EICAR mis en quarantaine en temps réel" wait_for 60 json_has "$realtime_file" quarantine list
check "fichier EICAR retiré" not test -e "$realtime_file"

step "2. blocage DNS activé"
install_proxy
cli dns on
check_dns_on

step "3. service tué (kill -9)"
old_pid="$(daemon_pid)"
check "bench/acceptance.py kill" limit 200 sudo env PARABELLUM_CLI="$CLI" \
    /usr/bin/python3 -B "$repo/bench/acceptance.py" --out "$work/bench" kill --limit 30
check "nouveau processus" answers_as_new "$old_pid"
check_dns_on

step "4. réinstallation par-dessus"
old_pid="$(daemon_pid)"
install_pkg
check_installed "$old_pid"
check_dns_on
check_data_kept

step "5. mises à jour en panne"
check_broken_update "service qui s'arrête" 'exit 1'
check_broken_update "service muet" 'while :; do sleep 5; done'

step "6. désinstallation"
await_finder_extension
check "uninstall.sh réussit" limit 300 sudo "$BIN/uninstall.sh" --yes
check_dns_original
check_program_gone
for kept in quarantine state config.toml; do
    check "donnée gardée : $kept" root_test -e "$ROOT/$kept"
done

step "7. réinstallation, service irréparable, désinstallation --purge"
install_pkg
check_installed ""
check_dns_original
check "quarantaine retrouvée" json_has "$realtime_file" quarantine list
install_proxy
cli dns on
check_dns_on
# Le service ne peut plus démarrer, et celui qui tourne meurt sans rendre les DNS : seul uninstall.sh reste.
await_finder_extension
sudo install -o root -g wheel -m 0755 /usr/bin/false "$BIN/parabellumd.ci"
sudo mv -f "$BIN/parabellumd.ci" "$BIN/parabellumd"
sudo kill -9 "$(daemon_pid)"
sleep 2
check "le service ne répond plus" not answers
check "les DNS pointent encore sur 127.0.0.1" dns_is_local
check "uninstall.sh --purge réussit" limit 300 sudo "$BIN/uninstall.sh" --purge --yes
check_dns_original
check_program_gone
check "supprimé : $ROOT" not root_test -e "$ROOT"
check "supprimé : $LOG_DIR" not root_test -e "$LOG_DIR"
moved="$(find /Users/Shared -maxdepth 1 -name 'Parabellum-quarantine-*' | head -n 1)"
check "quarantaine déplacée, pas effacée" root_test -n "$moved" -a -d "$moved"
if [[ -n "$moved" ]]; then
    check "quarantaine déplacée lisible par root seulement" test "$(stat -f '%Su %Lp' "$moved")" = "root 700"
fi

finished=1
