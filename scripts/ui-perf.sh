#!/usr/bin/env bash
# Measures the app's fluidity on this Mac (audit 2026-12, PERF-8): records Instruments traces while you use
# the app, so hitches, hangs and the time of each daemon request (signposts `ipc`, `decode`, `apply`) are
# numbers instead of impressions.
#
#   scripts/ui-perf.sh [seconds]      # default 30; use the app normally while it records
#
# Writes bench-results/ui-<date>/{hitches,hangs}.trace; open them in Instruments. Needs Xcode (xctrace).
set -euo pipefail

secs="${1:-30}"
case "$secs" in
  '' | *[!0-9]*) echo "usage: $0 [seconds]" >&2; exit 2 ;;
esac
command -v xcrun >/dev/null || { echo "xcrun introuvable : installe Xcode" >&2; exit 1; }
pid="$(pgrep -x Parabellum | head -n 1 || true)"
[ -n "$pid" ] || { echo "Parabellum.app ne tourne pas : lance-la d'abord" >&2; exit 1; }

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/bench-results/ui-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"

echo "==> ${secs} s d'enregistrement : navigue dans l'app (barre latérale, Alertes, défilement, recherche)…"
xcrun xctrace record --template 'Animation Hitches' --attach "$pid" --time-limit "${secs}s" \
  --output "$out/hitches.trace" >/dev/null
echo "==> ${secs} s de plus pour les blocages du fil principal (Hangs) et les signposts…"
xcrun xctrace record --template 'Time Profiler' --instrument 'Hangs' --instrument 'Points of Interest' \
  --attach "$pid" --time-limit "${secs}s" --output "$out/hangs.trace" >/dev/null

echo "Traces : $out"
echo "Ouvre-les avec : open \"$out/hitches.trace\" \"$out/hangs.trace\""
echo "À relever : nombre de hitches et leur durée totale, hangs > 250 ms, et dans Points of Interest la"
echo "durée des intervalles ipc / decode / apply par commande (le budget d'une image est 8,3 ms à 120 Hz)."
