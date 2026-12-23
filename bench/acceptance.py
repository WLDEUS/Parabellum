#!/usr/bin/env python3
"""macguard acceptance table, run against the installed Parabellum on this Mac.

    python3 bench/acceptance.py run           # A1–A7: real-time, archives, persistence, DNS, isolation
    sudo python3 bench/acceptance.py kill     # A8: kill the daemon -> DNS restored, daemon back (sudo)
    python3 bench/acceptance.py soak --hours 24   # A9: RAM / CPU of daemon, scan worker, clamd

Results: bench-results/acceptance-<UTC date-time>/scorecard.{json,md} (git-ignored).

| # | Test (macguard) | Pass condition |
|---|---|---|
| A1 | EICAR saved to ~/Downloads | quarantined (and alerted) in <= 5 s |
| A2 | EICAR inside a .zip and a .dmg | detected, the archive is the reported item |
| A3 | dummy plist in ~/Library/LaunchAgents | alert in <= 60 s |
| A4 | doubleclick.net through the local resolver | 0.0.0.0 |
| A5 | allow-listed / ordinary domain | resolves normally |
| A6 | `dns pause` then `dns resume` (asks for the admin password) | filtering off, then back |
| A7 | scan isolation | files parsed by a non-root worker in its sandbox; clamd (if loaded) as nobody |
| A8 | kill the daemon (sudo) | Internet works in <= 10 s, daemon back and answering in <= 10 s |
| A9 | 24 h soak | daemon + worker RSS <= 150 MB, idle CPU < 1 %; clamd <= 1.2 GB when loaded |
| —  | updater with the network off, uninstall script | manual (see docs/ACCEPTANCE.md) |

Safety: nothing is executed. EICAR is assembled at run time. A1 really quarantines its test file: it is
then deleted from the quarantine (asks for the admin password) and its alert dismissed. A3's plist is
never loaded and is removed at the end.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pab import CLI, ROOT, Result, cli_json, eicar, run, write  # noqa: E402

WORK = Path.home() / "Library/Caches/ParabellumAcceptance"
DOWNLOADS = Path.home() / "Downloads"
BLOCKED = "doubleclick.net"
ORDINARY = "apple.com"


def dig(name: str, server: str | None = "127.0.0.1") -> list[str]:
    args = ["/usr/bin/dig", "+short", "+time=2", "+tries=1", name, "A"]
    if server:
        args.insert(1, f"@{server}")
    p = run(args, timeout=15)
    return [x for x in p.stdout.split() if x[:1].isdigit()]


def internet_ok() -> bool:
    return bool(dig(ORDINARY, server=None))


def open_alerts() -> list[dict]:
    _, a = cli_json(["alerts"])
    return a


def quarantine_entries() -> list[dict]:
    _, q = cli_json(["quarantine"])
    return q if isinstance(q, list) else q.get("entries", [])


# ----- A1: real time -------------------------------------------------------------------------------


def a1_realtime(limit_s: float = 5.0, wait_s: float = 30.0) -> list[Result]:
    f = DOWNLOADS / f"pb-acceptance-{uuid.uuid4().hex[:8]}.com"
    f.write_bytes(eicar())
    t0 = time.monotonic()
    while f.exists() and time.monotonic() - t0 < wait_s:
        time.sleep(0.2)
    took = round(time.monotonic() - t0, 1)
    gone = not f.exists()
    entry = next((e for e in quarantine_entries() if e.get("original_path") == str(f)), None)
    alert = next((a for a in open_alerts() if str(f) in json.dumps(a)), None)
    note = "quarantaine + alerte" if entry and alert else ("fichier disparu sans entrée de quarantaine" if gone else "toujours là")
    # Cleanup: the test file out of the quarantine, its alert dismissed.
    if entry:
        run(["sudo", CLI, "quarantine", "delete", entry["id"]], timeout=120)
    if alert:
        run([CLI, "resolve", str(alert["id"]), "dismiss"])
    f.unlink(missing_ok=True)
    return [Result("A1", "EICAR dans Téléchargements → quarantaine (s)", gone and entry is not None and took <= limit_s,
                   took if gone else f"> {wait_s}", f"<= {limit_s}", note)]


# ----- A2: archives --------------------------------------------------------------------------------


def a2_archives() -> list[Result]:
    WORK.mkdir(parents=True, exist_ok=True)
    z = WORK / "eicar.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("inner/readme.txt", eicar())
    src = WORK / "dmgsrc"
    src.mkdir(exist_ok=True)
    (src / "eicar.txt").write_bytes(eicar())
    dmg = WORK / "eicar.dmg"
    dmg.unlink(missing_ok=True)
    made = run(["/usr/bin/hdiutil", "create", "-quiet", "-srcfolder", str(src), "-format", "UDZO", "-fs", "HFS+",
                "-volname", "PBAccept", str(dmg)], timeout=120).returncode == 0
    out: list[Result] = []
    for name, path in [("zip", z), ("dmg", dmg)]:
        if name == "dmg" and not made:
            out.append(Result("A2", "EICAR dans un .dmg", None, "hdiutil create a échoué", "détecté"))
            continue
        _, detail = cli_json(["scan", "--report-only", str(path)])
        hits = {f["path"] for f in detail.get("findings", []) if f.get("verdict") in ("malicious", "suspicious")}
        out.append(Result("A2", f"EICAR dans un .{name}", str(path) in hits, "détecté" if str(path) in hits else "manqué",
                          "l'archive est signalée"))
    return out


# ----- A3: persistence -----------------------------------------------------------------------------


def a3_persistence(limit_s: int = 60, wait_s: int = 120) -> list[Result]:
    label = f"com.parabellum.acceptance.{uuid.uuid4().hex[:8]}"
    agents = Path.home() / "Library/LaunchAgents"
    agents.mkdir(parents=True, exist_ok=True)
    plist = agents / f"{label}.plist"
    plist.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
<key>RunAtLoad</key><false/>
</dict></plist>
""")
    t0 = time.monotonic()
    found = None
    try:
        while time.monotonic() - t0 < wait_s and found is None:
            time.sleep(2)
            found = next((a for a in open_alerts() if label in json.dumps(a)), None)
    finally:
        plist.unlink(missing_ok=True)
    took = round(time.monotonic() - t0)
    if found:
        run([CLI, "resolve", str(found["id"]), "dismiss"])
    return [Result("A3", "nouveau LaunchAgent signalé (s)", found is not None and took <= limit_s,
                   took if found else "aucune alerte", f"<= {limit_s}", "plist jamais chargée, supprimée ensuite")]


# ----- A4–A6: DNS ----------------------------------------------------------------------------------


def a4_a6_dns(pause: bool) -> list[Result]:
    _, dns = cli_json(["dns"])
    if not dns.get("enabled"):
        return [Result("A4", "blocage DNS", None, "désactivé", "activé", "active-le pour ces tests")]
    blocked = dig(BLOCKED)
    ordinary = dig(ORDINARY)
    out = [
        Result("A4", f"{BLOCKED} via 127.0.0.1", blocked == ["0.0.0.0"] or blocked == [], " ".join(blocked) or "(vide)",
               "0.0.0.0"),
        Result("A5", f"{ORDINARY} via 127.0.0.1", bool(ordinary) and "0.0.0.0" not in ordinary,
               " ".join(ordinary) or "échec", "adresse réelle"),
    ]
    if not pause:
        return out
    p = run(["sudo", CLI, "dns", "pause", "--minutes", "1"], timeout=120)
    time.sleep(3)
    during = dig(BLOCKED, server=None)
    paused_ok = p.returncode == 0 and bool(during) and "0.0.0.0" not in during
    run([CLI, "dns", "resume"], timeout=60)
    t0 = time.monotonic()
    back = []
    while time.monotonic() - t0 < 30:
        back = dig(BLOCKED)
        if back in (["0.0.0.0"], []) and dig(ORDINARY):
            break
        time.sleep(1)
    out.append(Result("A6", "dns pause : filtrage coupé", paused_ok, " ".join(during) or "échec", "adresse réelle"))
    out.append(Result("A6", "dns resume : filtrage revenu (s)", back in (["0.0.0.0"], []), round(time.monotonic() - t0, 1),
                      "<= 30"))
    return out


# ----- A7: isolation -------------------------------------------------------------------------------


def processes() -> list[tuple[str, int, float, int, str]]:
    """(user, pid, %cpu, rss KB, command) of the daemon, its scan worker and clamd."""
    p = run(["/bin/ps", "-axww", "-o", "user=,pid=,%cpu=,rss=,command="])
    out = []
    for line in p.stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5:
            continue
        cmd = parts[4]
        if "parabellumd" in cmd or cmd.split()[0].endswith("/clamd") or "/clamd " in cmd:
            out.append((parts[0], int(parts[1]), float(parts[2]), int(parts[3]), cmd))
    return out


def daemon_pids() -> list[int]:
    """The root daemon itself, not its scan workers. Its path contains a space: never split the command."""
    return [p[1] for p in processes() if p[0] == "root" and p[4] == str(ROOT / "bin/parabellumd")]


def a7_isolation() -> list[Result]:
    _, st = cli_json(["status"])
    mode = st.get("scan_isolation", "")
    # A scan makes sure a worker exists.
    WORK.mkdir(parents=True, exist_ok=True)
    probe = WORK / "probe.sh"
    probe.write_text("#!/bin/sh\necho ok\n")
    cli_json(["scan", "--report-only", str(probe)])
    procs = processes()
    workers = [p for p in procs if "--scan-worker" in p[4]]
    clamd = [p for p in procs if p[4].split()[0].endswith("clamd") or "/clamd " in p[4]]
    out = [
        Result("A7", "isolation de l'analyse", mode == "sandbox", mode or "?", "sandbox", st.get("isolation_message") or ""),
        Result("A7", "processus d'analyse non root", bool(workers) and all(w[0] != "root" for w in workers),
               ", ".join(f"{w[0]}:{w[1]}" for w in workers) or "aucun", "utilisateur ≠ root"),
    ]
    if clamd:
        out.append(Result("A7", "clamd non root", all(c[0] != "root" for c in clamd),
                          ", ".join(f"{c[0]}:{c[1]}" for c in clamd), "nobody"))
    else:
        out.append(Result("A7", "clamd", None, st.get("clamd_state", "?"), "chargé à la demande",
                          "pas chargé en ce moment (normal au repos)"))
    return out


# ----- A8: kill test (sudo) ------------------------------------------------------------------------


def a8_kill(limit_s: float = 10.0) -> list[Result]:
    if os.geteuid() != 0:
        return [Result("A8", "arrêt brutal du daemon", None, "sudo requis", "", "sudo python3 bench/acceptance.py kill")]
    before = daemon_pids()
    if not before:
        return [Result("A8", "arrêt brutal du daemon", False, "daemon introuvable", "")]
    pid = before[0]
    os.kill(pid, 9)
    t0 = time.monotonic()
    net_at = back_at = None
    while time.monotonic() - t0 < 60 and (net_at is None or back_at is None):
        if net_at is None and internet_ok():
            net_at = time.monotonic() - t0
        if back_at is None and any(p != pid for p in daemon_pids()):
            back_at = time.monotonic() - t0
        time.sleep(0.5)
    # A process is not a service: it must answer the CLI too.
    answers_at = None
    while time.monotonic() - t0 < 60 and answers_at is None:
        if run([CLI, "--timeout", "5", "ping"], timeout=30).returncode == 0:
            answers_at = time.monotonic() - t0
        else:
            time.sleep(0.5)
    return [
        Result("A8", "Internet après kill -9 (s)", net_at is not None and net_at <= limit_s,
               round(net_at, 1) if net_at is not None else "> 60", f"<= {limit_s}", "fail-open du DNS"),
        Result("A8", "daemon relancé par launchd (s)", back_at is not None and back_at <= limit_s,
               round(back_at, 1) if back_at is not None else "> 60", f"<= {limit_s}", "KeepAlive"),
        Result("A8", "service de nouveau joignable (s)", answers_at is not None and answers_at <= limit_s,
               round(answers_at, 1) if answers_at is not None else "> 60", f"<= {limit_s}", "parabellum ping"),
    ]


# ----- A9: soak ------------------------------------------------------------------------------------


def a9_soak(hours: float, out_dir: Path) -> list[Result]:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv = out_dir / "soak.csv"
    end = time.monotonic() + hours * 3600
    rows = []
    with csv.open("w") as fh:
        fh.write("utc,process,pid,cpu_percent,rss_mb\n")
        while time.monotonic() < end:
            now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            for user, pid, cpu, rss, cmd in processes():
                kind = "worker" if "--scan-worker" in cmd else ("clamd" if "clamd" in cmd.split()[0] else "daemon")
                rows.append((kind, cpu, rss / 1024))
                fh.write(f"{now},{kind},{pid},{cpu},{rss / 1024:.1f}\n")
            fh.flush()
            time.sleep(60)

    def stat(kind: str, idx: int, f):
        v = [r[idx] for r in rows if r[0] == kind]
        return round(f(v), 1) if v else None

    daemon_rss = (stat("daemon", 2, max) or 0) + (stat("worker", 2, max) or 0)
    cpu = stat("daemon", 1, lambda v: sum(v) / len(v))
    clamd_rss = stat("clamd", 2, max)
    return [
        Result("A9", "RSS max daemon + worker (Mo)", daemon_rss <= 150, round(daemon_rss, 1), "<= 150"),
        Result("A9", "CPU moyen du daemon (%)", cpu is not None and cpu < 1.0, cpu, "< 1"),
        Result("A9", "RSS max clamd (Mo)", None if clamd_rss is None else clamd_rss <= 1200, clamd_rss or "jamais chargé",
               "<= 1200, déchargé au repos"),
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--no-realtime", action="store_true", help="sans A1 (qui met vraiment un fichier en quarantaine)")
    r.add_argument("--no-pause", action="store_true", help="sans A6 (qui demande le mot de passe administrateur)")
    k = sub.add_parser("kill")
    k.add_argument("--limit", type=float, default=10.0, help="délai maximal en secondes (runner de CI : plus lent)")
    s = sub.add_parser("soak")
    s.add_argument("--hours", type=float, default=24)
    ap.add_argument("--out", default="bench-results")
    a = ap.parse_args()
    if not Path(CLI).exists():
        sys.exit(f"CLI introuvable : {CLI} (installe Parabellum ou définis PARABELLUM_CLI)")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(a.out) / f"acceptance-{stamp}"
    results: list[Result] = []
    try:
        if a.cmd == "run":
            if not a.no_realtime:
                results += a1_realtime()
            results += a2_archives()
            results += a3_persistence()
            results += a4_a6_dns(pause=not a.no_pause)
            results += a7_isolation()
        elif a.cmd == "kill":
            results += a8_kill(a.limit)
        elif a.cmd == "soak":
            results += a9_soak(a.hours, out_dir)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    write(results, out_dir)
    return 0 if all(x.ok is not False for x in results) else 1


if __name__ == "__main__":
    sys.exit(main())
