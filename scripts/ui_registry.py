#!/usr/bin/env python3
"""UI registry of the Parabellum app: an index plus a linked list of every UI element.

Find any part of the interface (screen, view, sheet, store action, daemon command) without reading the
docs or the Swift sources: one JSON entry per element with its file and line, its parent, its children,
and `prev` / `next` links that follow the order you meet the elements in the app (sidebar order for
screens, declaration order inside a view).

    python3 scripts/ui_registry.py           # writes docs/ui-registry.json and docs/UI-REGISTRY.md
    python3 scripts/ui_registry.py --check   # exits 1 if the committed registry is stale (CI)
    python3 scripts/ui_registry.py --find alerts          # look an element up (id, title, file)
    python3 scripts/ui_registry.py --walk screen:scan     # follow next links from an element

Entry kinds and ids:
    screen:<section>   sidebar section (SidebarSection), linked in sidebar order
    view:<Type>        a SwiftUI `struct <Type>: View` (also widgets, menu bar, Finder extension)
    sheet:<Type>       a view presented with .sheet / .popover / .fullScreenCover
    tab:<View>.<case>  a tab / picker case of a view (enum … CaseIterable inside the view)
    action:<Owner>.<f> a function of AppModel or a store that the views call
    ipc:<command>      a daemon request (ParabellumKit/Request.swift case), with the actions using it

Pure standard library, deterministic output (sorted, no timestamps) so `--check` is stable.
The Swift parsing is lexical (braces, comments and strings skipped): good enough for this code base,
not a compiler. Audit 2026-12.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
OUT_JSON = ROOT / "docs" / "ui-registry.json"
OUT_MD = ROOT / "docs" / "UI-REGISTRY.md"
SWIFT_DIRS = [APP / "Sources", APP / "Widget", APP / "FinderExtension"]

# ----- lexing -------------------------------------------------------------------------------------------


def strip_code(src: str) -> str:
    """Comments and string contents blanked (same length, newlines kept) so braces and names can be
    matched without being fooled by text."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j < 0 else j + 3
            out.append('"' + re.sub(r"[^\n]", " ", src[i + 1 : j - 1]) + '"')
            i = j
        elif c == '"':
            j = i + 1
            depth = 0  # \( … ) interpolation
            while j < n:
                if src[j] == "\\" and j + 1 < n and src[j + 1] == "(":
                    depth += 1
                    j += 2
                    continue
                if depth and src[j] == ")":
                    depth -= 1
                elif src[j] == "\\":
                    j += 2
                    continue
                elif src[j] == '"' and not depth:
                    break
                elif src[j] == "\n":
                    break
                j += 1
            out.append('"' + " " * max(0, j - i - 1) + ('"' if j < n else ""))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)[:n]


def block_end(code: str, open_brace: int) -> int:
    depth = 0
    for k in range(open_brace, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(code) - 1


def line_of(code: str, pos: int) -> int:
    return code.count("\n", 0, pos) + 1


def rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


# ----- extraction ---------------------------------------------------------------------------------------

VIEW_RE = re.compile(r"\bstruct\s+([A-Z]\w*)\s*(?:<[^>{]*>)?\s*:\s*([^{]*)\{")
TYPE_RE = re.compile(r"\b(?:final\s+)?(?:class|extension|struct|enum|actor)\s+([A-Z]\w*)[^{]*\{")
FUNC_RE = re.compile(r"\bfunc\s+([a-z]\w*)\s*(?:<[^>]*>)?\s*\(")
ENUM_RE = re.compile(r"\benum\s+(\w+)\s*:\s*[^{]*CaseIterable[^{]*\{")
CASE_RE = re.compile(r"^\s*case\s+([a-z][\w ,]*?)\s*$", re.M)
SHEET_RE = re.compile(r"\.(sheet|popover|fullScreenCover|inspector)\s*\(")
STORES = ("AppModel",)  # plus every *Store class


def load_sources() -> dict[Path, tuple[str, str]]:
    files = {}
    for d in SWIFT_DIRS:
        for p in sorted(d.rglob("*.swift")):
            if "Tests" in p.parts or p.name == "Package.swift":
                continue
            src = p.read_text(encoding="utf-8")
            files[p] = (src, strip_code(src))
    return files


def ipc_cases(files) -> list[tuple[str, int, str]]:
    p = APP / "Sources" / "ParabellumKit" / "Request.swift"
    src, code = files[p]
    m = re.search(r"\benum\s+Request\b[^{]*\{", code)
    end = block_end(code, m.end() - 1)
    body = code[m.end() : end]
    out = []
    # Cases of the enum itself (4-space indent), not `case let` patterns of its switches.
    for cm in re.finditer(r"^    case\s+([a-z]\w*)", body, re.M):
        pos = m.end() + cm.start(1)
        # The doc comment above the case names the response type.
        lines = src[:pos].splitlines()
        doc = ""
        for ln in reversed(lines[:-1]):
            s = ln.strip()
            if s.startswith("///"):
                doc = s[3:].strip() + (" " + doc if doc else "")
            else:
                break
        out.append((cm.group(1), line_of(code, pos), doc[:160]))
    return out


def sidebar_sections(files) -> list[tuple[str, int]]:
    p = APP / "Sources" / "Parabellum" / "AppModel.swift"
    _, code = files[p]
    m = re.search(r"\benum\s+SidebarSection\b[^{]*\{", code)
    end = block_end(code, m.end() - 1)
    out = []
    for cm in re.finditer(r"^\s*case\s+([a-z][\w ,]*)$", code[m.end() : end], re.M):
        for name in [x.strip() for x in cm.group(1).split(",")]:
            out.append((name, line_of(code, m.end() + cm.start(1))))
        if len(out) and "var " in code[m.end() + cm.end() : m.end() + cm.end() + 40]:
            break
    return out


def section_views(files) -> dict[str, str]:
    p = APP / "Sources" / "Parabellum" / "Views" / "MainWindowView.swift"
    _, code = files[p]
    return dict(re.findall(r"case\s+\.(\w+)\s*:\s*([A-Z]\w*)\s*\(", code))


def is_view_conformance(conf: str) -> bool:
    parts = [x.strip() for x in conf.split(",")]
    return any(x in ("View", "Widget", "App", "Scene") or x.endswith(".View") for x in parts)


def build(files) -> dict:
    entries: dict[str, dict] = {}

    def add(eid, **kw):
        e = entries.setdefault(eid, {"id": eid})
        e.update({k: v for k, v in kw.items() if v is not None})
        return e

    # Views
    view_bodies = {}
    for p, (src, code) in files.items():
        for m in VIEW_RE.finditer(code):
            name, conf = m.group(1), m.group(2)
            if not is_view_conformance(conf):
                continue
            start = m.end() - 1
            end = block_end(code, start)
            view_bodies[name] = (p, code[start:end], start)
            add(
                f"view:{name}",
                kind="view",
                title=name,
                file=rel(p),
                line=line_of(code, m.start()),
                end_line=line_of(code, end),
            )
    view_names = set(view_bodies)

    # Store / model actions
    owners = {}
    for p, (src, code) in files.items():
        for m in TYPE_RE.finditer(code):
            owner = m.group(1)
            if owner not in STORES and not owner.endswith("Store"):
                continue
            start = m.end() - 1
            end = block_end(code, start)
            body = code[start:end]
            for fm in FUNC_RE.finditer(body):
                fname = fm.group(1)
                fstart = start + fm.start()
                brace = code.find("{", start + fm.end())
                fend = block_end(code, brace) if brace >= 0 else fstart
                eid = f"action:{owner}.{fname}"
                if eid in entries:
                    # Overload: one entry (first declaration), commands of every body.
                    entries[eid]["_body"] += code[brace:fend] if brace >= 0 else ""
                    continue
                owners.setdefault(owner, []).append(fname)
                add(
                    eid,
                    kind="action",
                    title=f"{owner}.{fname}",
                    file=rel(p),
                    line=line_of(code, fstart),
                    _body=code[brace:fend] if brace >= 0 else "",
                )

    # IPC commands
    ipc = ipc_cases(files)
    ipc_names = {n for n, _, _ in ipc}
    for name, line, doc in ipc:
        add(
            f"ipc:{name}",
            kind="ipc",
            title=name,
            file="app/Sources/ParabellumKit/Request.swift",
            line=line,
            doc=doc or None,
            used_by=[],
        )

    # action -> ipc
    for e in list(entries.values()):
        if e.get("kind") != "action":
            continue
        body = e.pop("_body", "")
        calls = sorted(
            {n for n in re.findall(r"(?<![\w.])\.([a-z]\w*)\b", body) if n in ipc_names}
            | {n for n in re.findall(r"\bRequest\.([a-z]\w*)", body) if n in ipc_names}
        )
        # `.status` / `.ping` are too common as plain members: keep them only in a call context.
        calls = [
            c
            for c in calls
            if c not in ("status", "ping")
            or re.search(rf"(call|callVoid|fetch|send|request)\w*\([^)]*\.{c}\b", body)
        ]
        if calls:
            e["ipc"] = [f"ipc:{c}" for c in calls]
            for c in calls:
                entries[f"ipc:{c}"]["used_by"].append(e["id"])
    for e in entries.values():
        e.pop("_body", None)

    action_by_owner = {o: set(fs) for o, fs in owners.items()}
    # AppModel properties holding a store (`let reports = ReportStore(...)`, `var lan: LanStore`).
    model_props = {}
    for p, (src, code) in files.items():
        if p.name.startswith("AppModel"):
            for v, t1, t2 in re.findall(r"\b(?:let|var)\s+(\w+)\s*(?::\s*(\w+Store)\b|=\s*(\w+Store)\s*\()", code):
                model_props[v] = t1 or t2

    # view -> children (views), sheets, tabs, actions
    for name, (p, body, start) in view_bodies.items():
        e = entries[f"view:{name}"]
        _, code = files[p]
        children = []
        for cm in re.finditer(r"(?<![\w.])([A-Z]\w*)\s*(?:\(|\{|<)", body):
            child = cm.group(1)
            if child in view_names and child != name and child not in children:
                children.append(child)
        sheets = []
        for sm in SHEET_RE.finditer(body):
            seg_end = block_end(body, body.find("{", sm.end())) if body.find("{", sm.end()) >= 0 else sm.end()
            seg = body[sm.end() : seg_end + 1]
            for vm in re.finditer(r"(?<![\w.])([A-Z]\w*)\s*\(", seg):
                if vm.group(1) in view_names and vm.group(1) not in sheets:
                    sheets.append(vm.group(1))
                    break
        actions = []
        # Receiver -> owning type: `model` is AppModel, `model.<prop>` an AppModel store property,
        # any other name a property declared in the view with a *Store type.
        local = {v: t for v, t in re.findall(r"\b(?:let|var)\s+(\w+)\s*:\s*(\w+Store)\b", body)}
        for am in re.finditer(r"(?<![\w.])(\w+)\.(?:(\w+)\.)?([a-z]\w*)\s*\(", body):
            recv, prop, fname = am.groups()
            if recv == "model" and prop:
                owner = model_props.get(prop)
            elif recv == "model":
                owner = "AppModel"
            elif recv in local and not prop:
                owner = local[recv]
            else:
                owner = None
            if owner and fname in action_by_owner.get(owner, ()):
                target = f"action:{owner}.{fname}"
                if target not in actions:
                    actions.append(target)
        direct = sorted(
            {n for n in re.findall(r"\bRequest\.([a-z]\w*)", body) if n in ipc_names}
            | {n for n in re.findall(r"(?:call|callVoid|fetch|send|request)\w*\(\s*\.([a-z]\w*)", body) if n in ipc_names}
        )
        if direct:
            e["ipc"] = [f"ipc:{c}" for c in direct]
            for c in direct:
                if e["id"] not in entries[f"ipc:{c}"]["used_by"]:
                    entries[f"ipc:{c}"]["used_by"].append(e["id"])
        tabs = []
        for em in ENUM_RE.finditer(body):
            eb_end = block_end(body, em.end() - 1)
            for cm in CASE_RE.finditer(body[em.end() : eb_end]):
                for case in [x.strip() for x in cm.group(1).split(",") if x.strip()]:
                    tid = f"tab:{name}.{em.group(1)}.{case}"
                    tabs.append(tid)
                    add(
                        tid,
                        kind="tab",
                        title=f"{name} › {em.group(1)} › {case}",
                        file=rel(p),
                        line=line_of(code, start + em.end() + cm.start()),
                        parent=f"view:{name}",
                    )
        e["children"] = [f"view:{c}" for c in children]
        if sheets:
            e["sheets"] = [f"sheet:{s}" for s in sheets]
        if tabs:
            e["tabs"] = tabs
        if actions:
            e["actions"] = sorted(actions)

    # sheets as their own entries (pointing to the view)
    for e in list(entries.values()):
        for s in e.get("sheets", []):
            v = s.split(":", 1)[1]
            ve = entries[f"view:{v}"]
            se = add(s, kind="sheet", title=v, file=ve["file"], line=ve["line"], view=f"view:{v}")
            se.setdefault("presented_by", [])
            if e["id"] not in se["presented_by"]:
                se["presented_by"].append(e["id"])

    # screens, in sidebar order
    sec_views = section_views(files)
    sections = sidebar_sections(files)
    for i, (sec, line) in enumerate(sections):
        root = sec_views.get(sec)
        add(
            f"screen:{sec}",
            kind="screen",
            title=sec,
            file="app/Sources/Parabellum/AppModel.swift",
            line=line,
            view=f"view:{root}" if root and root in view_names else None,
            order=i,
        )

    # parents (first view that lists a child)
    for e in sorted(entries.values(), key=lambda x: x["id"]):
        for c in e.get("children", []):
            ce = entries.get(c)
            if ce is not None and "parent" not in ce:
                ce["parent"] = e["id"]
    for e in entries.values():
        if e["kind"] == "screen" and e.get("view"):
            entries[e["view"]]["parent"] = e["id"]

    # linked list: screens in sidebar order, then a depth-first walk of each screen's view tree, then
    # every element not reached (widgets, menu bar, Finder…), then actions and ipc by name.
    order: list[str] = []
    seen = set()

    def visit(eid):
        if eid in seen or eid not in entries:
            return
        seen.add(eid)
        order.append(eid)
        e = entries[eid]
        for t in e.get("tabs", []):
            visit(t)
        for c in e.get("children", []):
            visit(c)
        for s in e.get("sheets", []):
            visit(s)

    for sec, _ in sections:
        visit(f"screen:{sec}")
        v = entries[f"screen:{sec}"].get("view")
        if v:
            visit(v)
    for kind in ("view", "sheet", "tab", "action", "ipc"):
        for eid in sorted(k for k, e in entries.items() if e["kind"] == kind):
            visit(eid)
    for i, eid in enumerate(order):
        entries[eid]["prev"] = order[i - 1] if i > 0 else None
        entries[eid]["next"] = order[i + 1] if i + 1 < len(order) else None

    # index by keyword (lowercase words of ids, titles and file names)
    index: dict[str, list[str]] = {}
    for eid, e in entries.items():
        words = set(re.findall(r"[a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", f"{eid} {e.get('title','')} {Path(e.get('file','')).stem}").lower()))
        for w in words:
            if len(w) >= 3 and w not in ("view", "action", "screen", "sheet", "ipc", "tab", "swift"):
                index.setdefault(w, []).append(eid)
    for w in index:
        index[w].sort()

    counts = {}
    for e in entries.values():
        counts[e["kind"]] = counts.get(e["kind"], 0) + 1
    return {
        "about": "Parabellum UI registry — generated by scripts/ui_registry.py, do not edit by hand.",
        "head": order[0] if order else None,
        "counts": dict(sorted(counts.items())),
        "index": dict(sorted(index.items())),
        "entries": {eid: entries[eid] for eid in order},
    }


# ----- output -------------------------------------------------------------------------------------------


def to_markdown(reg: dict) -> str:
    e = reg["entries"]
    out = [
        "# Registre de l'interface",
        "",
        "Généré par `python3 scripts/ui_registry.py` (ne pas éditer à la main) ; données complètes dans",
        "`docs/ui-registry.json` (index par mot-clé + liste chaînée `prev` / `next`).",
        "Recherche : `python3 scripts/ui_registry.py --find <mot>` ; parcours : `--walk screen:scan`.",
        "",
        "Compteurs : " + ", ".join(f"{k} {v}" for k, v in reg["counts"].items()),
        "",
        "## Écrans (ordre de la barre latérale)",
        "",
        "| Écran | Vue racine | Fichier | Sous-vues | Feuilles | Commandes daemon |",
        "|---|---|---|---|---|---|",
    ]

    def ipc_of(view_id, depth=0, acc=None):
        acc = set() if acc is None else acc
        v = e.get(view_id)
        if not v or depth > 6:
            return acc
        acc.update(x.split(":", 1)[1] for x in v.get("ipc", []))
        for a in v.get("actions", []):
            acc.update(x.split(":", 1)[1] for x in e.get(a, {}).get("ipc", []))
        for c in v.get("children", []) + [s.replace("sheet:", "view:") for s in v.get("sheets", [])]:
            ipc_of(c, depth + 1, acc)
        return acc

    for eid, x in e.items():
        if x["kind"] != "screen":
            continue
        v = x.get("view")
        ve = e.get(v, {})
        ipcs = sorted(ipc_of(v)) if v else []
        out.append(
            f"| `{eid}` | `{v or '—'}` | {ve.get('file','—')}:{ve.get('line','')} | "
            f"{len(ve.get('children', []))} | {', '.join(s.split(':')[1] for s in ve.get('sheets', [])) or '—'} | "
            f"{', '.join(ipcs[:12]) + (' …' if len(ipcs) > 12 else '') or '—'} |"
        )
    out += ["", "## Vues", "", "| Id | Fichier:ligne | Parent | Sous-vues |", "|---|---|---|---|"]
    for eid, x in sorted(e.items()):
        if x["kind"] == "view":
            kids = ", ".join(c.split(":")[1] for c in x.get("children", [])) or "—"
            out.append(f"| `{eid}` | {x['file']}:{x['line']} | `{x.get('parent') or '—'}` | {kids} |")
    out += ["", "## Commandes daemon → actions de l'app", "", "| Commande | Ligne | Utilisée par |", "|---|---|---|"]
    for eid, x in sorted(e.items()):
        if x["kind"] == "ipc":
            used = ", ".join(u.split(":")[1] for u in x.get("used_by", [])) or "—"
            out.append(f"| `{x['title']}` | Request.swift:{x['line']} | {used} |")
    orphans = sorted(k for k, x in e.items() if x["kind"] == "view" and not x.get("parent"))
    unused = sorted(x["title"] for x in e.values() if x["kind"] == "ipc" and not x.get("used_by"))
    out += [
        "",
        "## À vérifier",
        "",
        "Vues sans parent trouvé (racines : widgets, barre de menus, fenêtres, Finder ; ou code mort) : "
        + (", ".join(f"`{o.split(':')[1]}`" for o in orphans) or "aucune"),
        "",
        "Commandes daemon jamais appelées par l'app (CLI seulement, ou code mort) : "
        + (", ".join(f"`{u}`" for u in unused) or "aucune"),
    ]
    return "\n".join(out) + "\n"


def render() -> tuple[str, str]:
    reg = build(load_sources())
    return json.dumps(reg, ensure_ascii=False, indent=1, sort_keys=False) + "\n", to_markdown(reg)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--find")
    ap.add_argument("--walk")
    ap.add_argument("-n", type=int, default=15)
    a = ap.parse_args(argv)
    js, md = render()
    if a.find or a.walk:
        reg = json.loads(js)
        if a.find:
            q = a.find.lower()
            hits = sorted(
                set(reg["index"].get(q, []))
                | {k for k, v in reg["entries"].items() if q in k.lower() or q in v.get("file", "").lower()}
            )
            for h in hits:
                v = reg["entries"][h]
                print(f"{h:55} {v.get('file','')}:{v.get('line','')}")
            return 0 if hits else 1
        cur, k = a.walk, 0
        while cur and k < a.n:
            v = reg["entries"].get(cur)
            if not v:
                print(f"inconnu : {cur}", file=sys.stderr)
                return 1
            print(f"{cur:55} {v.get('file','')}:{v.get('line','')}")
            cur, k = v.get("next"), k + 1
        return 0
    if a.check:
        stale = [
            p.name
            for p, want in ((OUT_JSON, js), (OUT_MD, md))
            if not p.exists() or p.read_text(encoding="utf-8") != want
        ]
        if stale:
            print("registre UI périmé : python3 scripts/ui_registry.py (" + ", ".join(stale) + ")", file=sys.stderr)
            return 1
        return 0
    OUT_JSON.write_text(js, encoding="utf-8")
    OUT_MD.write_text(md, encoding="utf-8")
    print(f"{OUT_JSON.relative_to(ROOT)} et {OUT_MD.relative_to(ROOT)} écrits")
    return 0


if __name__ == "__main__":
    sys.exit(main())
