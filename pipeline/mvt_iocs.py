"""MVT indicators of compromise (STIX2) for the iPhone check: ``mvt/iocs/*.stix2`` + ``mvt/meta.json``.

The Mobile Verification Toolkit (Amnesty International Security Lab) publishes an index of indicator sets
(``mvt-project/mvt-indicators``, ``indicators.yaml``): Pegasus, Predator, RCS Lab, Stalkerware… each a STIX2
JSON bundle on GitHub. ``mvt-ios download-iocs`` fetches them on the Mac at run time, unverified; we fetch
them here instead and ship them inside the minisign-signed threat DB, so the Mac never downloads indicators
(``--disable-indicator-update-check``, ``--iocs`` pointing at the bundled copies).

The files are data (``json.loads`` by MVT), never code. Checks: the index is parsed with ``yaml.safe_load``;
only ``type: github`` entries whose owner/repo/branch/path match conservative patterns; each file must be
JSON with ``"type": "bundle"`` and at least one indicator object, under :data:`MAX_FILE`. File names are
derived from the path (``<dir>_<file>.stix2``), so an entry cannot write outside ``mvt/iocs/``. A set that
fails keeps its copy from the previous bundle; fewer than :data:`MIN_SETS` sets in all is a failure (the
whole previous ``mvt/`` is carried over).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path

import yaml

from .http import FetchError

log = logging.getLogger(__name__)

INDEX_URL = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
RAW_URL = "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
BUNDLE_DIR = "mvt/iocs"
BUNDLE_META = "mvt/meta.json"
MAX_INDEX = 1024 * 1024
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_SETS = 200
MIN_SETS = 3

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_PATH = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/){0,4}[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.(?:stix2|json)$")
_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def bundle_name(path: str) -> str:
    """``2021-07-18_nso/pegasus.stix2`` -> ``2021-07-18_nso_pegasus.stix2`` (flat, safe)."""
    stem = path.rsplit(".", 1)[0]
    flat = _SAFE.sub("_", stem.replace("/", "_")).strip("._-")[:150]
    return f"{flat or 'iocs'}.stix2"


def parse_index(data: bytes) -> list[dict[str, str]]:
    """Valid GitHub entries of ``indicators.yaml`` as {name, owner, repo, branch, path, url}."""
    try:
        doc = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as e:
        raise FetchError(f"MVT indicators index unreadable: {e}") from e
    items = doc.get("indicators") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise FetchError("MVT indicators index: no `indicators` list")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for it in items[:MAX_SETS]:
        if not isinstance(it, dict) or it.get("type") != "github" or not isinstance(it.get("github"), dict):
            continue
        gh = it["github"]
        owner, repo = str(gh.get("owner", "")), str(gh.get("repo", ""))
        branch, path = str(gh.get("branch", "")), str(gh.get("path", ""))
        if not (_NAME.match(owner) and _NAME.match(repo) and _NAME.match(branch) and _PATH.match(path)):
            log.warning("MVT index entry skipped (unexpected location): %r", it.get("name"))
            continue
        name = bundle_name(path)
        if name in seen:
            continue
        seen.add(name)
        out.append(
            {
                "name": str(it.get("name", name))[:200],
                "file": name,
                "url": RAW_URL.format(owner=owner, repo=repo, branch=branch, path=path),
            }
        )
    return out


def check_stix(data: bytes) -> int:
    """Number of ``indicator`` objects of a STIX2 bundle; raises on anything else."""
    try:
        doc = json.loads(data)
    except ValueError as e:
        raise FetchError(f"not JSON: {e}") from e
    if not isinstance(doc, dict) or doc.get("type") != "bundle" or not isinstance(doc.get("objects"), list):
        raise FetchError("not a STIX2 bundle")
    n = sum(1 for o in doc["objects"] if isinstance(o, dict) and o.get("type") == "indicator")
    if n == 0:
        raise FetchError("STIX2 bundle without indicators")
    return n


def fetch(
    http: object, now: int, prev_dir: Path | None = None, index_url: str = INDEX_URL
) -> tuple[dict[str, bytes], int]:
    """Bundle files and the number of indicator sets shipped."""
    entries = parse_index(http.get_bytes(index_url, max_bytes=MAX_INDEX))  # type: ignore[attr-defined]
    files: dict[str, bytes] = {}
    sets: list[dict[str, object]] = []
    total = 0
    for e in entries:
        dest = f"{BUNDLE_DIR}/{e['file']}"
        fresh = True
        try:
            data = http.get_bytes(e["url"], max_bytes=MAX_FILE)  # type: ignore[attr-defined]
            n = check_stix(data)
        except FetchError as err:
            old = prev_dir / dest if prev_dir else None
            if old is None or not old.is_file() or old.is_symlink():
                log.warning("MVT set %s unavailable, skipped: %s", e["file"], err)
                continue
            log.warning("MVT set %s unavailable, previous copy kept: %s", e["file"], err)
            data = old.read_bytes()
            n = check_stix(data)
            fresh = False
        total += len(data)
        if total > MAX_TOTAL:
            raise FetchError("MVT indicator sets too large in total")
        files[dest] = data
        sets.append(
            {
                "file": e["file"],
                "name": e["name"],
                "url": e["url"],
                "indicators": n,
                "sha256": hashlib.sha256(data).hexdigest(),
                "fresh": fresh,
            }
        )
    if len(sets) < MIN_SETS:
        raise FetchError(f"only {len(sets)} MVT indicator set(s) usable")
    meta = {"updated_at": now, "index": index_url, "sets": sets}
    files[BUNDLE_META] = (json.dumps(meta, indent=1, sort_keys=True) + "\n").encode()
    return files, len(sets)


def carry_over(prev_dir: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    meta = prev_dir / BUNDLE_META
    d = prev_dir / BUNDLE_DIR
    if not meta.is_file() or meta.is_symlink() or not d.is_dir():
        return {}
    out[BUNDLE_META] = meta.read_bytes()
    for p in sorted(d.glob("*.stix2")):
        if p.is_file() and not p.is_symlink():
            out[f"{BUNDLE_DIR}/{p.name}"] = p.read_bytes()
    return out


def count(files: dict[str, bytes]) -> int:
    return sum(1 for k in files if k.startswith(BUNDLE_DIR + "/"))
