"""MVT indicator sets: index parsing, STIX2 checks, per-set carry-over, guards."""

from __future__ import annotations

import json

import pytest

from pipeline import mvt_iocs
from pipeline.http import FetchError

from .conftest import FakeHttp

INDEX = b"""
indicators:
  - type: github
    name: Pegasus
    github: {owner: AmnestyTech, repo: investigations, branch: master, path: 2021-07-18_nso/pegasus.stix2}
  - type: github
    name: Predator
    github: {owner: mvt-project, repo: mvt-indicators, branch: main, path: intellexa_predator/predator.stix2}
  - type: github
    name: RCS
    github: {owner: AmnestyTech, repo: investigations, branch: master, path: 2022-06-23_rcs_lab/rcs.stix2}
  - type: github
    name: Escape
    github: {owner: evil, repo: x, branch: main, path: ../../etc/passwd.stix2}
  - type: url
    name: Not github
    url: https://example.com/x.stix2
"""


def stix(n: int = 2) -> bytes:
    objs = [
        {"type": "indicator", "id": f"indicator--{i}", "pattern": f"[domain-name:value = 'x{i}.com']"} for i in range(n)
    ]
    return json.dumps({"type": "bundle", "id": "bundle--1", "objects": objs}).encode()


def url(owner: str, repo: str, branch: str, path: str) -> str:
    return mvt_iocs.RAW_URL.format(owner=owner, repo=repo, branch=branch, path=path)


PEGASUS = url("AmnestyTech", "investigations", "master", "2021-07-18_nso/pegasus.stix2")
PREDATOR = url("mvt-project", "mvt-indicators", "main", "intellexa_predator/predator.stix2")
RCS = url("AmnestyTech", "investigations", "master", "2022-06-23_rcs_lab/rcs.stix2")


def test_parse_index_keeps_safe_github_entries():
    got = mvt_iocs.parse_index(INDEX)
    assert [e["file"] for e in got] == [
        "2021-07-18_nso_pegasus.stix2",
        "intellexa_predator_predator.stix2",
        "2022-06-23_rcs_lab_rcs.stix2",
    ]
    assert got[0]["url"] == PEGASUS
    with pytest.raises(FetchError):
        mvt_iocs.parse_index(b"nope: [")
    with pytest.raises(FetchError):
        mvt_iocs.parse_index(b"other: 1")


def test_check_stix():
    assert mvt_iocs.check_stix(stix(3)) == 3
    for bad in (b"{", b"[]", json.dumps({"type": "bundle", "objects": []}).encode(), b'{"type":"x","objects":[]}'):
        with pytest.raises(FetchError):
            mvt_iocs.check_stix(bad)


def test_fetch_builds_files_and_meta(tmp_path):
    http = FakeHttp({mvt_iocs.INDEX_URL: INDEX, PEGASUS: stix(2), PREDATOR: stix(5), RCS: stix(1)})
    files, n = mvt_iocs.fetch(http, 1000)
    assert n == 3
    assert set(files) == {
        "mvt/iocs/2021-07-18_nso_pegasus.stix2",
        "mvt/iocs/intellexa_predator_predator.stix2",
        "mvt/iocs/2022-06-23_rcs_lab_rcs.stix2",
        "mvt/meta.json",
    }
    meta = json.loads(files["mvt/meta.json"])
    assert meta["updated_at"] == 1000
    assert [s["indicators"] for s in meta["sets"]] == [2, 5, 1]
    assert all(s["fresh"] for s in meta["sets"])
    assert not any("passwd" in k for k in files)


def test_failed_set_keeps_previous_copy_and_guard(tmp_path):
    prev = tmp_path / "prev"
    (prev / "mvt" / "iocs").mkdir(parents=True)
    (prev / "mvt" / "iocs" / "2022-06-23_rcs_lab_rcs.stix2").write_bytes(stix(4))
    http = FakeHttp({mvt_iocs.INDEX_URL: INDEX, PEGASUS: stix(), PREDATOR: b"not json"})
    # Predator broken and never shipped before, RCS missing upstream but kept: only 2 sets -> failure.
    with pytest.raises(FetchError):
        mvt_iocs.fetch(http, 1, prev)
    http.routes[PREDATOR] = stix()
    files, n = mvt_iocs.fetch(http, 1, prev)
    assert n == 3
    rcs = next(s for s in json.loads(files["mvt/meta.json"])["sets"] if s["file"].startswith("2022"))
    assert rcs["fresh"] is False and rcs["indicators"] == 4


def test_carry_over(tmp_path):
    assert mvt_iocs.carry_over(tmp_path) == {}
    (tmp_path / "mvt" / "iocs").mkdir(parents=True)
    (tmp_path / "mvt" / "meta.json").write_text("{}")
    (tmp_path / "mvt" / "iocs" / "a.stix2").write_bytes(stix())
    got = mvt_iocs.carry_over(tmp_path)
    assert set(got) == {"mvt/meta.json", "mvt/iocs/a.stix2"}
    assert mvt_iocs.count(got) == 1
