"""Hunting pack (data/hunting.json): the queries run on a stand-in for the osquery tables (sqlite, like osquery)."""

import json
import sqlite3
from pathlib import Path

import pytest

PACK = json.loads((Path(__file__).resolve().parents[1] / "data" / "hunting.json").read_text())["queries"]

XPROTECT = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect"
APPLE = "Software Signing"

#: One case per program: path, [(arch, authority, signed with hash_resources=0)], reported or not. All of them
#: have signed=0 with osquery's default (hash_resources=1), as Apple's XProtect does on macOS 15: its signature
#: is valid but its resource envelope is of an old kind.
PROGRAMS = {
    "apple": (XPROTECT, [("x86_64", APPLE, 1), ("arm64e", APPLE, 1)], False),
    "adhoc_in_apple_folder": ("/Library/Apple/adhoc", [("arm64", "", 1)], True),
    "developer_id_in_apple_folder": (
        "/Library/Apple/dev",
        [("arm64", "Developer ID Application: X (ABCDE12345)", 1)],
        True,
    ),
    "broken_signature_in_apple_folder": ("/Library/Apple/broken", [("arm64", APPLE, 0)], True),
    "one_bad_architecture": ("/Library/Apple/mixed", [("x86_64", "", 0), ("arm64e", APPLE, 1)], True),
    "one_architecture_without_authority": ("/Library/Apple/half", [("x86_64", APPLE, 1), ("arm64", None, 1)], True),
    "no_signature_information": ("/Library/Apple/unknown", [("arm64", None, None)], True),
    "apple_binary_elsewhere": ("/Users/Shared/XProtect", [("arm64", APPLE, 1)], True),
    "adhoc_python": ("/opt/homebrew/bin/python3", [("arm64", "", 1)], True),
}


def run(db: sqlite3.Connection, name: str) -> list[sqlite3.Row]:
    return db.execute(PACK[name]["query"]).fetchall()


@pytest.fixture
def db() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.executescript(
        """
        CREATE TABLE processes (pid, name, path);
        CREATE TABLE launchd (path, label, program);
        CREATE TABLE listening_ports (pid, port, protocol, address);
        CREATE TABLE signature (path, hash_resources, arch, signed, identifier, team_identifier, authority);
        """
    )
    return c


@pytest.mark.parametrize("query", ["processes_unsigned", "launchd_unsigned_programs", "listening_ports_unsigned"])
@pytest.mark.parametrize("case", sorted(PROGRAMS))
def test_only_apples_own_signed_programs_are_quiet(db, query, case):
    path, archs, reported = PROGRAMS[case]
    db.execute("INSERT INTO processes VALUES (7, 'x', ?)", (path,))
    db.execute("INSERT INTO launchd VALUES ('/Library/LaunchDaemons/x.plist', 'x', ?)", (path,))
    db.execute("INSERT INTO listening_ports VALUES (7, 4444, 6, '0.0.0.0')")
    for arch, authority, signed in archs:
        db.execute("INSERT INTO signature VALUES (?, 1, ?, 0, 'x', '', ?)", (path, arch, authority))
        if signed is not None:
            db.execute("INSERT INTO signature VALUES (?, 0, ?, ?, 'x', '', ?)", (path, arch, signed, authority))
    assert bool(run(db, query)) is reported


@pytest.mark.parametrize(
    "folder", ["/Library/Apple/../..", "/System/Library/../..", "/usr/libexec/../..", "/System/Volumes/Data"]
)
def test_launchd_path_leaving_an_apple_folder_is_reported(db, folder):
    path = f"{folder}/Users/Shared/x"
    db.execute("INSERT INTO launchd VALUES ('/Library/LaunchDaemons/x.plist', 'x', ?)", (path,))
    for hash_resources in (0, 1):
        db.execute(
            "INSERT INTO signature VALUES (?, ?, 'arm64', ?, 'x', '', ?)",
            (path, hash_resources, 1 - hash_resources, APPLE),
        )
    assert run(db, "launchd_unsigned_programs")


@pytest.mark.parametrize(("path", "reported"), [("/usr/sbin/snmpd", False), ("/usr/local/sbin/snmpd", True)])
def test_launchd_snmpd_script_of_macos(db, path, reported):
    """macOS ships /usr/sbin/snmpd as a shell script (never signed), on the sealed system volume."""
    db.execute("INSERT INTO launchd VALUES ('/System/Library/LaunchDaemons/x.plist', 'x', ?)", (path,))
    db.execute("INSERT INTO signature VALUES (?, 1, '', 0, '', '', '')", (path,))
    assert bool(run(db, "launchd_unsigned_programs")) is reported
