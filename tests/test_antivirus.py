"""Virus scanner: a scan keeps its report, and flagged files can be quarantined, put back or deleted."""
import io
import os
import time

import pytest

from backend import antivirus, jobs


class FakeProc:
    def __init__(self, lines, rc=1):
        self.stdout = io.StringIO("".join(line + "\n" for line in lines))
        self.rc = rc

    def wait(self):
        return self.rc

    def terminate(self):
        pass


@pytest.fixture
def av(tmp_path, monkeypatch):
    monkeypatch.setattr(antivirus, "DIR", tmp_path / "state")
    monkeypatch.setattr(antivirus, "available", lambda: True)
    antivirus._live.clear()
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.php").write_text("ok")
    (site / "shell.php").write_text("bad")
    (site / "other.php").write_text("bad too")
    return site


def run_scan(site, monkeypatch, lines=None, rc=1):
    lines = lines if lines is not None else [
        f"{site / 'index.php'}: OK",
        f"{site / 'shell.php'}: Php.Webshell.Test-1 FOUND",
        f"{site / 'other.php'}: Php.Trojan.Test-2 FOUND",
        f"{site / 'empty'}: Empty file",
        f"{site / 'locked'}: Access denied. ERROR",
        "",
        "----------- SCAN SUMMARY -----------",
        "Known viruses: 8700000",
        "Engine version: 1.4.3",
        "Scanned files: 3",
        "Infected files: 2",
        "Data scanned: 0.01 MB",
        "Time: 12.3 sec (0 m 12 s)",
    ]
    monkeypatch.setattr(antivirus, "_popen", lambda argv: FakeProc(lines, rc))
    job = antivirus.scan(str(site))
    for _ in range(200):
        if job.status != "running":
            break
        time.sleep(0.02)
    assert job.status == "done", job.lines
    return job.meta["scan"]


def test_scan_report_is_kept(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    h = antivirus.history()
    assert h["running"] is None and h["scans"][0]["id"] == sid
    s = h["scans"][0]
    assert (s["status"], s["scanned"], s["infected"], s["open"], s["skipped"], s["errors"]) == ("infected", 3, 2, 2, 2, 1)
    r = antivirus.report(sid)
    assert [f["signature"] for f in r["found"]] == ["Php.Webshell.Test-1", "Php.Trojan.Test-2"]
    assert r["summary"]["engine"] == "1.4.3" and r["summary"]["known_viruses"] == "8700000"
    assert r["notes"] == [f"{av / 'locked'}: Access denied. ERROR"]
    # what a fresh panel process would read
    antivirus._live.clear()
    assert antivirus.report(sid)["status"] == "infected"


def test_clean_scan(av, monkeypatch):
    sid = run_scan(av, monkeypatch, [f"{av / 'index.php'}: OK"], rc=0)
    assert antivirus.report(sid)["status"] == "clean"


def test_quarantine_restore_and_delete(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    shell, other = str(av / "shell.php"), str(av / "other.php")
    r = antivirus.quarantine(sid, [shell])
    assert r == {"done": [shell], "failed": []} and not os.path.exists(shell)
    q = antivirus.history()["quarantine"]
    assert len(q) == 1 and q[0]["path"] == shell and (antivirus.DIR / "quarantine" / q[0]["id"]).read_text() == "bad"
    found = {f["path"]: f for f in antivirus.report(sid)["found"]}
    assert found[shell]["state"] == "quarantined" and found[shell]["qid"] == q[0]["id"] and found[other]["state"] == "found"

    antivirus.restore([q[0]["id"]])
    assert open(shell).read() == "bad" and antivirus.history()["quarantine"] == []
    assert {f["path"]: f["state"] for f in antivirus.report(sid)["found"]}[shell] == "restored"

    antivirus.quarantine(sid, [shell])
    qid = antivirus.history()["quarantine"][0]["id"]
    antivirus.purge([qid])
    assert not (antivirus.DIR / "quarantine" / qid).exists() and not os.path.exists(shell)
    antivirus.delete(sid, [other])
    assert not os.path.exists(other)
    assert {f["state"] for f in antivirus.report(sid)["found"]} == {"deleted"}
    assert antivirus.history()["scans"][0]["open"] == 0


def test_only_flagged_files_can_be_touched(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    clean = str(av / "index.php")
    with pytest.raises(antivirus.AntivirusError):
        antivirus.delete(sid, [clean])
    with pytest.raises(antivirus.AntivirusError):
        antivirus.quarantine(sid, [clean])
    assert os.path.exists(clean)
    with pytest.raises(antivirus.AntivirusError):
        antivirus.quarantine("nope", [str(av / "shell.php")])


def test_restore_refuses_to_overwrite(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    shell = av / "shell.php"
    antivirus.quarantine(sid, [str(shell)])
    shell.write_text("a new file")
    qid = antivirus.history()["quarantine"][0]["id"]
    r = antivirus.restore([qid])
    assert r["done"] == [] and "taken its place" in r["failed"][0]["why"]
    assert shell.read_text() == "a new file" and len(antivirus.history()["quarantine"]) == 1


def test_gone_file_is_reported(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    (av / "shell.php").unlink()
    r = antivirus.quarantine(sid, [str(av / "shell.php")])
    assert r["done"] == [] and "no longer there" in r["failed"][0]["why"]


def test_interrupted_and_remove(av, monkeypatch):
    sid = run_scan(av, monkeypatch)
    scans = antivirus._read("scans.json")
    scans[0]["status"] = "running"          # as left behind by a panel restart mid-scan
    antivirus._write("scans.json", scans)
    assert antivirus.history()["scans"][0]["status"] == "interrupted" and antivirus.history()["running"] is None
    antivirus.remove_report(sid)
    assert antivirus.history()["scans"] == []
    with pytest.raises(antivirus.AntivirusError):
        antivirus.report(sid)


def test_one_scan_at_a_time(av, monkeypatch):
    antivirus._live["busy"] = {"id": "busy"}
    with pytest.raises(antivirus.AntivirusError):
        antivirus.scan(str(av))
    antivirus._live.clear()


def test_routes_and_viewer(av, monkeypatch):
    from fastapi.testclient import TestClient
    from backend import app as appmod, auth, authz
    sid = run_scan(av, monkeypatch)
    appmod.app.dependency_overrides[auth.require_auth] = lambda: "admin"
    try:
        c = TestClient(appmod.app)
        assert c.get("/api/antivirus/scans").json()["scans"][0]["id"] == sid
        assert c.get(f"/api/antivirus/scans/{sid}").json()["infected"] == 2
        assert c.get("/api/antivirus/scans/nope").status_code == 400
        r = c.post("/api/antivirus/quarantine", json={"scan": sid, "paths": [str(av / "shell.php")]})
        assert r.status_code == 200 and r.json()["done"]
        qid = c.get("/api/antivirus/scans").json()["quarantine"][0]["id"]
        assert c.post("/api/antivirus/quarantine/restore", json={"ids": [qid]}).json()["done"]
        assert c.post(f"/api/antivirus/scans/{sid}/remove").json() == {"ok": True}
    finally:
        appmod.app.dependency_overrides.clear()
    viewer = {"role": "viewer"}
    assert authz._decide(viewer, "POST", "/api/antivirus/quarantine") and authz._decide(viewer, "POST", "/api/antivirus/delete")
    assert authz._decide(viewer, "GET", "/api/antivirus/scans") is None
