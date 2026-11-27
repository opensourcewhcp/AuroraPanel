"""Git Version Control, Deploy: it says what it did, and refuses when nothing is set up."""
from __future__ import annotations

import json
import subprocess
import time

import pytest

from backend import gitvc


def _done(job, timeout=10):
    end = time.time() + timeout
    while job.status == "running" and time.time() < end:
        time.sleep(0.02)
    return job


@pytest.fixture
def repo(tmp_path, monkeypatch):
    src, dest = tmp_path / "repo", tmp_path / "out"
    src.mkdir()
    dest.mkdir()
    state = tmp_path / "git.json"
    monkeypatch.setattr(gitvc, "STATE", state)
    calls = []

    def save(deploy_path="", deploy_cmd=""):
        state.write_text(json.dumps({"site": {"path": str(src), "owner": "nobody", "home": str(tmp_path),
                                              "deploy_path": deploy_path, "deploy_cmd": deploy_cmd}}))

    def fake_as(owner, argv, env, timeout=60, cwd=None):
        calls.append(argv)
        out = "index.html\ncss/\ncss/site.css\n" if argv[0] == "rsync" and fake_as.changed else ""
        if argv[0] == "bash":
            out = "built\n"
        return subprocess.CompletedProcess(argv, fake_as.rc, out, "boom" if fake_as.rc else "")

    fake_as.rc, fake_as.changed = 0, True
    monkeypatch.setattr(gitvc, "_as", fake_as)
    monkeypatch.setattr(gitvc.shutil, "which", lambda name, *a, **k: "/usr/bin/" + name)
    return {"save": save, "dest": dest, "calls": calls, "as": fake_as}


def test_deploy_refuses_when_nothing_is_set_up(repo):
    repo["save"]()
    with pytest.raises(gitvc.GitError, match="Manage"):
        gitvc.deploy("site")
    assert repo["calls"] == []


def test_deploy_copy_reports_the_files_and_the_missing_command(repo):
    repo["save"](deploy_path=str(repo["dest"]))
    job = _done(gitvc.deploy("site"))
    text = "\n".join(job.lines)
    assert job.status == "done", text
    assert "2 file(s) updated" in text and "index.html" in text and "css/site.css" in text
    assert "No deploy command is set" in text
    rsync = [c for c in repo["calls"] if c[0] == "rsync"][0]
    assert "--exclude" in rsync and ".git" in rsync and rsync[-1] == f"{repo['dest']}/"


def test_deploy_copy_says_when_nothing_changed(repo):
    repo["as"].changed = False
    repo["save"](deploy_path=str(repo["dest"]))
    text = "\n".join(_done(gitvc.deploy("site")).lines)
    assert "No files changed" in text


def test_deploy_runs_the_command_without_the_hint(repo):
    repo["save"](deploy_path=str(repo["dest"]), deploy_cmd="make build")
    job = _done(gitvc.deploy("site"))
    text = "\n".join(job.lines)
    assert job.status == "done", text
    assert "Running: make build" in text and "built" in text
    assert "No deploy command is set" not in text
    assert ["bash", "-lc", "make build"] in repo["calls"]


def test_deploy_command_only_is_allowed(repo):
    repo["save"](deploy_cmd="make build")
    job = _done(gitvc.deploy("site"))
    assert job.status == "done"
    assert not [c for c in repo["calls"] if c[0] == "rsync"]


def test_deploy_fails_when_the_copy_fails(repo):
    repo["as"].rc = 23
    repo["save"](deploy_path=str(repo["dest"]))
    job = _done(gitvc.deploy("site"))
    assert job.status == "failed"
    assert "Copy failed" in job.lines[-1]
