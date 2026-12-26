"""Requirements: the component catalog is consistent, and apt progress drives job bars."""
import pytest

from backend import jobs, requires


def test_components_are_complete():
    for cid, c in requires.COMPONENTS.items():
        assert c["name"] and c["desc"] and c["size"] and c["icon"], cid
        pkgs = c["pkgs"] if not callable(c["pkgs"]) else ["docker.io"]  # docker picks its compose package per OS
        assert pkgs and all(isinstance(p, str) and p for p in pkgs), cid
        assert callable(c["check"]), cid
        for n in c.get("needs", []):
            assert n in requires.COMPONENTS and n != cid, cid


def test_unknown_component_is_refused():
    with pytest.raises(requires.RequiresError):
        requires.install("rm -rf /")


def test_status_skips_unknown_ids(monkeypatch):
    monkeypatch.setattr(requires, "installed", lambda cid: cid == "git")
    st = requires.status(["git", "web", "nope"])
    assert set(st["components"]) == {"git", "web"}
    assert st["components"]["git"]["installed"] is True and st["components"]["web"]["installed"] is False


def test_apt_gets_progress_and_lock_options():
    argv = jobs._with_apt_progress(["apt-get", "-y", "install", "git"])
    assert "APT::Status-Fd=1" in argv and "DPkg::Lock::Timeout=600" in argv and argv[-1] == "git"
    # an explicit lock timeout is kept, other commands are untouched
    argv = jobs._with_apt_progress(["apt-get", "-o", "DPkg::Lock::Timeout=5", "install", "x"])
    assert argv.count("DPkg::Lock::Timeout=600") == 0
    assert jobs._with_apt_progress(["ls", "-l"]) == ["ls", "-l"]


def test_apt_status_lines_move_the_bar():
    job = jobs.Job("t", [])
    assert not jobs.apt_status(job, "Setting up git (1:2.47) ...")
    assert jobs.apt_status(job, "dlstatus:git:50.0:Retrieving file 3 of 6")
    assert job.progress == pytest.approx(jobs.DL_SHARE / 2) and job.stage == "Retrieving file 3 of 6"
    assert jobs.apt_status(job, "pmstatus:git:100:Installed git")
    assert job.progress == 100
    # a span maps into part of the bar, and the bar never moves backwards
    job2 = jobs.Job("t", [])
    jobs.apt_status(job2, "pmstatus:x:50:Unpacking x", (10, 20))
    assert job2.progress == pytest.approx(10 + 10 * (jobs.DL_SHARE + 50 * (100 - jobs.DL_SHARE) / 100) / 100)
    before = job2.progress
    jobs.apt_status(job2, "dlstatus:x:0:Downloading", (10, 20))
    assert job2.progress == before


# ----------------------------------------------------------------------------- Apache next to other web servers
def test_status_names_the_other_web_servers_for_apache_pages(monkeypatch):
    """A page built for Apache must be able to say "this server runs Nginx" and not push Apache onto it."""
    from backend import sysapps
    monkeypatch.setattr(requires, "installed", lambda cid: False)
    monkeypatch.setattr(sysapps, "web_servers", lambda: [{"id": "nginx", "name": "Nginx", "installed": True, "external": None, "active": True}])
    assert requires.status(["apache"])["web_servers"][0]["id"] == "nginx"
    assert requires.status(["web", "mariadb"])["web_servers"] and requires.status(["modsecurity"])["web_servers"]
    assert requires.status(["git"])["web_servers"] == []            # nothing to do with web servers: not even asked


def test_apache_is_not_installed_onto_a_port_another_server_holds(monkeypatch):
    from backend import sysapps
    monkeypatch.setattr(requires.shutil, "which", lambda *a, **k: "/usr/bin/apt-get")
    monkeypatch.setattr(requires, "installed", lambda cid: False)
    monkeypatch.setattr(requires, "_have", lambda *p: False)
    monkeypatch.setattr(jobs, "find", lambda **k: [])
    monkeypatch.setattr(sysapps, "_running_web_server", lambda app, port=None: "nginx")
    monkeypatch.setattr(sysapps, "_http_port", lambda app: 80)
    monkeypatch.setattr(jobs, "launch_fn", lambda *a, **k: pytest.fail("the install must not start"))
    for cid in ("apache", "web"):                                     # also as a prerequisite of something else
        with pytest.raises(requires.RequiresError, match="Nginx is running on port 80.*System Applications"):
            requires.install(cid)
    # Apache already here (on its own port, or stopped): nothing to refuse.
    monkeypatch.setattr(requires, "_have", lambda *p: True)
    assert requires._apache_can_start() == (True, "")


def test_web_servers_lists_packaged_and_hand_built_ones(monkeypatch):
    from backend import sysapps
    monkeypatch.setattr(sysapps, "IS_LINUX", True)
    monkeypatch.setattr(sysapps, "_dpkg_status", lambda pkgs: {"nginx": "1.26"})
    monkeypatch.setattr(sysapps, "_active", lambda units: {"nginx": True})
    monkeypatch.setattr(sysapps, "_unpackaged", lambda k: "/usr/local/bin/caddy" if k == "caddy" else None)
    got = {w["id"]: w for w in sysapps.web_servers()}
    assert set(got) == {"nginx", "caddy"}
    assert got["nginx"]["installed"] and got["nginx"]["active"] and got["nginx"]["external"] is None
    assert not got["caddy"]["installed"] and got["caddy"]["external"] == "/usr/local/bin/caddy"


def test_allow_ports_goes_through_whichever_firewall_is_on(monkeypatch):
    """Nginx and Caddy websites used to be opened in firewalld only: with ufw switched on they stayed unreachable."""
    from backend import firewall
    added = []
    monkeypatch.setattr(firewall, "add_rule", lambda action, port, proto="tcp": added.append((action, port, proto)))
    monkeypatch.setattr(firewall, "_firewalld", lambda: False)
    monkeypatch.setattr(firewall, "available", lambda: True)
    monkeypatch.setattr(firewall, "open_ports", lambda *p: [])
    monkeypatch.setattr(firewall, "status", lambda: {"active": True})
    assert firewall.allow_ports("80/tcp", "443/tcp") == ["80/tcp", "443/tcp"]
    assert added == [("allow", "80", "tcp"), ("allow", "443", "tcp")]
    added.clear()
    monkeypatch.setattr(firewall, "status", lambda: {"active": False})          # ufw installed but off: left alone
    assert firewall.allow_ports("80/tcp") == [] and not added
    monkeypatch.setattr(firewall, "open_ports", lambda *p: list(p))             # firewalld did it
    assert firewall.allow_ports("80/tcp") == ["80/tcp"] and not added
    monkeypatch.setattr(firewall, "open_ports", lambda *p: [])
    monkeypatch.setattr(firewall, "available", lambda: False)                   # no firewall at all
    assert firewall.allow_ports("80/tcp") == [] and not added


def test_one_click_installs_refresh_the_package_lists_first(monkeypatch):
    """A fresh server has no package lists: "apt-get install nginx" alone ends in "Unable to locate package"."""
    calls = []

    class Log:
        def __call__(self, line):
            calls.append(("line", line))

        def progress(self, pct, stage=None):
            pass

        def apt(self, args, span=(0, 100), **kw):
            calls.append(tuple(args))
            return rc[0]

    rc = [0]
    monkeypatch.setattr(jobs, "launch_fn", lambda title, fn, meta=None: (title, meta, fn(Log())))
    title, meta, result = jobs.apt_install("install Nginx", ["nginx"], meta={"app": "nginx"}, name="Nginx")
    assert (title, meta, result) == ("install Nginx", {"app": "nginx"}, {"ok": True})
    assert calls[:2] == [("update",), ("install", "nginx")]
    rc[0] = 100
    with pytest.raises(RuntimeError, match="Installing Nginx failed"):
        jobs.apt_install("install Nginx", ["nginx"], name="Nginx")


def test_missing_package_lists_are_fetched_before_saying_a_package_is_not_there(monkeypatch):
    """Fresh AlmaLinux or openSUSE: "Install Apache" answered "the repositories don't have apache2" until the lists
    existed. The lists are fetched by the install job, not while the button waits for an answer."""
    lists, calls, started = [], [], []

    class Log:
        def __call__(self, line):
            pass

        def progress(self, *a):
            pass

        def apt(self, args, span=(0, 100), **kw):
            calls.append(tuple(args[:1]))
            if args[0] == "update":
                lists.append(1)
            return 0

    monkeypatch.setattr(requires.shutil, "which", lambda *a, **k: "/usr/bin/apt-get")
    monkeypatch.setattr(requires.distro, "is_rpm", lambda: True)
    monkeypatch.setattr(requires.distro, "name", lambda: "AlmaLinux")
    monkeypatch.setattr(requires, "installed", lambda cid: ("install",) in calls)
    monkeypatch.setitem(requires.COMPONENTS["apache"], "precheck", lambda: (True, ""))
    monkeypatch.setitem(requires.COMPONENTS["apache"], "post", lambda: [])
    monkeypatch.setattr(jobs, "find", lambda **k: [])
    monkeypatch.setattr(requires, "_run", lambda *a, **k: pytest.fail("nothing may run while the button waits"))
    monkeypatch.setattr(jobs, "launch_fn", lambda title, fn, meta=None: started.append(fn) or "job")
    # no lists on disk: nothing looks available, so the answer waits for the job
    monkeypatch.setattr(requires, "_candidate", lambda p: bool(lists))
    assert requires.install("apache") == "job"
    assert started[0](Log()) == {"installed": ["apache"]} and calls == [("update",), ("install",)]
    # the package really isn't there: the job says so once the lists are fetched, before installing anything
    started.clear()
    calls.clear()
    monkeypatch.setattr(requires, "_candidate", lambda p: False)
    assert requires.install("apache") == "job"
    with pytest.raises(requires.RequiresError, match="AlmaLinux's package repositories don't have: apache2"):
        started[0](Log())
    assert calls == [("update",)]
