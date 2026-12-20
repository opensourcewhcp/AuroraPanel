"""Database export (a .sql.gz download) and import (a .sql, .sql.gz or .zip upload)."""
from __future__ import annotations

import gzip
import sys
import time
import zipfile
from pathlib import Path

import pytest

from backend import databases

ROOT = Path(__file__).resolve().parent.parent
SQL = b"CREATE TABLE t (id INT);\nINSERT INTO t VALUES (1);\n"


@pytest.fixture
def dbs(monkeypatch, tmp_path):
    monkeypatch.setattr(databases, "mysql_databases", lambda: [{"name": "shop", "system": False}, {"name": "mysql", "system": True}])
    monkeypatch.setattr(databases, "pg_databases", lambda: [{"name": "app", "system": False}])
    monkeypatch.setattr(databases, "IMPORT_DIR", tmp_path / "db-import")
    return tmp_path


def py(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def wait(job):
    for _ in range(200):
        if job.status != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("job did not end")


def test_export_is_a_gzip_of_what_the_dump_prints(dbs, monkeypatch):
    monkeypatch.setattr(databases, "_dump_argv", lambda engine, db: py("import sys; sys.stdout.write('-- dump of shop\\nSELECT 1;\\n')"))
    name, stream = databases.export_stream("mysql", "shop")
    assert name.startswith("shop-") and name.endswith(".sql.gz")
    assert gzip.decompress(b"".join(stream)).replace(b"\r\n", b"\n") == b"-- dump of shop\nSELECT 1;\n"


def test_a_failed_dump_says_so_inside_the_file(dbs, monkeypatch):
    monkeypatch.setattr(databases, "_dump_argv", lambda engine, db: py("import sys; sys.stderr.write('Access denied'); sys.exit(2)"))
    _, stream = databases.export_stream("mysql", "shop")
    assert b"-- EXPORT FAILED: Access denied" in gzip.decompress(b"".join(stream))


def test_only_the_owners_databases_and_known_engines(dbs):
    for engine, db, msg in (("mysql", "mysql", "System databases"), ("mysql", "nope", "No database called nope"),
                            ("mysql", "shop; DROP", "Invalid database name"), ("oracle", "shop", "Pick MariaDB or PostgreSQL")):
        with pytest.raises(databases.DatabaseError, match=msg):
            databases.export_stream(engine, db)


def test_dump_commands_end_options_before_the_name(monkeypatch):
    assert databases._dump_argv("mysql", "shop")[-2:] == ["--", "shop"]
    monkeypatch.setattr(databases, "_pg_runner", lambda: ["runuser", "-u", "postgres", "--"])
    assert databases._dump_argv("pg", "app") == ["runuser", "-u", "postgres", "--", "pg_dump", "--no-owner", "--", "app"]


def test_upload_names(dbs):
    assert databases.import_target("backup.SQL").suffix == ".sql"
    assert databases.import_target("backup.sql.gz").suffix == ".gz"
    assert databases.import_target("cpanel.zip").suffix == ".zip"
    assert databases.import_target("../../etc/passwd.sql").parent == dbs / "db-import"
    with pytest.raises(databases.DatabaseError, match="Upload a .sql"):
        databases.import_target("photo.jpg")


def test_dump_is_read_plain_gzipped_or_zipped(dbs):
    plain, gz, zp = dbs / "a.sql", dbs / "b.gz", dbs / "c.zip"
    plain.write_bytes(SQL)
    gz.write_bytes(gzip.compress(SQL))
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("readme.txt", "hi")
        z.writestr("dump/shop.sql", SQL)
    for p in (plain, gz, zp):
        with databases._open_dump(p) as f:
            assert f.read() == SQL
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("a.sql", SQL)
        z.writestr("b.sql", SQL)
    with pytest.raises(databases.DatabaseError, match="exactly one .sql"):
        databases._open_dump(zp)


def _import_with(monkeypatch, dbs, code, data=SQL):
    """Run import_sql with a Python stand-in for the mysql client."""
    real = databases.subprocess.Popen
    monkeypatch.setattr(databases.subprocess, "Popen", lambda argv, **kw: real(py(code), **kw))
    up = databases.import_target("dump.sql.gz")
    up.write_bytes(gzip.compress(data))
    return up, wait(databases.import_sql("mysql", "shop", up))


def test_import_feeds_the_file_to_the_database_and_deletes_the_upload(dbs, monkeypatch):
    out = dbs / "got.sql"
    up, job = _import_with(monkeypatch, dbs, f"import sys; open(r'{out}', 'wb').write(sys.stdin.buffer.read())")
    assert job.status == "done" and job.result == {"ok": True, "db": "shop", "bytes": len(SQL)}
    assert out.read_bytes() == SQL and not up.exists()


def test_import_that_the_database_refuses_fails_with_its_words(dbs, monkeypatch):
    up, job = _import_with(monkeypatch, dbs, "import sys; sys.stdin.buffer.read(); sys.stderr.write('ERROR 1064 at line 3'); sys.exit(1)")
    assert job.status == "failed" and "ERROR 1064 at line 3" in job.lines[-1] and not up.exists()


def test_import_into_a_system_database_is_refused_and_the_upload_removed(dbs):
    up = databases.import_target("dump.sql")
    up.write_bytes(SQL)
    with pytest.raises(databases.DatabaseError, match="System databases"):
        databases.import_sql("mysql", "mysql", up)
    assert not up.exists()


def test_routes(dbs, monkeypatch):
    from fastapi.testclient import TestClient
    from backend import app as appmod, auth
    monkeypatch.setattr(databases, "_dump_argv", lambda engine, db: py("print('SELECT 1;')"))
    seen = {}

    class Job:
        id = "j1"

    def fake_import(engine, db, path):
        seen.update(engine=engine, db=db, data=Path(path).read_bytes())
        Path(path).unlink()
        return Job()
    monkeypatch.setattr(databases, "import_sql", fake_import)
    appmod.app.dependency_overrides[auth.require_auth] = lambda: "tester"
    try:
        c = TestClient(appmod.app)
        r = c.get("/api/db/export", params={"engine": "mysql", "db": "shop"})
        assert r.status_code == 200 and "attachment; filename=\"shop-" in r.headers["content-disposition"]
        assert b"SELECT 1;" in gzip.decompress(r.content)
        assert c.get("/api/db/export", params={"engine": "mysql", "db": "mysql"}).status_code == 400
        r = c.post("/api/db/import", data={"engine": "mysql", "db": "shop"}, files={"file": ("d.sql", SQL)})
        assert r.status_code == 200 and r.json() == {"job": "j1"}
        assert seen == {"engine": "mysql", "db": "shop", "data": SQL}
        r = c.post("/api/db/import", data={"engine": "mysql", "db": "shop"}, files={"file": ("d.exe", b"x")})
        assert r.status_code == 400 and "Upload a .sql" in r.json()["detail"]
    finally:
        appmod.app.dependency_overrides.pop(auth.require_auth, None)
    assert not list((dbs / "db-import").glob("*"))


def test_interface_has_export_and_import_on_both_engines():
    js = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    for engine in ("mysql", "pg"):
        assert f'btn("Export", () => dbExport("{engine}", db.name))' in js
        assert f'btn("Import", () => dbImportModal("{engine}", db.name, load))' in js
    assert "function dbImportModal(engine, name, done)" in js
