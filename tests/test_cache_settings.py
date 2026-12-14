"""Settings forms for Redis and Memcached: read what is in force, change one line, refuse bad values."""
import pytest

from backend import appconfig


@pytest.fixture
def conf(tmp_path, monkeypatch):
    redis = tmp_path / "redis.conf"
    redis.write_text("# maxmemory <bytes>\nbind 127.0.0.1 -::1\ntimeout 0\nappendonly no\nmaxmemory-policy noeviction\nloglevel notice\n", encoding="utf-8")
    mem = tmp_path / "memcached.conf"
    mem.write_text("# memory\n-m 64\n-p 11211\n-l 127.0.0.1\n", encoding="utf-8")
    monkeypatch.setattr(appconfig, "REDIS_CONFS", (redis,))
    monkeypatch.setattr(appconfig, "MEMCACHED_CONF", mem)
    monkeypatch.setattr(appconfig, "_redis_unit", lambda: "redis-server")
    applied = []

    def apply(writes, validate, unit, action="reload", extra_rollback=None):
        applied.append((unit, action, validate))
        for p, text in writes.items():
            p.write_text(text, encoding="utf-8")
    monkeypatch.setattr(appconfig, "_apply", apply)
    return {"redis": redis, "memcached": mem, "applied": applied}


def test_redis_reads_defaults_and_saves_only_what_changed(conf):
    v = appconfig.redis_settings()["values"]
    assert v["maxmemory"] == "0" and v["appendonly"] == "no" and v["databases"] == "16" and v["tcp-keepalive"] == "300"
    out = appconfig.redis_save({"maxmemory": "256MB", "maxmemory-policy": "allkeys-lru", "appendonly": "On", "timeout": "60"})
    text = conf["redis"].read_text()
    assert "maxmemory 256mb\n" in text and "maxmemory-policy allkeys-lru\n" in text and "appendonly yes\n" in text and "timeout 60\n" in text
    assert "# maxmemory <bytes>" in text and "bind 127.0.0.1 -::1" in text and text.count("appendonly") == 1   # the rest is untouched
    assert out["values"]["maxmemory"] == "256mb" and conf["applied"] == [("redis-server", "restart", None)]


@pytest.mark.parametrize("bad, why", [({"maxmemory": "lots"}, "256mb"), ({"maxmemory-policy": "magic"}, "listed"), ({"timeout": "-1"}, "idle"),
                                      ({"requirepass": "x"}, "Unknown setting")])
def test_redis_refuses_bad_values(conf, bad, why):
    with pytest.raises(appconfig.AppConfigError, match=why):
        appconfig.redis_save(bad)
    assert conf["applied"] == []


def test_memcached_settings(conf):
    v = appconfig.memcached_settings()["values"]
    assert v == {"-m": "64", "-c": "1024", "-I": "1m", "-t": "4"}
    appconfig.memcached_save({"-m": "128", "-I": "2M"})
    text = conf["memcached"].read_text()
    assert "-m 128\n" in text and "-I 2m\n" in text and "-p 11211" in text and "-l 127.0.0.1" in text
    with pytest.raises(appconfig.AppConfigError, match="512k"):
        appconfig.memcached_save({"-I": "big"})
    with pytest.raises(appconfig.AppConfigError, match="Unknown setting"):
        appconfig.memcached_save({"-l": "0.0.0.0"})
    conf["memcached"].unlink()
    with pytest.raises(appconfig.AppConfigError, match="isn't installed"):
        appconfig.memcached_settings()


def test_both_are_registered_with_a_form(conf):
    for app in ("redis", "memcached"):
        i = appconfig.info(app)
        assert i["has_settings"] is True and i["files"] == [str(conf[app])]
