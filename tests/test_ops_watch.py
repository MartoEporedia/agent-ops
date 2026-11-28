"""ops-watch: config parsing and the checks that do not need docker/systemd."""
import importlib.machinery
import importlib.util
import os
import time
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parent.parent / "bin" / "ops-watch"


def load_watch(tmp_path, conf_text):
    conf = tmp_path / "ops.conf"
    conf.write_text(conf_text)
    os.environ["OPS_CONF"] = str(conf)
    os.environ.pop("SUDO_USER", None)
    loader = importlib.machinery.SourceFileLoader("ops_watch", str(BIN))
    spec = importlib.util.spec_from_loader("ops_watch", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_conf_parsing_quotes_comments_and_append(tmp_path):
    w = load_watch(tmp_path, 'OPS_MODULES="docker nginx-logs" # comment\n'
                             "OPS_WATCH_DISK_PCT=90\nOPS_CERT_GLOBS='/a/*.pem'\nOPS_CERT_GLOBS+=\" /b/*.crt\"\n"
                             "$(evil)\nnot a line\n")
    assert w.MODULES == ["docker", "nginx-logs"]
    assert w.DISK_PCT == 90
    assert w.CERT_GLOBS == ["/a/*.pem", "/b/*.crt"]


def test_daily_report_missing_after_deadline(tmp_path):
    d = tmp_path / "daily"
    d.mkdir()
    (d / "2000-01-01.summary.txt").write_text("OK")   # the report ran at least once
    w = load_watch(tmp_path, f'OPS_DAILY_DIR={d}\nOPS_DAILY_LATE_UTC=00:00\n')
    probs = w.check_daily_report()
    assert len(probs) == 1 and "missing" in next(iter(probs.values()))
    (d / f"{time.strftime('%Y-%m-%d', time.gmtime())}.summary.txt").write_text("OK")
    assert w.check_daily_report() == {}


def test_daily_report_check_off_by_default(tmp_path):
    w = load_watch(tmp_path, "")
    assert w.check_daily_report() == {}


def test_web_window_skips_symlinked_logs(tmp_path):
    real = tmp_path / "secret"
    real.write_text("\n".join(['1.2.3.4 - - [%s] "GET / HTTP/1.1" 500 0' %
                               time.strftime("%d/%b/%Y:%H:%M:%S +0000")] * 50))
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "access.log").symlink_to(real)
    w = load_watch(tmp_path, f'OPS_NGINX_ACCESS_GLOBS="{logs}/access.log"\nOPS_WATCH_5XX=1\n')
    assert w.web_window() == {}
    (logs / "access.log").unlink()
    (logs / "access.log").write_text(real.read_text())
    assert any(k.startswith("5xx:") for k in w.web_window())
