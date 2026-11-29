"""ops-logscan: pseudonyms, incidents, normalized paths — and no PII in the outputs."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NOW = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())


def line(ip, method, path, status, ua="Mozilla/5.0"):
    return f'{ip} - - [{NOW}] "{method} {path} HTTP/1.1" {status} 123 "-" "{ua}"'


def run_scan(tmp_path, lines, extra=""):
    logs = tmp_path / "logs"; logs.mkdir()
    (logs / "access.log").write_text("\n".join(lines) + "\n")
    conf = tmp_path / "ops.conf"
    conf.write_text(f'OPS_NGINX_ACCESS_GLOBS="{logs}/access.log"\nOPS_REPORTS={tmp_path}/reports\n'
                    f'OPS_LOGSCAN_STATE={tmp_path}/state\nOPS_LOGSCAN_BRUTE=5\n' + extra)
    env = dict(os.environ, OPS_CONF=str(conf)); env.pop("SUDO_USER", None)
    r = subprocess.run([str(REPO / "bin" / "ops-logscan")], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    out = tmp_path / "reports" / "logscan"
    return env, json.loads((out / "incidents.json").read_text())["incidents"], \
        (out / "paths.tsv").read_text(), (out / "scanners.tsv").read_text(), out


def test_incidents_and_no_pii(tmp_path):
    lines = [line("203.0.113.7", "GET", "/.env", 200),
             line("203.0.113.7", "GET", "/api/users/42/orders?email=mario@example.com", 200)]
    lines += [line("198.51.100.9", "POST", "/login", 401) for _ in range(6)]
    lines += [line("192.0.2.1", "GET", "/search?q=1'%20or%20'1", 200),
              line("192.0.2.1", "GET", "/../../etc/passwd", 404, "sqlmap/1.7")]
    env, inc, paths, scanners, out = run_scan(tmp_path, lines)
    kinds = {i["kind"] for i in inc}
    assert {"sensitive-path-200", "brute-force", "attack:traversal"} <= kinds
    assert inc[0]["severity"] == "critical"
    # the same client gets the same pseudonym
    c = next(i["client"] for i in inc if i["kind"] == "sensitive-path-200")
    assert c.startswith("c-") and len(c) == 12
    text = "".join(p.read_text() for p in out.iterdir())
    for pii in ("203.0.113.7", "198.51.100.9", "192.0.2.1", "mario@example.com", "42"):
        assert pii not in text.replace("\t42", ""), pii


def test_paths_are_normalized_and_scanners_kept_apart(tmp_path):
    lines = [line("10.0.0.1", "GET", f"/api/users/{n}/orders", 200) for n in range(5)]
    lines += [line("10.0.0.2", "GET", "/api/items/0b7c8e9a-1d2e-4f3a-9b8c-7d6e5f4a3b2c", 200),
              line("10.0.0.3", "GET", "/wp-login.php", 404, "zgrab/0.x")]
    _, _, paths, scanners, _ = run_scan(tmp_path, lines)
    assert "5\tdefault\tGET\t/api/users/{id}/orders\t5\t0\t0\t0" in paths
    assert "/api/items/{uuid}" in paths
    assert "wp-login" not in paths and "wp-login" in scanners


def test_resolve_only_known_pseudonyms(tmp_path):
    env, inc, *_ = run_scan(tmp_path, [line("203.0.113.7", "GET", "/.git/config", 200)])
    c = inc[0]["client"]
    r = subprocess.run([str(REPO / "bin" / "ops-logscan"), "--resolve", c], env=env, capture_output=True, text=True)
    assert r.stdout.strip() == "203.0.113.7"
    r = subprocess.run([str(REPO / "bin" / "ops-logscan"), "--resolve", "c-0000000000"], env=env, capture_output=True, text=True)
    assert r.returncode == 3
    r = subprocess.run([str(REPO / "bin" / "ops-logscan"), "--resolve", "../../etc"], env=env, capture_output=True, text=True)
    assert r.returncode == 2
    assert oct((tmp_path / "state" / "pseudonyms.json").stat().st_mode)[-3:] == "600"


def test_symlinked_log_is_not_read(tmp_path):
    secret = tmp_path / "secret"; secret.write_text(line("203.0.113.7", "GET", "/.env", 200))
    logs = tmp_path / "l2"; logs.mkdir(); (logs / "access.log").symlink_to(secret)
    conf = tmp_path / "c2"; conf.write_text(f'OPS_NGINX_ACCESS_GLOBS="{logs}/access.log"\nOPS_REPORTS={tmp_path}/r2\nOPS_LOGSCAN_STATE={tmp_path}/s2\n')
    env = dict(os.environ, OPS_CONF=str(conf)); env.pop("SUDO_USER", None)
    subprocess.run([str(REPO / "bin" / "ops-logscan")], env=env, check=True)
    assert json.loads((tmp_path / "r2" / "logscan" / "incidents.json").read_text())["incidents"] == []


def test_curl_is_not_a_scanner_and_offsets_are_honoured(tmp_path):
    t = time.strftime("%d/%b/%Y:%H:%M:%S", time.gmtime(time.time() + 3600)) + " +0100"   # now, in CET
    lines = [f'10.0.0.9 - - [{t}] "GET /health HTTP/1.1" 200 2 "-" "curl/8.5.0"']
    _, _, paths, scanners, _ = run_scan(tmp_path, lines)
    assert "/health" in paths and "/health" not in scanners
