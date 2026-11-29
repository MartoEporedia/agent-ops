"""harness/render.py: every harness gets valid config, and the profile decides change commands."""
import json
import subprocess
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
POLICY = "status\tread\tnone\nlogs\tread\treq\nauth\tread\topt\nrestart\tchange\treq\nprofile\t{p}\tops-agent\n"


def render(tmp_path, harness, profile="ask", conf=""):
    pol = tmp_path / "policy"; pol.write_text(POLICY.format(p=profile))
    c = tmp_path / "ops.conf"; c.write_text(conf)
    r = subprocess.run([str(REPO / "harness" / "render.py"), harness, "--policy", str(pol), "--conf", str(c)],
                       capture_output=True, text=True, check=True)
    return r.stdout


def test_claude_code_rules(tmp_path):
    p = json.loads(render(tmp_path, "claude-code", conf='OPS_WEB_SOURCES="osv.dev"'))["permissions"]
    assert "Bash(sudo ops status)" in p["allow"] and "Bash(sudo ops status *)" not in p["allow"]
    assert "Bash(sudo ops logs *)" in p["allow"] and "Bash(sudo ops logs)" not in p["allow"]
    assert {"Bash(sudo ops auth)", "Bash(sudo ops auth *)"} <= set(p["allow"])
    assert "Bash(sudo /usr/local/sbin/ops restart *)" in p["ask"]
    assert "WebFetch(domain:osv.dev)" in p["allow"]
    assert p["disableBypassPermissionsMode"] == "disable"


def test_read_only_profile_denies_changes_everywhere(tmp_path):
    p = json.loads(render(tmp_path, "claude-code", "read-only"))["permissions"]
    assert "Bash(sudo ops restart *)" in p["deny"] and not p["ask"]
    t = tomllib.loads(render(tmp_path, "codex", "read-only"))
    assert {r["decision"] for r in t["rules"]["prefix_rules"]} == {"forbidden"}
    o = json.loads(render(tmp_path, "opencode", "read-only"))
    assert o["permission"]["bash"]["sudo ops restart *"] == "deny"


def test_codex_requirements(tmp_path):
    t = tomllib.loads(render(tmp_path, "codex"))
    assert "danger-full-access" not in t["allowed_sandbox_modes"]
    rule = next(r for r in t["rules"]["prefix_rules"] if r["pattern"][2]["token"] == "restart")
    assert rule["decision"] == "prompt-user"
    # requirements.toml must not contain allow rules: Codex refuses to start otherwise
    assert all(r["decision"] != "allow" for r in t["rules"]["prefix_rules"])
    assert 'pattern = ["sudo", ["ops", "/usr/local/sbin/ops"], "status"], decision = "allow"' in render(tmp_path, "codex-rules")
    assert rule["pattern"][1]["any_of"] == ["ops", "/usr/local/sbin/ops"]


def test_opencode_pins_builtin_agents(tmp_path):
    o = json.loads(render(tmp_path, "opencode", "read-only"))
    assert o["agent"]["build"]["permission"] == o["permission"]
    assert o["permission"]["bash"]["*"] == "ask" and o["permission"]["bash"]["sudo bash*"] == "deny"
    assert o["mcp"] == {}
