#!/usr/bin/env python3
"""Regression tests for harness feedback frictions (ce/report task
lifecycle, interactive window command, report_path lint resolution).

Run: python3 harness/tests/test_frictions.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC_SCRIPTS = HERE.parent / "scripts"
SRC_EXAMPLE = HERE.parent / "config.example.yaml"
sys.path.insert(0, str(SRC_SCRIPTS))
from config import interactive_check, interactive_command  # noqa: E402


def make_repo(td):
    scripts = td / "harness" / "scripts"
    shutil.copytree(SRC_SCRIPTS, scripts,
                    ignore=shutil.ignore_patterns("__pycache__", "local"))
    shutil.copy(SRC_EXAMPLE, td / "harness" / "config.example.yaml")
    shutil.copy(SRC_EXAMPLE, td / "harness.yaml")
    (td / "data" / "export").mkdir(parents=True, exist_ok=True)
    (td / "data" / "export" / "findings.json").write_text(json.dumps({
        "version": 1, "programs": ["ghsa"], "findings": [],
        "techniques": [], "submissions": [], "upstream_refs": [], "audits": [],
    }), encoding="utf-8")
    (td / "data" / "claims.json").write_text(json.dumps({
        "version": 1, "claims": [],
    }), encoding="utf-8")
    (td / "data" / "queue.json").write_text(json.dumps({
        "version": 1, "paused": False, "consecutive_feeds": 0, "tasks": [],
    }), encoding="utf-8")
    (td / "data" / "harness-feedback.json").write_text(json.dumps({
        "version": 1, "entries": [],
    }), encoding="utf-8")
    return scripts


def run(td, argv):
    return subprocess.run(argv, cwd=td, capture_output=True, text=True)


def py(td, script, *args):
    return run(td, [sys.executable, f"harness/scripts/{script}", *args])


def tasks(td):
    return {t["id"]: t for t in
            json.loads((td / "data" / "queue.json").read_text())["tasks"]}


def test_interactive_config(td):
    fake = td / "bin" / "opencode"
    fake.parent.mkdir(parents=True, exist_ok=True)
    fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)

    cfg = {
        "runtimes": {"opencode": {"cmd": ["opencode", "acp"],
                                  "model_flag": False}},
        "lanes": {"r1": {"runtime": "opencode"}},
        "interactive": {"runtime": "opencode",
                        "model": "provider/model"},
    }
    info = interactive_command(cfg)
    assert info["argv"] == ["opencode", "acp"], info
    assert "--model" not in info["argv"]
    assert any("ACP server" in i for i in info["issues"]), info
    assert any("model_flag: false" in w for w in info["warnings"]), info

    cfg["interactive"] = {"runtime": "opencode", "cmd": [str(fake)]}
    chk = interactive_check(cfg)
    assert not chk["issues"], chk
    assert chk["argv"] == [str(fake)]
    assert chk["binary"] == str(fake)

    cfg["interactive"] = {"runtime": "opencode",
                          "cmd": [str(fake), "--model", "x"]}
    chk = interactive_check(cfg)
    assert any("--model" in i for i in chk["issues"]), chk

    cfg["interactive"] = {"runtime": "opencode",
                          "cmd": [str(td / "missing-bin")]}
    chk = interactive_check(cfg)
    assert any("not found/executable" in i for i in chk["issues"]), chk

    cfg = {
        "runtimes": {"acpcli": {"cmd": ["acpcli", "acp"],
                                "model_flag": True}},
        "interactive": {"runtime": "acpcli", "cmd": ["acpcli"],
                        "model": "provider/model"},
    }
    info = interactive_command(cfg)
    assert info["argv"] == ["acpcli", "--model", "provider/model"], info
    assert not info["issues"], info
    print("OK  interactive command/model_flag/TUI checks")


def test_ce_add_collision(td):
    db = json.loads((td / "data" / "export" / "findings.json").read_text())
    db["findings"].append({
        "id": "f-col", "program": "ghsa", "status": "contre_expertise",
        "author": "alice",
    })
    (td / "data" / "export" / "findings.json").write_text(json.dumps(db))
    r = py(td, "queue.py", "ce-add", "f-col")
    assert r.returncode == 0, r
    assert "ce-f-col" in tasks(td)
    r = py(td, "queue.py", "ce-add", "f-col")
    assert r.returncode != 0 and "already active" in (r.stdout + r.stderr), r
    r = py(td, "queue.py", "ce-add", "f-col", "--if-active-ok")
    assert r.returncode == 0, r
    assert "already active" in (r.stdout + r.stderr), r
    assert "error:" not in (r.stdout + r.stderr), r
    assert py(td, "queue.py", "done", "ce-f-col", "--force",
              "--resultat", "ok").returncode == 0
    r = py(td, "queue.py", "ce-add", "f-col")
    assert r.returncode == 0, r
    new = [tid for tid in tasks(td) if tid.startswith("ce-f-col-")]
    assert len(new) == 1, tasks(td).keys()
    assert tasks(td)[new[0]]["statut"] == "a_faire"
    print("OK  ce-add re-enqueues a timestamped id after a closed task")


def test_stale_task_cleanup(td):
    r = py(td, "findings.py", "add", "f-stale", "--program", "ghsa",
           "--status", "contre_expertise", "author=alice", "ce_author=carol")
    assert r.returncode == 0, r
    q = tasks(td)
    assert q["ce-f-stale"]["statut"] == "a_faire"
    assert q["report-f-stale"]["statut"] == "a_faire"
    assert "findings.py show f-stale" in q["report-f-stale"]["prompt"]
    r = py(td, "findings.py", "set", "f-stale", "status=ferme",
           "final_status=informative")
    assert r.returncode == 0, r
    q = tasks(td)
    assert q["ce-f-stale"]["statut"] == "fait"
    assert q["report-f-stale"]["statut"] == "fait"
    for tid in ("ce-f-stale", "report-f-stale"):
        assert q[tid]["resultat"].startswith("auto-closed stale:"), q[tid]
    print("OK  ferme finding auto-closes pending ce/report tasks")


def test_import_task_generation(td):
    arch = td / "archive" / "private" / "wontfix" / "f-import"
    arch.mkdir(parents=True, exist_ok=True)
    (arch / "ghsa.md").write_text("draft\n", encoding="utf-8")
    r = py(td, "findings.py", "add", "f-import", "--program", "ghsa",
           "--status", "candidat", "author=test", "ce_author=carol",
           "report_path=archive/private/wontfix/f-import")
    assert r.returncode == 0, r
    assert not [tid for tid in tasks(td) if "f-import" in tid], tasks(td)

    # add --status candidat must NOT enqueue CE/report before the dossier is
    # complete (even when ce_author is pre-filled for an import).
    r = py(td, "findings.py", "add", "f-cand", "--program", "ghsa",
           "--status", "candidat", "author=test", "ce_author=carol")
    assert r.returncode == 0, r
    assert not [tid for tid in tasks(td) if "f-cand" in tid], tasks(td)

    # Explicit transition to contre_expertise enqueues both CE and report.
    r = py(td, "findings.py", "set", "f-cand", "status=contre_expertise")
    assert r.returncode == 0, r
    q = tasks(td)
    assert q["ce-f-cand"]["statut"] == "a_faire", q
    assert q["report-f-cand"]["statut"] == "a_faire", q

    # Auto-add is idempotent without an 'error:' prefix if CE is already active.
    r = py(td, "findings.py", "add", "f-pre", "--program", "ghsa",
           "--status", "candidat", "author=alice")
    assert r.returncode == 0, r
    r = py(td, "queue.py", "ce-add", "f-pre")
    assert r.returncode == 0, r
    r = py(td, "findings.py", "set", "f-pre", "status=contre_expertise")
    assert r.returncode == 0, r
    out = r.stdout + r.stderr
    assert "already active" in out and "error:" not in out, out
    assert "ce-f-pre" in tasks(td) and "report-f-pre" in tasks(td)

    # A finding dropped back to candidat and re-entering contre_expertise gets
    # a fresh timestamped CE task (the closed ce-<id> is closed as stale).
    r = py(td, "findings.py", "add", "f-re", "--program", "ghsa",
           "--status", "contre_expertise", "author=alice")
    assert r.returncode == 0, r
    assert py(td, "queue.py", "done", "ce-f-re", "--force",
              "--resultat", "ok").returncode == 0
    r = py(td, "findings.py", "set", "f-re", "status=candidat")
    assert r.returncode == 0, r
    r = py(td, "findings.py", "set", "f-re", "status=contre_expertise",
           "ce_author=carol")
    assert r.returncode == 0, r
    re_ce = [tid for tid in tasks(td) if tid.startswith("ce-f-re-")]
    assert len(re_ce) == 1, tasks(td).keys()
    assert tasks(td)[re_ce[0]]["statut"] == "a_faire"
    print("OK  candidat add creates no CE/report; contre_expertise transition enqueues idempotently; re-CE works")


def test_report_lint_report_path(td):
    d = td / "archive" / "private" / "wontfix" / "f-lint"
    d.mkdir(parents=True, exist_ok=True)
    (d / "ghsa.md").write_text(
        "<!-- author: test -->\n<!-- llm-policy: none -->\n\n"
        "## Summary\n\nA summary.\n\n"
        "## Steps to reproduce\n\nStep one.\n\n"
        "## Impact\n\nAn impact.\n", encoding="utf-8")
    db = json.loads((td / "data" / "export" / "findings.json").read_text())
    db["findings"].append({
        "id": "f-lint", "program": "ghsa", "status": "ferme",
        "report_path": "archive/private/wontfix/f-lint",
    })
    (td / "data" / "export" / "findings.json").write_text(json.dumps(db))
    r = py(td, "report-lint.py", "f-lint")
    assert "absent" not in (r.stdout + r.stderr), r
    assert r.returncode == 0, r
    print("OK  report-lint resolves dossier_dir via report_path")


def test_usine_lane_watch(td):
    tmux = shutil.which("tmux")
    if not tmux:
        print("SKIP usine-acp.sh lane-watch test (tmux not installed)")
        return
    fake = td / "bin" / "opencode"
    fake.parent.mkdir(parents=True, exist_ok=True)
    fake.write_text("#!/bin/sh\nsleep 60\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    cfg = f"""\
programs: {{internal: Internal, ghsa: GHSA}}
program_prefixes: {{app: internal}}
program_default: internal
runtimes:
  opencode:
    cmd: [opencode, acp]
    mode: auto-approve
    model_flag: false
interactive:
  runtime: opencode
  cmd: [{fake}]
lanes:
  r1:
    runtime: opencode
    paused: true
"""
    (td / "harness.yaml").write_text(cfg, encoding="utf-8")
    session = "usine-" + td.name
    env = {**os.environ,
           "PATH": str(fake.parent) + os.pathsep + os.environ.get("PATH", ""),
           "LANE_WATCH_INTERVAL": "1"}
    import time
    def windows():
        p = subprocess.run(["tmux", "list-windows", "-t", session,
                            "-F", "#W"], capture_output=True, text=True)
        return set(p.stdout.split()) if p.returncode == 0 else set()
    def wait_for(fn, timeout=8):
        end = time.time() + timeout
        while time.time() < end:
            if fn():
                return True
            time.sleep(0.2)
        return False
    try:
        r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "up"],
                           cwd=td, capture_output=True, text=True, env=env)
        assert r.returncode == 0, r
        assert wait_for(lambda: "r1" in windows()), windows()
        r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "status"],
                           cwd=td, capture_output=True, text=True, env=env)
        assert "lane-watch: running" in r.stdout, r.stdout
        assert "active" in r.stdout, r.stdout

        # kill the lane window: the watchdog must recreate it
        subprocess.run(["tmux", "kill-window", "-t", f"{session}:r1"],
                       capture_output=True)
        assert wait_for(lambda: "r1" in windows()), "window was not recreated"
        log = (td / ".git" / "lane-watch.log").read_text(errors="replace")
        assert "lane r1 (r1): restarted" in log, log
        assert wait_for(lambda: "active" in subprocess.run(
            ["bash", "harness/scripts/usine-acp.sh", "status"], cwd=td,
            capture_output=True, text=True, env=env).stdout)

        # kill only the worker process (window stays with the fallback bash):
        # the watchdog must respawn the dead worker in the same window
        import signal
        pidfile = td / "data" / "runs" / "acp" / ".worker-r1.pid"
        assert wait_for(lambda: pidfile.exists()), "worker pidfile missing"
        pid = int(pidfile.read_text().strip().split(":", 1)[0])
        os.kill(pid, signal.SIGKILL)
        assert wait_for(lambda: "worker dead" in (td / ".git" / "lane-watch.log").read_text(errors="replace")), \
            (td / ".git" / "lane-watch.log").read_text(errors="replace")
        assert wait_for(lambda: "active" in subprocess.run(
            ["bash", "harness/scripts/usine-acp.sh", "status"], cwd=td,
            capture_output=True, text=True, env=env).stdout)

        # intentional stop marker: the watchdog must NOT recreate the lane
        r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "drain", "r1"],
                           cwd=td, capture_output=True, text=True, env=env)
        assert r.returncode == 0, r
        assert (td / "data/runs/acp/.stopped-r1").exists()
        subprocess.run(["tmux", "kill-window", "-t", f"{session}:r1"],
                       capture_output=True)
        time.sleep(2.5)
        assert "r1" not in windows(), "watchdog restarted an intentionally stopped lane"

        r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "down"],
                           cwd=td, capture_output=True, text=True, env=env)
        assert r.returncode == 0, r
        r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "watch", "status"],
                           cwd=td, capture_output=True, text=True, env=env)
        assert "lane-watch: stopped" in r.stdout, r.stdout
    finally:
        subprocess.run(["bash", "harness/scripts/usine-acp.sh", "down"],
                       cwd=td, capture_output=True, text=True, env=env)
        subprocess.run(["tmux", "kill-session", "-t", session],
                       capture_output=True)
    print("OK  usine-acp.sh lane-watch recreates dead/missing lanes and respects stop markers")


def test_usine_interactive_preflight(td):
    cfg = """\
programs: {internal: Internal, ghsa: GHSA}
program_prefixes: {app: internal}
program_default: internal
runtimes:
  opencode:
    cmd: [opencode, acp]
    mode: auto-approve
    model_flag: false
interactive:
  runtime: opencode
lanes: {}
"""
    (td / "harness.yaml").write_text(cfg, encoding="utf-8")
    r = run(td, ["bash", "harness/scripts/usine-acp.sh", "up"])
    assert r.returncode != 0, r
    assert "launches an ACP server" in (r.stdout + r.stderr), r
    print("OK  usine-acp.sh up refuses an ACP server as interactive command")

    tmux = shutil.which("tmux")
    if not tmux:
        return
    fake = td / "bin" / "opencode"
    fake.parent.mkdir(parents=True, exist_ok=True)
    fake.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    (td / "harness.yaml").write_text(cfg.replace(
        "interactive:\n  runtime: opencode",
        "interactive:\n  runtime: opencode\n  cmd: [" + str(fake) + "]"),
        encoding="utf-8")
    env_path = str(fake.parent) + os.pathsep + os.environ.get("PATH", "")
    r = subprocess.run(["bash", "harness/scripts/usine-acp.sh", "up"],
                       cwd=td, capture_output=True, text=True,
                       env={**os.environ, "PATH": env_path})
    session = "usine-" + td.name
    try:
        assert r.returncode != 0, r
        assert "exited immediately" in (r.stdout + r.stderr), r
    finally:
        subprocess.run(["tmux", "kill-session", "-t", session],
                       capture_output=True)
    print("OK  usine-acp.sh up detects an interactive window that exits immediately")


def test_spotted_add_auto_admission(td):
    r = py(td, "claims.py", "add", "auto-claim-1", "--target", "org/repo")
    assert r.returncode == 0, r
    admits = [t for t in tasks(td).values() if t.get("type") == "admit"]
    assert len(admits) == 1, admits
    assert "- auto-claim-1" in admits[0]["prompt"]
    first_id = admits[0]["id"]

    # A second spotted write must refresh the same queued admit task, not
    # enqueue a concurrent admission with only the first claim.
    r = py(td, "claims.py", "add", "auto-claim-2", "--target", "org/repo")
    assert r.returncode == 0, r
    admits = [t for t in tasks(td).values() if t.get("type") == "admit"]
    assert len(admits) == 1 and admits[0]["id"] == first_id, admits
    assert "- auto-claim-1" in admits[0]["prompt"]
    assert "- auto-claim-2" in admits[0]["prompt"]

    # Revive -> spotted goes through the same automatic hook.
    claims = json.loads((td / "data" / "claims.json").read_text())
    claims["claims"].append({
        "id": "auto-revive-1", "target_repo": "org/repo",
        "status": "dormant", "death_reason": "insufficient-impact",
        "revive_on": ["new-reach"],
    })
    (td / "data" / "claims.json").write_text(json.dumps(claims))
    r = py(td, "claims.py", "revive", "auto-revive-1",
           "--trigger", "new-reach", "--why", "test")
    assert r.returncode == 0, r
    admits = [t for t in tasks(td).values() if t.get("type") == "admit"]
    assert len(admits) == 1 and "- auto-revive-1" in admits[0]["prompt"]
    print("OK  claims.py spotted writes auto-enqueue/refresh admission")


def test_spotted_deferred_during_audit(td):
    r = py(td, "queue.py", "add", "audit-active", "--type", "audit",
           "--titre", "active audit", "--prompt", "active audit")
    assert r.returncode == 0, r
    r = py(td, "claims.py", "add", "deferred-claim", "--target", "org/repo")
    assert r.returncode == 0, r
    assert not any(t.get("type") == "admit" for t in tasks(td).values())
    r = py(td, "queue.py", "done", "audit-active", "--resultat", "done")
    assert r.returncode == 0, r
    admits = [t for t in tasks(td).values() if t.get("type") == "admit"]
    assert len(admits) == 1 and "- deferred-claim" in admits[0]["prompt"], admits
    print("OK  claims.py defers admission while an audit task is active")


def test_example_config_startup(td):
    import yaml
    cfg = yaml.safe_load((td / "harness.yaml").read_text())
    lanes = cfg.get("lanes") or {}
    for lane in ("r0", "r1", "ce"):
        assert lane in lanes, lanes
        assert lanes[lane].get("paused") is True, lanes[lane]
    assert cfg.get("post_hooks") == [], cfg.get("post_hooks")
    raw = (td / "harness" / "config.example.yaml").read_text()
    assert "# opencode:" in raw and "[opencode, acp]" in raw, raw
    assert "git config galinette.trustRemote true" in raw
    print("OK  example config defines r0/r1/ce, local post_hooks [], opencode snippet")


def test_programs_validate(td):
    import yaml
    prof = td / "data" / "programs"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "ghsa.yaml").write_text(yaml.safe_dump({
        "id": "ghsa", "label": "Example", "repos": ["org/repo"],
        "threat_model": {"recognized": ["network peer"],
                         "excluded": ["self-DoS"], "notes": "example"},
        "wontfix_classes": [{"id": "self-dos", "match": "self-DoS",
                             "verdict": "wontfix", "evidence": ["https://example.test/a"]}],
        "repro_hints": [],
    }), encoding="utf-8")
    r = py(td, "programs.py", "validate")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK" in r.stdout, r.stdout

    (prof / "legacy.yaml").write_text(
        "id: legacy\nthreat_model: legacy string\n", encoding="utf-8")
    r = py(td, "programs.py", "validate")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "legacy threat_model string" in r.stdout, r.stdout
    (prof / "legacy.yaml").unlink()

    (prof / "bad.yaml").write_text(
        "id: wrong\nthreat_model: [bad]\nh1_weakness_dropdown: [79]\n",
        encoding="utf-8")
    r = py(td, "programs.py", "validate")
    assert r.returncode != 0 and "ERROR" in r.stdout, r.stdout + r.stderr
    print("OK  programs.py validate checks profiles and warns on legacy shape")


def test_report_lint_agent_paths(td):
    import zipfile
    (td / "harness.yaml").write_text(
        "programs: {internal: Internal}\n"
        "program_prefixes: {app: internal}\n"
        "program_default: internal\n"
        "program_meta:\n"
        "  internal:\n"
        "    report_file: report.md\n"
        "    sections: [Summary, Steps to reproduce, Impact]\n"
        "    cwe_check: true\n"
        "    zip_required: true\n"
        "runtimes:\n"
        "  opencode: {cmd: [opencode, acp], model_flag: false}\n",
        encoding="utf-8")
    r = py(td, "findings.py", "add", "app-agent-lint", "--program", "internal",
           "--status", "candidat", "author=test")
    assert r.returncode == 0, r
    d = td / "private-reports" / "app-agent-lint"
    d.mkdir(parents=True, exist_ok=True)
    draft = d / "report.md"
    base = (
        "<!-- author: test -->\n<!-- llm-policy: none -->\n\n"
        "## Summary\n\nA summary.\n\n"
        "## Steps to reproduce\n\nStep one.\n\n"
        "## Weakness\n\nCWE-200 exposure.\n\n"
        "## Impact\n\nAn impact.\n")
    draft.write_text(base, encoding="utf-8")
    with zipfile.ZipFile(d / "app-agent-lint-repro.zip", "w") as z:
        z.writestr("poc.sh",
                   "#!/bin/sh\n"
                   "# workspace /tmp/opencode/sk\n"
                   "# mirror https://example.com/opencode\n"
                   "echo ok\n")
    r = py(td, "report-lint.py", "app-agent-lint")
    out = r.stdout + r.stderr
    assert r.returncode == 0 and "0 FAIL" in out, out
    assert "runtimes.opencode" not in out, out

    draft.write_text(base + "\nGenerated by opencode.\n", encoding="utf-8")
    r = py(td, "report-lint.py", "app-agent-lint")
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert 'agent name "opencode"' in out and "source: runtimes.opencode" in out, out
    print("OK  report-lint ignores runtime names in paths/URLs and prints label source")


def test_status_progress(td):
    from datetime import datetime, timedelta, timezone
    import time
    r = py(td, "queue.py", "add", "prog-1", "--titre", "progress",
           "--prompt", "work", "--lane", "r1")
    assert r.returncode == 0, r
    qpath = td / "data" / "queue.json"
    q = json.loads(qpath.read_text())
    t = next(x for x in q["tasks"] if x["id"] == "prog-1")
    t["statut"] = "en_cours"
    t["owner"] = "worker:r1"
    t["updated_at"] = (datetime.now(timezone.utc) - timedelta(seconds=125)
                       ).isoformat().replace("+00:00", "Z")
    qpath.write_text(json.dumps(q), encoding="utf-8")
    rundir = td / "data" / "runs" / "acp" / "prog-1-a1"
    rundir.mkdir(parents=True, exist_ok=True)
    act = rundir / "activity.log"
    act.write_text("10:34:28 TOOL  [execute] shell\n", encoding="utf-8")
    old = time.time() - 7
    os.utime(act, (old, old))
    r = run(td, ["bash", "harness/scripts/usine-acp.sh", "status"])
    assert r.returncode == 0, (r.stdout, r.stderr)
    out = r.stdout + r.stderr
    assert "task prog-1" in out and "2m" in out, out
    assert "last activity" in out and "TOOL" in out, out
    print("OK  usine-acp.sh status shows active task elapsed time and last activity")


def test_feedback_legacy_store(td):
    store = td / "data" / "harness-feedback.json"
    store.write_text(json.dumps({"version": 1, "entries": [{
        "id": "fbd-20260101-001", "created_at": "2026-01-01T00:00:00Z",
        "author": "test", "source": "", "category": "outil",
        "observation": "legacy category entry", "proposed_change": "",
        "status": "adopted", "decision": "done", "decided_at": None,
    }]}), encoding="utf-8")
    r = py(td, "feedback.py", "list", "--status", "adopted")
    assert r.returncode == 0 and "fbd-20260101-001" in r.stdout, r
    r = py(td, "feedback.py", "validate")
    assert r.returncode != 0 and "decided_at" in (r.stdout + r.stderr), r
    assert py(td, "feedback.py", "repair").returncode == 0
    r = py(td, "feedback.py", "validate")
    assert r.returncode == 0, r
    print("OK  feedback.py lists legacy categories and repairs decided_at")


def main():
    tests = [
        test_interactive_config,
        test_ce_add_collision,
        test_stale_task_cleanup,
        test_import_task_generation,
        test_report_lint_report_path,
        test_spotted_add_auto_admission,
        test_spotted_deferred_during_audit,
        test_feedback_legacy_store,
        test_example_config_startup,
        test_programs_validate,
        test_report_lint_agent_paths,
        test_status_progress,
        test_usine_interactive_preflight,
        test_usine_lane_watch,
    ]
    for fn in tests:
        with tempfile.TemporaryDirectory(prefix="galinette-test-") as d:
            td = Path(d)
            make_repo(td)
            fn(td)
    print("all friction regression tests passed")


if __name__ == "__main__":
    main()
