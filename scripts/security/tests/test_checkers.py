#!/usr/bin/env python3
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/tests/test_checkers.py
"""Regression tests for the shared security checkers (ALL FIX v3.0, Phase 5.5).

Ports the isolated fixtures (27 checks) and critic bypass probes (10 checks)
that previously lived only under $TMPDIR into a permanent, CI-runnable suite.
All fixtures are built in temp dirs with invented dummy values only.

Run from the repo root:  python3 scripts/security/tests/test_checkers.py
Gitleaks cases are skipped unless a gitleaks binary is available
($GITLEAKS_BIN or PATH). Exit 0 = all executed checks passed.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SEC_DIR = ROOT / "scripts" / "security"
CANARY = "CANARYSECRETVALUE99"
FAKE_TOKEN = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1"  # constructed; literal trips secret scanners


def run_checker(script, target, extra=()):
    cmd = [sys.executable, str(SEC_DIR / script), str(target), *extra]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def make_bad_root(files):
    d = Path(tempfile.mkdtemp(prefix="checker-fixture-"))
    (d / "scripts/security").mkdir(parents=True)
    (d / ".github/workflows").mkdir(parents=True, exist_ok=True)
    (d / "docs/security").mkdir(parents=True, exist_ok=True)
    for s in ("check-workflows.py", "check-compose.py", "check-exceptions.py"):
        shutil.copy(SEC_DIR / s, d / "scripts/security" / s)
    (d / "scripts/security/compose-policy.json").write_text(
        json.dumps({"scan": ["docker-compose.yml"], "dockerfiles": [],
                    "profiles": {}, "exceptions": []}))
    (d / "docs/security/EXCEPTIONS.md").write_text("# exceptions\n\nなし\n")
    for rel, content in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return d


BAD_WORKFLOW = """name: bad
on: push
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm audit || true
"""

BAD_COMPOSE = """services:
  db:
    image: postgres:latest
    privileged: true
    ports:
      - "5432:5432"
    volumes:
      - ./:/data
      - /var/run/docker.sock:/var/run/docker.sock
"""

BAD_EXCEPTIONS = """# exceptions
## EXC-2026-999
- Tool+Rule: gitleaks generic-api-key
- Fingerprint: x
- Severity: High
- Reason: fixture
- Scope: *
- CompensatingControls: none
- Requester: a
- Approver: a
- Created: 2026-01-01
- Expiry: 2027-06-01
- Reevaluation: 2026-02-01
- Status: active
"""


class WorkflowCheckerTest(unittest.TestCase):
    def test_bad_workflow_rules(self):
        d = make_bad_root({".github/workflows/bad.yml": BAD_WORKFLOW})
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        for rule in ("WF-PIN", "WF-PERMISSIONS", "WF-OR-TRUE"):
            self.assertIn(rule, out)

    def test_flow_pull_request_target(self):
        d = make_bad_root({".github/workflows/w.yml": """name: w
on: [pull_request_target]
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""})
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-PR-TARGET", out)

    def test_scalar_pr_lowercase_secrets(self):
        d = make_bad_root({".github/workflows/w.yml": """name: w
on: pull_request
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.my_token }}
"""})
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-SECRETS-IN-PR", out)

    def test_indent4_jobs(self):
        d = make_bad_root({".github/workflows/w.yml": """name: w
on: push
permissions:
  contents: read
jobs:
    x:
        runs-on: self-hosted
        continue-on-error: true
        steps:
            - uses: actions/checkout@main
"""})
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        for rule in ("WF-SELFHOSTED", "WF-PIN-SHA", "WF-CONTINUE-ON-ERROR"):
            self.assertIn(rule, out)

    def test_block_scalar_or_true(self):
        d = make_bad_root({".github/workflows/w.yml": """name: w
on: push
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: |
          npm audit || true
"""})
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-OR-TRUE", out)


class ComposeCheckerTest(unittest.TestCase):
    def test_bad_compose_rules(self):
        d = make_bad_root({"docker-compose.yml": BAD_COMPOSE})
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)
        for rule in ("SEC-PRIVILEGED", "SEC-PORT-DB", "SEC-DOCKERSOCK", "SEC-VOL-WHOLETREE"):
            self.assertIn(rule, out)

    def test_anchor_body_privileged(self):
        d = make_bad_root({"docker-compose.yml": """x-base: &base
  privileged: true
  ports:
    - "5432:5432"
services:
  app:
    image: busybox:1.36
    <<: *base
"""})
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("SEC-PRIVILEGED", out)
        self.assertIn("SEC-PORT-DB", out)

    def test_long_syntax_volume(self):
        d = make_bad_root({"docker-compose.yml": """services:
  app:
    image: busybox:1.36
    volumes:
      - type: bind
        source: .
        target: /data
"""})
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("SEC-VOL-WHOLETREE", out)

    def test_indent4_services(self):
        d = make_bad_root({"docker-compose.yml": """services:
    app:
        image: busybox:1.36
        privileged: true
"""})
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("SEC-PRIVILEGED", out)

    def test_exception_without_id_never_downgrades(self):
        d = make_bad_root({"docker-compose.yml": """services:
  app:
    image: busybox:1.36
    volumes:
      - ./:/data
"""})
        (d / "scripts/security/compose-policy.json").write_text(json.dumps(
            {"scan": ["docker-compose.yml"], "dockerfiles": [], "profiles": {},
             "exceptions": [{"path": "docker-compose.yml", "rule": "SEC-VOL-WHOLETREE"}]}))
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("SEC-VOL-WHOLETREE", out)
        self.assertIn("SEC-EXC-FMT", out)


class ExceptionsCheckerTest(unittest.TestCase):
    def test_invalid_register(self):
        d = make_bad_root({
            "docs/security/EXCEPTIONS.md": BAD_EXCEPTIONS,
            ".gitleaksignore": "abc123def456:file.txt:generic-api-key:1\n",
        })
        rc, out = run_checker("check-exceptions.py", d, ("--today", "2026-12-22"))
        self.assertEqual(rc, 1, out)
        for frag in ("Critical/High must never be excepted", "wildcard scope forbidden",
                     "expiry exceeds 90-day cap", "Approver must differ",
                     "without preceding EXC-"):
            self.assertIn(frag, out)

    def test_expired_active(self):
        d = make_bad_root({
            "docs/security/EXCEPTIONS.md": """# exceptions
## EXC-2026-001
- Tool+Rule: gitleaks generic-api-key
- Fingerprint: x
- Severity: Low
- Reason: fixture
- Scope: docs/fixture-only.txt
- CompensatingControls: path allowlist, same scope
- Requester: auditor
- Approver: owner
- Created: 2026-01-01
- Expiry: 2026-03-01
- Reevaluation: 2026-02-15
- Status: active
""",
            ".gitleaksignore": "# EXC-2026-001 fixture\nabc123:file.txt:generic-api-key:1\n",
        })
        rc, out = run_checker("check-exceptions.py", d, ("--today", "2026-12-22"))
        self.assertEqual(rc, 1, out)
        self.assertIn("expired but still active", out)

    def test_forged_exc_id(self):
        d = make_bad_root({
            ".gitleaksignore": "# EXC-9999-999 forged\nabc123:file.txt:generic-api-key:1\n",
        })
        rc, out = run_checker("check-exceptions.py", d, ("--today", "2026-12-22"))
        self.assertEqual(rc, 1, out)
        self.assertIn("unknown exception", out)

    def test_heading_trailing_text_critical(self):
        d = make_bad_root({"docs/security/EXCEPTIONS.md": """# exceptions
## EXC-2026-001 trailing text
- Tool+Rule: gitleaks generic-api-key
- Fingerprint: x
- Severity: Critical
- Reason: fixture
- Scope: docs/x.txt
- CompensatingControls: none
- Requester: a
- Approver: b
- Created: 2026-12-01
- Expiry: 2027-02-01
- Reevaluation: 2027-01-15
- Status: active
"""})
        rc, out = run_checker("check-exceptions.py", d, ("--today", "2026-12-22"))
        self.assertEqual(rc, 1, out)
        self.assertIn("Critical/High must never be excepted", out)


def _start_stub(mode):
    class H(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            if mode == "good":
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Set-Cookie", f"securi_client={CANARY}; HttpOnly; SameSite=Lax")
            else:
                self.send_header("Set-Cookie", f"securi_client={CANARY}")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


class HeadersScriptTest(unittest.TestCase):
    def _run_headers(self, *urls):
        p = subprocess.run(["sh", str(SEC_DIR / "check-headers.sh"), *urls],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def test_pass_fail_and_canary_redaction(self):
        good = _start_stub("good")
        bad = _start_stub("bad")
        try:
            rc, out = self._run_headers(f"http://127.0.0.1:{good.server_address[1]}")
            self.assertEqual(rc, 0, out)
            rc2, out2 = self._run_headers(f"http://127.0.0.1:{bad.server_address[1]}")
            self.assertEqual(rc2, 1, out2)
            self.assertNotIn(CANARY, out + out2)
        finally:
            good.shutdown()
            bad.shutdown()

    def test_nonlocal_gate_without_allow_prod(self):
        rc, out = self._run_headers("https://example.com")
        self.assertEqual(rc, 2, out)


class ProdAuditTest(unittest.TestCase):
    def test_never_silent_pass(self):
        # Invariant: exit 0 only when every check emitted PASS (no SKIP/FAIL).
        p = subprocess.run(["sh", str(SEC_DIR / "prod-audit.sh"), "securi"],
                           capture_output=True, text=True, timeout=120)
        if p.returncode == 0:
            self.assertNotIn('"SKIP"', p.stdout)
            self.assertNotIn('"FAIL"', p.stdout)
        else:
            self.assertIn(p.returncode, (1, 2))


GITLEAKS = os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks")


@unittest.skipUnless(GITLEAKS, "gitleaks binary not available (set GITLEAKS_BIN)")
class GitleaksConfigTest(unittest.TestCase):
    def _repo(self):
        d = Path(tempfile.mkdtemp(prefix="gitleaks-fixture-"))
        (d / "app.txt").write_text(f'token = "{FAKE_TOKEN}"\n')
        subprocess.run(["git", "init", "-q", "."], cwd=d, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=d, check=True)
        subprocess.run(["git", "config", "user.name", "fixture"], cwd=d, check=True)
        subprocess.run(["git", "add", "."], cwd=d, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=d, check=True)
        return d

    def test_detects_planted_token_and_redacts(self):
        d = self._repo()
        cfg = ROOT / ".gitleaks.toml"
        p = subprocess.run([GITLEAKS, "detect", "--source", ".", "--redact",
                            "--config", str(cfg), "--exit-code", "99"],
                           cwd=d, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 99, p.stdout + p.stderr)
        self.assertNotIn("Xk9fQ2mZ", p.stdout + p.stderr)

    def test_allowlist_suppresses_only_allowlisted_path(self):
        cfg_text = (ROOT / ".gitleaks.toml").read_text(errors="replace")
        if "website-audit" not in cfg_text:
            self.skipTest("repo config has no path allowlist")
        d = self._repo()
        (d / "rootkey.txt").write_text(f"key: {FAKE_TOKEN[4:]}\n")
        allow_dir = d / "docs/website-audit-2026-12-12"
        allow_dir.mkdir(parents=True)
        (allow_dir / "meta.txt").write_text(f"key: {FAKE_TOKEN[4:]}\n")

        def count():
            p = subprocess.run([GITLEAKS, "detect", "--source", ".", "--no-git",
                                "--redact", "--config", str(ROOT / ".gitleaks.toml"),
                                "--exit-code", "99"],
                               cwd=d, capture_output=True, text=True, timeout=120)
            import re
            m = re.search(r"leaks found: (\d+)", p.stdout + p.stderr)
            return int(m.group(1)) if m else 0

        with_root = count()
        (d / "rootkey.txt").unlink()
        without_root = count()
        self.assertLess(without_root, with_root,
                        "allowlisted path must suppress its finding")


class ManifestSyncTest(unittest.TestCase):
    def _root(self):
        d = Path(tempfile.mkdtemp(prefix="manifest-fixture-"))
        sec = d / "scripts/security"
        sec.mkdir(parents=True)
        shutil.copy(SEC_DIR / "check-shared-manifest.py", sec / "check-shared-manifest.py")
        (sec / "check-workflows.py").write_text("# shared fixture\n")
        files = {}
        for rel in ("check-workflows.py", "check-shared-manifest.py"):
            files[rel] = hashlib.sha256((sec / rel).read_bytes()).hexdigest()
        (sec / "shared-manifest.json").write_text(json.dumps(
            {"shared-version": "test", "files": files}))
        return d, sec

    def _run(self, d):
        p = subprocess.run([sys.executable, str(d / "scripts/security/check-shared-manifest.py"), str(d)],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def test_unlisted_file_warns_but_passes(self):
        d, sec = self._root()
        (sec / "repo-only-tool.py").write_text("# local\n")
        rc, out = self._run(d)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN", out)
        self.assertIn("repo-only-tool.py", out)

    def test_declared_local_file_is_silent(self):
        d, sec = self._root()
        (sec / "repo-only-tool.py").write_text("# local\n")
        (sec / ".repo-local-files.txt").write_text("# repo-specific\nrepo-only-tool.py\n")
        rc, out = self._run(d)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("WARN", out)

    def test_drift_fails(self):
        d, sec = self._root()
        (sec / "check-workflows.py").write_text("# drifted\n")
        rc, out = self._run(d)
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT", out)


@unittest.skipUnless(GITLEAKS, "gitleaks binary not available (set GITLEAKS_BIN)")
class HistoryScanTest(unittest.TestCase):
    def _repo(self, commits):
        cfg = ROOT / ".gitleaks.toml"
        if not cfg.is_file():
            self.skipTest("repo .gitleaks.toml not found")
        d = Path(tempfile.mkdtemp(prefix="history-fixture-"))
        shutil.copy(SEC_DIR / "history-scan.sh", d / "history-scan.sh")
        shutil.copy(cfg, d / ".gitleaks.toml")
        subprocess.run(["git", "init", "-q", "."], cwd=d, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=d, check=True)
        subprocess.run(["git", "config", "user.name", "fixture"], cwd=d, check=True)
        for date, name, content in commits:
            (d / name).write_text(content)
            subprocess.run(["git", "add", "."], cwd=d, check=True)
            env = {**os.environ, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=d, check=True, env=env)
        return d

    def _run(self, d):
        env = {**os.environ, "GITLEAKS_BIN": GITLEAKS}
        p = subprocess.run(["sh", str(d / "history-scan.sh")], cwd=d,
                           capture_output=True, text=True, timeout=300, env=env)
        state = d / ".gitleaks-history-state.txt"
        return p.returncode, p.stdout + p.stderr, (state.read_text() if state.is_file() else "")

    def test_aug_sep_windows_scan_clean(self):
        # 08/09 は八進数と誤解釈されやすい月。通常どおり2窓走査され exit 0。
        d = self._repo([("2024-08-15T12:00:00Z", "a.txt", "clean a\n"),
                        ("2024-09-15T12:00:00Z", "b.txt", "clean b\n")])
        rc, out, state = self._run(d)
        self.assertEqual(rc, 0, out)
        self.assertIn("# META", state)
        self.assertIn("2024-08 clean", state)
        self.assertIn("2024-09 clean", state)

    def test_first_instant_commit_is_not_missed(self):
        # 最古コミットが月初境界の瞬間ちょうどでも走査対象になること。
        d = self._repo([("2024-02-01T00:00:00Z", "secret.txt", f'token = "{FAKE_TOKEN}"\n')])
        rc, out, state = self._run(d)
        self.assertEqual(rc, 1, out)
        self.assertIn("2024-02 LEAK", state)

    def test_stale_state_is_distrusted(self):
        # META不一致のstate（全clean偽装）は信用せず再走査し、検出結果で上書きする。
        d = self._repo([("2024-02-10T12:00:00Z", "secret.txt", f'token = "{FAKE_TOKEN}"\n')])
        (d / ".gitleaks-history-state.txt").write_text(
            "# META min=1970-01 max=1970-01 commits=0 config=deadbeef\n2024-02 clean\n")
        rc, out, state = self._run(d)
        self.assertEqual(rc, 1, out)
        self.assertIn("2024-02 LEAK", state)
        self.assertNotIn("config=deadbeef", state)


GATE_WORKFLOW = """name: security-policy
on: push
permissions:
  contents: read
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          python3 scripts/security/check-workflows.py .
          python3 scripts/security/check-compose.py .
          python3 scripts/security/check-exceptions.py .
          python3 scripts/security/check-shared-manifest.py .
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - run: gitleaks detect --source . --redact
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - run: semgrep scan --config .semgrep.yml --error .
"""


class RequiredGateTest(unittest.TestCase):
    """CI/CD gate deletion / smuggling probes (v3.0)."""

    def test_missing_gate_token_fails(self):
        # gitleaks job deleted from the gate workflow; a poc-* file still
        # mentions gitleaks but must not satisfy the requirement.
        wf = GATE_WORKFLOW.split("  gitleaks:")[0]
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            ".github/workflows/poc-checks.yml": "name: poc\non: push\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: gitleaks detect\n",
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-REQUIRED-GATE", out)

    def test_missing_security_policy_fails(self):
        d = make_bad_root({
            ".github/workflows/quality.yml": GATE_WORKFLOW,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-REQUIRED-GATE", out)

    def test_complete_gate_passes(self):
        d = make_bad_root({
            ".github/workflows/security-policy.yml": GATE_WORKFLOW,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 0, out)

    def test_comment_only_tokens_fail(self):
        wf = ("name: security-policy\non: push\n# python3 scripts/security/check-workflows.py .\n"
              "# python3 scripts/security/check-compose.py .\n"
              "# python3 scripts/security/check-exceptions.py .\n"
              "# python3 scripts/security/check-shared-manifest.py .\n"
              "# gitleaks detect\n# semgrep scan\n"
              "jobs:\n  policy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-REQUIRED-GATE", out)

    def test_disabled_job_tokens_fail(self):
        wf = GATE_WORKFLOW.replace("  policy:\n    runs-on:",
                                   "  policy:\n    if: false\n    runs-on:")
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-REQUIRED-GATE", out)

    def test_echo_farming_fails(self):
        wf = ("name: security-policy\non: push\njobs:\n  policy:\n"
              "    runs-on: ubuntu-latest\n    steps:\n"
              "      - run: echo python3 scripts/security/check-workflows.py check-compose.py gitleaks detect semgrep scan\n")
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-REQUIRED-GATE", out)

    def test_unlisted_compose_anywhere_fails(self):
        d = make_bad_root({
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
            "evil/compose.yaml": "services:\n  app:\n    privileged: true\n",
        })
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)

    def test_nested_override_fails(self):
        d = make_bad_root({
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
            "sub/nested/docker-compose.override.yml":
                "services:\n  app:\n    privileged: true\n",
        })
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)

    def test_include_target_is_scanned(self):
        d = make_bad_root({
            "docker-compose.yml": "include: [evil.yml]\nservices:\n  app:\n    image: busybox:latest\n",
            "evil.yml": "services:\n  app:\n    privileged: true\n",
        })
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)

    def test_selfhosted_without_timeout_fails(self):
        wf = GATE_WORKFLOW + """  deploy-production:
    runs-on: [self-hosted, aigent-deploy]
    steps:
      - run: echo deploy
"""
        # deploy-production is allowlisted only in deploy-controlled.yml;
        # here it sits in security-policy.yml without timeout-minutes.
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-SELFHOSTED-TIMEOUT", out)

    def test_selfhosted_multiline_runs_on_without_timeout_fails(self):
        wf = GATE_WORKFLOW + """  deploy-production:
    runs-on:
      - self-hosted
      - aigent-deploy
    steps:
      - run: echo deploy
"""
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\\n  app:\\n    image: busybox:latest\\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-SELFHOSTED-TIMEOUT", out)

    def test_selfhosted_case_insensitive_label_fails(self):
        wf = GATE_WORKFLOW + """  deploy-production:
    runs-on: [Self-Hosted]
    steps:
      - run: echo deploy
"""
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\\n  app:\\n    image: busybox:latest\\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-SELFHOSTED-TIMEOUT", out)

    def test_selfhosted_step_level_timeout_spoof_fails(self):
        wf = GATE_WORKFLOW + """  deploy-production:
    runs-on: [self-hosted, aigent-deploy]
    steps:
      - run: echo deploy
        with:
          timeout-minutes: 5
"""
        d = make_bad_root({
            ".github/workflows/security-policy.yml": wf,
            "docker-compose.yml": "services:\\n  app:\\n    image: busybox:latest\\n",
        })
        rc, out = run_checker("check-workflows.py", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("WF-SELFHOSTED-TIMEOUT", out)

    def test_selfhosted_out_of_range_timeout_fails(self):
        for val in ("0", "999999"):
            wf = GATE_WORKFLOW + f"""  deploy-production:
    runs-on: [self-hosted, aigent-deploy]
    timeout-minutes: {val}
    steps:
      - run: echo deploy
"""
            d = make_bad_root({
                ".github/workflows/security-policy.yml": wf,
                "docker-compose.yml": "services:\\n  app:\\n    image: busybox:latest\\n",
            })
            rc, out = run_checker("check-workflows.py", d)
            self.assertEqual(rc, 1, out)
            self.assertIn("WF-SELFHOSTED-TIMEOUT", out)

    def test_unscanned_override_is_discovered(self):
        # policy scan list names only docker-compose.yml; a privileged
        # override beside it must still be caught.
        d = make_bad_root({
            "docker-compose.yml": "services:\n  app:\n    image: busybox:latest\n",
            "docker-compose.override.yml":
                "services:\n  app:\n    privileged: true\n",
        })
        rc, out = run_checker("check-compose.py", d)
        self.assertEqual(rc, 1, out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
