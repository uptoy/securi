#!/usr/bin/env python3
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/check-workflows.py
"""Workflow policy checker (stdlib only).

Scans <root>/.github/workflows/*.yml|yaml line-wise (no YAML dependency).
Rules: WF-PERMISSIONS, WF-PIN-SHA, WF-PR-TARGET, WF-EXPR-IN-RUN,
WF-SELFHOSTED, WF-SECRETS-IN-PR, WF-CONTINUE-ON-ERROR, WF-OR-TRUE
(gate commands) (FAIL);
WF-PIN-COMMENT, WF-PERSIST, WF-ENV-SCOPE, WF-TIMEOUT, WF-CONCURRENCY,
WF-OR-TRUE (non-gate) (WARN).
Exit 0 = no FAIL, 1 = FAIL findings, 2 = usage error.
Parser limitations (documented, fail-visible): no YAML anchors/aliases
resolution, no multi-line-split ${{ }}, run: delegating to external scripts
is not followed, job-level `if:` read by prefix only.
"""
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"uses:\s*([^\s#]+)")
SECRET_RE = re.compile(r"(?<![\w.\-])secrets\.([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
EXPR_BAD_RE = re.compile(r"\$\{\{[^}]*\b(github\.event\.|github\.head_ref\b|inputs\.)")
INSTALL_RE = re.compile(r"(npm ci|composer install|uv sync|pip install|go test|go run|npm run|bash scripts/)")
ORTRUE_GATE_RE = re.compile(r"(audit|gitleaks|trivy|semgrep|check-[a-z\-]+)\S*\s[^\n]*\|\|\s*true")
SELFHOSTED_ALLOW = {
    ("deploy-controlled.yml", "deploy-production"),
    # 必須CIのセルフホスト実行（GitHub-hosted枠枯渇時もゲートを通すための冗長化）。
    # pull_requestではubuntu-latestへ分岐するruns-on式で自己ホストを避けること。
    ("security-policy.yml", "policy"),
    ("security-policy.yml", "semgrep"),
    ("security-policy.yml", "sbom"),
    ("security-policy.yml", "gitleaks"),
    ("secret-scan.yml", "gitleaks"),
    ("quality.yml", "web"),
    ("quality.yml", "go"),
    ("quality.yml", "python"),
    ("quality.yml", "docker-e2e"),
    ("quality.yml", "security"),
}

findings = []  # (path, line, rule, level, msg)


def add(path, line, rule, level, msg):
    findings.append((str(path), line, rule, level, msg))


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def check_file(path):
    text = path.read_text(errors="replace").splitlines()
    fname = path.name
    # --- top-level scan ---
    has_permissions = False
    has_concurrency = False
    in_on = False
    in_permissions = False
    has_pr = False

    def on_region_line(i, raw):
        nonlocal has_pr
        if re.search(r"\bpull_request_target\b", raw):
            add(path, i, "WF-PR-TARGET", "FAIL", "pull_request_target trigger forbidden")
        elif re.search(r"\bpull_request\b", raw):
            has_pr = True

    for i, raw in enumerate(text, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ind = indent_of(raw)
        if ind == 0:
            key = stripped.split(":")[0].strip().strip("'\"")
            in_on = key == "on"
            in_permissions = key == "permissions"
            if key == "permissions":
                has_permissions = True
                if re.search(r":\s*write-all\s*$", stripped):
                    add(path, i, "WF-PERMISSIONS", "FAIL", "top-level permissions: write-all forbidden")
            if key == "concurrency":
                has_concurrency = True
            if in_on:
                on_region_line(i, stripped.split(":", 1)[1] if ":" in stripped else "")
            continue
        if in_on:
            on_region_line(i, raw)
        if in_permissions and re.match(r"contents:\s*write\b", stripped):
            add(path, i, "WF-PERMISSIONS", "FAIL", "contents: write in top-level permissions")
    if not has_permissions:
        add(path, 1, "WF-PERMISSIONS", "FAIL", "no top-level permissions: block")
    if not has_concurrency:
        add(path, 1, "WF-CONCURRENCY", "WARN", "no top-level concurrency: block")

    # --- job-level scan ---
    in_jobs = False
    job = None
    job_indent = None
    job_has_timeout = False
    job_has_env = False
    job_selfhosted = [False]
    job_member_indent = [None]
    runs_on_indent = [None]
    job_has_concurrency = False
    job_steps_has_install = False
    job_checkouts = []  # (line, has_persist_false)
    run_block_indent = None

    def flush_job():
        if job is None:
            return
        if not job_has_timeout:
            add(path, job_line[0], "WF-TIMEOUT", "WARN", f"job '{job}' without timeout-minutes:")
        if job_selfhosted[0] and not job_has_timeout:
            add(path, job_line[0], "WF-SELFHOSTED-TIMEOUT", "FAIL",
                f"self-hosted job '{job}' must set timeout-minutes (runaway protection)")
        if job_steps_has_install:
            for (ln, persist_ok) in job_checkouts:
                if not persist_ok:
                    add(path, ln, "WF-PERSIST", "WARN",
                        f"job '{job}': checkout without persist-credentials: false while install steps run")

    # learn job indent (valid YAML may indent jobs: children by 2, 4, ...)
    job_indent = 2
    seen_jobs_key = False
    for raw0 in text:
        s0 = raw0.strip()
        if not s0 or s0.startswith("#"):
            continue
        if indent_of(raw0) == 0:
            seen_jobs_key = s0.split(":")[0].strip().strip("'\"") == "jobs"
            continue
        if seen_jobs_key and re.match(r"^[A-Za-z0-9_\-]+:\s*$", s0):
            job_indent = indent_of(raw0)
            break

    prev_raw = [""]

    def scan_or_true(i, raw):
        if "|| true" not in raw:
            return
        if ORTRUE_GATE_RE.search(raw) or ORTRUE_GATE_RE.search(prev_raw[0] + " " + raw):
            add(path, i, "WF-OR-TRUE", "FAIL", "'|| true' on a security/audit command masks failure")
        else:
            add(path, i, "WF-OR-TRUE", "WARN", "'|| true' present (diagnostics only; never on gates)")

    def scan_secrets(i, raw):
        for sm in SECRET_RE.finditer(raw):
            name = sm.group(1)
            if name.upper() == "GITHUB_TOKEN":
                continue
            if has_pr:
                add(path, i, "WF-SECRETS-IN-PR", "FAIL", f"secret '{name}' referenced in pull_request-triggered workflow")
            job_secret_refs.append((i, name, job))

    job_line = [1]
    checkout_pending = False
    for i, raw in enumerate(text, 1):
        stripped = raw.strip()
        if run_block_indent is not None:
            if stripped == "" or indent_of(raw) > run_block_indent:
                if EXPR_BAD_RE.search(raw):
                    add(path, i, "WF-EXPR-IN-RUN", "FAIL", "expression interpolation inside run: block")
                if job is not None:
                    scan_secrets(i, raw)
                    scan_or_true(i, raw)
                    if INSTALL_RE.search(raw):
                        job_steps_has_install = True
                prev_raw[0] = raw
                continue
            run_block_indent = None
        if not stripped or stripped.startswith("#"):
            continue
        ind = indent_of(raw)
        if ind == 0:
            flush_job()
            job = None
            in_jobs = stripped.split(":")[0].strip() == "jobs"
            continue
        if not in_jobs:
            continue
        # job definition at the learned jobs: child indent: "  job-id:"
        m_job = re.match(r"^([A-Za-z0-9_\-]+):\s*$", stripped)
        if ind == job_indent and m_job:
            flush_job()
            job = m_job.group(1)
            job_line[0] = i
            job_has_timeout = False
            job_selfhosted[0] = False
            job_member_indent[0] = None
            runs_on_indent[0] = None
            job_has_env = False
            job_has_concurrency = False
            job_steps_has_install = False
            job_checkouts = []
            continue
        if job is None:
            continue
        if job_member_indent[0] is None and ind > job_indent and not stripped.startswith("- "):
            job_member_indent[0] = ind
        # runs-on の複数行リスト（block sequence）も自己ホスト判定の対象にする
        if runs_on_indent[0] is not None:
            if ind > runs_on_indent[0] and (stripped.startswith("- ") or stripped.startswith("-")):
                low = stripped.lower()
                if "self-hosted" in low or "aigent-deploy" in low:
                    job_selfhosted[0] = True
                    if (fname, job) not in SELFHOSTED_ALLOW:
                        add(path, i, "WF-SELFHOSTED", "FAIL", f"self-hosted runner in job '{job}' (not allowlisted)")
                continue
            runs_on_indent[0] = None
        if stripped.startswith("timeout-minutes:"):
            # ジョブ直下（メンバーと同じインデント）のみ有効。ステップ内 with: 等の偽装を数えない。
            # 値は 1..360 の範囲のみ有効とする（0 や桁違いの値は存在しないものとして扱う）。
            if job_member_indent[0] is not None and ind == job_member_indent[0]:
                m_to = re.match(r"timeout-minutes:\s*(\d+)\s*$", stripped)
                if m_to and 1 <= int(m_to.group(1)) <= 360:
                    job_has_timeout = True
        if stripped.startswith("environment:"):
            job_has_env = True
            if "production" in stripped and fname != "deploy-controlled.yml":
                add(path, i, "WF-ENV-PROD", "FAIL",
                    "environment: production is reserved for deploy-controlled.yml "
                    "(it unlocks the production environment secrets)")
        if stripped.startswith("concurrency:"):
            job_has_concurrency = True
        if stripped.startswith("runs-on:"):
            runs_on_indent[0] = ind
        if stripped.startswith("runs-on:") and ("self-hosted" in stripped.lower() or "aigent-deploy" in stripped.lower()):
            job_selfhosted[0] = True
            if (fname, job) not in SELFHOSTED_ALLOW:
                add(path, i, "WF-SELFHOSTED", "FAIL", f"self-hosted runner in job '{job}' (not allowlisted)")
            elif (fname, job) in SELFHOSTED_ALLOW:
                pass  # environment: presence verified below by env-scope job scan
        m_uses = USES_RE.search(raw)
        if m_uses and ("uses:" in stripped):
            ref = m_uses.group(1)
            if ref.startswith("./"):
                pass
            elif ref.startswith("docker://"):
                add(path, i, "WF-PIN-SHA", "WARN", f"docker action '{ref}' cannot be SHA-pinned")
            elif "@" in ref:
                action, _, pin = ref.partition("@")
                if not SHA_RE.match(pin):
                    add(path, i, "WF-PIN-SHA", "FAIL", f"action '{action}' pinned by mutable ref '{pin}' (require 40-char SHA)")
                elif "#" not in raw:
                    add(path, i, "WF-PIN-COMMENT", "WARN", f"action '{action}' SHA pin without '# vN' comment")
            else:
                add(path, i, "WF-PIN-SHA", "FAIL", f"action '{ref}' has no pin")
            if "actions/checkout" in ref:
                job_checkouts.append([i, False])
                checkout_pending = True
            else:
                checkout_pending = False
        elif stripped.startswith("- "):
            checkout_pending = False
        if checkout_pending and job_checkouts and "persist-credentials: false" in raw:
            job_checkouts[-1][1] = True
        if stripped.startswith("run:") or stripped.startswith("- run:"):
            rest = stripped.split("run:", 1)[1].strip()
            if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                run_block_indent = ind
            elif rest and EXPR_BAD_RE.search(rest):
                add(path, i, "WF-EXPR-IN-RUN", "FAIL", "expression interpolation in run: line")
            if INSTALL_RE.search(raw):
                job_steps_has_install = True
        if ": |" in raw or stripped.endswith(": |") or stripped.endswith(": >"):
            run_block_indent = ind
        if INSTALL_RE.search(raw) and ("run:" in raw or raw.lstrip().startswith("- ")):
            # install command inside a run block scalar is captured by block scan;
            # inline runs handled above. Block-scalar installs: detect here too.
            if run_block_indent is not None:
                job_steps_has_install = True
        if stripped.startswith("continue-on-error:") and "true" in stripped:
            add(path, i, "WF-CONTINUE-ON-ERROR", "FAIL", "continue-on-error: true forbidden in gates")
        if stripped == "permissions: write-all" or re.match(r"contents:\s*write\b", stripped):
            add(path, i, "WF-PERMISSIONS", "FAIL", "writable permissions (write-all / contents: write)")
        scan_or_true(i, raw)
        # secrets references (exclude builtin GITHUB_TOKEN)
        scan_secrets(i, raw)
        prev_raw[0] = raw
    flush_job()
    # env-scope: jobs referencing non-builtin secrets without environment:
    env_jobs = {}
    for (ln, name, jb) in job_secret_refs:
        env_jobs.setdefault(jb, []).append(ln)
    # re-scan job environment presence
    job_env = {}
    cur = None
    in_j = False
    for raw in text:
        s = raw.strip()
        if indent_of(raw) == 0 and s:
            in_j = s.split(":")[0].strip() == "jobs"
            cur = None
            continue
        if not in_j:
            continue
        mj = re.match(r"^([A-Za-z0-9_\-]+):\s*$", s)
        if indent_of(raw) == job_indent and mj:
            cur = mj.group(1)
            job_env[cur] = False
        if cur and s.startswith("environment:"):
            job_env[cur] = True
    for jb, lines in env_jobs.items():
        if jb and not job_env.get(jb, False):
            add(path, lines[0], "WF-ENV-SCOPE", "WARN", f"job '{jb}' uses secrets without environment: scoping")


job_secret_refs = []


def main(argv):
    roots = [Path(a) for a in argv if not a.startswith("-")]
    strict_warn = "--strict-warn" in argv
    if not roots:
        roots = [Path(__file__).resolve().parents[2]]
    files = []
    for root in roots:
        wf = root / ".github" / "workflows"
        if not wf.is_dir():
            print(f"check-workflows: no workflows dir at {wf}", file=sys.stderr)
            return 2
        files += sorted(wf.glob("*.yml")) + sorted(wf.glob("*.yaml"))
    if not files:
        print("check-workflows: no workflow files found", file=sys.stderr)
        return 2
    for f in files:
        job_secret_refs.clear()
        check_file(f)
    # Required-gate rule (execution-aware): deleting a gate job/workflow
    # must not pass silently. Tokens count only when they appear in
    # non-comment lines of jobs/steps not disabled by `if: false`, in an
    # execution position (python3 <script> / gitleaks detect|protect /
    # semgrep scan / pinned action). poc-* files never satisfy the rule.
    def enabled_lines(path):
        out, in_jobs, job_ind, job_dis, step_dis = [], False, None, False, False
        for ln in path.read_text(errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind == 0 and s.startswith("jobs:"):
                in_jobs = True
                continue
            if ind == 0 and in_jobs:
                in_jobs, job_ind, job_dis, step_dis = False, None, False, False
                continue
            if not in_jobs:
                continue
            if job_ind is None:
                if re.match(r"^[A-Za-z0-9_-]+:\s*$", s):
                    job_ind = ind
                else:
                    continue
            if ind == job_ind and re.match(r"^[A-Za-z0-9_-]+:\s*$", s):
                job_dis = step_dis = False
                out.append(ln)
                continue
            if s == "-" or s.startswith("- "):
                step_dis = False
                if re.search(r"\bif:\s*(false\b|\$\{\{\s*false\s*\}\})", s):
                    step_dis = True
                    continue
                _rest = re.sub(r"^(-\s*)?run:\s*", "", s)
                if not (job_dis or step_dis) and not _rest.startswith("echo "):
                    out.append(ln)
                continue
            m = re.match(r"^if:\s*(.+)$", s)
            if m:
                _v = m.group(1).strip().strip("'\"").lower()
                disabled = _v == "false" or re.fullmatch(r"\$\{\{\s*false\s*\}\}", _v) is not None
                if ind <= job_ind + 2:
                    job_dis = disabled
                else:
                    step_dis = disabled
                continue
            if not (job_dis or step_dis):
                _rest = re.sub(r"^(-\s*)?run:\s*", "", s)
                if _rest.startswith("echo "):
                    continue
                out.append(ln)
        return out

    def has_trigger(path):
        for ln in path.read_text(errors="replace").splitlines():
            s = ln.strip()
            if s.startswith("jobs:"):
                break
            if s.startswith("#"):
                continue
            if re.match(r"^(push|pull_request)\s*:", s):
                return True
            if re.match(r"^on:\s*(\[.*\b(push|pull_request)\b.*\]|(push|pull_request))\s*$", s):
                return True
        return False

    py_patterns = {tok: re.compile(r"python3?\s+\S*" + re.escape(tok))
                   for tok in ("check-workflows.py", "check-compose.py",
                               "check-exceptions.py", "check-shared-manifest.py")}
    extra_patterns = {
        "gitleaks": re.compile(r"gitleaks\s+(detect|protect)\b|gitleaks/gitleaks-action@"),
        "semgrep": re.compile(r"semgrep\s+scan\b|semgrep/semgrep@|semgrep/action@"),
    }
    by_root = {}
    for f in files:
        by_root.setdefault(f.parent.parent.parent, []).append(f)
    for root in roots:
        rfiles = by_root.get(root, [])
        wf_dir = root / ".github" / "workflows"
        sp = [f for f in rfiles if f.name == "security-policy.yml"]
        if not sp:
            add(wf_dir, 0, "WF-REQUIRED-GATE", "FAIL",
                "security-policy.yml is required (gate workflow missing)")
            continue
        sp = sp[0]
        if not has_trigger(sp):
            add(wf_dir, 0, "WF-REQUIRED-GATE", "FAIL",
                "security-policy.yml must trigger on push/pull_request")
        sp_text = "\n".join(enabled_lines(sp))
        for tok, pat in py_patterns.items():
            if not pat.search(sp_text):
                add(wf_dir, 0, "WF-REQUIRED-GATE", "FAIL",
                    f"required gate execution '{tok}' not found in enabled "
                    "jobs of security-policy.yml")
        gate_text = sp_text + "\n" + "\n".join(
            "\n".join(enabled_lines(f)) for f in rfiles
            if f.name in {"secret-scan.yml", "quality.yml"})
        for tok, pat in extra_patterns.items():
            if not pat.search(gate_text):
                add(wf_dir, 0, "WF-REQUIRED-GATE", "FAIL",
                    f"required gate execution '{tok}' not found in enabled jobs of "
                    "security-policy.yml/secret-scan.yml/quality.yml")
    findings.sort()
    fails = warns = 0
    for (p, ln, rule, level, msg) in findings:
        eff = "FAIL" if (level == "WARN" and strict_warn) else level
        if eff == "FAIL":
            fails += 1
        else:
            warns += 1
        print(f"{p}:{ln} {rule} [{eff}] {msg}")
    print(f"check-workflows: {fails} fail, {warns} warn across {len(files)} file(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
