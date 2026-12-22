#!/usr/bin/env python3
"""Local GitHub Actions usage watchdog (runs on the dev Mac, not on GitHub).

Why local: the in-Actions usage-check workflow cannot run while the free
quota / spending limit is exhausted. This script uses the locally
authenticated `gh` CLI to sum hosted job-minutes over the last 30 days for
each repo, writes a heartbeat + history log, and notifies when the run-rate
threatens the account-wide free allowance (2000 min/month).

Schedule via launchd (see com.github.aigent.actions-usage.plist template).
Exit 0 = measured ok (warnings may still be printed/notified);
exit 1 = measurement itself failed for at least one repo.
"""
import json
import math
import os
import pathlib
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone

REPOS = [r for r in os.environ.get(
    "ACTIONS_REPOS", "uptoy/securi,uptoy/aigent-ace-demo,uptoy/aigent-ace-theme"
).split(",") if r.strip()]
TOTAL_WARN = int(os.environ.get("ACTIONS_USAGE_TOTAL_WARN", "1600"))
REPO_WARN = int(os.environ.get("ACTIONS_USAGE_REPO_WARN", "1200"))
STATE_DIR = pathlib.Path.home() / ".cache" / "aigent-actions-usage"
FMT = "%Y-%m-%dT%H:%M:%SZ"


def gh_api(path):
    gh = shutil.which("gh") or "/opt/homebrew/bin/gh"
    r = subprocess.run([gh, "api", path], capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"gh api {path} failed: {r.stderr.strip()[:200]}")
    return json.loads(r.stdout)


def repo_minutes(repo, cutoff):
    total = 0.0
    runs_seen = 0
    truncated = False
    for page in range(1, 11):
        data = gh_api(f"repos/{repo}/actions/runs?per_page=100&page={page}")
        runs = data.get("workflow_runs") or []
        if not runs:
            break
        if page == 10 and len(runs) == 100:
            truncated = True
        stop = False
        for run in runs:
            created = datetime.strptime(run["created_at"], FMT).replace(tzinfo=timezone.utc)
            if created < cutoff:
                stop = True
                break
            runs_seen += 1
            jobs = gh_api(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")
            if (jobs.get("total_count") or 0) > len(jobs.get("jobs") or []):
                truncated = True
            for job in jobs.get("jobs") or []:
                if "self-hosted" in str(job.get("labels")):
                    continue
                s, c = job.get("started_at"), job.get("completed_at")
                if s and c:
                    total += max(1, math.ceil((datetime.strptime(c, FMT) - datetime.strptime(s, FMT)).total_seconds() / 60))
        if stop:
            break
    return runs_seen, total, truncated


def notify(msg):
    print(msg)
    if sys.platform == "darwin" and shutil.which("osascript"):
        subprocess.run(["osascript", "-e",
                        f'display notification {json.dumps(msg)} with title "Actions usage watchdog"'],
                       capture_output=True, timeout=30)


def main():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    heartbeat = STATE_DIR / "last-run.json"
    now = datetime.now(timezone.utc)
    stale_warning = None
    if heartbeat.is_file():
        try:
            _hb = json.loads(heartbeat.read_text())
            prev = datetime.fromisoformat(_hb.get("last_success_ts") or _hb["ts"])
            if (now - prev).days > 10:
                stale_warning = f"usage monitor heartbeat stale: last run {(now-prev).days}d ago"
        except Exception:
            pass
    cutoff = now - timedelta(days=30)
    per_repo = {}
    failures = []
    for repo in REPOS:
        try:
            n, mins, trunc = repo_minutes(repo, cutoff)
            per_repo[repo] = (n, mins)
            if trunc:
                failures.append(repo + " (truncated)")
            print(f"{repo}: runs_30d={n} hosted_minutes_30d={mins:.0f} truncated={trunc}")
        except Exception as e:
            failures.append(repo)
            print(f"{repo}: MEASUREMENT FAILED: {e}", file=sys.stderr)
    total = sum(m for _, m in per_repo.values())
    print(f"TOTAL hosted minutes (30d, all repos): {total:.0f} (warn>{TOTAL_WARN}, free allowance 2000/mo account-wide)")
    record = {"ts": now.isoformat(),
              "last_success_ts": now.isoformat() if not failures else (json.loads(heartbeat.read_text()).get("last_success_ts") if heartbeat.is_file() else None),
              "total_minutes_30d": round(total),
              "per_repo": {k: {"runs": v[0], "minutes": round(v[1])} for k, v in per_repo.items()},
              "failures": failures}
    heartbeat.write_text(json.dumps(record, indent=2) + "\n")
    with (STATE_DIR / "history.log").open("a") as f:
        f.write(json.dumps(record) + "\n")
    if stale_warning:
        notify(f"WARNING: {stale_warning}")
    if total > TOTAL_WARN:
        notify(f"WARNING: Actions usage {total:.0f} min/30d exceeds warn threshold {TOTAL_WARN} (free allowance 2000/mo). See CI_COST_OPTIMIZATION.md.")
    for repo, (_, mins) in per_repo.items():
        if mins > REPO_WARN:
            notify(f"WARNING: {repo} at {mins:.0f} min/30d (> {REPO_WARN}).")
    if failures:
        notify(f"WARNING: usage measurement failed for: {', '.join(failures)} (check: gh auth status)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
