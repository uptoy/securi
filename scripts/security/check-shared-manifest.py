#!/usr/bin/env python3
# shared-version: 2026-12-22.1
# shared-source: securi:scripts/security/check-shared-manifest.py
"""Verify shared security scripts match the manifest (drift detection).

The shared scripts are copied byte-identical into securi, aigent-ace-demo
and aigent-ace-theme. scripts/security/shared-manifest.json (shipped with
them) pins the sha256 of every shared file. Drift of a listed file fails
here, and files present under scripts/security/ but unlisted are reported
as WARN (repo-specific files are declared via .repo-local-files.txt).
Limit: a coordinated edit of a file AND the manifest passes by
construction -- git review of manifest changes remains the backstop.
Update procedure: edit the canonical file under securi/, re-copy to the
other repos, regenerate the manifest hashes, commit all together.
Exit 0 = in sync (WARNs allowed), 1 = drift/missing, 2 = manifest missing/invalid.
"""
import hashlib
import json
import sys
from pathlib import Path


def main(argv):
    root = Path(argv[0]) if argv else Path(__file__).resolve().parents[2]
    sec = root / "scripts" / "security"
    manifest_path = sec / "shared-manifest.json"
    if not manifest_path.is_file():
        print(f"check-shared-manifest: manifest not found: {manifest_path}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(manifest_path.read_text())
    except Exception as ex:
        print(f"check-shared-manifest: invalid manifest JSON: {ex}", file=sys.stderr)
        return 2
    files = manifest.get("files", {})
    if not files:
        print("check-shared-manifest: manifest lists no files", file=sys.stderr)
        return 2
    problems = 0
    for rel, expected in sorted(files.items()):
        p = sec / rel
        if not p.is_file():
            print(f"{p}: MISSING (listed in shared-manifest.json)")
            problems += 1
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != expected:
            print(f"{p}: DRIFT (sha256 differs from shared-manifest.json; "
                  f"expected {expected[:12]}…, got {actual[:12]}…)")
            problems += 1
    local_allow = set()
    allow_path = sec / ".repo-local-files.txt"
    if allow_path.is_file():
        for line in allow_path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                local_allow.add(line)
    warnings = 0
    for p in sorted(sec.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(sec).as_posix()
        if rel in files or rel in local_allow:
            continue
        if rel in ("shared-manifest.json", ".repo-local-files.txt"):
            continue
        print(f"{p}: WARN (not listed in shared-manifest.json; "
              f"add to manifest or declare in .repo-local-files.txt)")
        warnings += 1
    print(f"check-shared-manifest: {problems} problem(s), {warnings} unlisted-warn(s), "
          f"{len(files)} file(s), shared-version {manifest.get('shared-version', '?')}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
