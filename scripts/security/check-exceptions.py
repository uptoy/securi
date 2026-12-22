#!/usr/bin/env python3
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/check-exceptions.py
"""Validate docs/security/EXCEPTIONS.md and .gitleaksignore linkage.

Each exception is a section starting with '## EXC-YYYY-NNN' followed by
'- Key: value' lines. Required keys: Tool+Rule, Fingerprint, Severity,
Reason, Scope, CompensatingControls, Requester, Approver, Created,
Expiry, Reevaluation, Status. Rules: no Critical/High exceptions;
expiry-created <= 90 days; approver != requester; wildcard scope invalid;
expired-but-active invalid. Every non-comment .gitleaksignore fingerprint
line must be preceded (within 3 lines) by a '# EXC-' comment.
Exit 0 pass, 1 violations, 2 usage/missing files. --today YYYY-MM-DD
overrides the date for fixture tests.
"""
import json
import re
import sys
from datetime import date
from pathlib import Path

REQUIRED = ["Tool+Rule", "Fingerprint", "Severity", "Reason", "Scope",
            "CompensatingControls", "Requester", "Approver", "Created",
            "Expiry", "Reevaluation", "Status"]
SEC_RE = re.compile(r"^##\s+(EXC-\d{4}-\d{3})\b")
KV_RE = re.compile(r"^-\s+([A-Za-z\+]+):\s*(.+?)\s*$")


def parse_date(s):
    try:
        y, m, d = (int(x) for x in s.strip().split("-"))
        return date(y, m, d)
    except Exception:
        return None


def main(argv):
    today = date.today()
    args = []
    i = 0
    while i < len(argv):
        if argv[i] == "--today" and i + 1 < len(argv):
            td = parse_date(argv[i + 1])
            if td is None:
                print("check-exceptions: bad --today value", file=sys.stderr)
                return 2
            today = td
            i += 2
        else:
            args.append(argv[i])
            i += 1
    root = Path(args[0]) if args else Path(__file__).resolve().parents[2]
    reg = root / "docs" / "security" / "EXCEPTIONS.md"
    if not reg.is_file():
        print(f"check-exceptions: register not found: {reg}", file=sys.stderr)
        return 2
    text = reg.read_text(errors="replace").splitlines()
    problems = []
    sections = []
    cur = None
    for ln, line in enumerate(text, 1):
        m = SEC_RE.match(line)
        if m:
            if cur:
                sections.append(cur)
            cur = {"id": m.group(1), "line": ln, "fields": {}}
            continue
        if cur is not None:
            kv = KV_RE.match(line.strip())
            if kv:
                cur["fields"][kv.group(1)] = kv.group(2)
            if line.startswith("## "):
                sections.append(cur)
                cur = None
    if cur:
        sections.append(cur)
    ids = set()
    for s in sections:
        eid = s["id"]
        if eid in ids:
            problems.append(f"{reg}:{s['line']} {eid}: duplicate exception id")
        ids.add(eid)
        f = s["fields"]
        for k in REQUIRED:
            if k not in f or not f[k]:
                problems.append(f"{reg}:{s['line']} {eid}: missing required field '{k}'")
        sev_raw = f.get("Severity", "").strip()
        sev = re.split(r"[\s(:]+", sev_raw.lower())[0] if sev_raw else ""
        if sev in ("critical", "high"):
            problems.append(f"{reg}:{s['line']} {eid}: Critical/High must never be excepted")
        elif sev_raw and sev not in ("medium", "low", "info"):
            problems.append(f"{reg}:{s['line']} {eid}: unrecognized Severity '{sev_raw}'")
        scope_s = f.get("Scope", "").strip().lower()
        if scope_s in ("*", "**", ".", "all", "repo", "**/*", "*/*") or scope_s.startswith("*"):
            problems.append(f"{reg}:{s['line']} {eid}: wildcard scope forbidden")
        req, app = f.get("Requester", ""), f.get("Approver", "")
        if req and app and req.strip().lower() == app.strip().lower():
            problems.append(f"{reg}:{s['line']} {eid}: Approver must differ from Requester")
        created, expiry = parse_date(f.get("Created", "")), parse_date(f.get("Expiry", ""))
        if created and expiry:
            if (expiry - created).days > 90:
                problems.append(f"{reg}:{s['line']} {eid}: expiry exceeds 90-day cap")
            if expiry < created:
                problems.append(f"{reg}:{s['line']} {eid}: expiry before created")
            status_tok = re.split(r"[\s(:]+", f.get("Status", "").strip().lower())[0] if f.get("Status", "").strip() else ""
            if status_tok == "active" and expiry < today:
                problems.append(f"{reg}:{s['line']} {eid}: expired but still active (expired {expiry})")
        elif f.get("Created") or f.get("Expiry"):
            problems.append(f"{reg}:{s['line']} {eid}: unparseable Created/Expiry date")
    # .gitleaksignore linkage: each contiguous fingerprint block must be
    # headed by a '# EXC-...' comment naming a register entry (one EXC
    # comment may head one block). Forged ids that are not in the register
    # are rejected.
    register_ids = {s["id"] for s in sections}
    ign = root / ".gitleaksignore"
    if ign.is_file():
        lines = ign.read_text(errors="replace").splitlines()
        exc_armed = False
        for idx, line in enumerate(lines):
            s = line.strip()
            if not s:
                exc_armed = False  # blank line ends the current block
                continue
            if s.startswith("#"):
                m = re.search(r"EXC-(\d{4}-\d{3})", s)
                if m:
                    exc_id = "EXC-" + m.group(1)
                    if exc_id not in register_ids:
                        problems.append(f"{ign}:{idx + 1}: comment references unknown exception {exc_id} (not in register)")
                    exc_armed = True
                continue
            if not exc_armed:
                problems.append(f"{ign}:{idx + 1}: fingerprint block without preceding EXC- comment")
    # compose-policy cross-validation: every compose exception must point
    # at an active, unexpired register entry.
    cpol = root / "scripts" / "security" / "compose-policy.json"
    if cpol.is_file():
        try:
            cpol_data = json.loads(cpol.read_text())
        except Exception:
            problems.append(f"{cpol}: invalid JSON")
            cpol_data = None
        if isinstance(cpol_data, dict):
            by_id = {s["id"]: s for s in sections}
            for e in cpol_data.get("exceptions", []):
                eid = str(e.get("id", ""))
                if not re.match(r"^EXC-\d{4}-\d{3}$", eid):
                    problems.append(f"{cpol}: compose exception without valid EXC id (rule={e.get('rule')})")
                    continue
                sec = by_id.get(eid)
                if sec is None:
                    problems.append(f"{cpol}: compose exception {eid} not in register")
                    continue
                flds = sec["fields"]
                st = re.split(r"[\s(:]+", flds.get("Status", "").strip().lower())[0] if flds.get("Status", "").strip() else ""
                if st != "active":
                    problems.append(f"{cpol}: compose exception {eid} register entry is not active")
                exp = parse_date(flds.get("Expiry", ""))
                if exp and exp < today:
                    problems.append(f"{cpol}: compose exception {eid} register entry expired {exp}")
    for p in problems:
        print(p)
    print(f"check-exceptions: {len(problems)} problem(s), {len(sections)} exception(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
