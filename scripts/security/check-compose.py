#!/usr/bin/env python3
# shared-version: 2026-12-22
# shared-source: securi:scripts/security/check-compose.py
"""Compose/Dockerfile policy checker (stdlib only, line scanner).

Config: scripts/security/compose-policy.json beside this script:
  {scan:[...], dockerfiles:[...], profiles:{path: deploy|local-only},
   exceptions:[{id: "EXC-YYYY-NNN", path, rule, service?}]}
FAIL* rules downgrade to WARN when an exception matches (an exception
without a valid EXC id never matches). --profile deploy (or
--profile=deploy) disables downgrades. Exit 0 pass, 1 FAIL findings,
2 config/missing files.
Parser limits (fail-visible via SEC-PARSE WARN): merge keys are not
resolved, but YAML anchor bodies are scanned as pseudo-services so gated
keys cannot hide in anchors; cross-file extends:/include: files listed in
scan: are checked on their own. All services are checked regardless of
profiles:.
"""
import json
import os
import re
import sys
from pathlib import Path

DB_PORTS = {5432, 3306, 27017, 6379, 9200, 9300, 2375, 2376, 1433, 1521,
            8123, 8086, 15672, 5672, 9000, 9001, 9090}
DB_ENTRYPOINT_BASES = ("postgres", "mariadb", "mysql", "redis", "mongo", "scratch")

findings = []


def add(path, line, rule, level, msg):
    findings.append((str(path), line, rule, level, msg))


def strip_comment(line):
    out = []
    quote = None
    for i, ch in enumerate(line):
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out)


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def unquote(s):
    return s.strip().strip("'\"")


def is_loopback_bind(spec):
    spec = spec.strip()
    if "${" in spec:
        m = re.search(r":-\s*([^}:]+)", spec)
        dflt = m.group(1) if m else ""
        return dflt in ("127.0.0.1", "localhost", "::1")
    host = spec.split(":")[0]
    return host in ("127.0.0.1", "localhost", "::1")


def port_numbers(spec):
    nums = []
    body = spec.split("/")[0]
    for part in body.split(":"):
        if part.isdigit():
            nums.append(int(part))
    return nums


def check_compose(path, profile, exceptions):
    text = path.read_text(errors="replace").splitlines()
    services = {}
    cur = None
    in_services = False
    block_key = None  # ports|volumes|cap_add|env_file|build
    block_indent = 0

    def exc_match(rule, svc):
        for e in exceptions:
            if not re.match(r"^EXC-\d{4}-\d{3}$", str(e.get("id", ""))):
                continue  # fail-closed: exceptions without a register id never match
            if str(path).endswith(e.get("path", "\0")) and e.get("rule") == rule \
                    and (not e.get("service") or e.get("service") == svc):
                return True
        return False

    def emit(line, rule, level, msg, svc):
        if level == "FAIL*" and exc_match(rule, svc) and profile != "deploy":
            level = "WARN"
            msg += " [exception: registered local-only]"
        add(path, line, rule, level, msg)

    # learn service indent (valid YAML may indent services: children by 4, ...)
    svc_indent = 2
    seen_svc_key = False
    for raw0 in text:
        s0 = strip_comment(raw0).strip()
        if not s0:
            continue
        if indent_of(raw0) == 0:
            seen_svc_key = s0.startswith("services:")
            continue
        if seen_svc_key and re.match(r"^[A-Za-z0-9_.\-]+:\s*$", s0):
            svc_indent = indent_of(raw0)
            break

    for i, raw0 in enumerate(text, 1):
        raw = strip_comment(raw0)
        stripped = raw.strip()
        if not stripped:
            continue
        ind = indent_of(raw)
        if ind == 0:
            in_services = stripped.startswith("services:")
            cur = None
            continue
        if not in_services:
            continue
        if ind == svc_indent and re.match(r"^[A-Za-z0-9_.\-]+:\s*$", stripped):
            cur = stripped[:-1]
            services[cur] = {"line": i, "ports": [], "volumes": [], "cap_add": 0,
                             "privileged": False, "read_only": False, "user": None,
                             "mem": False, "pids": False, "env_file": False,
                             "build_context": None, "image_latest": False}
            block_key = None
            continue
        if cur is None:
            continue
        svc = services[cur]
        # block list items and nested long-syntax keys (ind > block_indent)
        if block_key and ind > block_indent:
            if stripped.startswith("- "):
                item = unquote(stripped[2:].split("#")[0])
                if block_key == "volumes" and item.startswith(("source:", "src:")):
                    svc["volumes"].append((i, unquote(item.split(":", 1)[1].strip())))
                elif block_key == "ports":
                    svc["ports"].append((i, item))
                elif block_key == "volumes":
                    svc["volumes"].append((i, item))
                elif block_key == "cap_add":
                    svc["cap_add"] += 1
                continue
            if block_key == "volumes" and stripped.startswith(("source:", "src:")):
                svc["volumes"].append((i, unquote(stripped.split(":", 1)[1].strip())))
                continue
            if block_key == "ports" and stripped.startswith("published:"):
                svc["ports"].append((i, ":" + unquote(stripped.split(":", 1)[1].strip())))
                continue
            continue  # other nested keys: still inside the block mapping
        if stripped.startswith("- "):
            continue
        block_key = None
        key = stripped.split(":")[0]
        if key in ("ports", "volumes", "cap_add", "env_file"):
            block_key = key
            block_indent = ind
            rest = stripped.split(":", 1)[1].strip()
            if rest.startswith("["):
                for item in re.findall(r"'([^']*)'|\"([^\"]*)\"", rest):
                    val = item[0] or item[1]
                    if key == "ports":
                        svc["ports"].append((i, val))
                    elif key == "volumes":
                        svc["volumes"].append((i, val))
                    elif key == "cap_add":
                        svc["cap_add"] += 1
            if key == "env_file" and rest and not rest.startswith("["):
                svc["env_file"] = True
            continue
        if stripped.startswith("privileged:"):
            if "true" in stripped:
                svc["privileged"] = True
                emit(i, "SEC-PRIVILEGED", "FAIL", f"{cur}: privileged: true", cur)
        if stripped.startswith("cap_add:") and "[" in stripped and "SYS_ADMIN" in stripped.upper():
            svc["cap_add"] += 1
        if stripped.startswith("read_only:") and "true" in stripped:
            svc["read_only"] = True
        if stripped.startswith("user:"):
            svc["user"] = unquote(stripped.split(":", 1)[1].strip())
        if stripped.startswith(("mem_limit:", "memswap_limit:", "memory:", "pids_limit:")):
            if stripped.startswith("pids_limit:"):
                svc["pids"] = True
            else:
                svc["mem"] = True
        if stripped.startswith("image:"):
            img = unquote(stripped.split(":", 1)[1].strip())
            if img.endswith(":latest") or (":" not in img.rsplit("/", 1)[-1] and "@sha256" not in img):
                svc["image_latest"] = True
                emit(i, "SEC-IMAGE-TAG", "WARN", f"{cur}: floating image tag '{img}'", cur)
        if stripped.startswith("build:"):
            rest = stripped.split(":", 1)[1].strip()
            if rest and not rest.startswith("{"):
                svc["build_context"] = unquote(rest)
    # anchors/merges present -> fail-visible warning (parser limit)
    for i, raw0 in enumerate(text, 1):
        if re.search(r"<<:\s*\*|\*[\w\-]+|^\s*[\w\-]+:\s+&|^\s*extends:|^\s*include:", raw0):
            add(path, i, "SEC-PARSE", "WARN", "YAML anchor/alias/merge/extends present; line scanner does not resolve merges (anchor bodies are scanned below; keep gated keys explicit)")
            break
    # anchor bodies: scan top-level x-* anchors as pseudo-services so gated
    # keys cannot hide behind merge keys (critic 2026-12-22 F3).
    anchor_name = None
    for i, raw0 in enumerate(text, 1):
        raw = strip_comment(raw0)
        stripped = raw.strip()
        if not stripped:
            continue
        if indent_of(raw) == 0:
            m = re.match(r"^([\w\-]+):\s+&[\w\-]+", stripped)
            anchor_name = m.group(1) if m else None
            continue
        if anchor_name is None:
            continue
        label = f"anchor:{anchor_name}"
        if stripped.startswith("privileged:") and "true" in stripped:
            emit(i, "SEC-PRIVILEGED", "FAIL", f"{label}: privileged: true (anchor body)", label)
        if stripped.startswith("cap_add:"):
            emit(i, "SEC-CAPADD", "FAIL", f"{label}: cap_add present (anchor body)", label)
        if stripped.startswith("- "):
            item = unquote(stripped[2:])
            if any(n in DB_PORTS for n in port_numbers(item)) and not is_loopback_bind(item):
                emit(i, "SEC-PORT-DB", "FAIL*", f"{label}: DB/admin port in anchor body '{item}'", label)
            if "docker.sock" in item or "/var/run/docker" in item:
                emit(i, "SEC-DOCKERSOCK", "FAIL", f"{label}: docker socket in anchor body '{item}'", label)
            src = item.split(":")[0]
            if src in (".", "./"):
                emit(i, "SEC-VOL-WHOLETREE", "FAIL*", f"{label}: whole-tree bind in anchor body '{item}'", label)
            if item.startswith(("source:", "src:")):
                v = unquote(item.split(":", 1)[1].strip())
                if v in (".", "./"):
                    emit(i, "SEC-VOL-WHOLETREE", "FAIL*", f"{label}: whole-tree bind in anchor body (source: {v})", label)
        if stripped.startswith(("source:", "src:")):
            v = unquote(stripped.split(":", 1)[1].strip())
            if v in (".", "./"):
                emit(i, "SEC-VOL-WHOLETREE", "FAIL*", f"{label}: whole-tree bind in anchor body (source: {v})", label)
    for name, svc in services.items():
        ln = svc["line"]
        if svc["cap_add"]:
            emit(ln, "SEC-CAPADD", "FAIL", f"{name}: cap_add present (drop ALL expected)", name)
        if not svc["read_only"]:
            emit(ln, "SEC-READONLY", "WARN", f"{name}: read_only not true", name)
        if not svc["mem"]:
            emit(ln, "SEC-LIMIT-MEMORY", "WARN", f"{name}: no memory limit", name)
        if not svc["pids"]:
            emit(ln, "SEC-LIMIT-PIDS", "WARN", f"{name}: no pids_limit", name)
        if svc["user"] in (None, "0", "root", "0:0", "root:root"):
            emit(ln, "SEC-USER-COMPOSE", "WARN", f"{name}: compose user absent/root (image USER may still apply)", name)
        if svc["env_file"]:
            emit(ln, "SEC-ENVFILE", "WARN", f"{name}: env_file injection (prefer docker secrets in deploy profile)", name)
        for (pln, spec) in svc["ports"]:
            nums = port_numbers(spec)
            loopback = is_loopback_bind(spec)
            if any(n in DB_PORTS for n in nums) and not loopback:
                emit(pln, "SEC-PORT-DB", "FAIL*", f"{name}: DB/admin port published non-loopback '{spec}'", name)
            elif not loopback:
                emit(pln, "SEC-PORT-WILDCARD", "WARN", f"{name}: port '{spec}' published without loopback bind", name)
        for (vln, spec) in svc["volumes"]:
            src = spec.split(":")[0]
            if "docker.sock" in spec or "/var/run/docker" in spec:
                emit(vln, "SEC-DOCKERSOCK", "FAIL", f"{name}: docker socket mount '{spec}'", name)
            base = Path(src).name
            if re.match(r"^\.?env(\..*)?$", base) and base not in (".env.example",):
                emit(vln, "SEC-VOL-ENV", "FAIL*", f"{name}: .env bind mount '{spec}'", name)
            if src in (".", "./"):
                emit(vln, "SEC-VOL-WHOLETREE", "FAIL*", f"{name}: whole-tree bind mount '{spec}'", name)
            if src.startswith("/") and "/Users/" in src:
                emit(vln, "SEC-VOL-HOSTABS", "WARN*", f"{name}: absolute host path bind '{src}'", name)
    # .dockerignore checks (build context = compose dir when context is '.'/absent)
    for name, svc in services.items():
        ctxspec = svc["build_context"]
        if ctxspec is None:
            continue
        ctx = (path.parent / ctxspec).resolve() if not Path(ctxspec).is_absolute() else Path(ctxspec)
        di = ctx / ".dockerignore"
        envs = [p for p in ctx.glob(".env*") if not p.name.endswith(".example")] if ctx.is_dir() else []
        if not di.is_file():
            if envs:
                emit(svc["line"], "SEC-DOCKERIGNORE", "FAIL*", f"{name}: no .dockerignore in build context while .env present", name)
        else:
            body = di.read_text(errors="replace")
            if ".env" not in body:
                emit(svc["line"], "SEC-DOCKERIGNORE-ENV", "WARN", f"{name}: .dockerignore has no .env pattern", name)


def check_dockerfile(path, profile, exceptions):
    lines = path.read_text(errors="replace").splitlines()
    stages = []
    cur = None
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if s.upper().startswith("FROM "):
            cur = {"line": i, "image": s.split()[1], "user": None}
            stages.append(cur)
            img = cur["image"]
            tail = img.rsplit("/", 1)[-1]
            if "@sha256:" not in img and (":" not in tail or tail.endswith(":latest")):
                add(path, i, "SEC-DOCKER-TAG", "WARN", f"floating base image '{img}' (pin digest)")
        if cur is not None and s.upper().startswith("USER "):
            cur["user"] = s.split(None, 1)[1].strip()
    if not stages:
        return
    last = stages[-1]
    base = last["image"].split(":")[0].rsplit("/", 1)[-1]
    exempt = base in DB_ENTRYPOINT_BASES
    if last["user"] in (None, "root", "0", "0:0", "root:root"):
        level = "WARN" if exempt else "FAIL*"
        msg = f"final stage has no non-root USER (base '{last['image']}')" + (" [entrypoint may drop privileges]" if exempt else "")
        if level == "FAIL*" and profile == "deploy":
            level = "FAIL"
        add(path, last["line"], "SEC-DOCKER-USER", level, msg)


def main(argv):
    deploy_profile = False
    args = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--profile=deploy":
            deploy_profile = True
        elif a.startswith("--profile="):
            deploy_profile = a.split("=", 1)[1] == "deploy"
        elif a == "--profile" and i + 1 < len(argv):
            deploy_profile = argv[i + 1] == "deploy"
            i += 1
        elif a.startswith("-"):
            pass
        else:
            args.append(a)
        i += 1
    root = Path(args[0]) if args else Path(__file__).resolve().parents[2]
    cfg_path = root / "scripts" / "security" / "compose-policy.json"
    if Path(__file__).resolve().parent != cfg_path.parent and (root / "scripts" / "security" / "check-compose.py").is_file():
        cfg_path = root / "scripts" / "security" / "compose-policy.json"
    if not cfg_path.is_file():
        cfg_path = Path(__file__).resolve().parent / "compose-policy.json"
    if not cfg_path.is_file():
        print(f"check-compose: config not found: {cfg_path}", file=sys.stderr)
        return 2
    try:
        cfg = json.loads(cfg_path.read_text())
    except Exception as ex:
        print(f"check-compose: invalid JSON in {cfg_path}: {ex}", file=sys.stderr)
        return 2
    if not isinstance(cfg, dict):
        print(f"check-compose: config in {cfg_path} is not a JSON object", file=sys.stderr)
        return 2
    profiles = cfg.get("profiles", {})
    exceptions = cfg.get("exceptions", [])
    for e in exceptions:
        if not re.match(r"^EXC-\d{4}-\d{3}$", str(e.get("id", ""))):
            add(cfg_path, 1, "SEC-EXC-FMT", "WARN",
                f"compose exception for rule '{e.get('rule')}' has no valid EXC id; it will not downgrade anything (register it in docs/security/EXCEPTIONS.md)")
    # Repo-wide compose discovery: any compose-like file anywhere in the
    # tree must be scanned (unlisted bases, overrides in other dirs, and
    # files pulled in via `include:` are all covered by their own scan).
    scan_list = list(cfg.get("scan", []))
    _compose_names = {"docker-compose.yml", "docker-compose.yaml",
                      "docker-compose.override.yml", "docker-compose.override.yaml",
                      "compose.yml", "compose.yaml",
                      "compose.override.yml", "compose.override.yaml"}
    for dp, dns, fns in os.walk(root):
        # Prune vendored/tool trees and nested checkouts; explicitly listed
        # scan entries are unaffected (they are seeded above the walk).
        dns[:] = [d for d in dns if d not in {".git", "node_modules", "vendor", "poc", "tools", ".muse"}
                  and not (Path(dp) / d / ".git").exists()]
        for fn in fns:
            if fn in _compose_names:
                crel = os.path.relpath(os.path.join(dp, fn), str(root))
                if crel not in scan_list:
                    scan_list.append(crel)
    scanned = 0
    _done = set()
    _queue = list(scan_list)
    while _queue:
        rel = _queue.pop(0)
        if rel in _done:
            continue
        _done.add(rel)
        p = root / rel
        if not p.is_file():
            print(f"check-compose: listed file missing: {p}", file=sys.stderr)
            return 2
        prof = "deploy" if deploy_profile else profiles.get(rel, "deploy")
        check_compose(p, prof, exceptions)
        scanned += 1
        # include: targets must be scanned too (or fail closed if unresolved)
        try:
            _txt = p.read_text(errors="replace")
        except OSError:
            _txt = ""
        _incs = []
        for _m in re.finditer(r"include:\s*\[([^\]]*)\]", _txt):
            _incs += [x.strip().strip("'\"") for x in _m.group(1).split(",")]
        for _m in re.finditer(r"(?m)^\s*include:\s*['\"]?([\w./-]+\.ya?ml)['\"]?\s*$", _txt):
            _incs.append(_m.group(1))
        _lines = _txt.splitlines()
        for _i, _l in enumerate(_lines):
            if re.match(r"^\s*include:\s*$", _l):
                _base_ind = len(_l) - len(_l.lstrip(" "))
                for _l2 in _lines[_i + 1:]:
                    if _l2.strip() and (len(_l2) - len(_l2.lstrip(" "))) <= _base_ind:
                        break
                    _mm = (re.match(r"^\s*-\s*path:\s*['\"]?([\w./-]+)['\"]?\s*$", _l2.strip())
                           or re.match(r"^\s*-\s*['\"]?([\w./-]+)['\"]?\s*$", _l2.strip()))
                    if _mm:
                        _incs.append(_mm.group(1))
        for _inc in _incs:
            if not _inc or _inc.startswith(("http://", "https://")):
                add(p, 1, "SEC-INCLUDE", "FAIL",
                    f"unresolvable include '{_inc}' (external includes are not verified)")
                continue
            _target = (p.parent / _inc)
            _trel = os.path.relpath(str(_target), str(root))
            if _trel.startswith(".."):
                add(p, 1, "SEC-INCLUDE", "FAIL",
                    f"include '{_inc}' escapes the repo root; not verified")
            elif not _target.is_file():
                add(p, 1, "SEC-INCLUDE", "FAIL",
                    f"include '{_inc}' not found; unscanned include refused")
            elif _trel not in _done and _trel not in _queue:
                _queue.append(_trel)
    for rel in cfg.get("dockerfiles", []):
        p = root / rel
        if not p.is_file():
            print(f"check-compose: listed file missing: {p}", file=sys.stderr)
            return 2
        prof = profiles.get(rel, "deploy")
        check_dockerfile(p, prof, exceptions)
        scanned += 1
    if scanned == 0:
        print("check-compose: nothing scanned (empty config)", file=sys.stderr)
        return 2
    findings.sort()
    fails = warns = 0
    for (p, ln, rule, level, msg) in findings:
        level = {"FAIL*": "FAIL", "WARN*": "WARN"}.get(level, level)
        if level == "FAIL":
            fails += 1
        else:
            warns += 1
        print(f"{p}:{ln} {rule} [{level}] {msg}")
    print(f"check-compose: {fails} fail, {warns} warn across {scanned} file(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
