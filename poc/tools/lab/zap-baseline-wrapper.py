#!/usr/bin/env python3
"""Loopback-only stand-in for zap-baseline.py.

Maps the zap-baseline.py options ``-t`` (target), ``-J`` (JSON output)
and ``-dir`` (ZAP home directory) to
``zap.sh [-dir <home>] -cmd -quickurl <target> -quickout <output>``.
``-dir`` is forwarded before ``-cmd`` only when given, so the runner's
per-launch temporary ZAP home is honoured instead of the default home
(whose lock makes parallel launches collide). Refuses any non-loopback
target (exit code 2) before spawning anything.

Configuration via environment:
- ``JAVA_HOME``: JDK home passed to zap.sh. Defaults to
  ``/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home``.
- ``ZAP_SH``: path to zap.sh. Defaults to
  ``/Applications/ZAP.app/Contents/Java/zap.sh``.
"""
import argparse
import os
import signal
import subprocess
import sys
from urllib.parse import urlparse

DEFAULT_ZAP_SH = "/Applications/ZAP.app/Contents/Java/zap.sh"
DEFAULT_JAVA_HOME = "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

_proc = None


def _terminate(signum, frame):
    if _proc is not None:
        try:
            os.killpg(_proc.pid, signal.SIGTERM)
        except Exception:
            pass
    sys.exit(128 + signum)


def is_loopback_target(target):
    host = (urlparse(target).hostname or "").lower().rstrip(".")
    return host in LOOPBACK_HOSTS


def main(argv=None):
    global _proc
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", dest="target", required=True)
    parser.add_argument("-J", dest="output", required=True)
    parser.add_argument("-dir", dest="dir", required=False, default=None)
    args, _ = parser.parse_known_args(argv)
    if not is_loopback_target(args.target):
        print(f"refusing non-loopback target: {args.target}", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    env = dict(os.environ)
    env["JAVA_HOME"] = os.environ.get("JAVA_HOME") or DEFAULT_JAVA_HOME
    zap_sh = os.environ.get("ZAP_SH") or DEFAULT_ZAP_SH
    cmd = [zap_sh]
    if args.dir is not None:
        cmd += ["-dir", args.dir]
    cmd += ["-cmd", "-quickurl", args.target, "-quickout", args.output]
    print("+ " + " ".join(cmd), flush=True)
    _proc = subprocess.Popen(cmd, env=env, start_new_session=True)
    try:
        return _proc.wait()
    finally:
        if _proc.poll() is None:
            try:
                os.killpg(_proc.pid, signal.SIGTERM)
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
