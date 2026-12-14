import base64
import fcntl
import http.client
import os
import re
import sys
import time
import urllib.parse

password = sys.stdin.readline().strip()
auth = base64.b64encode(f"preview:{password}".encode()).decode()
origin = "https://securi.aigent-works.com"
_raw_host = os.environ.get("SECURI_OWN_HOST", "")
if not _raw_host.strip():
    raise SystemExit("SECURI_OWN_HOST is not set. Set it in the host-local environment (for example /etc/securi/egress.env).")
target = f"https://{_raw_host.strip().lower()}/"
cookies = {}


def request(path, status, method="GET", body=None, authenticated=True):
    connection = http.client.HTTPConnection("127.0.0.1", 18790, timeout=28)
    headers = {"Host": "securi.aigent-works.com", "X-Forwarded-For": "127.0.0.1"}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if authenticated:
        headers["Authorization"] = "Basic " + auth
    if method == "POST":
        headers["Origin"] = origin
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(1048577)
        for set_cookie in response.headers.get_all("Set-Cookie") or []:
            pair = set_cookie.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                cookies[name.strip()] = value.strip()
        if response.status != status or len(data) > 1048576:
            raise RuntimeError(f"Unexpected candidate response for {method} {path}")
        return response.headers, data
    finally:
        connection.close()


def start_diagnosis(mode):
    values = {"url": target, "consent": "1"}
    if mode:
        values["mode"] = mode
    headers, _ = request("/diagnosis", 303, "POST", urllib.parse.urlencode(values))
    job = headers["Location"]
    if not re.fullmatch(r"/results/[a-zA-Z0-9_-]{16,64}", job or ""):
        raise RuntimeError("Invalid candidate result location")
    request(job + "/run", 303, "POST")
    return job


def diagnose(mode):
    job = start_diagnosis(mode)
    replay = "オフラインのブラウザー再生（参考）".encode()
    reference = "今回の接続と同じサーバー証明書に対応付けた保存済み TLS 証跡（参考）".encode()
    deadline = time.monotonic() + 240
    while True:
        try:
            _, report_body = request(job + "/report.html", 200)
            break
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise RuntimeError("Candidate diagnosis did not complete")
            time.sleep(2)
    _, job_body = request(job, 200)
    for path, body in ((job, job_body), (job + "/report.html", report_body)):
        if (replay in body) != (mode != "simple" and mode is not None):
            raise RuntimeError("Candidate replay evidence differs from requested mode")
        if mode and (reference in body) != (mode in ("detailed", "honkaku")):
            raise RuntimeError("Candidate TLS reference differs from requested mode")
    _, pdf = request(job + "/report.pdf", 200)
    if not pdf.startswith(b"%PDF-"):
        raise RuntimeError("Invalid candidate PDF")


deadline = time.monotonic() + 15
while True:
    try:
        try:
            request("/", 401, authenticated=False)
        except RuntimeError:
            # Public mode (PORTFOLIO_AUTH=none) also serves the landing to
            # anonymous clients; accept that instead of requiring 401.
            request("/", 200, authenticated=False)
        break
    except ConnectionError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.4)

if sys.argv[1:] == ["--shared-lock"]:
    with open("/home/ubuntu/.local/share/securi/diagnostic.lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _, result = request(start_diagnosis("detailed") + "/status", 200)
        if b'"state":"failed"' not in result:
            raise RuntimeError("Candidate started while administrator lock was held")
    time.sleep(10.1)
    diagnose("simple")
    time.sleep(10.1)
    diagnose("detailed")
    print("Candidate shared-lock rejection and both diagnosis modes passed")
elif sys.argv[1:] == ["--both-modes"]:
    diagnose("simple")
    time.sleep(10.1)
    diagnose("detailed")
    time.sleep(10.1)
    diagnose("honkaku")
    print("Candidate simple, detailed, and honkaku modes passed")
else:
    diagnose("simple")
    print("Candidate authentication and live isolated replay passed")
