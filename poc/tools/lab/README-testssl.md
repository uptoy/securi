# Lab tools

## testssl-runner.mjs

Runs [testssl.sh](https://testssl.sh/) only against loopback hosts
(`127.0.0.1` / `localhost` / `::1`) named explicitly in the allow-list
(`--allow`) that also classify as own/lab under `poc/src/policy.mjs`
(`classifyTarget`). A non-loopback host is rejected even when allow-listed.
Any other host is rejected before a process is spawned, and so is every
run whose shared-policy check fails or errors (fail-closed;
`classifyTarget` needs `SECURI_OWN_HOST` set).
Execution is serial, with a per-run timeout (default 300000 ms) and an
output cap (default 10 MiB). The child is spawned with an argv array and
no shell (`shell: false`).

```sh
SECURI_OWN_HOST=127.0.0.1 node poc/tools/lab/testssl-runner.mjs \
  --host 127.0.0.1 --allow 127.0.0.1 \
  --json-out /tmp/testssl-loopback.json
```

Exit codes: `0` = scanned, or testssl.sh not installed; `2` = gate rejected;
`1` = execution/parse failure.

### Installing testssl.sh

`testssl.sh` is not bundled. When it is absent the runner reports
`not-installed` and does nothing else (no fallback scanner runs).

Install it yourself, for example:

```sh
git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh
/opt/testssl.sh/testssl.sh --help
```

Then either put `testssl.sh` on `PATH`, pass `--binary /opt/testssl.sh/testssl.sh`,
or set `TESTSSL_BIN=/opt/testssl.sh/testssl.sh`. testssl.sh additionally
needs `openssl` (and optionally `dig`/`host`) at runtime; see its own README.
Do not point the runner at hosts you do not own or have permission to scan.
