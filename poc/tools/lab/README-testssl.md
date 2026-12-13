# Lab tools

## testssl-runner.mjs

Runs [testssl.sh](https://testssl.sh/) only against hosts named explicitly
in the allow-list (`--allow`). Any other host is rejected before a process
is spawned. Execution is serial, with a per-run timeout
(default 300000 ms) and an output cap (default 10 MiB). The child is spawned
with an argv array and no shell.

```sh
node poc/tools/lab/testssl-runner.mjs \
  --host example.com --allow example.com \
  --json-out /tmp/testssl-example.json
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
