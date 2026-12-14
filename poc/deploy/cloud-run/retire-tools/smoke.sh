#!/bin/sh
set -eu

here=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
fixtures=$(CDPATH='' cd "$here/../../../test/fixtures/retire" && pwd -P)
image=${1:-portfolio-retire-tools:local}

result=$(docker run --rm --pull never --network none --read-only --memory 512m --memory-swap 512m --cpus 1 \
  --pids-limit 64 --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --mount "type=bind,src=$fixtures/control-banner.js,dst=/fixtures/control-banner.js,readonly" \
  --mount "type=bind,src=$fixtures/control-banner-clean.js,dst=/fixtures/control-banner-clean.js,readonly" \
  --mount "type=bind,src=$fixtures/first-party.js,dst=/fixtures/first-party.js,readonly" \
  "$image" /fixtures/control-banner.js /fixtures/control-banner-clean.js /fixtures/first-party.js)

printf '%s\n' "$result" | node --input-type=module -e '
  import assert from "node:assert/strict";
  import { readFileSync } from "node:fs";
  const result = JSON.parse(readFileSync(0, "utf8"));
  assert.equal(result.version, "6.1.2");
  assert.equal(result.status, "completed");
  assert.equal(result.inputs.length, 3);
  assert.deepEqual(result.detectedInputs, [1, 2]);
  assert.equal(result.confirmed.length, 1);
  assert.equal(result.confirmed[0].input, 1);
  assert.equal(result.confirmed[0].component, "jquery");
  assert.equal(result.confirmed[0].version, "1.6.1");
  assert.equal(result.confirmed[0].cves.length, 6);
  assert.equal(result.candidates.length, 0);
  assert.equal(result.indeterminate.length, 0);
  console.log("Retire.js 6.1.2: three inputs, two versions, six CVE IDs from the positive control only.");
'
