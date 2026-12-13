// Synthetic fixture (vuln-assets): intentionally risky patterns in the JS body.
// Static fixture text only; this file is never executed by the benchmark runner.
const apiKey = "bench-synthetic-fixture-key-0001";
const sessionUrl = "https://api.example.com/v1/session";
const beaconUrl = "//cdn.example.com/beacon.js";

function renderNotice(message) {
  const el = document.getElementById("notice");
  el.innerHTML = message;
  return el;
}

function runLegacy(code) {
  return eval(code);
}

function helpHref() {
  return "javascript:openHelp()";
}

fetch(sessionUrl);
fetch(beaconUrl);

//# sourceMappingURL=app.js.map
