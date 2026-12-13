// Synthetic fixture (vuln-assets): legacy utility patterns in the JS body.
// Static fixture text only; this file is never executed by the benchmark runner.
const legacyEndpoint = "legacy.example.org/socket";

function legacyBanner() {
  document.write("<p>legacy banner</p>");
}

function buildLegacyGreeter() {
  const maker = new Function("return 'hello'");
  return maker;
}

function legacyTick() {}

function scheduleLegacyTick() {
  setTimeout("legacyTick()", 100);
}

function replaceLegacyPanel(el, html) {
  el.outerHTML = html;
}

function legacyHelpHref() {
  return "javascript:void(0)";
}

fetch(legacyEndpoint);
