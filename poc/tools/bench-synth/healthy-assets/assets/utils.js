// Synthetic fixture (healthy-assets): same utilities as the vulnerable
// variant, rewritten with safe DOM APIs. Static fixture text only.
const localHelpAnchor = "#help";

function showBanner(el, text) {
  const p = document.createElement("p");
  p.textContent = text;
  el.replaceChildren(p);
}

function buildGreeter(name) {
  return function () {
    return "こんにちは、" + name + "さん";
  };
}

function scheduleTick(fn) {
  setTimeout(fn, 100);
}

function replacePanelText(el, text) {
  el.textContent = text;
}

function helpHref() {
  return localHelpAnchor;
}
