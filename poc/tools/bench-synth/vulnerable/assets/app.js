// SYNTHETIC BENCHMARK FIXTURE (vulnerable site script).
// Old-style global handlers; only loaded as an external file by the fixture pages.
var trackCount = 0;
function trackClick() {
  trackCount++;
  var el = document.getElementById('reserve-button');
  if (el) { el.textContent = '予約ページへ移動します... (' + trackCount + ')'; }
}
