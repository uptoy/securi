// SYNTHETIC BENCHMARK FIXTURE (healthy site script).
(function () {
  var button = document.getElementById('reserve-button');
  if (!button) return;
  button.addEventListener('click', function () {
    button.textContent = '予約ページへ移動します...';
  });
})();
