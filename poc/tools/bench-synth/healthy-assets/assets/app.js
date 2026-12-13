// Synthetic fixture (healthy-assets): same user-facing behaviour as the
// vulnerable variant, expressed without risky patterns. Static fixture text only.
function renderNotice(message) {
  const el = document.getElementById("notice");
  el.textContent = message;
  return el;
}

function openHelp(event) {
  event.preventDefault();
  const notice = document.getElementById("help-notice");
  if (notice) {
    notice.textContent = "受付でお気軽にお声がけください。";
  }
}

document.addEventListener("DOMContentLoaded", function () {
  const button = document.getElementById("reserve-button");
  if (button) {
    button.addEventListener("click", function () {
      renderNotice("予約の案内を表示しました。");
    });
  }
});
