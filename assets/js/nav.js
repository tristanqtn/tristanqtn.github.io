// Mobile sidebar toggle. The sidebar is always visible on wide screens (CSS
// grid); below the breakpoint it slides in over the content and this handles
// the hamburger. Nothing to do on desktop.
(function () {
  var btn = document.getElementById('nav-toggle');
  var pane = document.getElementById('nav-pane');
  if (!btn || !pane) return;

  function setOpen(open) {
    pane.classList.toggle('open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  btn.addEventListener('click', function () {
    setOpen(!pane.classList.contains('open'));
  });

  // Tapping a link closes the overlay so the destination is visible.
  pane.addEventListener('click', function (e) {
    if (e.target.closest('a')) setOpen(false);
  });
})();
