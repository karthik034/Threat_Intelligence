// Runs before the page is drawn, so a saved theme doesn't flash.
try {
  const saved = localStorage.getItem('theme');
  if (saved) document.documentElement.dataset.theme = saved;
} catch { /* Storage can be blocked. The system theme is used instead. */ }
