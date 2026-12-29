// Runs before the page is drawn, so saved choices don't flash.
(() => {
  const root = document.documentElement;
  let saved = () => null;
  try { saved = localStorage.getItem.bind(localStorage); saved('theme'); } catch { saved = () => null; }
  root.dataset.theme = saved('theme') || 'dark';
  if (saved('side') === 'folded') root.dataset.side = 'folded';
  if (saved('density') === 'compact') root.dataset.density = 'compact';
})();
