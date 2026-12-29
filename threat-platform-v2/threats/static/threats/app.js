function startApp() {
  const root = document.documentElement;
  const menu = document.querySelector('.menu');
  menu?.addEventListener('click', () => {
    const open = menu.getAttribute('aria-expanded') !== 'true';
    menu.setAttribute('aria-expanded', open);
    document.querySelector('.side').classList.toggle('open', open);
  });

  const themeButton = document.querySelector('[data-theme-switch]');
  const isDark = () => (root.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
  const label = () => { themeButton.textContent = isDark() ? 'Change to light' : 'Change to dark'; };
  if (themeButton) {
    label();
    themeButton.addEventListener('click', () => {
      root.dataset.theme = isDark() ? 'light' : 'dark';
      try { localStorage.setItem('theme', root.dataset.theme); } catch { /* Not saved. */ }
      label();
    });
  }

  for (const button of document.querySelectorAll('[data-copy]')) {
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
        button.textContent = 'Copied';
      } catch {
        button.textContent = 'Copying is blocked. Select the key and copy it.';
      }
    });
  }
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startApp);
else startApp();
