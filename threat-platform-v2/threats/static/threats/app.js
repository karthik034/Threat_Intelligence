function startApp() {
  const root = document.documentElement;

  const menu = document.querySelector('.menu');
  menu?.addEventListener('click', () => {
    const open = menu.getAttribute('aria-expanded') !== 'true';
    menu.setAttribute('aria-expanded', open);
    document.querySelector('.side').classList.toggle('open', open);
  });

  const account = document.querySelector('.account');
  if (account) {
    document.addEventListener('click', (event) => { if (!account.contains(event.target)) account.open = false; });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && account.open) { account.open = false; account.querySelector('summary').focus(); }
    });
  }

  const theme = document.querySelector('[data-theme-switch]');
  if (theme) {
    const dark = () => (root.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
    const label = () => { theme.querySelector('span').textContent = dark() ? 'Light theme' : 'Dark theme'; };
    label();
    theme.addEventListener('click', () => {
      root.dataset.theme = dark() ? 'light' : 'dark';
      try { localStorage.setItem('theme', root.dataset.theme); } catch { /* Not saved. */ }
      label();
    });
  }

  document.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy]');
    if (!button) return;
    const label = button.querySelector('span');
    try {
      await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
      label.textContent = 'Copied';
    } catch {
      label.textContent = 'Copying is blocked';
    }
    setTimeout(() => { label.textContent = 'Copy'; }, 2500);
  });

  // Ask before steps that remove or share something, then show that a slow form is working.
  document.addEventListener('submit', async (event) => {
    const form = event.target;
    if (form.dataset.confirm && !form.confirmed) {
      event.preventDefault();
      if (!await askFirst(form.dataset.confirm, form.dataset.confirmButton)) return;
      form.confirmed = true;
      form.requestSubmit(event.submitter);
      return;
    }
    if (form.dataset.busy && event.submitter) {
      const button = event.submitter;
      // Wait a moment, so the browser reads the form before the button is turned off.
      setTimeout(() => { button.dataset.label = button.innerHTML; button.textContent = form.dataset.busy + '…'; button.disabled = true; });
    }
  });
  // Going back shows the old page again, with its button still turned off.
  addEventListener('pageshow', () => {
    for (const button of document.querySelectorAll('button[data-label]')) {
      button.innerHTML = button.dataset.label;
      button.disabled = false;
    }
  });
  improveFields(document);
  followDetails();
}

// Fill in the live details as each source answers. Finished parts are left alone.
async function followDetails() {
  const started = Date.now();
  let area = document.getElementById('details');
  while (area?.dataset.more && Date.now() - started < 90000) {
    await new Promise((resolve) => setTimeout(resolve, Date.now() - started < 10000 ? 1000 : 3000));
    let page;
    try {
      const response = await fetch(area.dataset.more);
      if (response.redirected || !response.ok) throw new Error('No answer');
      page = new DOMParser().parseFromString(await response.text(), 'text/html');
    } catch {
      continue;
    }
    const fresh = page.getElementById('details');
    if (!fresh) continue;
    const verdict = fresh.querySelector('#verdict');
    verdict.remove();
    const decided = fresh.querySelector('#d-related') && !area.querySelector('#d-related');
    if (decided || !fresh.dataset.more) {
      document.getElementById('verdict').replaceWith(verdict);
      area.replaceWith(fresh);
      area = fresh;
      continue;
    }
    for (const waiting of area.querySelectorAll('[data-state=pending]')) {
      const ready = fresh.querySelector('#' + waiting.id);
      if (ready && ready.dataset.state !== 'pending') waiting.replaceWith(ready);
    }
  }
  if (area?.dataset.more) {
    area.querySelector('[role=status]').textContent = 'Some sources did not answer. Look this up again to retry.';
    for (const waiting of area.querySelectorAll('.wait')) waiting.textContent = 'No answer.';
  }
}

function askFirst(question, action) {
  return new Promise((resolve) => {
    const dialog = document.createElement('dialog');
    const text = document.createElement('p');
    text.id = 'question';
    text.textContent = question;
    const row = document.createElement('div');
    row.className = 'actions';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'second';
    cancel.textContent = 'Cancel';
    const confirm = document.createElement('button');
    confirm.type = 'button';
    confirm.className = action === 'Share' ? '' : 'danger';
    confirm.textContent = action;
    row.append(cancel, confirm);
    dialog.append(text, row);
    dialog.setAttribute('aria-labelledby', 'question');
    document.body.append(dialog);
    let answer = false;
    cancel.onclick = () => dialog.close();
    confirm.onclick = () => { answer = true; dialog.close(); };
    dialog.onclose = () => { dialog.remove(); resolve(answer); };
    dialog.showModal();
  });
}

function improveFields(area) {
  for (const input of area.querySelectorAll('input[type=password]')) {
    const box = document.createElement('div');
    const button = document.createElement('button');
    box.className = 'reveal';
    button.type = 'button';
    button.className = 'quiet';
    button.textContent = 'Show';
    button.setAttribute('aria-label', 'Show password');
    button.onclick = () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      button.textContent = show ? 'Hide' : 'Show';
      button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    };
    const focused = document.activeElement === input;
    input.replaceWith(box);
    box.append(input, button);
    if (focused) input.focus();
  }
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startApp);
else startApp();
